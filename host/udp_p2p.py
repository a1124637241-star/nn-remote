from collections import OrderedDict
import ctypes
from ctypes import wintypes
import hashlib
import ipaddress
import os
import random
import socket
import struct
import sys
import threading
import time
from typing import Optional

import numpy as np
import control_router
import webrtc_stream

MAGIC = b"NNP2"
PTYPE_HELLO = 0x01
PTYPE_PONG = 0x02
PTYPE_PUNCH = 0x03
PTYPE_CTRL = 0x10
PTYPE_CTRL_ACK = 0x11
PTYPE_PLI = 0x12
PTYPE_SERVER_EVENT = 0x13
PTYPE_NACK = 0x14
PTYPE_BYE = 0x1F
PTYPE_FRAME_FRAG = 0x20
PTYPE_FEC = 0x21

FLAG_RTX = 0x80
FEC_GROUP_SIZE = 4

HELLO_STRUCT = struct.Struct("!4sBBH8sQ8s")          # 32 bytes base
HELLO_QOS_STRUCT = struct.Struct("!HHHH")            # +8 bytes optional QoS tail (40B total)
PONG_STRUCT = struct.Struct("!4sBBHQ8s")             # 24 bytes
PUNCH_STRUCT = struct.Struct("!4sBBH8s")             # 16 bytes
CTRL_HDR_STRUCT = struct.Struct("!4sBBH8sI8s")       # 28 bytes
CTRL_ACK_STRUCT = struct.Struct("!4sBBHI8s")         # 20 bytes
SERVER_EV_STRUCT = struct.Struct("!4sBBHI8s")        # 20 bytes
PLI_BYE_STRUCT = struct.Struct("!4sBBH8s8s")         # 24 bytes
NACK_HDR_STRUCT = struct.Struct("!4sBBH8s8sI")       # 28 bytes + N * uint16
FRAG_HDR_STRUCT = struct.Struct("!4sBBHIHH")         # 16 bytes
FEC_HDR_STRUCT = struct.Struct("!4sBBHIHHHH")        # 20 bytes

FRAG_PAYLOAD = 1200
DEFAULT_PHYS_PORT = 48081
DEFAULT_LAN_PORT = 48082
DEFAULT_IPV6_PORT = 48083
DEFAULT_STUN_PORT = 3478
STUN_MAGIC_COOKIE = 0x2112A442
IP_UNICAST_IF = 31
SIO_UDP_CONNRESET = getattr(socket, "SIO_UDP_CONNRESET", 0x9800000C)


class _MIB_IPFORWARDROW(ctypes.Structure):
    _fields_ = [
        ("dwForwardDest", wintypes.DWORD),
        ("dwForwardMask", wintypes.DWORD),
        ("dwForwardPolicy", wintypes.DWORD),
        ("dwForwardNextHop", wintypes.DWORD),
        ("dwForwardIfIndex", wintypes.DWORD),
        ("dwForwardType", wintypes.DWORD),
        ("dwForwardProto", wintypes.DWORD),
        ("dwForwardAge", wintypes.DWORD),
        ("dwForwardNextHopAS", wintypes.DWORD),
        ("dwForwardMetric1", wintypes.DWORD),
        ("dwForwardMetric2", wintypes.DWORD),
        ("dwForwardMetric3", wintypes.DWORD),
        ("dwForwardMetric4", wintypes.DWORD),
        ("dwForwardMetric5", wintypes.DWORD),
    ]


class _MIB_IPADDRROW(ctypes.Structure):
    _fields_ = [
        ("dwAddr", wintypes.DWORD),
        ("dwIndex", wintypes.DWORD),
        ("dwMask", wintypes.DWORD),
        ("dwBCastAddr", wintypes.DWORD),
        ("dwReasmSize", wintypes.DWORD),
        ("unused1", ctypes.c_ushort),
        ("wType", ctypes.c_ushort),
    ]


def _dword_to_ip(val: int) -> str:
    return socket.inet_ntoa(struct.pack("<I", val))


def is_virtual_or_tun_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.split("%")[0])
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            return True
        # Exclude ULA (fc00::/7) used by FlClash (fdfe::) and Tailscale (fd7a::)
        if (ip.packed[0] & 0xFE) == 0xFC:
            return True
        return False
    b0, b1 = ip.packed[0], ip.packed[1]
    if b0 == 0 or b0 == 127 or b0 >= 224:
        return True
    if b0 == 169 and b1 == 254:
        return True
    if b0 == 100 and 64 <= b1 <= 127:
        return True
    if b0 == 198 and (b1 & 0xFE) == 18:
        return True
    return False


def is_global_public_ipv6(ip_str: str) -> bool:
    try:
        clean = ip_str.split("%")[0]
        ip = ipaddress.ip_address(clean)
        return isinstance(ip, ipaddress.IPv6Address) and ip.is_global and not is_virtual_or_tun_ip(clean)
    except ValueError:
        return False


def is_private_lan_ip(ip_str: str) -> bool:
    try:
        clean = ip_str.split("%")[0]
        ip = ipaddress.ip_address(clean)
        return isinstance(ip, ipaddress.IPv4Address) and (ip.is_private or ip.is_loopback) and not is_virtual_or_tun_ip(clean)
    except ValueError:
        return False


def choose_physical_route(target_ip: str = "") -> tuple[Optional[str], Optional[int]]:
    """Resolve best non-VPN physical source IPv4 and Windows interface index toward target_ip."""
    if not target_ip or target_ip.startswith("127.") or sys.platform != "win32":
        return None, None
    try:
        target_dw = struct.unpack("<I", socket.inet_aton(target_ip))[0]
        iphlpapi = ctypes.WinDLL("iphlpapi.dll")

        asize = wintypes.ULONG(0)
        iphlpapi.GetIpAddrTable(None, ctypes.byref(asize), False)
        abuf = ctypes.create_string_buffer(asize.value)
        if iphlpapi.GetIpAddrTable(abuf, ctypes.byref(asize), False) != 0:
            return None, None
        num_addrs = struct.unpack_from("I", abuf, 0)[0]
        addr_rows = (_MIB_IPADDRROW * num_addrs).from_buffer(abuf, 4)

        if_ips: dict[int, list[str]] = {}
        for row in addr_rows:
            ip = _dword_to_ip(row.dwAddr)
            if not is_virtual_or_tun_ip(ip):
                if_ips.setdefault(int(row.dwIndex), []).append(ip)

        fsize = wintypes.ULONG(0)
        iphlpapi.GetIpForwardTable(None, ctypes.byref(fsize), True)
        fbuf = ctypes.create_string_buffer(fsize.value)
        if iphlpapi.GetIpForwardTable(fbuf, ctypes.byref(fsize), True) != 0:
            return None, None
        num_routes = struct.unpack_from("I", fbuf, 0)[0]
        route_rows = (_MIB_IPFORWARDROW * num_routes).from_buffer(fbuf, 4)

        specific_matches: list[tuple[int, int, int, str]] = []
        default_matches: list[tuple[int, int, str]] = []
        for r in route_rows:
            if_idx = int(r.dwForwardIfIndex)
            ips = if_ips.get(if_idx)
            if not ips:
                continue
            nh_ip = _dword_to_ip(r.dwForwardNextHop)
            if nh_ip != "0.0.0.0" and is_virtual_or_tun_ip(nh_ip):
                continue
            dest_ip = _dword_to_ip(r.dwForwardDest)
            dest_b0 = int(dest_ip.split(".")[0])
            if (dest_b0 & 0xF0) == 224 or dest_ip == "255.255.255.255" or dest_ip.startswith("127."):
                continue
            if r.dwForwardDest == 0 and r.dwForwardMask == 0:
                default_matches.append((int(r.dwForwardMetric1), if_idx, ips[0]))
            else:
                prefix_len = bin(r.dwForwardMask).count("1")
                if prefix_len <= 1:
                    continue
                if (target_dw & r.dwForwardMask) == r.dwForwardDest:
                    specific_matches.append((-prefix_len, int(r.dwForwardMetric1), if_idx, ips[0]))

        if specific_matches:
            specific_matches.sort()
            _, _, idx, ip = specific_matches[0]
            return ip, idx
        if default_matches:
            default_matches.sort()
            _, idx, ip = default_matches[0]
            return ip, idx
    except Exception:
        pass
    return None, None


def bind_socket_to_physical_if(sock: socket.socket, if_index: Optional[int]) -> bool:
    """Force Windows kernel to emit packets out of physical NIC even when TUN default route is active."""
    if if_index is None or sys.platform != "win32":
        return False
    try:
        sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack(">I", int(if_index)))
        return True
    except Exception:
        return False


def _prepare_udp_socket(sock: socket.socket) -> None:
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    except Exception:
        pass
    if sys.platform == "win32":
        try:
            sock.ioctl(SIO_UDP_CONNRESET, False)
        except Exception:
            pass


def _get_physical_local_ips() -> list[str]:
    ips = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not is_virtual_or_tun_ip(ip) and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


def _get_physical_global_ipv6s() -> list[str]:
    ips = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET6):
            ip = info[4][0].split("%")[0]
            if is_global_public_ipv6(ip) and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


def _parse_stun_binding_response(data: bytes) -> Optional[tuple[str, int]]:
    if len(data) < 20:
        return None
    msg_type, _msg_len, magic_cookie = struct.unpack_from("!HHI", data, 0)
    if msg_type != 0x0101 or magic_cookie != STUN_MAGIC_COOKIE:
        return None
    mapped_fallback = None
    pos = 20
    while pos + 4 <= len(data):
        attr_type, attr_len = struct.unpack_from("!HH", data, pos)
        val_start = pos + 4
        if val_start + attr_len > len(data):
            break
        val = data[val_start : val_start + attr_len]
        if attr_type == 0x0020 and attr_len >= 8 and val[1] == 0x01:
            port = struct.unpack_from("!H", val, 2)[0] ^ (STUN_MAGIC_COOKIE >> 16)
            raw_ip = struct.unpack_from("!I", val, 4)[0] ^ STUN_MAGIC_COOKIE
            ip = socket.inet_ntoa(struct.pack("!I", raw_ip))
            return ip, port
        if attr_type == 0x0001 and attr_len >= 8 and val[1] == 0x01 and mapped_fallback is None:
            port = struct.unpack_from("!H", val, 2)[0]
            ip = socket.inet_ntoa(val[4:8])
            mapped_fallback = (ip, port)
        pos += 4 + ((attr_len + 3) & ~3)
    return mapped_fallback


def _build_xor_fec_packet(
    seq: int,
    pkt_flags: int,
    group_start: int,
    frag_cnt: int,
    chunks: list[bytes],
) -> bytes:
    group_cnt = len(chunks)
    max_len = max(len(c) for c in chunks)
    len_xor = 0
    acc = np.zeros(max_len, dtype=np.uint8)
    for c in chunks:
        clen = len(c)
        len_xor ^= clen
        if clen > 0:
            arr = np.frombuffer(c, dtype=np.uint8)
            acc[:clen] ^= arr
    hdr = FEC_HDR_STRUCT.pack(
        MAGIC,
        PTYPE_FEC,
        pkt_flags & 0x07,
        group_cnt & 0xFFFF,
        seq & 0xFFFFFFFF,
        group_start & 0xFFFF,
        frag_cnt & 0xFFFF,
        len_xor & 0xFFFF,
        max_len & 0xFFFF,
    )
    return hdr + acc.tobytes()


class _TokenBucketPacer:
    """Burst pacer: 0ms micro-burst for small cursor P-frames, smooth pacing for large frames."""

    def __init__(self):
        self._tokens_bytes: float = 4800.0
        self._last_ts: float = time.perf_counter()

    def pace(self, pkt_bytes: int, target_bps: int, is_lan: bool, is_large_frame: bool = False) -> None:
        if is_lan:
            return
        now = time.perf_counter()
        dt = max(0.0, min(0.05, now - self._last_ts))
        self._last_ts = now
        # 发送速率必须明显高于编码码率（含 25% FEC），否则帧在发送端排队、延迟越积越高。
        # 大帧（IDR/滚动）按 2.2x 码率在约半个帧间隔内发完；小帧 1.8x。突发 6~10 个包，避免基站尾部丢包。
        if is_large_frame:
            rate_Bps = max(6_000_000, min(90_000_000, int(target_bps * 2.2))) / 8.0
            max_burst = 10.0 * 1220.0
        else:
            rate_Bps = max(5_000_000, min(80_000_000, int(target_bps * 1.8))) / 8.0
            max_burst = 6.0 * 1220.0
        self._tokens_bytes = min(max_burst, self._tokens_bytes + dt * rate_Bps)
        self._tokens_bytes -= pkt_bytes
        if self._tokens_bytes < 0.0:
            wait_s = min(0.004, (-self._tokens_bytes) / rate_Bps)
            if wait_s >= 0.0004:
                # Python 3.11+ 在 Windows 上 sleep 用高精度可等待计时器，亚毫秒级准确，且释放 GIL（不再忙等抢 CPU）
                time.sleep(wait_s)
                now2 = time.perf_counter()
                self._tokens_bytes = min(max_burst, self._tokens_bytes + max(0.0, now2 - self._last_ts) * rate_Bps)
                self._last_ts = now2


class _PeerSession:
    __slots__ = (
        "sid", "sock", "addr", "last_seen", "stream_active", "want_h264",
        "need_kf", "is_lan", "min_rtt_ms", "cur_rtt_ms", "loss_permille",
        "fec_recovered", "congested",
    )

    def __init__(self, sid: bytes, sock: socket.socket, addr: tuple, now: float, stream_active: bool, want_h264: bool = False):
        self.sid = sid
        self.sock = sock
        self.addr = addr
        self.last_seen = now
        self.stream_active = stream_active
        self.want_h264 = want_h264
        self.need_kf = stream_active
        self.is_lan = is_private_lan_ip(str(addr[0]))
        self.min_rtt_ms = 0
        self.cur_rtt_ms = 0
        self.loss_permille = 0
        self.fec_recovered = 0
        self.congested = False


class _PendingPunch:
    __slots__ = ("sid", "targets", "deadline", "next_send")

    def __init__(self, sid: bytes, targets: list[tuple[socket.socket, tuple]], deadline: float):
        self.sid = sid
        self.targets = targets
        self.deadline = deadline
        self.next_send = 0.0


class UdpP2PServer:
    def __init__(self):
        self._lock = threading.Lock()
        self._running = False
        self._token = ""
        self._auth_tag = b"\x00" * 8
        self._stun_host = ""
        self._stun_port = DEFAULT_STUN_PORT

        self._phys_sock: Optional[socket.socket] = None
        self._phys_ip: Optional[str] = None
        self._phys_if_idx: Optional[int] = None
        self._phys_port: int = 0
        self._lan_sock: Optional[socket.socket] = None
        self._lan_port: int = 0
        self._ipv6_sock: Optional[socket.socket] = None
        self._ipv6_port: int = 0

        self._pub_ip: Optional[str] = None
        self._pub_port: int = 0
        self._last_stun_ok: float = 0.0
        self._stun_ev = threading.Event()
        self._stream_wake = threading.Event()

        self._sessions: dict[bytes, _PeerSession] = {}
        self._pending_punches: dict[bytes, _PendingPunch] = {}
        self._ctrl_dedup: OrderedDict[tuple[bytes, int], bytes] = OrderedDict()

        # DC-KCP style fragment ring buffer for sub-RTT NACK selective retransmission
        self._frag_lock = threading.Lock()
        self._frag_cache: OrderedDict[tuple[int, int], bytes] = OrderedDict()
        self._rtx_cooldown: OrderedDict[tuple[bytes, int, int], float] = OrderedDict()
        self._nack_rx_count: int = 0
        self._nack_rtx_sent: int = 0
        self._fec_tx_sent: int = 0
        self._pli_rx_count: int = 0

        self._last_pli_ts: float = 0.0
        self._ev_seq: int = 0

    def has_active_h264_peer(self) -> bool:
        now = time.monotonic()
        with self._lock:
            return any(
                s.stream_active and s.want_h264 and (now - s.last_seen) <= 15.0
                for s in self._sessions.values()
            )

    def broadcast_event(self, ev: dict) -> None:
        import json
        try:
            payload = json.dumps(ev, ensure_ascii=False).encode("utf-8")
        except Exception:
            return
        now = time.monotonic()
        with self._lock:
            self._ev_seq = (self._ev_seq + 1) & 0xFFFFFFFF
            ev_seq = self._ev_seq
            peers = [
                (s.sock, s.addr, s.sid)
                for s in self._sessions.values()
                if (now - s.last_seen) <= 20.0
            ]
        for sock, addr, sid in peers:
            pkt = SERVER_EV_STRUCT.pack(MAGIC, PTYPE_SERVER_EVENT, 0, 0, ev_seq, sid) + payload
            for _ in range(2):
                try:
                    sock.sendto(pkt, addr)
                except Exception:
                    break

    def start(self, token: str, stun_host: str = "", stun_port: int = DEFAULT_STUN_PORT) -> None:
        with self._lock:
            if self._running:
                return
            self._token = token or ""
            self._auth_tag = hashlib.sha256(("nnp2:" + self._token).encode("utf-8")).digest()[:8]
            self._stun_host = stun_host
            self._stun_port = stun_port
            self._running = True
            self._init_sockets_locked()

        threading.Thread(target=self._recv_loop, args=("phys",), daemon=True, name="NNP2-RecvPhys").start()
        threading.Thread(target=self._recv_loop, args=("lan",), daemon=True, name="NNP2-RecvLan").start()
        threading.Thread(target=self._recv_loop, args=("ipv6",), daemon=True, name="NNP2-RecvIpv6").start()
        threading.Thread(target=self._housekeep_loop, daemon=True, name="NNP2-Housekeep").start()
        threading.Thread(target=self._stream_push_loop, args=(True,), daemon=True, name="NNP2-StreamH264").start()
        threading.Thread(target=self._stream_push_loop, args=(False,), daemon=True, name="NNP2-StreamNNF2").start()
        self._send_stun_probe()

    def stop(self) -> None:
        with self._lock:
            self._running = False
            self._stream_wake.set()
            for s in (self._phys_sock, self._lan_sock, self._ipv6_sock):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
            self._phys_sock = None
            self._lan_sock = None
            self._ipv6_sock = None
            self._sessions.clear()
            self._pending_punches.clear()

    def _init_sockets_locked(self) -> None:
        self._create_phys_sock_locked()
        if self._lan_sock is None:
            ls = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            _prepare_udp_socket(ls)
            ls.settimeout(0.25)
            try:
                ls.bind(("0.0.0.0", DEFAULT_LAN_PORT))
            except OSError:
                ls.bind(("0.0.0.0", 0))
            self._lan_port = int(ls.getsockname()[1])
            self._lan_sock = ls
        if self._ipv6_sock is None:
            try:
                v6s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                _prepare_udp_socket(v6s)
                v6s.settimeout(0.25)
                try:
                    v6s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                except Exception:
                    pass
                try:
                    v6s.bind(("::", DEFAULT_IPV6_PORT))
                except OSError:
                    v6s.bind(("::", 0))
                self._ipv6_port = int(v6s.getsockname()[1])
                self._ipv6_sock = v6s
            except Exception:
                self._ipv6_sock = None
                self._ipv6_port = 0

    def _create_phys_sock_locked(self) -> None:
        src_ip, if_idx = choose_physical_route(self._stun_host or "1.1.1.1")
        if not src_ip:
            ips = _get_physical_local_ips()
            src_ip = ips[0] if ips else "0.0.0.0"
        if self._phys_sock is not None:
            try:
                self._phys_sock.close()
            except Exception:
                pass
        ps = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        _prepare_udp_socket(ps)
        ps.settimeout(0.25)
        try:
            ps.bind((src_ip, DEFAULT_PHYS_PORT))
        except OSError:
            ps.bind((src_ip, 0))
        bind_socket_to_physical_if(ps, if_idx)
        self._phys_sock = ps
        self._phys_ip = src_ip
        self._phys_if_idx = if_idx
        self._phys_port = int(ps.getsockname()[1])

    def _send_stun_probe(self) -> None:
        with self._lock:
            sock = self._phys_sock
            host = self._stun_host
            port = self._stun_port
        if sock is None or not host:
            return
        txid = os.urandom(12)
        req = struct.pack("!HHI", 0x0001, 0x0000, STUN_MAGIC_COOKIE) + txid
        try:
            sock.sendto(req, (host, port))
        except Exception:
            pass

    def status(self) -> dict:
        with self._lock:
            now = time.monotonic()
            active = [
                {
                    "sid": s.sid.hex(),
                    "addr": f"{s.addr[0]}:{s.addr[1]}",
                    "stream_active": s.stream_active,
                    "want_h264": s.want_h264,
                    "is_lan": s.is_lan,
                    "min_rtt_ms": s.min_rtt_ms,
                    "cur_rtt_ms": s.cur_rtt_ms,
                    "loss_permille": s.loss_permille,
                    "fec_recovered": s.fec_recovered,
                    "congested": s.congested,
                    "age_s": round(now - s.last_seen, 2),
                }
                for s in self._sessions.values()
                if (now - s.last_seen) <= 20.0
            ]
            return {
                "phys_ip": self._phys_ip,
                "phys_if_idx": self._phys_if_idx,
                "phys_port": self._phys_port,
                "lan_port": self._lan_port,
                "ipv6_port": self._ipv6_port,
                "pub_ip": self._pub_ip,
                "pub_port": self._pub_port,
                "stun_age_s": round(now - self._last_stun_ok, 1) if self._last_stun_ok else None,
                "nack_rx": self._nack_rx_count,
                "nack_rtx_sent": self._nack_rtx_sent,
                "fec_tx_sent": self._fec_tx_sent,
                "pli_rx": self._pli_rx_count,
                "active_peers": active,
            }

    def handle_offer(self, msg: dict) -> dict:
        sid_hex = str(msg.get("sid") or "").strip().lower()
        try:
            sid_bytes = bytes.fromhex(sid_hex)
            if len(sid_bytes) != 8:
                raise ValueError("sid length")
        except Exception:
            sid_bytes = os.urandom(8)
            sid_hex = sid_bytes.hex()

        now = time.monotonic()
        need_stun = False
        with self._lock:
            if not self._pub_ip or (now - self._last_stun_ok) > 15.0:
                need_stun = True
                self._stun_ev.clear()
        if need_stun:
            self._send_stun_probe()
            self._stun_ev.wait(timeout=0.42)

        raw_cands = msg.get("cands") or []
        targets: list[tuple[socket.socket, tuple]] = []
        with self._lock:
            ps = self._phys_sock
            ls = self._lan_sock
            v6s = self._ipv6_sock
            pub_ip = self._pub_ip
            pub_port = self._pub_port
            phys_ip = self._phys_ip
            phys_port = self._phys_port
            lan_port = self._lan_port
            ipv6_port = self._ipv6_port

        seen_targets: set[tuple[int, str, int]] = set()
        immediate_neighbors: list[tuple[socket.socket, tuple]] = []
        spray_wan_ips: list[tuple[str, set[int]]] = []
        for c in raw_cands:
            if not isinstance(c, dict):
                continue
            ip = str(c.get("ip") or "").strip()
            try:
                port = int(c.get("port") or 0)
            except Exception:
                continue
            if port <= 0 or port > 65535 or is_virtual_or_tun_ip(ip):
                continue
            kind = str(c.get("kind") or "wan").lower()
            if ":" in ip:
                if v6s is not None and is_global_public_ipv6(ip):
                    key = (6, ip, port)
                    if key not in seen_targets:
                        seen_targets.add(key)
                        targets.append((v6s, (ip, port, 0, 0)))
                continue

            is_lan_cand = (kind == "lan") or is_private_lan_ip(ip)
            sock = ls if (is_lan_cand and ls is not None) else ps
            if sock is None:
                continue
            key = (1 if sock is ls else 0, ip, port)
            if key not in seen_targets:
                seen_targets.add(key)
                targets.append((sock, (ip, port)))

            if not is_lan_cand and sock is ps:
                excl: set[int] = {port}
                for delta in range(-16, 97):
                    np_port = port + delta
                    if 1024 <= np_port <= 65535 and np_port != port:
                        excl.add(np_port)
                        nkey = (0, ip, np_port)
                        if nkey not in seen_targets:
                            seen_targets.add(nkey)
                            pair = (ps, (ip, np_port))
                            immediate_neighbors.append(pair)
                            if -4 <= delta <= 32:
                                targets.append(pair)
                spray_wan_ips.append((ip, excl))

        punch_pkt = PUNCH_STRUCT.pack(MAGIC, PTYPE_PUNCH, 0, 0, sid_bytes)
        if targets:
            with self._lock:
                self._pending_punches[sid_bytes] = _PendingPunch(sid_bytes, targets, time.monotonic() + 2.0)
            for _ in range(3):
                for sock, addr in targets:
                    try:
                        sock.sendto(punch_pkt, addr)
                    except Exception:
                        pass
            for _ in range(2):
                for sock, addr in immediate_neighbors:
                    try:
                        sock.sendto(punch_pkt, addr)
                    except Exception:
                        pass

        if msg.get("sym_spray") and ps is not None and spray_wan_ips:
            target_ip, excl_ports = spray_wan_ips[0]
            threading.Thread(
                target=self._sym_spray_worker,
                args=(ps, target_ip, sid_bytes, excl_ports, punch_pkt),
                daemon=True,
                name="NNP2-SymSpray",
            ).start()

        ans_cands = []
        if ipv6_port > 0:
            for v6ip in _get_physical_global_ipv6s():
                ans_cands.append({"ip": v6ip, "port": ipv6_port, "kind": "ipv6"})
        if pub_ip and pub_port > 0:
            ans_cands.append({"ip": pub_ip, "port": pub_port, "kind": "wan"})
        if phys_ip and phys_port > 0 and not is_virtual_or_tun_ip(phys_ip):
            ans_cands.append({"ip": phys_ip, "port": phys_port, "kind": "lan"})
        for lip in _get_physical_local_ips():
            if lan_port > 0:
                ans_cands.append({"ip": lip, "port": lan_port, "kind": "lan"})

        return {
            "t": "p2p_answer",
            "sid": sid_hex,
            "cands": ans_cands,
        }

    def _sym_spray_worker(
        self,
        sock: socket.socket,
        target_ip: str,
        sid_bytes: bytes,
        excl_ports: set[int],
        punch_pkt: bytes,
    ) -> None:
        try:
            pool = [p for p in range(1024, 65536) if p not in excl_ports]
            chosen = random.sample(pool, min(600, len(pool)))
            for idx in range(0, len(chosen), 60):
                with self._lock:
                    if not self._running or sid_bytes in self._sessions:
                        return
                for p in chosen[idx : idx + 60]:
                    try:
                        sock.sendto(punch_pkt, (target_ip, p))
                    except Exception:
                        pass
                time.sleep(0.003)
        except Exception:
            pass

    def _recv_loop(self, kind: str) -> None:
        while self._running:
            with self._lock:
                if kind == "phys":
                    sock = self._phys_sock
                elif kind == "lan":
                    sock = self._lan_sock
                else:
                    sock = self._ipv6_sock
            if sock is None:
                time.sleep(0.15)
                continue
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                time.sleep(0.05)
                continue
            except Exception:
                continue

            if len(data) >= 20 and data[:2] == b"\x01\x01":
                res = _parse_stun_binding_response(data)
                if res is not None:
                    with self._lock:
                        self._pub_ip, self._pub_port = res
                        self._last_stun_ok = time.monotonic()
                        self._stun_ev.set()
                continue

            if len(data) < 8 or data[:4] != MAGIC:
                continue
            self._handle_packet(sock, addr, data)

    def _handle_packet(self, sock: socket.socket, addr: tuple, data: bytes) -> None:
        ptype = data[4]
        flags = data[5]
        now = time.monotonic()

        if ptype == PTYPE_HELLO and len(data) >= HELLO_STRUCT.size:
            _, _, flags, _, tag, ts_ns, sid = HELLO_STRUCT.unpack_from(data, 0)
            if tag != self._auth_tag:
                return
            stream_active = (flags & 0x01) != 0
            want_h264 = (flags & 0x02) != 0
            qos_tuple = None
            if len(data) >= HELLO_STRUCT.size + HELLO_QOS_STRUCT.size:
                qos_tuple = HELLO_QOS_STRUCT.unpack_from(data, HELLO_STRUCT.size)

            became_active = False
            bwe_args = None
            with self._lock:
                self._pending_punches.pop(sid, None)
                sess = self._sessions.get(sid)
                addr_ip = str(addr[0])
                peer_is_lan = is_private_lan_ip(addr_ip)
                if sess is None:
                    sess = _PeerSession(sid, sock, addr, now, stream_active, want_h264=want_h264)
                    self._sessions[sid] = sess
                    became_active = stream_active
                else:
                    was_active = sess.stream_active
                    was_h264 = sess.want_h264
                    # Seamless ICE migration: always prefer LAN over WAN, or update active endpoint
                    if peer_is_lan or not sess.is_lan or (now - sess.last_seen) > 1.8:
                        sess.sock = sock
                        sess.addr = addr
                        sess.is_lan = peer_is_lan
                    sess.last_seen = now
                    sess.stream_active = stream_active
                    sess.want_h264 = want_h264
                    if (stream_active and not was_active) or (stream_active and want_h264 != was_h264):
                        sess.need_kf = True
                        became_active = True

                if qos_tuple is not None:
                    min_rtt, cur_rtt, loss_pm, fec_rec = qos_tuple
                    sess.min_rtt_ms = min_rtt
                    sess.cur_rtt_ms = cur_rtt
                    sess.loss_permille = loss_pm
                    sess.fec_recovered = fec_rec
                    # Link-pressure detection: congestion if RTT inflates >28ms over baseline or loss >6.5%
                    sess.congested = (
                        not sess.is_lan
                        and ((min_rtt > 0 and cur_rtt > min_rtt + 28) or loss_pm > 65)
                    )
                    if sess.stream_active and sess.want_h264:
                        bwe_args = (sess.is_lan, min_rtt, cur_rtt, loss_pm)

            if bwe_args is not None:
                webrtc_stream.live_frame_hub.update_network_bwe(*bwe_args)
            if became_active:
                webrtc_stream.live_frame_hub.request_keyframe()
                self._stream_wake.set()
            is_priv = 1 if is_private_lan_ip(str(addr[0])) else 0
            pong = PONG_STRUCT.pack(MAGIC, PTYPE_PONG, is_priv, 0, ts_ns, sid)
            try:
                sock.sendto(pong, addr)
            except Exception:
                pass
            return

        if ptype == PTYPE_NACK and len(data) >= NACK_HDR_STRUCT.size + 2:
            _, _, nack_cnt, _, tag, sid, fseq = NACK_HDR_STRUCT.unpack_from(data, 0)
            if tag != self._auth_tag or nack_cnt <= 0:
                return
            max_cnt = min(int(nack_cnt), (len(data) - NACK_HDR_STRUCT.size) // 2, 32)
            if max_cnt <= 0:
                return
            missing_idxs = struct.unpack_from(f"!{max_cnt}H", data, NACK_HDR_STRUCT.size)
            with self._lock:
                self._nack_rx_count += 1
                sess = self._sessions.get(sid)
                if sess is not None:
                    sess.last_seen = now
            to_resend: list[bytes] = []
            with self._frag_lock:
                for fidx in missing_idxs:
                    ckey = (sid, fseq, fidx)
                    last_rtx = self._rtx_cooldown.get(ckey, 0.0)
                    if (now - last_rtx) < 0.012:
                        continue
                    cached = self._frag_cache.get((fseq, fidx))
                    if cached is not None:
                        self._rtx_cooldown[ckey] = now
                        while len(self._rtx_cooldown) > 512:
                            self._rtx_cooldown.popitem(last=False)
                        # Set FLAG_RTX bit on byte 5 so client knows this came from fast NACK RTX
                        rtx_pkt = cached[:5] + bytes([cached[5] | FLAG_RTX]) + cached[6:]
                        to_resend.append(rtx_pkt)
            if to_resend:
                for rpkt in to_resend:
                    try:
                        sock.sendto(rpkt, addr)
                    except Exception:
                        break
                with self._lock:
                    self._nack_rtx_sent += len(to_resend)
            return

        if ptype == PTYPE_CTRL and len(data) >= CTRL_HDR_STRUCT.size:
            _, _, need_ack, _, tag, ctrl_seq, sid = CTRL_HDR_STRUCT.unpack_from(data, 0)
            if tag != self._auth_tag:
                return
            with self._lock:
                sess = self._sessions.get(sid)
                if sess is not None:
                    sess.sock = sock
                    sess.addr = addr
                    sess.last_seen = now
            raw_json = data[CTRL_HDR_STRUCT.size :]
            dedup_key = (sid, ctrl_seq)
            if need_ack != 0:
                cached_resp = None
                with self._lock:
                    cached_resp = self._ctrl_dedup.get(dedup_key)
                if cached_resp is None:
                    cached_resp = self._exec_control_json(raw_json)
                    with self._lock:
                        self._ctrl_dedup[dedup_key] = cached_resp
                        while len(self._ctrl_dedup) > 64:
                            self._ctrl_dedup.popitem(last=False)
                ack = CTRL_ACK_STRUCT.pack(MAGIC, PTYPE_CTRL_ACK, 0, 0, ctrl_seq, sid) + cached_resp
                try:
                    sock.sendto(ack, addr)
                except Exception:
                    pass
            else:
                self._exec_control_json(raw_json)
            return

        if ptype == PTYPE_PLI and len(data) >= PLI_BYE_STRUCT.size:
            _, _, _, _, tag, sid = PLI_BYE_STRUCT.unpack_from(data, 0)
            if tag != self._auth_tag:
                return
            with self._lock:
                self._pli_rx_count += 1
                sess = self._sessions.get(sid)
                if sess is not None:
                    sess.last_seen = now
                    sess.need_kf = True
                # minimum keyframe resend interval
                do_req = (now - self._last_pli_ts) >= 0.20
                if do_req:
                    self._last_pli_ts = now
            if do_req:
                webrtc_stream.live_frame_hub.request_keyframe()
            return

        if ptype == PTYPE_BYE and len(data) >= PLI_BYE_STRUCT.size:
            _, _, _, _, tag, sid = PLI_BYE_STRUCT.unpack_from(data, 0)
            if tag != self._auth_tag:
                return
            with self._lock:
                self._pending_punches.pop(sid, None)
                self._sessions.pop(sid, None)

    def _exec_control_json(self, raw_json: bytes) -> bytes:
        import json
        try:
            msg = json.loads(raw_json.decode("utf-8"))
            resp = control_router.dispatch_control(msg)
            if resp is None:
                return b'{"ok":true}'
            return json.dumps(resp, ensure_ascii=False).encode("utf-8")
        except Exception as e:
            return json.dumps({"ok": False, "error": str(e)}).encode("utf-8")

    def _housekeep_loop(self) -> None:
        last_stun = time.monotonic()
        last_route_chk = time.monotonic()
        while self._running:
            time.sleep(0.12)
            now = time.monotonic()

            punches_to_send: list[tuple[bytes, list[tuple[socket.socket, tuple]]]] = []
            with self._lock:
                for sid in list(self._pending_punches.keys()):
                    p = self._pending_punches[sid]
                    if now >= p.deadline:
                        del self._pending_punches[sid]
                    elif now >= p.next_send:
                        p.next_send = now + 0.14
                        punches_to_send.append((sid, list(p.targets)))
                for sid in list(self._sessions.keys()):
                    if (now - self._sessions[sid].last_seen) > 25.0:
                        del self._sessions[sid]

            for sid, targets in punches_to_send:
                pkt = PUNCH_STRUCT.pack(MAGIC, PTYPE_PUNCH, 0, 0, sid)
                for sock, addr in targets:
                    try:
                        sock.sendto(pkt, addr)
                    except Exception:
                        pass

            if (now - last_route_chk) >= 4.0:
                last_route_chk = now
                new_ip, new_idx = choose_physical_route(self._stun_host or "1.1.1.1")
                with self._lock:
                    changed = (
                        new_ip is not None
                        and (new_ip != self._phys_ip or new_idx != self._phys_if_idx)
                    )
                    if changed:
                        self._create_phys_sock_locked()
                        self._pub_ip = None
                        self._pub_port = 0
                if changed:
                    self._send_stun_probe()
                    last_stun = now

            if (now - last_stun) >= 20.0:
                last_stun = now
                self._send_stun_probe()

    def _stream_push_loop(self, use_h264: bool = False) -> None:
        last_seq = 0
        last_kf_req = 0.0
        pacer = _TokenBucketPacer()
        while self._running:
            now = time.monotonic()
            with self._lock:
                active = [
                    s for s in self._sessions.values()
                    if s.stream_active and (s.want_h264 == use_h264) and (now - s.last_seen) <= 15.0
                ]
                any_need_kf = any(s.need_kf for s in active)
            if not active:
                self._stream_wake.clear()
                self._stream_wake.wait(timeout=0.35)
                last_seq = 0
                continue

            if any_need_kf and last_seq == 0 and (now - last_kf_req) >= 0.20:
                last_kf_req = now
                webrtc_stream.live_frame_hub.request_keyframe()

            if use_h264:
                pkt, seq, flags = webrtc_stream.live_frame_hub.get_next_h264_packet(last_seq, 0.20)
            else:
                pkt, seq, flags = webrtc_stream.live_frame_hub.get_next_packet(last_seq, 0.25)
            if not pkt or seq == last_seq:
                continue
            if last_seq > 0 and seq > last_seq + 1 and flags == webrtc_stream.FLAG_DELTA:
                if (time.monotonic() - last_kf_req) >= 0.20:
                    last_kf_req = time.monotonic()
                    webrtc_stream.live_frame_hub.request_keyframe()
                continue
            last_seq = seq

            pkt_len = len(pkt)
            frag_cnt = max(1, (pkt_len + FRAG_PAYLOAD - 1) // FRAG_PAYLOAD)

            now2 = time.monotonic()
            with self._lock:
                targets = []
                all_lan = True
                any_congested = False
                for s in self._sessions.values():
                    if not s.stream_active or (s.want_h264 != use_h264) or (now2 - s.last_seen) > 15.0:
                        continue
                    if flags == webrtc_stream.FLAG_UNCHANGED:
                        targets.append((s.sock, s.addr))
                        continue
                    if s.need_kf:
                        if flags != webrtc_stream.FLAG_KEYFRAME:
                            continue
                        s.need_kf = False
                    if not s.is_lan:
                        all_lan = False
                    if s.congested:
                        any_congested = True
                    targets.append((s.sock, s.addr))
                still_waiting_kf = any(
                    s.stream_active and (s.want_h264 == use_h264) and s.need_kf and (now2 - s.last_seen) <= 15.0
                    for s in self._sessions.values()
                )
            if still_waiting_kf and flags != webrtc_stream.FLAG_KEYFRAME and (now2 - last_kf_req) >= 0.20:
                last_kf_req = now2
                webrtc_stream.live_frame_hub.request_keyframe()
            if not targets:
                continue

            target_bps = webrtc_stream.live_frame_hub.get_effective_bitrate_bps() if use_h264 else 8_000_000
            # Enable XOR-FEC for H.264 multi-fragment frames when not congested 
            enable_fec = use_h264 and frag_cnt >= 2 and flags != webrtc_stream.FLAG_UNCHANGED and (not any_congested)
            group_chunks: list[bytes] = []
            group_start_idx = 0
            fec_sent_this_frame = 0

            for frag_idx in range(frag_cnt):
                start = frag_idx * FRAG_PAYLOAD
                end = min(pkt_len, start + FRAG_PAYLOAD)
                chunk = pkt[start:end]
                datagram = (
                    FRAG_HDR_STRUCT.pack(
                        MAGIC,
                        PTYPE_FRAME_FRAG,
                        flags & 0x07,
                        0,
                        seq & 0xFFFFFFFF,
                        frag_idx,
                        frag_cnt,
                    )
                    + chunk
                )
                if use_h264 and flags != webrtc_stream.FLAG_UNCHANGED:
                    with self._frag_lock:
                        self._frag_cache[(seq & 0xFFFFFFFF, frag_idx)] = datagram
                        while len(self._frag_cache) > 1024:
                            self._frag_cache.popitem(last=False)

                for sock, addr in targets:
                    try:
                        sock.sendto(datagram, addr)
                    except Exception:
                        pass
                pacer.pace(len(datagram), target_bps, all_lan, is_large_frame=(frag_cnt >= 8))

                if enable_fec:
                    if not group_chunks:
                        group_start_idx = frag_idx
                    group_chunks.append(chunk)
                    is_group_end = (len(group_chunks) == FEC_GROUP_SIZE) or (frag_idx == frag_cnt - 1)
                    if is_group_end:
                        if len(group_chunks) >= 2:
                            fec_pkt = _build_xor_fec_packet(seq, flags, group_start_idx, frag_cnt, group_chunks)
                            for sock, addr in targets:
                                try:
                                    sock.sendto(fec_pkt, addr)
                                except Exception:
                                    pass
                            fec_sent_this_frame += 1
                            pacer.pace(len(fec_pkt), target_bps, all_lan, is_large_frame=(frag_cnt >= 8))
                        group_chunks = []

            if fec_sent_this_frame > 0:
                with self._lock:
                    self._fec_tx_sent += fec_sent_this_frame


p2p_server = UdpP2PServer()
control_router.control_router.configure(p2p_offer_handler=p2p_server.handle_offer)
