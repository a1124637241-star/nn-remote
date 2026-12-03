import asyncio
import base64
import hashlib
import json
import mimetypes
import os
from pathlib import Path
import socket
import ssl
import struct
import time
from typing import Optional
import urllib.parse
import uuid
import secrets

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = int(os.environ.get("NN_RELAY_PORT", "34433"))
_HERE = Path(__file__).resolve().parent
# 可选：把非 /nn 的流量透传给同机的 Tailscale derper（与它共用 443 等端口时用）；不设则直接断开
DERP_HOST = "127.0.0.1"
DERP_PORT = int(os.environ.get("NN_DERP_PORT", "0") or 0)
CERT_FILE = os.environ.get("NN_CERT_FILE", str(_HERE / "certs" / "relay.crt"))
KEY_FILE = os.environ.get("NN_KEY_FILE", str(_HERE / "certs" / "relay.key"))
PWA_ROOT = Path(os.environ.get("NN_PWA_ROOT", str(_HERE.parent / "web"))).resolve()
# 必填：与主机 data/certs/agent_token.txt 相同的令牌
AGENT_TOKEN = os.environ.get("NN_TOKEN", "").strip()

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

FLAG_UNCHANGED = 0x01
FLAG_KEYFRAME = 0x02
FLAG_DELTA = 0x04


class StreamClientSlot:
    def __init__(self, writer: asyncio.StreamWriter, display_index: int, max_width: int, quality: int, fps: int):
        self.writer = writer
        self.display_index = display_index
        self.max_width = max_width
        self.quality = quality
        self.fps = fps
        self.pending: Optional[bytes] = None
        self.pending_flags: int = 0
        self.awaiting_keyframe: bool = False
        self.event = asyncio.Event()


host_ws: Optional[asyncio.StreamWriter] = None
host_meta: dict = {}
pending_rpc: dict[str, asyncio.Future] = {}
control_clients: dict[str, asyncio.StreamWriter] = {}

stream_host_ws: Optional[asyncio.StreamWriter] = None
stream_clients: dict[StreamClientSlot, bool] = {}
active_stream_disp: int = 0
latest_keyframe_pkt: Optional[bytes] = None
latest_keyframe_ts: float = 0.0
latest_keyframe_disp: int = 0
last_kf_req_ts: float = 0.0


def set_nodelay(writer: asyncio.StreamWriter) -> None:
    try:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        pass


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def ws_send_frame(writer: asyncio.StreamWriter, opcode: int, payload: bytes):
    length = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if length < 126:
        header.append(length)
    elif length < 65536:
        header.append(126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", length))
    writer.write(bytes(header) + payload)
    await writer.drain()


async def ws_recv_frame(reader: asyncio.StreamReader):
    fragments = []
    final_opcode = None
    while True:
        hdr = await reader.readexactly(2)
        b1, b2 = hdr[0], hdr[1]
        fin = (b1 & 0x80) != 0
        opcode = b1 & 0x0F
        masked = (b2 & 0x80) != 0
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", await reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await reader.readexactly(8))[0]
        mask_key = await reader.readexactly(4) if masked else b""
        payload = await reader.readexactly(length) if length else b""
        if masked and payload:
            payload = bytes(payload[i] ^ mask_key[i % 4] for i in range(length))

        if opcode == 0x8:  # close
            return 0x8, b""
        if opcode == 0x9:  # ping
            return 0x9, payload
        if opcode == 0xA:  # pong
            continue
        if final_opcode is None:
            final_opcode = opcode
        fragments.append(payload)
        if fin:
            return final_opcode, b"".join(fragments)


def _check_ws_auth(headers: dict, query: dict) -> bool:
    tok = (query.get("token", [""])[0] or headers.get("x-nn-token", "")).strip()
    return bool(AGENT_TOKEN) and secrets.compare_digest(tok, AGENT_TOKEN)


async def _upgrade_ws(writer: asyncio.StreamWriter, headers: dict) -> None:
    key = headers.get("sec-websocket-key", "")
    accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    ).encode("ascii")
    writer.write(resp)
    await writer.drain()


async def _notify_stream_sub(force_kf: bool = False) -> None:
    global active_stream_disp
    if stream_host_ws is None:
        return
    cnt = len(stream_clients)
    if cnt > 0:
        last_slot = list(stream_clients.keys())[-1]
        active_stream_disp = last_slot.display_index
        msg = {
            "type": "sub",
            "count": cnt,
            "display_index": last_slot.display_index,
            "max_width": last_slot.max_width,
            "quality": last_slot.quality,
            "fps": last_slot.fps,
            "keyframe": bool(force_kf),
        }
    else:
        msg = {"type": "sub", "count": 0}
    try:
        await ws_send_frame(stream_host_ws, 0x1, json.dumps(msg).encode("utf-8"))
    except Exception:
        pass


async def _request_stream_keyframe_throttled() -> None:
    global last_kf_req_ts
    if stream_host_ws is None:
        return
    now = time.monotonic()
    if (now - last_kf_req_ts) < 0.12:
        return
    last_kf_req_ts = now
    try:
        await ws_send_frame(stream_host_ws, 0x1, b'{"type":"keyframe"}')
    except Exception:
        pass


async def handle_ws_host(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, headers: dict, query: dict):
    global host_ws, host_meta
    if not _check_ws_auth(headers, query):
        writer.write(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nUnauthorized")
        await writer.drain()
        return

    await _upgrade_ws(writer, headers)
    host_ws = writer
    try:
        while True:
            opcode, payload = await ws_recv_frame(reader)
            if opcode == 0x8:
                break
            if opcode == 0x9:
                await ws_send_frame(writer, 0xA, payload)
                continue
            if opcode == 0x1:
                msg = json.loads(payload.decode("utf-8"))
                mtype = msg.get("type")
                if mtype == "register":
                    host_meta = msg
                elif mtype == "rpc_resp":
                    rid = msg.get("id")
                    fut = pending_rpc.pop(rid, None)
                    if fut and not fut.done():
                        fut.set_result(msg)
                elif mtype == "ctrl_resp":
                    cid = msg.get("cid")
                    c_writer = control_clients.get(cid)
                    inner = msg.get("msg")
                    if c_writer is not None and inner is not None:
                        try:
                            await ws_send_frame(c_writer, 0x1, json.dumps(inner).encode("utf-8"))
                        except Exception:
                            pass
                elif mtype == "server_event":
                    inner = msg.get("msg")
                    if inner is not None:
                        raw_ev = json.dumps(inner, ensure_ascii=False).encode("utf-8")
                        dead_cids = []
                        for cid, c_writer in list(control_clients.items()):
                            try:
                                await ws_send_frame(c_writer, 0x1, raw_ev)
                            except Exception:
                                dead_cids.append(cid)
                        for cid in dead_cids:
                            control_clients.pop(cid, None)
    except Exception:
        pass
    finally:
        if host_ws is writer:
            host_ws = None


async def handle_ws_stream_host(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, headers: dict, query: dict):
    global stream_host_ws, latest_keyframe_pkt, latest_keyframe_ts, latest_keyframe_disp
    if not _check_ws_auth(headers, query):
        writer.write(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nUnauthorized")
        await writer.drain()
        return

    await _upgrade_ws(writer, headers)
    stream_host_ws = writer
    if stream_clients:
        await _notify_stream_sub(force_kf=True)

    try:
        while True:
            opcode, payload = await ws_recv_frame(reader)
            if opcode == 0x8:
                break
            if opcode == 0x9:
                await ws_send_frame(writer, 0xA, payload)
                continue
            if opcode == 0x2 and len(payload) >= 26 and payload[:4] == b"NNF2":
                flags = payload[21]
                if flags == FLAG_KEYFRAME:
                    latest_keyframe_pkt = payload
                    latest_keyframe_ts = time.monotonic()
                    latest_keyframe_disp = active_stream_disp

                need_kf_req = False
                for slot in list(stream_clients.keys()):
                    if slot.awaiting_keyframe and flags != FLAG_KEYFRAME:
                        continue
                    if flags == FLAG_KEYFRAME:
                        slot.awaiting_keyframe = False
                        slot.pending = payload
                        slot.pending_flags = flags
                        slot.event.set()
                    elif slot.pending is None:
                        slot.pending = payload
                        slot.pending_flags = flags
                        slot.event.set()
                    else:
                        # Previous packet hasn't been drained yet due to client link backpressure
                        if flags == FLAG_UNCHANGED and slot.pending_flags in (FLAG_KEYFRAME, FLAG_DELTA):
                            # Keep unread image packet; ignore static heartbeat
                            continue
                        if slot.pending_flags in (FLAG_KEYFRAME, FLAG_DELTA) and flags == FLAG_DELTA:
                            # Delta chain would break if an unread image frame is overwritten
                            slot.awaiting_keyframe = True
                            slot.pending = None
                            slot.pending_flags = 0
                            need_kf_req = True
                        else:
                            slot.pending = payload
                            slot.pending_flags = flags
                            slot.event.set()

                if need_kf_req:
                    await _request_stream_keyframe_throttled()
    except Exception:
        pass
    finally:
        if stream_host_ws is writer:
            stream_host_ws = None


async def handle_ws_control(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, headers: dict, query: dict):
    global latest_keyframe_ts, active_stream_disp
    if not _check_ws_auth(headers, query):
        writer.write(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nUnauthorized")
        await writer.drain()
        return

    await _upgrade_ws(writer, headers)
    cid = str(uuid.uuid4())
    control_clients[cid] = writer
    try:
        while True:
            opcode, payload = await ws_recv_frame(reader)
            if opcode == 0x8:
                break
            if opcode == 0x9:
                await ws_send_frame(writer, 0xA, payload)
                continue
            if opcode == 0x1:
                if host_ws is None:
                    continue
                msg = json.loads(payload.decode("utf-8"))
                if msg.get("t") == "stream_cfg":
                    latest_keyframe_ts = 0.0
                    for slot in list(stream_clients.keys()):
                        if "display_index" in msg:
                            slot.display_index = int(msg["display_index"])
                            active_stream_disp = slot.display_index
                        if "max_width" in msg:
                            slot.max_width = int(msg["max_width"])
                        if "quality" in msg:
                            slot.quality = int(msg["quality"])
                        if "fps" in msg:
                            slot.fps = int(msg["fps"])
                fwd = json.dumps({"type": "ctrl", "cid": cid, "msg": msg}).encode("utf-8")
                await ws_send_frame(host_ws, 0x1, fwd)
    except Exception:
        pass
    finally:
        control_clients.pop(cid, None)


def send_http_response(
    writer: asyncio.StreamWriter,
    status: int,
    content_type: str,
    body: bytes,
    extra_headers: dict = None,
    keep_alive: bool = True,
):
    reason = {
        200: "OK",
        204: "No Content",
        302: "Found",
        401: "Unauthorized",
        404: "Not Found",
        502: "Bad Gateway",
        503: "Service Unavailable",
    }.get(status, "OK")
    hdrs = [
        f"HTTP/1.1 {status} {reason}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Access-Control-Allow-Origin: *",
        "Access-Control-Allow-Headers: *",
        "Access-Control-Allow-Methods: GET, POST, OPTIONS",
        f"Connection: {'keep-alive' if keep_alive else 'close'}",
    ]
    if keep_alive:
        hdrs.append("Keep-Alive: timeout=60, max=2000")
    if extra_headers:
        skip = {"content-type", "content-length", "connection"}
        for k, v in extra_headers.items():
            if str(k).lower() not in skip:
                hdrs.append(f"{k}: {v}")
    writer.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii") + body)


async def handle_nn_http(
    method: str,
    full_path: str,
    headers: dict,
    body: bytes,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> bool:
    parsed = urllib.parse.urlparse(full_path)
    path = parsed.path
    query = urllib.parse.parse_qs(parsed.query)
    keep_alive = headers.get("connection", "").lower() != "close"

    if method == "OPTIONS":
        send_http_response(writer, 204, "text/plain", b"", keep_alive=keep_alive)
        await writer.drain()
        return keep_alive

    if path == "/nn/ws-host" and headers.get("upgrade", "").lower() == "websocket":
        await handle_ws_host(reader, writer, headers, query)
        return False

    if path == "/nn/ws-stream-host" and headers.get("upgrade", "").lower() == "websocket":
        await handle_ws_stream_host(reader, writer, headers, query)
        return False

    if path == "/nn/ws-control" and headers.get("upgrade", "").lower() == "websocket":
        await handle_ws_control(reader, writer, headers, query)
        return False

    if path == "/nn/ws-stream" and headers.get("upgrade", "").lower() == "websocket":
        if not _check_ws_auth(headers, query):
            writer.write(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nUnauthorized")
            await writer.drain()
            return False
        await _upgrade_ws(writer, headers)
        if stream_host_ws is None:
            await ws_send_frame(writer, 0x8, b"")
            return False
        disp_idx = int(query.get("display_index", ["0"])[0] or "0")
        mw = max(320, min(2560, int(query.get("max_width", ["1600"])[0] or "1600")))
        qual = max(25, min(95, int(query.get("quality", ["70"])[0] or "70")))
        fps = max(10, min(144, int(query.get("fps", ["60"])[0] or "60")))

        slot = StreamClientSlot(writer, disp_idx, mw, qual, fps)
        stream_clients[slot] = True
        stop_ev = asyncio.Event()

        async def recv_ws_cfg():
            try:
                while not stop_ev.is_set():
                    opcode, payload = await ws_recv_frame(reader)
                    if opcode == 0x8:
                        break
                    if opcode == 0x9:
                        await ws_send_frame(writer, 0xA, payload)
                        continue
                    if opcode == 0x1:
                        try:
                            msg = json.loads(payload.decode("utf-8"))
                        except Exception:
                            continue
                        t = msg.get("t")
                        if t == "stream_cfg":
                            if "display_index" in msg:
                                slot.display_index = int(msg["display_index"])
                            if "max_width" in msg:
                                slot.max_width = max(320, min(2560, int(msg["max_width"])))
                            if "quality" in msg:
                                slot.quality = max(25, min(95, int(msg["quality"])))
                            if "fps" in msg:
                                slot.fps = max(10, min(144, int(msg["fps"])))
                            await _notify_stream_sub(force_kf=True)
                        elif t == "keyframe":
                            await _request_stream_keyframe_throttled()
            except Exception:
                pass
            finally:
                stop_ev.set()
                slot.event.set()

        async def push_ws_frames():
            try:
                if (
                    latest_keyframe_pkt is not None
                    and (time.monotonic() - latest_keyframe_ts) <= 3.0
                    and latest_keyframe_disp == disp_idx
                ):
                    await ws_send_frame(writer, 0x2, latest_keyframe_pkt)
                await _notify_stream_sub(force_kf=True)
                while not stop_ev.is_set():
                    try:
                        await asyncio.wait_for(slot.event.wait(), timeout=2.0)
                    except asyncio.TimeoutError:
                        if stream_host_ws is None:
                            break
                        continue
                    pkt = slot.pending
                    slot.pending = None
                    slot.pending_flags = 0
                    slot.event.clear()
                    if pkt:
                        tr = getattr(writer, "transport", None)
                        if tr is not None and tr.get_write_buffer_size() > 131072:
                            await asyncio.sleep(0.01)
                        await asyncio.wait_for(ws_send_frame(writer, 0x2, pkt), timeout=8.0)
            except Exception:
                pass
            finally:
                stop_ev.set()

        t_r = asyncio.create_task(recv_ws_cfg())
        t_p = asyncio.create_task(push_ws_frames())
        try:
            await asyncio.wait({t_r, t_p}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            stop_ev.set()
            t_r.cancel()
            t_p.cancel()
            stream_clients.pop(slot, None)
            await _notify_stream_sub(force_kf=False)
        return False

    if path == "/nn/api/stream.bin":
        tok = (headers.get("x-nn-token", "") or query.get("token", [""])[0]).strip()
        if AGENT_TOKEN and tok != AGENT_TOKEN:
            send_http_response(writer, 401, "application/json", b'{"ok":false,"detail":"Unauthorized"}', keep_alive=False)
            await writer.drain()
            return False
        if stream_host_ws is None:
            send_http_response(writer, 503, "application/json", b'{"ok":false,"detail":"Host binary stream offline"}', keep_alive=False)
            await writer.drain()
            return False

        disp_idx = int(query.get("display_index", ["0"])[0] or "0")
        mw = max(320, min(2560, int(query.get("max_width", ["1280"])[0] or "1280")))
        qual = max(25, min(95, int(query.get("quality", ["66"])[0] or "66")))
        fps = max(10, min(144, int(query.get("fps", ["50"])[0] or "50")))

        hdr = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Cache-Control: no-store, no-cache\r\n"
            "X-Accel-Buffering: no\r\n"
            "Access-Control-Allow-Origin: *\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(hdr)
        await writer.drain()

        slot = StreamClientSlot(writer, disp_idx, mw, qual, fps)
        stream_clients[slot] = True
        try:
            if (
                latest_keyframe_pkt is not None
                and (time.monotonic() - latest_keyframe_ts) <= 3.0
                and latest_keyframe_disp == disp_idx
            ):
                writer.write(latest_keyframe_pkt)
                await asyncio.wait_for(writer.drain(), timeout=8.0)

            await _notify_stream_sub(force_kf=True)
            while True:
                try:
                    await asyncio.wait_for(slot.event.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    if stream_host_ws is None:
                        break
                    continue
                pkt = slot.pending
                slot.pending = None
                slot.pending_flags = 0
                slot.event.clear()
                if pkt:
                    writer.write(pkt)
                    await asyncio.wait_for(writer.drain(), timeout=8.0)
        except Exception:
            pass
        finally:
            stream_clients.pop(slot, None)
            await _notify_stream_sub(force_kf=False)
        return False

    if path == "/nn":
        send_http_response(writer, 302, "text/plain", b"", {"Location": "/nn/"}, keep_alive=keep_alive)
        await writer.drain()
        return keep_alive

    if path == "/nn/ca.crt":
        data = Path(CERT_FILE).read_bytes()
        send_http_response(
            writer,
            200,
            "application/x-x509-ca-cert",
            data,
            {"Content-Disposition": 'attachment; filename="NN-Remote-BJ.crt"'},
            keep_alive=keep_alive,
        )
        await writer.drain()
        return keep_alive

    if path == "/nn/relay-status":
        out = json.dumps({
            "ok": True,
            "host_online": host_ws is not None,
            "stream_online": stream_host_ws is not None,
            "stream_clients": len(stream_clients),
            "host": host_meta,
        }).encode("utf-8")
        send_http_response(writer, 200, "application/json; charset=utf-8", out, keep_alive=keep_alive)
        await writer.drain()
        return keep_alive

    if path.startswith("/nn/api/"):
        tok = (headers.get("x-nn-token", "") or query.get("token", [""])[0]).strip()
        if AGENT_TOKEN and tok != AGENT_TOKEN:
            send_http_response(writer, 401, "application/json", b'{"ok":false,"detail":"Unauthorized"}', keep_alive=keep_alive)
            await writer.drain()
            return keep_alive
        if host_ws is None:
            send_http_response(writer, 503, "application/json", b'{"ok":false,"detail":"Home PC nn-host-agent offline"}', keep_alive=keep_alive)
            await writer.drain()
            return keep_alive

        forward_path = path[3:]  # strip /nn -> /api/...
        flat_query = {k: v[-1] for k, v in query.items() if k != "token"}
        rid = str(uuid.uuid4())
        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        pending_rpc[rid] = fut
        req_msg = json.dumps({
            "type": "rpc_req",
            "id": rid,
            "method": method,
            "path": forward_path,
            "query": flat_query,
            "content_type": headers.get("content-type", ""),
            "body_b64": base64.b64encode(body).decode("ascii"),
        }).encode("utf-8")
        try:
            await ws_send_frame(host_ws, 0x1, req_msg)
            resp = await asyncio.wait_for(fut, timeout=28.0)
            raw_body = base64.b64decode(resp.get("body_b64", ""))
            send_http_response(
                writer,
                int(resp.get("status", 200)),
                resp.get("content_type", "application/json"),
                raw_body,
                extra_headers=resp.get("headers"),
                keep_alive=keep_alive,
            )
        except Exception as e:
            pending_rpc.pop(rid, None)
            send_http_response(
                writer,
                502,
                "application/json",
                json.dumps({"ok": False, "error": str(e)}).encode("utf-8"),
                keep_alive=keep_alive,
            )
        await writer.drain()
        return keep_alive

    # Static PWA files under /nn/
    rel = path[len("/nn/"):].lstrip("/")
    if not rel:
        rel = "index.html"
    target = (PWA_ROOT / rel).resolve()
    if PWA_ROOT not in target.parents and target != PWA_ROOT:
        send_http_response(writer, 404, "text/plain", b"Not Found", keep_alive=keep_alive)
        await writer.drain()
        return keep_alive
    if not target.exists() or not target.is_file():
        target = PWA_ROOT / "index.html"
    if not target.exists():
        send_http_response(writer, 404, "text/plain", b"PWA not uploaded yet", keep_alive=keep_alive)
        await writer.drain()
        return keep_alive

    ctype, _ = mimetypes.guess_type(str(target))
    if target.suffix == ".webmanifest" or target.name == "manifest.json":
        ctype = "application/manifest+json; charset=utf-8"
    elif not ctype:
        ctype = "application/octet-stream"
    elif ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
        ctype += "; charset=utf-8"
    send_http_response(writer, 200, ctype, target.read_bytes(), {"Cache-Control": "no-cache"}, keep_alive=keep_alive)
    await writer.drain()
    return keep_alive


async def read_http_message(reader: asyncio.StreamReader, initial_buf: bytes = b"", timeout_s: float = 60.0):
    buf = initial_buf
    while b"\r\n\r\n" not in buf and len(buf) < 65536:
        chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout_s)
        if not chunk:
            return None
        buf += chunk

    hdr_end = buf.find(b"\r\n\r\n")
    if hdr_end == -1:
        return None
    hdr_bytes = buf[:hdr_end]
    rest = buf[hdr_end + 4:]
    lines = hdr_bytes.decode("latin1").split("\r\n")
    parts = lines[0].split(" ")
    method = parts[0] if len(parts) > 0 else ""
    target = parts[1] if len(parts) > 1 else "/"
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    clen = int(headers.get("content-length", "0") or "0")
    body = rest
    while len(body) < clen:
        more = await asyncio.wait_for(reader.read(min(65536, clen - len(body))), timeout=25.0)
        if not more:
            break
        body += more

    leftover = body[clen:]
    return method, target, headers, body[:clen], leftover, hdr_bytes + b"\r\n\r\n" + body


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    set_nodelay(writer)
    try:
        msg = await read_http_message(reader, b"", timeout_s=15.0)
        if msg is None:
            writer.close()
            return
        method, target, headers, body, leftover, raw_first = msg

        if target == "/nn" or target.startswith("/nn/") or target.startswith("/nn?"):
            while True:
                keep_alive = await handle_nn_http(method, target, headers, body, reader, writer)
                if not keep_alive:
                    break
                next_msg = await read_http_message(reader, leftover, timeout_s=60.0)
                if next_msg is None:
                    break
                method, target, headers, body, leftover, _ = next_msg
                if not (target == "/nn" or target.startswith("/nn/") or target.startswith("/nn?")):
                    break
            try:
                writer.close()
            except Exception:
                pass
            return

        # 非 /nn 流量：配置了 NN_DERP_PORT 才透传给本机 derper，否则直接关闭
        if not DERP_PORT:
            writer.close()
            return
        derp_ssl = ssl.create_default_context()
        derp_ssl.check_hostname = False
        derp_ssl.verify_mode = ssl.CERT_NONE
        d_reader, d_writer = await asyncio.open_connection(DERP_HOST, DERP_PORT, ssl=derp_ssl)
        set_nodelay(d_writer)
        d_writer.write(raw_first)
        await d_writer.drain()
        await asyncio.gather(pipe(reader, d_writer), pipe(d_reader, writer))
    except Exception:
        try:
            writer.close()
        except Exception:
            pass


async def main():
    if not AGENT_TOKEN:
        raise SystemExit("请设置环境变量 NN_TOKEN（与主机 data/certs/agent_token.txt 一致），否则任何人都能通过中继控制你的电脑")
    if not (os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE)):
        raise SystemExit(f"找不到 TLS 证书：{CERT_FILE} / {KEY_FILE}（见 docs/relay.md 生成方法）")
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(CERT_FILE, KEY_FILE)
    server = await asyncio.start_server(handle_client, LISTEN_HOST, LISTEN_PORT, ssl=ssl_ctx, limit=1024 * 1024)
    print(f"nn-relay listening on {LISTEN_HOST}:{LISTEN_PORT}" + (f" (derp passthrough -> {DERP_HOST}:{DERP_PORT})" if DERP_PORT else ""))
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
