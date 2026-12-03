"""nn 远程主机端配置。

配置来源（后者覆盖前者）：
  1. 内置默认值（不连任何公网服务器，只走局域网直连）
  2. host/config.json（可选，参考 config.example.json）
  3. 环境变量 NN_*（NN_RELAY_HOST、NN_DATA_DIR 等）

首次运行时自动在数据目录里生成：访问令牌 agent_token.txt、本地根 CA 与 HTTPS 证书。
"""
from __future__ import annotations

import base64
import datetime
import ipaddress
import json
import os
import secrets
import socket
from pathlib import Path
from typing import Any

HOST_DIR = Path(__file__).resolve().parent
REPO_DIR = HOST_DIR.parent

DEFAULTS: dict[str, Any] = {
    "http_port": 48080,
    "https_port": 48443,
    # 令牌、证书、上传文件、日志的存放目录（相对路径按 host/ 解析）
    "data_dir": "data",
    "web_dir": str(REPO_DIR / "web"),
    # 自建中继（relay/relay_server.py）。留空 = 不连中继，只能局域网直连。
    "relay": {"host": "", "port": 34433, "insecure_tls": True},
    # STUN：用于 P2P 打洞探测公网地址。留空则跳过（局域网仍可直连）。
    "stun": {"host": "", "port": 3478},
    # 网页端 WebRTC 用的 TURN（可选）
    "turn": {"urls": [], "username": "", "credential": ""},
    # 可选：EasyTier 组网兜底（客户端在 P2P 失败时拉起）。全部留空 = 关闭。
    "easytier": {"node": "", "udp_node": "", "virtual_host": "", "net_name": "", "net_secret": ""},
    # 可选：Sunshine 备用串流引擎
    "sunshine": {"enabled": False, "port": 47984, "state_file": ""},
}

_ENV_MAP = {
    "NN_HTTP_PORT": ("http_port", int),
    "NN_HTTPS_PORT": ("https_port", int),
    "NN_DATA_DIR": ("data_dir", str),
    "NN_WEB_DIR": ("web_dir", str),
    "NN_RELAY_HOST": ("relay.host", str),
    "NN_RELAY_PORT": ("relay.port", int),
    "NN_STUN_HOST": ("stun.host", str),
    "NN_STUN_PORT": ("stun.port", int),
}


def _merge(dst: dict, src: dict) -> dict:
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _merge(dst[k], v)
        else:
            dst[k] = v
    return dst


def _set_path(d: dict, dotted: str, value: Any) -> None:
    keys = dotted.split(".")
    for k in keys[:-1]:
        d = d.setdefault(k, {})
    d[keys[-1]] = value


def load() -> dict:
    cfg = json.loads(json.dumps(DEFAULTS))
    cfg_file = Path(os.environ.get("NN_CONFIG", HOST_DIR / "config.json"))
    if cfg_file.exists():
        _merge(cfg, json.loads(cfg_file.read_text(encoding="utf-8")))
    for env, (path, conv) in _ENV_MAP.items():
        if os.environ.get(env):
            _set_path(cfg, path, conv(os.environ[env]))
    data_dir = Path(cfg["data_dir"])
    if not data_dir.is_absolute():
        data_dir = HOST_DIR / data_dir
    data_dir.mkdir(parents=True, exist_ok=True)
    cfg["data_dir"] = str(data_dir)
    return cfg


CONFIG_PATH = Path(os.environ.get("NN_CONFIG", HOST_DIR / "config.json"))
CONFIG = load()
DATA_DIR = Path(CONFIG["data_dir"])
CERTS_DIR = DATA_DIR / "certs"
CERTS_DIR.mkdir(parents=True, exist_ok=True)
TOKEN_FILE = CERTS_DIR / "agent_token.txt"


def load_or_create_token() -> str:
    if TOKEN_FILE.exists():
        tok = TOKEN_FILE.read_text(encoding="utf-8").strip()
        if tok:
            return tok
    tok = "nn_" + secrets.token_urlsafe(24)
    TOKEN_FILE.write_text(tok, encoding="utf-8")
    return tok


def ensure_tls_certs() -> None:
    """生成本地根 CA + 由它签发的 HTTPS 服务器证书（局域网 IP 都写进 SAN）。"""
    ca_cert_p, ca_key_p = CERTS_DIR / "nn_ca_cert.pem", CERTS_DIR / "nn_ca_key.pem"
    srv_cert_p, srv_key_p = CERTS_DIR / "server_cert.pem", CERTS_DIR / "server_key.pem"
    if all(p.exists() for p in (ca_cert_p, ca_key_p, srv_cert_p, srv_key_p)):
        return
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
    except ImportError:
        print("[nn] 未安装 cryptography，跳过 HTTPS 证书生成（仅 HTTP 可用）")
        return

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nn-remote Local Root CA")])
    ca_cert = (
        x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    sans: list = [x509.DNSName("localhost"), x509.DNSName(socket.gethostname())]
    for ip in ["127.0.0.1", *local_ipv4s()]:
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(ip)))
        except ValueError:
            pass
    relay_host = CONFIG["relay"]["host"]
    if relay_host:
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(relay_host)))
        except ValueError:
            sans.append(x509.DNSName(relay_host))
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, socket.gethostname())]))
        .issuer_name(ca_name).public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    def pem_key(k):
        return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                               serialization.NoEncryption())

    ca_cert_p.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    ca_key_p.write_bytes(pem_key(ca_key))
    srv_cert_p.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    srv_key_p.write_bytes(pem_key(srv_key))


def local_ipv4s() -> list[str]:
    ips: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = str(info[4][0])
            if ip.startswith(("127.", "169.254.", "198.18.", "198.19.")):
                continue
            if ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


def relay_base_url() -> str:
    r = CONFIG["relay"]
    return f"https://{r['host']}:{r['port']}/nn" if r.get("host") else ""


def pair_code(token: str) -> str:
    """生成给手机端粘贴的配对码：nn1: + base64url(JSON)。包含令牌，等同密码，勿外传。"""
    et = CONFIG["easytier"]
    stun_cfg = CONFIG.get("stun") or {}
    if isinstance(stun_cfg, dict):
        stun_host = str(stun_cfg.get("host") or "").strip()
        stun_port = int(stun_cfg.get("port") or CONFIG.get("stun_port", 3478))
    else:
        stun_host = str(stun_cfg).strip()
        stun_port = int(CONFIG.get("stun_port", 3478))
    payload = {
        "v": 1,
        "name": socket.gethostname(),
        "token": token,
        "lan": local_ipv4s(),
        "port": int(CONFIG.get("http_port", 48080)),
        "relay": relay_base_url(),
        "stun": stun_host,
        "stun_port": stun_port,
        "easytier": et if et.get("node") else None,
    }
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return "nn1:" + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
