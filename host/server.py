import asyncio
import base64
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import platform
import socket
import ssl
import subprocess
import sys
from urllib.parse import urlparse

_LOG_FILE = Path(__file__).resolve().parent / "data" / "agent.log"
_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
if sys.stdout is None or sys.stderr is None:
    _lf = open(_LOG_FILE, "a", encoding="utf-8", buffering=1)
    if sys.stdout is None:
        sys.stdout = _lf
    if sys.stderr is None:
        sys.stderr = _lf
import threading
import time
from typing import Optional
import uuid

from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import uvicorn
import websockets

sys.path.insert(0, str(Path(__file__).resolve().parent))
import control_router
import file_manager
import udp_p2p
import webrtc_stream
import win_display
import win_ime_watch
import win_input
import nn_config

control_router.control_router.configure(
    frame_hub=webrtc_stream.live_frame_hub,
    get_display_rect=webrtc_stream.rtc_manager._get_display_rect,
    get_cursor_shape=webrtc_stream.get_cursor_shape,
    ime_watcher=win_ime_watch.ime_watcher,
    p2p_offer_handler=udp_p2p.p2p_server.handle_offer,
)

CFG = nn_config.CONFIG
CERTS_DIR = nn_config.CERTS_DIR
PWA_DIR = Path(CFG["web_dir"])
TOKEN_FILE = nn_config.TOKEN_FILE
# 自建中继（可选）。留空则不建立中继通道，只支持局域网直连。
RELAY_HOST = CFG["relay"]["host"]
RELAY_PORT = int(CFG["relay"]["port"])
RELAY_WS_URL = f"wss://{RELAY_HOST}:{RELAY_PORT}/nn/ws-host"
RELAY_STREAM_WS_URL = f"wss://{RELAY_HOST}:{RELAY_PORT}/nn/ws-stream-host"
STUN_HOST = CFG["stun"]["host"] or RELAY_HOST
STUN_PORT = int(CFG["stun"]["port"])
HTTP_PORT = int(CFG["http_port"])
HTTPS_PORT = int(CFG["https_port"])


def choose_source_ipv4(target_ip: str) -> Optional[str]:
    src_ip, _ = udp_p2p.choose_physical_route(target_ip)
    return src_ip


API_TOKEN = nn_config.load_or_create_token()
nn_config.ensure_tls_certs()


def verify_token(
    x_nn_token: Optional[str] = Header(default=None),
    token: Optional[str] = Query(default=None),
):
    supplied = x_nn_token or token
    if supplied != API_TOKEN:
        raise HTTPException(status_code=401, detail="Invalid or missing nn-remote token")
    return True


def get_local_ips() -> list[str]:
    ips = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip.startswith(("127.", "169.254.", "100.", "198.18.", "198.19.")):
                continue
            if ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


_MAIN_LOOP: Optional[asyncio.AbstractEventLoop] = None
_ACTIVE_CTRL_WS: set[WebSocket] = set()
_ACTIVE_RELAY_WS: list = []


def _broadcast_server_event(ev: dict) -> None:
    try:
        udp_p2p.p2p_server.broadcast_event(ev)
    except Exception:
        pass
    loop = _MAIN_LOOP
    if loop is None or loop.is_closed():
        return
    txt = json.dumps(ev, ensure_ascii=False)
    relay_txt = json.dumps({"type": "server_event", "msg": ev}, ensure_ascii=False)

    async def _push_all():
        dead = []
        for ws in list(_ACTIVE_CTRL_WS):
            try:
                await ws.send_text(txt)
            except Exception:
                dead.append(ws)
        for ws in dead:
            _ACTIVE_CTRL_WS.discard(ws)

        dead_relay = []
        for rws in list(_ACTIVE_RELAY_WS):
            try:
                await rws.send(relay_txt)
            except Exception:
                dead_relay.append(rws)
        for rws in dead_relay:
            try:
                _ACTIVE_RELAY_WS.remove(rws)
            except ValueError:
                pass

    try:
        loop.call_soon_threadsafe(lambda: asyncio.create_task(_push_all()))
    except Exception:
        pass


def _boost_host_process_priority() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=False)
        proc = k32.GetCurrentProcess()
        # HIGH_PRIORITY_CLASS (0x00000080) to escape Windows Task Scheduler BELOW_NORMAL default
        k32.SetPriorityClass(proc, 0x00000080)

        # Disable EcoQoS / ProcessPowerThrottling (ProcessInformationClass = 4)
        class _PROCESS_POWER_THROTTLING_STATE(ctypes.Structure):
            _fields_ = [
                ("Version", wintypes.ULONG),
                ("ControlMask", wintypes.ULONG),
                ("StateMask", wintypes.ULONG),
            ]

        pts = _PROCESS_POWER_THROTTLING_STATE(Version=1, ControlMask=0x1, StateMask=0x0)
        k32.SetProcessInformation(proc, 4, ctypes.byref(pts), ctypes.sizeof(pts))
    except Exception:
        pass


_PAIR_PRINTED = False


@asynccontextmanager
async def lifespan(app_inst: FastAPI):
    global _MAIN_LOOP, _PAIR_PRINTED
    _boost_host_process_priority()
    _MAIN_LOOP = asyncio.get_running_loop()
    udp_p2p.p2p_server.start(API_TOKEN, STUN_HOST, STUN_PORT)
    if not _PAIR_PRINTED:
        # HTTP / HTTPS 两个服务共用这个 lifespan，只打印一次
        _PAIR_PRINTED = True
        print("[nn] 配对码（在手机 App「我的 → 设置」的密钥框里粘贴，含访问令牌，勿外传）：\n"
              + nn_config.pair_code(API_TOKEN), flush=True)
    win_ime_watch.ime_watcher.configure(
        rect_provider=lambda: webrtc_stream.rtc_manager._get_display_rect(None),
        cursor_provider=webrtc_stream.get_cursor_shape,
    )
    win_ime_watch.ime_watcher.add_listener(_broadcast_server_event)
    win_ime_watch.ime_watcher.start()
    relay_tasks = []
    if RELAY_HOST:
        relay_tasks = [asyncio.create_task(relay_bridge_loop()), asyncio.create_task(relay_stream_loop())]
    try:
        yield
    finally:
        win_ime_watch.ime_watcher.stop()
        for t in relay_tasks:
            t.cancel()
        udp_p2p.p2p_server.stop()


app = FastAPI(title="NN-Remote Host Agent", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def strip_nn_api_prefix(request: Request, call_next):
    if request.scope.get("path", "").startswith("/nn/api/"):
        request.scope["path"] = request.scope["path"][3:]
    return await call_next(request)


class TextInputReq(BaseModel):
    text: str


class MouseInputReq(BaseModel):
    event: str = "move_rel"
    dx: float = 0.0
    dy: float = 0.0
    nx: Optional[float] = None
    ny: Optional[float] = None
    button: str = "left"
    wheel: int = 0
    hwheel: int = 0
    display_index: Optional[int] = None


class KeyInputReq(BaseModel):
    key: str | int
    action: str = "tap"
    modifiers: Optional[list[str]] = None


class SystemActionReq(BaseModel):
    action: str


class ClipboardReq(BaseModel):
    text: str


class DisplayModeReq(BaseModel):
    action: str = "set"  # set | adapt | restore | privacy
    device_name: Optional[str] = None
    width: Optional[int] = None
    height: Optional[int] = None
    fps: Optional[int] = None
    enabled: Optional[bool] = None


class WebRTCOfferReq(BaseModel):
    session_id: Optional[str] = None
    sdp: str
    type: str = "offer"
    display_index: int = 0
    fps: int = 60
    max_width: int = 1920
    bitrate_bps: int = 8_000_000


class TerminalExecReq(BaseModel):
    cmd: str
    cwd: Optional[str] = None


class AppLaunchReq(BaseModel):
    app: str


@app.post("/api/terminal/exec", dependencies=[Depends(verify_token)])
def api_terminal_exec(req: TerminalExecReq):
    work_dir = req.cwd.strip() if req.cwd and os.path.isdir(req.cwd.strip()) else str(Path.home())
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", req.cmd],
            cwd=work_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        out = (res.stdout or "") + (res.stderr or "")
        return {"ok": True, "output": out, "code": res.returncode, "cwd": work_dir}
    except subprocess.TimeoutExpired:
        return {"ok": False, "output": "[命令执行超时 20s]\n", "code": -1, "cwd": work_dir}
    except Exception as e:
        return {"ok": False, "output": f"[执行异常] {e}\n", "code": -1, "cwd": work_dir}


@app.post("/api/apps/launch", dependencies=[Depends(verify_token)])
def api_apps_launch(req: AppLaunchReq):
    key = (req.app or "").strip().lower()
    mapping = {
        "explorer": ["explorer.exe"],
        "browser": ["cmd", "/c", "start", "", "https://www.bing.com"],
        "taskmgr": ["taskmgr.exe"],
        "notepad": ["notepad.exe"],
        "calc": ["calc.exe"],
        "cmd": ["cmd", "/c", "start", "powershell.exe"],
    }
    args = mapping.get(key)
    if not args:
        raise HTTPException(status_code=400, detail=f"Unsupported app: {key}")
    try:
        subprocess.Popen(
            args,
            creationflags=0x00000008 | 0x00000200,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        return {"ok": True, "app": key}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/health")
def health():
    return {"ok": True, "service": "nn-host-agent", "hostname": platform.node()}


_GPU_NAME: Optional[str] = None


def _gpu_name() -> str:
    global _GPU_NAME
    if _GPU_NAME is None:
        try:
            out = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "(Get-CimInstance Win32_VideoController | Select-Object -First 1).Name"],
                capture_output=True, text=True, timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            _GPU_NAME = out.stdout.strip() or "unknown"
        except Exception:
            _GPU_NAME = "unknown"
    return _GPU_NAME


@app.get("/pair")
def pair_page(request: Request):
    """只允许本机访问：显示手机端配对码。"""
    if request.client is None or request.client.host not in ("127.0.0.1", "::1"):
        raise HTTPException(status_code=403, detail="pair code is only shown on localhost")
    code = nn_config.pair_code(API_TOKEN)
    html = (
        "<!doctype html><meta charset=utf-8><title>nn 远程 · 配对</title>"
        "<body style='font:15px system-ui;max-width:640px;margin:48px auto;color:#18181b'>"
        "<h2>手机端配对码</h2><p>在手机 App「我的 → 设置」的连接密钥框里粘贴下面整段文字。它包含访问令牌，请勿发给他人。</p>"
        f"<textarea readonly style='width:100%;height:140px;font:13px monospace'>{code}</textarea>"
        "</body>"
    )
    return Response(content=html, media_type="text/html")


@app.get("/api/ping")
def api_ping():
    return {"ok": True, "ts": int(time.time() * 1000)}


@app.get("/ca.crt")
def download_ca():
    ca_path = CERTS_DIR / "nn_ca_cert.pem"
    if not ca_path.exists():
        raise HTTPException(status_code=404, detail="CA cert missing")
    return FileResponse(ca_path, media_type="application/x-x509-ca-cert", filename="NN-Remote-RootCA.crt")


class SunshineClientCert(BaseModel):
    name: str = "android"
    uniqueid: str = ""
    cert: str


@app.post("/api/sunshine/client-cert", dependencies=[Depends(verify_token)])
def sunshine_client_cert(body: SunshineClientCert):
    """保存手机端的 Sunshine 客户端证书；运行 scripts/register_sunshine_client.py 后 Sunshine 即可免 PIN 信任它。"""
    if "BEGIN CERTIFICATE" not in body.cert or len(body.cert) > 8192:
        raise HTTPException(status_code=400, detail="invalid certificate")
    d = CERTS_DIR / "sunshine_clients"
    d.mkdir(parents=True, exist_ok=True)
    safe_id = "".join(ch for ch in (body.uniqueid or "unknown") if ch.isalnum())[:32] or "unknown"
    (d / f"{safe_id}.json").write_text(
        json.dumps({"name": body.name[:64], "uniqueid": safe_id, "cert": body.cert}, ensure_ascii=False),
        encoding="utf-8",
    )
    return {"ok": True}


@app.get("/api/ice", dependencies=[Depends(verify_token)])
def ice_servers():
    """给网页端 WebRTC 用的 ICE 服务器列表（来自 config.json）。"""
    out = []
    stun_host = CFG["stun"]["host"] or RELAY_HOST
    if stun_host:
        out.append({"urls": f"stun:{stun_host}:{STUN_PORT}"})
    turn = CFG.get("turn") or {}
    if turn.get("urls"):
        out.append({"urls": list(turn["urls"]), "username": turn.get("username", ""),
                    "credential": turn.get("credential", "")})
    return {"ice_servers": out}


@app.get("/api/info", dependencies=[Depends(verify_token)])
def host_info():
    displays = win_display.list_displays()
    return {
        "ok": True,
        "hostname": platform.node(),
        "gpu": _gpu_name(),
        "ips": get_local_ips(),
        "sunshine_port": 47984,
        "agent_http_port": HTTP_PORT,
        "agent_https_port": HTTPS_PORT,
        "displays": displays,
        "privacy": win_display.privacy_overlay.status(),
        "upload_dir": str(file_manager.UPLOAD_DIR),
        "p2p": udp_p2p.p2p_server.status(),
        "cursor_pos": win_input.get_cursor_pos(),
        "last_mouse": win_input.get_last_mouse_event(),
        "ime": win_ime_watch.ime_watcher.get_state(),
        "stream": {
            **webrtc_stream.live_frame_hub.get_stream_params(),
            **webrtc_stream.live_frame_hub.get_stats(),
        },
    }


@app.post("/api/stream/motion-test", dependencies=[Depends(verify_token)])
def api_stream_motion_test(seconds: float = Query(default=0.0)):
    return webrtc_stream.live_frame_hub.set_motion_overlay(seconds)


@app.get("/api/preview.jpg", dependencies=[Depends(verify_token)])
def preview_jpg(
    display_index: int = 0,
    max_width: int = 640,
    quality: int = 72,
    fast: int = 0,
    wait_seq: int = 0,
):
    q = max(25, min(95, int(quality)))
    mw = max(320, min(2560, int(max_width)))
    if int(fast) == 1:
        data, seq, ow, oh, cursor = webrtc_stream.live_frame_hub.get_latest_jpeg(
            display_index=display_index, max_width=mw, quality=q, wait_seq=int(wait_seq)
        )
        return Response(
            content=data,
            media_type="image/jpeg",
            headers={
                "Cache-Control": "no-store",
                "X-NN-Seq": str(seq),
                "X-NN-Width": str(ow),
                "X-NN-Height": str(oh),
                "X-NN-Cursor": cursor,
            },
        )
    data = webrtc_stream.capture_preview_jpeg(display_index=display_index, max_width=mw, quality=q)
    return Response(content=data, media_type="image/jpeg", headers={"Cache-Control": "no-store"})


@app.post("/api/input/text", dependencies=[Depends(verify_token)])
def api_input_text(req: TextInputReq):
    sent = win_input.send_unicode_text(req.text)
    return {"ok": True, "sent": sent, "length": len(req.text)}


@app.post("/api/input/mouse", dependencies=[Depends(verify_token)])
def api_input_mouse(req: MouseInputReq):
    rect = None
    disp_idx = (
        req.display_index
        if req.display_index is not None
        else webrtc_stream.live_frame_hub.get_stream_params().get("display_index", 0)
    )
    displays = win_display.list_displays()
    if 0 <= int(disp_idx) < len(displays):
        d = displays[int(disp_idx)]
        rect = (d["x"], d["y"], d["width"], d["height"])
    elif displays:
        d = displays[0]
        rect = (d["x"], d["y"], d["width"], d["height"])
    sent = win_input.send_mouse(
        req.event,
        dx=req.dx,
        dy=req.dy,
        nx=req.nx,
        ny=req.ny,
        button=req.button,
        wheel=req.wheel,
        hwheel=req.hwheel,
        display_rect=rect,
    )
    if req.event.lower() in ("click_abs", "dblclick_abs", "up_abs", "click", "up") and req.button.lower() == "left":
        win_ime_watch.ime_watcher.notify_click(req.nx, req.ny, webrtc_stream.get_cursor_shape())
    return {"ok": True, "sent": sent}


@app.post("/api/input/key", dependencies=[Depends(verify_token)])
def api_input_key(req: KeyInputReq):
    vk = win_input.resolve_vk(req.key)
    if vk is None:
        raise HTTPException(status_code=400, detail=f"Unsupported key: {req.key}")
    sent = win_input.send_key_event(vk, action=req.action, modifiers=req.modifiers)
    return {"ok": True, "vk": vk, "sent": sent}


@app.post("/api/system/action", dependencies=[Depends(verify_token)])
def api_system_action(req: SystemActionReq):
    res = win_input.run_system_action(req.action)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Action failed"))
    return res


@app.get("/api/clipboard", dependencies=[Depends(verify_token)])
def api_get_clipboard():
    return {"ok": True, "text": win_input.get_clipboard_text()}


@app.post("/api/clipboard", dependencies=[Depends(verify_token)])
def api_set_clipboard(req: ClipboardReq):
    ok = win_input.set_clipboard_text(req.text)
    return {"ok": ok}


@app.get("/api/displays", dependencies=[Depends(verify_token)])
def api_list_displays():
    return {
        "ok": True,
        "displays": win_display.list_displays(),
        "privacy": win_display.privacy_overlay.status(),
    }


@app.post("/api/displays/mode", dependencies=[Depends(verify_token)])
def api_display_mode(req: DisplayModeReq):
    act = req.action.lower()
    if act == "adapt":
        return win_display.adapt_for_phone(req.width or 2400, req.height or 1080, req.fps, req.device_name)
    if act == "restore":
        return win_display.restore_resolution()
    if act == "privacy":
        return {"ok": True, **win_display.privacy_overlay.set_enabled(bool(req.enabled))}
    if act == "set":
        if not req.width or not req.height:
            raise HTTPException(status_code=400, detail="width and height required")
        return win_display.apply_resolution(req.device_name or "", req.width, req.height, req.fps)
    raise HTTPException(status_code=400, detail=f"Unknown display action: {req.action}")


@app.get("/api/files/list", dependencies=[Depends(verify_token)])
def api_files_list(path: Optional[str] = Query(default=None)):
    try:
        return {"ok": True, **file_manager.list_directory(path)}
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.get("/api/files/download", dependencies=[Depends(verify_token)])
def api_files_download(path: str = Query(...)):
    try:
        target = file_manager.safe_resolve(path)
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    if not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(target, filename=target.name)


@app.post("/api/files/upload", dependencies=[Depends(verify_token)])
async def api_files_upload(file: UploadFile = File(...), dest_dir: Optional[str] = Query(default=None)):
    try:
        folder = file_manager.safe_resolve(dest_dir) if dest_dir else file_manager.UPLOAD_DIR
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))
    folder.mkdir(parents=True, exist_ok=True)
    safe_name = os.path.basename(file.filename or f"upload_{int(time.time())}")
    target = folder / safe_name
    size = 0
    with open(target, "wb") as out:
        while True:
            chunk = await file.read(1024 * 512)
            if not chunk:
                break
            out.write(chunk)
            size += len(chunk)
    return {"ok": True, "path": str(target), "name": safe_name, "size": size}


@app.get("/api/stream.bin", dependencies=[Depends(verify_token)])
async def api_stream_bin(
    request: Request,
    display_index: int = 0,
    max_width: int = 1280,
    quality: int = 66,
    fps: int = 50,
):
    webrtc_stream.live_frame_hub.set_stream_params(
        display_index=display_index,
        max_width=max_width,
        quality=quality,
        fps=fps,
    )
    webrtc_stream.live_frame_hub.request_keyframe()

    async def frame_gen():
        last_seq = 0
        need_kf = True
        while not await request.is_disconnected():
            pkt, seq, flags = await asyncio.to_thread(
                webrtc_stream.live_frame_hub.get_next_packet, last_seq, 0.25
            )
            if not pkt or seq == last_seq:
                continue
            if last_seq > 0 and seq > last_seq + 1 and flags == webrtc_stream.FLAG_DELTA:
                need_kf = True
                webrtc_stream.live_frame_hub.request_keyframe()
                continue
            if need_kf and flags != webrtc_stream.FLAG_KEYFRAME:
                webrtc_stream.live_frame_hub.request_keyframe()
                continue
            if flags == webrtc_stream.FLAG_KEYFRAME:
                need_kf = False
            last_seq = seq
            yield pkt

    return StreamingResponse(
        frame_gen(),
        media_type="application/octet-stream",
        headers={
            "Cache-Control": "no-store, no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/webrtc/offer", dependencies=[Depends(verify_token)])
async def api_webrtc_offer(req: WebRTCOfferReq):
    sid = req.session_id or str(uuid.uuid4())
    ans = await webrtc_stream.rtc_manager.handle_offer(
        sid,
        req.sdp,
        req.type,
        {"display_index": req.display_index, "fps": req.fps, "max_width": req.max_width, "bitrate_bps": req.bitrate_bps},
    )
    return {"ok": True, **ans}


@app.post("/api/webrtc/close", dependencies=[Depends(verify_token)])
async def api_webrtc_close(session_id: str = Query(...)):
    await webrtc_stream.rtc_manager.close_session(session_id)
    return {"ok": True}


@app.post("/api/p2p/offer", dependencies=[Depends(verify_token)])
def api_p2p_offer(payload: dict):
    return udp_p2p.p2p_server.handle_offer(payload)


@app.websocket("/ws/control")
@app.websocket("/nn/ws-control")
async def ws_control(websocket: WebSocket, token: Optional[str] = Query(default=None)):
    if token != API_TOKEN:
        await websocket.close(code=4401)
        return
    await websocket.accept()
    _ACTIVE_CTRL_WS.add(websocket)
    sess_display_idx = int(webrtc_stream.live_frame_hub.get_stream_params().get("display_index", 0))
    try:
        while True:
            raw = await websocket.receive_text()
            msg = json.loads(raw)
            t = msg.get("t")
            if t == "stream_cfg" and "display_index" in msg and msg["display_index"] is not None:
                sess_display_idx = max(0, int(msg["display_index"]))
            elif t == "mouse_abs" and msg.get("display_index") is None:
                msg["display_index"] = sess_display_idx
            resp = webrtc_stream.rtc_manager.dispatch_control(msg)
            if resp is not None:
                await websocket.send_text(json.dumps(resp))
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        _ACTIVE_CTRL_WS.discard(websocket)


@app.websocket("/ws/stream")
@app.websocket("/nn/ws-stream")
async def ws_stream(
    websocket: WebSocket,
    token: Optional[str] = Query(default=None),
    display_index: int = Query(default=0),
    max_width: int = Query(default=1600),
    quality: int = Query(default=70),
    fps: int = Query(default=60),
):
    if token != API_TOKEN:
        await websocket.close(code=4401)
        return
    await websocket.accept()
    webrtc_stream.live_frame_hub.set_stream_params(
        display_index=display_index,
        max_width=max_width,
        quality=quality,
        fps=fps,
    )
    webrtc_stream.live_frame_hub.request_keyframe()
    stop_ev = asyncio.Event()

    async def recv_cfg():
        try:
            while not stop_ev.is_set():
                raw = await websocket.receive_text()
                msg = json.loads(raw)
                t = msg.get("t")
                if t == "stream_cfg":
                    webrtc_stream.live_frame_hub.set_stream_params(
                        display_index=msg.get("display_index"),
                        max_width=msg.get("max_width"),
                        quality=msg.get("quality"),
                        fps=msg.get("fps"),
                    )
                    webrtc_stream.live_frame_hub.request_keyframe()
                elif t == "keyframe":
                    webrtc_stream.live_frame_hub.request_keyframe()
        except Exception:
            stop_ev.set()

    async def push_frames():
        last_seq = 0
        need_kf = True
        try:
            while not stop_ev.is_set():
                pkt, seq, flags = await asyncio.to_thread(
                    webrtc_stream.live_frame_hub.get_next_packet, last_seq, 0.25
                )
                if not pkt or seq == last_seq:
                    continue
                if last_seq > 0 and seq > last_seq + 1 and flags == webrtc_stream.FLAG_DELTA:
                    need_kf = True
                    webrtc_stream.live_frame_hub.request_keyframe()
                    continue
                if need_kf and flags != webrtc_stream.FLAG_KEYFRAME:
                    webrtc_stream.live_frame_hub.request_keyframe()
                    continue
                if flags == webrtc_stream.FLAG_KEYFRAME:
                    need_kf = False
                last_seq = seq
                await websocket.send_bytes(pkt)
        except Exception:
            stop_ev.set()

    t_recv = asyncio.create_task(recv_cfg())
    t_push = asyncio.create_task(push_frames())
    try:
        await asyncio.wait({t_recv, t_push}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        stop_ev.set()
        t_recv.cancel()
        t_push.cancel()


@app.get("/nn")
def redirect_nn(request: Request):
    q = f"?{request.url.query}" if request.url.query else ""
    return RedirectResponse(url=f"/nn/{q}", status_code=302)


# Mount PWA static frontend if present
PWA_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/nn", StaticFiles(directory=str(PWA_DIR), html=True), name="pwa")


_rpc_http_session = None


async def _get_rpc_session():
    global _rpc_http_session
    import aiohttp
    if _rpc_http_session is None or _rpc_http_session.closed:
        connector = aiohttp.TCPConnector(limit=32, keepalive_timeout=60)
        _rpc_http_session = aiohttp.ClientSession(connector=connector)
    return _rpc_http_session


def _json_rpc_resp(req_id: str, data: dict, status: int = 200) -> dict:
    raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
    return {
        "type": "rpc_resp",
        "id": req_id,
        "status": status,
        "content_type": "application/json; charset=utf-8",
        "body_b64": base64.b64encode(raw).decode("ascii"),
    }


async def _handle_relay_rpc(payload: dict) -> dict:
    """Handles tunneled HTTP/API calls sent from the self-hosted signaling relay with zero-hop hot paths."""
    req_id = payload.get("id")
    method = payload.get("method", "GET").upper()
    path = payload.get("path", "/api/health")
    query = payload.get("query", {}) or {}
    body_b64 = payload.get("body_b64", "")
    body_bytes = base64.b64decode(body_b64) if body_b64 else b""

    # Direct in-process fast paths (avoids loopback HTTP session churn)
    if method == "GET" and path == "/api/health":
        return _json_rpc_resp(req_id, health())
    if method == "GET" and path == "/api/ping":
        return _json_rpc_resp(req_id, api_ping())
    if method == "GET" and path == "/api/info":
        return _json_rpc_resp(req_id, await asyncio.to_thread(host_info))
    if method == "GET" and path == "/api/preview.jpg":
        disp_idx = int(query.get("display_index", 0) or 0)
        mw = max(320, min(2560, int(query.get("max_width", 640) or 640)))
        qual = max(25, min(95, int(query.get("quality", 72) or 72)))
        fast = int(query.get("fast", 0) or 0)
        wait_seq = int(query.get("wait_seq", 0) or 0)
        if fast == 1:
            jpg, seq, ow, oh, cursor = await asyncio.to_thread(
                webrtc_stream.live_frame_hub.get_latest_jpeg, disp_idx, mw, qual, wait_seq
            )
            return {
                "type": "rpc_resp",
                "id": req_id,
                "status": 200,
                "content_type": "image/jpeg",
                "headers": {
                    "Cache-Control": "no-store",
                    "X-NN-Seq": str(seq),
                    "X-NN-Width": str(ow),
                    "X-NN-Height": str(oh),
                    "X-NN-Cursor": cursor,
                },
                "body_b64": base64.b64encode(jpg).decode("ascii"),
            }
        jpg = await asyncio.to_thread(webrtc_stream.capture_preview_jpeg, disp_idx, mw, qual)
        return {
            "type": "rpc_resp",
            "id": req_id,
            "status": 200,
            "content_type": "image/jpeg",
            "headers": {"Cache-Control": "no-store"},
            "body_b64": base64.b64encode(jpg).decode("ascii"),
        }
    if method == "POST" and path == "/api/input/mouse":
        data = json.loads(body_bytes.decode("utf-8") or "{}")
        res = await asyncio.to_thread(api_input_mouse, MouseInputReq(**data))
        return _json_rpc_resp(req_id, res)
    if method == "POST" and path == "/api/input/key":
        data = json.loads(body_bytes.decode("utf-8") or "{}")
        res = await asyncio.to_thread(api_input_key, KeyInputReq(**data))
        return _json_rpc_resp(req_id, res)
    if method == "POST" and path == "/api/input/text":
        data = json.loads(body_bytes.decode("utf-8") or "{}")
        res = await asyncio.to_thread(api_input_text, TextInputReq(**data))
        return _json_rpc_resp(req_id, res)
    if method == "POST" and path == "/api/terminal/exec":
        data = json.loads(body_bytes.decode("utf-8") or "{}")
        res = await asyncio.to_thread(api_terminal_exec, TerminalExecReq(**data))
        return _json_rpc_resp(req_id, res)
    if method == "POST" and path == "/api/apps/launch":
        data = json.loads(body_bytes.decode("utf-8") or "{}")
        res = await asyncio.to_thread(api_apps_launch, AppLaunchReq(**data))
        return _json_rpc_resp(req_id, res)
    if method == "POST" and path == "/api/p2p/offer":
        data = json.loads(body_bytes.decode("utf-8") or "{}")
        res = await asyncio.to_thread(udp_p2p.p2p_server.handle_offer, data)
        return _json_rpc_resp(req_id, res)

    import aiohttp
    session = await _get_rpc_session()
    url = f"http://127.0.0.1:{HTTP_PORT}{path}"
    headers = {"X-NN-Token": API_TOKEN}
    if payload.get("content_type"):
        headers["Content-Type"] = payload["content_type"]

    async with session.request(method, url, params=query, data=body_bytes, headers=headers, timeout=aiohttp.ClientTimeout(total=30)) as resp:
        raw = await resp.read()
        return {
            "type": "rpc_resp",
            "id": req_id,
            "status": resp.status,
            "content_type": resp.headers.get("Content-Type", "application/json"),
            "body_b64": base64.b64encode(raw).decode("ascii"),
        }


def _set_ws_nodelay(ws) -> None:
    try:
        sock = ws.transport.get_extra_info("socket") if getattr(ws, "transport", None) else None
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        pass


async def _run_ws_direct(url: str, ssl_ctx: ssl.SSLContext, session_coro):
    parsed = urlparse(url)
    host = parsed.hostname or RELAY_HOST
    port = parsed.port or (443 if parsed.scheme == "wss" else 80)
    src_ip, if_idx = udp_p2p.choose_physical_route(host)
    kwargs = dict(
        ssl=ssl_ctx,
        proxy=None,
        compression=None,
        ping_interval=15,
        ping_timeout=10,
        max_size=32 * 1024 * 1024,
    )
    if src_ip:
        sock = None
        try:
            loop = asyncio.get_running_loop()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setblocking(False)
            if if_idx is not None:
                udp_p2p.bind_socket_to_physical_if(sock, if_idx)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.bind((src_ip, 0))
            await asyncio.wait_for(loop.sock_connect(sock, (host, port)), timeout=6.0)
            async with websockets.connect(url, sock=sock, server_hostname=host, **kwargs) as ws:
                _set_ws_nodelay(ws)
                await session_coro(ws)
            return
        except Exception:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    if src_ip:
        try:
            async with websockets.connect(url, local_addr=(src_ip, 0), **kwargs) as ws:
                _set_ws_nodelay(ws)
                await session_coro(ws)
            return
        except Exception:
            pass
    async with websockets.connect(url, **kwargs) as ws:
        _set_ws_nodelay(ws)
        await session_coro(ws)


async def relay_bridge_loop():
    """Maintains an outbound TLS WebSocket to the self-hosted relay (/nn/ws-host) bypassing local proxy."""
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE

    async def handle_session(ws):
        await ws.send(json.dumps({
            "type": "register",
            "hostname": platform.node(),
            "ips": get_local_ips(),
            "sunshine_port": 47984,
            "agent_http_port": HTTP_PORT,
        }))
        if ws not in _ACTIVE_RELAY_WS:
            _ACTIVE_RELAY_WS.append(ws)

        async def heartbeat():
            while True:
                await asyncio.sleep(15)
                await ws.send(json.dumps({"type": "heartbeat", "ts": int(time.time())}))

        hb_task = asyncio.create_task(heartbeat())
        try:
            async for msg in ws:
                data = json.loads(msg)
                mtype = data.get("type")
                if mtype == "rpc_req":
                    asyncio.create_task(_respond_rpc(ws, data))
                elif mtype == "ctrl":
                    inner = data.get("msg") or {}
                    cid = data.get("cid")
                    if inner.get("t") in ("clip_get", "clip_set", "shortcut"):
                        resp = await asyncio.to_thread(webrtc_stream.rtc_manager.dispatch_control, inner)
                    else:
                        resp = webrtc_stream.rtc_manager.dispatch_control(inner)
                    if resp is not None and cid is not None:
                        await ws.send(json.dumps({"type": "ctrl_resp", "cid": cid, "msg": resp}))
        finally:
            hb_task.cancel()
            try:
                _ACTIVE_RELAY_WS.remove(ws)
            except ValueError:
                pass

    while True:
        try:
            await _run_ws_direct(f"{RELAY_WS_URL}?token={API_TOKEN}", ssl_ctx, handle_session)
        except Exception:
            await asyncio.sleep(2.5)


async def relay_stream_loop():
    """Maintains dedicated outbound binary stream WebSocket to the self-hosted relay."""
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE

    async def handle_stream_session(ws):
        sub_state = {"count": 0}
        sub_event = asyncio.Event()

        async def recv_loop():
            async for msg in ws:
                if not isinstance(msg, str):
                    continue
                try:
                    data = json.loads(msg)
                except Exception:
                    continue
                mtype = data.get("type")
                if mtype == "sub":
                    cnt = int(data.get("count", 0))
                    sub_state["count"] = cnt
                    if cnt > 0:
                        webrtc_stream.live_frame_hub.set_stream_params(
                            display_index=data.get("display_index"),
                            max_width=data.get("max_width"),
                            quality=data.get("quality"),
                            fps=data.get("fps"),
                        )
                        if data.get("keyframe"):
                            webrtc_stream.live_frame_hub.request_keyframe()
                        sub_event.set()
                    else:
                        sub_event.clear()
                elif mtype == "keyframe":
                    webrtc_stream.live_frame_hub.request_keyframe()

        async def send_loop():
            last_seq = 0
            need_kf = True
            while True:
                if sub_state["count"] <= 0:
                    sub_event.clear()
                    await sub_event.wait()
                    last_seq = 0
                    need_kf = True
                    webrtc_stream.live_frame_hub.request_keyframe()
                    continue

                tr = getattr(ws, "transport", None)
                if tr is not None and tr.get_write_buffer_size() > 65536:
                    await asyncio.sleep(0.012)
                    continue

                pkt, seq, flags = await asyncio.to_thread(
                    webrtc_stream.live_frame_hub.get_next_packet, last_seq, 0.25
                )
                if not pkt or seq == last_seq:
                    continue
                if last_seq > 0 and seq > last_seq + 1 and flags == webrtc_stream.FLAG_DELTA:
                    need_kf = True
                    webrtc_stream.live_frame_hub.request_keyframe()
                    continue
                if need_kf and flags != webrtc_stream.FLAG_KEYFRAME:
                    webrtc_stream.live_frame_hub.request_keyframe()
                    continue
                if flags == webrtc_stream.FLAG_KEYFRAME:
                    need_kf = False
                last_seq = seq
                await ws.send(pkt)

        t_recv = asyncio.create_task(recv_loop())
        t_send = asyncio.create_task(send_loop())
        try:
            done, pending = await asyncio.wait({t_recv, t_send}, return_when=asyncio.FIRST_EXCEPTION)
            for p in pending:
                p.cancel()
            for d in done:
                exc = d.exception()
                if exc:
                    raise exc
        finally:
            t_recv.cancel()
            t_send.cancel()

    while True:
        try:
            await _run_ws_direct(f"{RELAY_STREAM_WS_URL}?token={API_TOKEN}", ssl_ctx, handle_stream_session)
        except Exception:
            await asyncio.sleep(2.5)


async def _respond_rpc(ws, data: dict):
    try:
        res = await _handle_relay_rpc(data)
    except Exception as e:
        res = {
            "type": "rpc_resp",
            "id": data.get("id"),
            "status": 502,
            "content_type": "application/json",
            "body_b64": base64.b64encode(json.dumps({"ok": False, "error": str(e)}).encode()).decode("ascii"),
        }
    try:
        await ws.send(json.dumps(res))
    except Exception:
        pass


async def serve_both():
    cert = CERTS_DIR / "server_cert.pem"
    key = CERTS_DIR / "server_key.pem"
    servers = [
        uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=HTTP_PORT, log_level="info")),
    ]
    if cert.exists() and key.exists():
        servers.append(
            uvicorn.Server(
                uvicorn.Config(
                    app,
                    host="0.0.0.0",
                    port=HTTPS_PORT,
                    ssl_certfile=str(cert),
                    ssl_keyfile=str(key),
                    log_level="warning",
                )
            )
        )
    await asyncio.gather(*(s.serve() for s in servers))


if __name__ == "__main__":
    asyncio.run(serve_both())
