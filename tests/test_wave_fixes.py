import asyncio
import base64
import json
from pathlib import Path
import struct
import sys
import types

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
HOST_DIR = REPO_ROOT / "host"
RELAY_DIR = REPO_ROOT / "relay"

for p in (str(HOST_DIR), str(RELAY_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)


def _decode_pair_code(code: str) -> dict:
    assert code.startswith("nn1:")
    b64 = code[4:]
    pad = "=" * ((4 - len(b64) % 4) % 4)
    raw = base64.urlsafe_b64decode(b64 + pad)
    return json.loads(raw.decode("utf-8"))


def test_win_display_backup_path_and_set_dpi_guard(tmp_path, monkeypatch):
    import nn_config
    import win_display

    # Must not use hardcoded personal path
    assert "E:\\远程" not in win_display.BACKUP_FILE
    expected_default = str(Path(nn_config.CONFIG_PATH).parent / "display_backup.json")
    if not nn_config.CONFIG.get("display_backup_file"):
        assert win_display.BACKUP_FILE == expected_default

    # Custom override resolves cleanly
    custom_backup = tmp_path / "nested" / "dir" / "display_backup.json"
    monkeypatch.setitem(nn_config.CONFIG, "display_backup_file", str(custom_backup))
    assert win_display._resolve_backup_file() == str(custom_backup)

    # _save_backup creates missing parent directories and writes JSON
    monkeypatch.setattr(win_display, "BACKUP_FILE", str(custom_backup))
    win_display._save_backup([{"device_name": r"\\.\DISPLAY1", "width": 1920, "height": 1080, "fps": 60}])
    assert custom_backup.exists()
    saved = json.loads(custom_backup.read_text(encoding="utf-8"))
    assert saved[r"\\.\DISPLAY1"] == {"width": 1920, "height": 1080, "fps": 60}

    # Missing or empty SET_DPI_EXE never crashes
    monkeypatch.setattr(win_display, "SET_DPI_EXE", str(tmp_path / "does_not_exist_SetDpi.exe"))
    assert win_display._run_set_dpi(125) is False
    monkeypatch.setattr(win_display, "SET_DPI_EXE", "")
    assert win_display._run_set_dpi(150) is False


def test_file_manager_shortcuts_all_pass_safe_resolve(tmp_path, monkeypatch):
    import file_manager

    # Default shortcuts must all exist and pass safe_resolve (zero 403s)
    listing = file_manager.list_directory(None)
    shortcuts = listing["shortcuts"]
    assert len(shortcuts) >= 1
    for sc in shortcuts:
        resolved = file_manager.safe_resolve(sc["path"])
        assert resolved.exists() and resolved.is_dir()
        assert sc["path"] not in (r"E:\桌面", "C:\\", "D:\\", "E:\\")

    # Custom ALLOWED_ROOTS filters out non-existent dirs and deduplicates
    up_dir = tmp_path / "uploads"
    up_dir.mkdir()
    extra_dir = tmp_path / "projects"
    extra_dir.mkdir()
    missing_dir = tmp_path / "missing_folder"

    monkeypatch.setattr(file_manager, "UPLOAD_DIR", up_dir)
    monkeypatch.setattr(
        file_manager,
        "ALLOWED_ROOTS",
        [up_dir, extra_dir, extra_dir, missing_dir],
    )
    custom_listing = file_manager.list_directory(None)
    paths = [sc["path"] for sc in custom_listing["shortcuts"]]
    assert paths == [str(up_dir.resolve()), str(extra_dir.resolve())]
    for sc in custom_listing["shortcuts"]:
        assert file_manager.safe_resolve(sc["path"]).is_dir()


def test_pair_code_contains_port_and_stun(monkeypatch):
    import nn_config

    monkeypatch.setitem(nn_config.CONFIG, "http_port", 49123)
    monkeypatch.setitem(nn_config.CONFIG, "stun", {"host": "stun.example.org", "port": 13478})

    payload = _decode_pair_code(nn_config.pair_code("nn_test_token"))
    assert payload["v"] == 1
    assert payload["token"] == "nn_test_token"
    assert payload["port"] == 49123
    assert payload["stun"] == "stun.example.org"
    assert payload["stun_port"] == 13478


def test_control_router_dispatch_and_no_circular_imports():
    import control_router

    # Verify control_router does not import webrtc_stream, udp_p2p, or win_ime_watch
    src = (HOST_DIR / "control_router.py").read_text(encoding="utf-8")
    assert "import webrtc_stream" not in src
    assert "import udp_p2p" not in src
    assert "import win_ime_watch" not in src

    calls = []

    class FakeInput:
        def send_mouse(self, ev, **kw):
            calls.append(("mouse", ev, kw))

        def resolve_vk(self, k):
            return 65 if k == "a" else None

        def send_key_event(self, vk, action="tap", modifiers=None):
            calls.append(("key", vk, action, modifiers))

        def send_unicode_text(self, s):
            calls.append(("text", s))

        def run_system_action(self, a):
            calls.append(("shortcut", a))

        def set_clipboard_text(self, s):
            calls.append(("clip_set", s))

        def get_clipboard_text(self):
            return "hello-clip"

    class FakeHub:
        def __init__(self):
            self.inputs = 0
            self.kf = 0
            self.params = {"display_index": 0, "max_width": 1600, "quality": 70, "fps": 60}

        def notify_user_input(self):
            self.inputs += 1

        def set_stream_params(self, **kw):
            for k, v in kw.items():
                if v is not None and k in self.params:
                    self.params[k] = v

        def request_keyframe(self):
            self.kf += 1

        def get_stream_params(self):
            return dict(self.params)

        def get_stats(self):
            return {"fps": 60.0, "cap_ok": True}

    class FakeIme:
        def __init__(self):
            self.clicks = []

        def notify_click(self, nx, ny, cursor):
            self.clicks.append((nx, ny, cursor))

        def get_state(self):
            return {"open": True, "ny": 0.5, "nh": 0.06, "seq": 3}

    hub = FakeHub()
    ime = FakeIme()
    router = control_router.ControlRouter(
        input_backend=FakeInput(),
        frame_hub=hub,
        get_display_rect=lambda idx: (0, 0, 1920, 1080),
        get_cursor_shape=lambda: "ibeam",
        ime_watcher=ime,
        p2p_offer_handler=lambda msg: {"ok": True, "echo": msg.get("sid")},
    )

    # mouse_abs left click triggers IME notification + user input
    router.dispatch_control({"t": "mouse_abs", "ev": "click_abs", "nx": 0.4, "ny": 0.6, "btn": "left"})
    assert hub.inputs == 1
    assert ime.clicks == [(0.4, 0.6, "ibeam")]
    assert calls[0][0] == "mouse" and calls[0][2]["display_rect"] == (0, 0, 1920, 1080)

    # clip_get
    assert router.dispatch_control({"t": "clip_get"}) == {"t": "clip", "s": "hello-clip"}

    # stream_cfg
    cfg_resp = router.dispatch_control({"t": "stream_cfg", "fps": 90, "max_width": 1920})
    assert cfg_resp["t"] == "cfg_ack"
    assert cfg_resp["fps"] == 90
    assert cfg_resp["max_width"] == 1920
    assert hub.kf == 1

    # p2p_offer
    assert router.dispatch_control({"t": "p2p_offer", "sid": "abc"}) == {"ok": True, "echo": "abc"}

    # ping includes IME state and hub stats
    pong = router.dispatch_control({"t": "ping", "ts": 12345})
    assert pong["t"] == "pong"
    assert pong["ts"] == 12345
    assert pong["ime"]["open"] is True
    assert pong["fps"] == 60.0

    # ping with WebRTC state object
    state = types.SimpleNamespace(
        current_rect=(0, 0, 1920, 1080),
        actual_fps=58.5,
        capture_ms=4.2,
        capture_ok=True,
        display_index=0,
        fps=60,
        max_width=1920,
        bitrate_bps=8_000_000,
    )
    pong_state = router.dispatch_control({"t": "ping", "ts": 999}, state=state)
    assert pong_state["fps"] == 58.5
    assert pong_state["cursor"] == "ibeam"
    assert pong_state["ime"]["seq"] == 3


def _stub_missing_host_deps(monkeypatch):
    """Install minimal stubs for optional third-party host packages when absent in test env."""
    if "mss" not in sys.modules:
        try:
            __import__("mss")
        except ImportError:
            mss_mod = types.ModuleType("mss")
            mss_mod.mss = object
            monkeypatch.setitem(sys.modules, "mss", mss_mod)

    if "aiortc" not in sys.modules:
        try:
            __import__("aiortc")
        except ImportError:
            aiortc_mod = types.ModuleType("aiortc")

            class _MediaStreamTrack:
                kind = "video"

                def stop(self):
                    pass

            class _Dummy:
                def __init__(self, *a, **kw):
                    pass

            aiortc_mod.MediaStreamTrack = _MediaStreamTrack
            aiortc_mod.RTCConfiguration = _Dummy
            aiortc_mod.RTCIceServer = _Dummy
            aiortc_mod.RTCPeerConnection = _Dummy
            aiortc_mod.RTCSessionDescription = _Dummy
            rtp_mod = types.ModuleType("aiortc.rtcrtpsender")
            rtp_mod.RTCRtpSender = _Dummy
            monkeypatch.setitem(sys.modules, "aiortc", aiortc_mod)
            monkeypatch.setitem(sys.modules, "aiortc.rtcrtpsender", rtp_mod)

    if "fastapi" not in sys.modules:
        try:
            __import__("fastapi")
        except ImportError:
            fa = types.ModuleType("fastapi")

            class _FastAPI:
                def __init__(self, *a, **kw):
                    pass

                def add_middleware(self, *a, **kw):
                    pass

                def middleware(self, *a, **kw):
                    return lambda fn: fn

                def get(self, *a, **kw):
                    return lambda fn: fn

                def post(self, *a, **kw):
                    return lambda fn: fn

                def delete(self, *a, **kw):
                    return lambda fn: fn

                def websocket(self, *a, **kw):
                    return lambda fn: fn

                def mount(self, *a, **kw):
                    pass

            class _HTTPException(Exception):
                def __init__(self, status_code=500, detail=""):
                    self.status_code = status_code
                    self.detail = detail

            fa.Depends = lambda x=None: x
            fa.FastAPI = _FastAPI
            fa.File = lambda *a, **kw: None
            fa.Header = lambda *a, **kw: None
            fa.HTTPException = _HTTPException
            fa.Query = lambda *a, **kw: None
            fa.Request = object
            fa.UploadFile = object
            fa.WebSocket = object
            fa.WebSocketDisconnect = Exception

            fa_cors = types.ModuleType("fastapi.middleware.cors")
            fa_cors.CORSMiddleware = object
            fa_resp = types.ModuleType("fastapi.responses")
            for name in ("FileResponse", "JSONResponse", "RedirectResponse", "Response", "StreamingResponse"):
                setattr(fa_resp, name, object)
            fa_static = types.ModuleType("fastapi.staticfiles")
            fa_static.StaticFiles = lambda *a, **kw: object

            monkeypatch.setitem(sys.modules, "fastapi", fa)
            monkeypatch.setitem(sys.modules, "fastapi.middleware", types.ModuleType("fastapi.middleware"))
            monkeypatch.setitem(sys.modules, "fastapi.middleware.cors", fa_cors)
            monkeypatch.setitem(sys.modules, "fastapi.responses", fa_resp)
            monkeypatch.setitem(sys.modules, "fastapi.staticfiles", fa_static)

    if "pydantic" not in sys.modules:
        try:
            __import__("pydantic")
        except ImportError:
            pyd = types.ModuleType("pydantic")
            pyd.BaseModel = type("BaseModel", (), {})
            monkeypatch.setitem(sys.modules, "pydantic", pyd)

    for opt in ("uvicorn", "websockets"):
        if opt not in sys.modules:
            try:
                __import__(opt)
            except ImportError:
                monkeypatch.setitem(sys.modules, opt, types.ModuleType(opt))


def test_live_frame_hub_h264_and_nnf2_coexist(monkeypatch):
    _stub_missing_host_deps(monkeypatch)
    import control_router
    import webrtc_stream

    hub = webrtc_stream.LiveFrameHub()
    now = 100.0
    hub._last_h264_access = now - 0.5
    hub._last_nnf2_access = now - 0.5
    assert hub._compute_active_tracks(now) == (True, True)

    hub._last_nnf2_access = now - 10.0
    assert hub._compute_active_tracks(now) == (True, False)

    hub._last_h264_access = now - 10.0
    hub._last_nnf2_access = now - 1.0
    assert hub._compute_active_tracks(now) == (False, True)

    hub._last_nnf2_access = now - 10.0
    assert hub._compute_active_tracks(now) == (False, False)

    # Verify rtc_manager.dispatch_control delegates to control_router without circular imports
    seen = []
    monkeypatch.setattr(
        control_router.control_router,
        "dispatch_control",
        lambda msg, state=None: (seen.append((msg, state)) or {"ok": True}),
    )
    assert webrtc_stream.rtc_manager.dispatch_control({"t": "ping", "ts": 1}) == {"ok": True}
    assert seen == [({"t": "ping", "ts": 1}, None)]


def test_relay_server_event_push_end_to_end(monkeypatch):
    _stub_missing_host_deps(monkeypatch)
    import relay_server
    import server

    # Verify relay_stream_loop does not starve NNF2 when an Android H.264 peer is connected
    server_src = (HOST_DIR / "server.py").read_text(encoding="utf-8")
    assert "has_active_h264_peer" not in server_src

    # 1. Verify Host _broadcast_server_event pushes to both _ACTIVE_CTRL_WS and _ACTIVE_RELAY_WS
    direct_sent = []
    relay_sent = []

    class FakeDirectWs:
        async def send_text(self, txt):
            direct_sent.append(json.loads(txt))

    class FakeRelayWs:
        async def send(self, txt):
            relay_sent.append(json.loads(txt))

    class DeadRelayWs:
        async def send(self, txt):
            raise RuntimeError("disconnected")

    async def run_host_broadcast():
        loop = asyncio.get_running_loop()
        monkeypatch.setattr(server, "_MAIN_LOOP", loop)
        monkeypatch.setattr(server, "_ACTIVE_CTRL_WS", {FakeDirectWs()})
        dead_ws = DeadRelayWs()
        good_ws = FakeRelayWs()
        monkeypatch.setattr(server, "_ACTIVE_RELAY_WS", [good_ws, dead_ws])
        monkeypatch.setattr(server.udp_p2p.p2p_server, "broadcast_event", lambda ev: None)

        ev = {"t": "ime", "open": True, "ny": 0.42, "nh": 0.05, "seq": 7}
        server._broadcast_server_event(ev)
        await asyncio.sleep(0.05)
        assert direct_sent == [ev]
        assert relay_sent == [{"type": "server_event", "msg": ev}]
        assert server._ACTIVE_RELAY_WS == [good_ws]

    asyncio.run(run_host_broadcast())

    # 2. Verify Relay handle_ws_host forwards server_event to connected /nn/ws-control clients
    def _build_client_ws_frame(opcode: int, payload: bytes) -> bytes:
        mask = b"\x12\x34\x56\x78"
        length = len(payload)
        hdr = bytearray([0x80 | (opcode & 0x0F)])
        if length < 126:
            hdr.append(0x80 | length)
        elif length < 65536:
            hdr.append(0x80 | 126)
            hdr.extend(struct.pack("!H", length))
        else:
            hdr.append(0x80 | 127)
            hdr.extend(struct.pack("!Q", length))
        masked = bytes(payload[i] ^ mask[i % 4] for i in range(length))
        return bytes(hdr) + mask + masked

    class DummyWriter:
        def __init__(self, fail_on_write: bool = False):
            self.buf = bytearray()
            self.fail = fail_on_write

        def write(self, data: bytes):
            if self.fail:
                raise ConnectionResetError("closed")
            self.buf.extend(data)

        async def drain(self):
            if self.fail:
                raise ConnectionResetError("closed")

    async def run_relay_forward():
        monkeypatch.setattr(relay_server, "AGENT_TOKEN", "test_tok")
        good_client = DummyWriter()
        dead_client = DummyWriter(fail_on_write=True)
        relay_server.control_clients.clear()
        relay_server.control_clients["c1"] = good_client
        relay_server.control_clients["c2"] = dead_client

        reader = asyncio.StreamReader()
        ev = {"t": "ime", "open": True, "ny": 0.33, "nh": 0.05, "seq": 9}
        frame = _build_client_ws_frame(0x1, json.dumps({"type": "server_event", "msg": ev}).encode("utf-8"))
        close_frame = _build_client_ws_frame(0x8, b"")
        reader.feed_data(frame + close_frame)
        reader.feed_eof()

        host_writer = DummyWriter()
        headers = {"sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ=="}
        await relay_server.handle_ws_host(reader, host_writer, headers, {"token": ["test_tok"]})

        # Parse the server-to-client unmasked WS frame written to good_client
        raw = bytes(good_client.buf)
        assert raw[0] == 0x81
        plen = raw[1] & 0x7F
        offset = 2
        if plen == 126:
            plen = struct.unpack("!H", raw[2:4])[0]
            offset = 4
        received = json.loads(raw[offset : offset + plen].decode("utf-8"))
        assert received == ev
        assert "c1" in relay_server.control_clients
        assert "c2" not in relay_server.control_clients
        relay_server.control_clients.clear()

    asyncio.run(run_relay_forward())
