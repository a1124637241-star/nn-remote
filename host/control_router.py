"""Centralized control-message router for NN-Remote Host Agent.

Breaks circular lazy imports between ``webrtc_stream``, ``udp_p2p``, and
``win_ime_watch`` by injecting runtime collaborators explicitly via
``ControlRouter.configure(...)`` or constructor arguments.
"""
from __future__ import annotations

from typing import Any, Callable, Optional

import win_input


class ControlRouter:
    """Dispatches remote input, stream config, P2P offer, and ping messages."""

    def __init__(
        self,
        *,
        input_backend: Any = None,
        frame_hub: Any = None,
        get_display_rect: Optional[Callable[[Optional[int]], Optional[tuple[int, int, int, int]]]] = None,
        get_cursor_shape: Optional[Callable[[], str]] = None,
        ime_watcher: Any = None,
        p2p_offer_handler: Optional[Callable[[dict], dict]] = None,
    ) -> None:
        self._input = input_backend if input_backend is not None else win_input
        self._frame_hub = frame_hub
        self._get_display_rect = get_display_rect
        self._get_cursor_shape = get_cursor_shape
        self._ime_watcher = ime_watcher
        self._p2p_offer_handler = p2p_offer_handler

    def configure(
        self,
        *,
        input_backend: Any = None,
        frame_hub: Any = None,
        get_display_rect: Optional[Callable[[Optional[int]], Optional[tuple[int, int, int, int]]]] = None,
        get_cursor_shape: Optional[Callable[[], str]] = None,
        ime_watcher: Any = None,
        p2p_offer_handler: Optional[Callable[[dict], dict]] = None,
    ) -> "ControlRouter":
        if input_backend is not None:
            self._input = input_backend
        if frame_hub is not None:
            self._frame_hub = frame_hub
        if get_display_rect is not None:
            self._get_display_rect = get_display_rect
        if get_cursor_shape is not None:
            self._get_cursor_shape = get_cursor_shape
        if ime_watcher is not None:
            self._ime_watcher = ime_watcher
        if p2p_offer_handler is not None:
            self._p2p_offer_handler = p2p_offer_handler
        return self

    def _cursor_shape(self) -> str:
        if self._get_cursor_shape is None:
            return "arrow"
        try:
            return str(self._get_cursor_shape())
        except Exception:
            return "arrow"

    def _notify_ime_click(self, nx: Any, ny: Any) -> None:
        if self._ime_watcher is None:
            return
        try:
            self._ime_watcher.notify_click(nx, ny, self._cursor_shape())
        except Exception:
            pass

    def _get_ime_state(self) -> Any:
        if self._ime_watcher is None:
            return None
        try:
            return self._ime_watcher.get_state()
        except Exception:
            return None

    def dispatch_control(self, msg: dict, state: Any = None) -> Optional[dict]:
        t = msg.get("t")
        if t in ("mouse_rel", "mouse_abs", "mouse_btn", "wheel", "key", "text", "shortcut"):
            if self._frame_hub is not None:
                self._frame_hub.notify_user_input()

        if state is not None:
            rect = state.current_rect
        elif self._get_display_rect is not None:
            rect = self._get_display_rect(msg.get("display_index"))
        else:
            rect = None

        if t == "mouse_rel":
            self._input.send_mouse("move_rel", dx=float(msg.get("dx", 0)), dy=float(msg.get("dy", 0)))
        elif t == "mouse_abs":
            ev_name = str(msg.get("ev", "move_abs"))
            self._input.send_mouse(
                ev_name,
                nx=msg.get("nx"),
                ny=msg.get("ny"),
                button=msg.get("btn", "left"),
                display_rect=rect,
            )
            if ev_name in ("click_abs", "dblclick_abs", "up_abs") and str(msg.get("btn", "left")).lower() == "left":
                self._notify_ime_click(msg.get("nx"), msg.get("ny"))
        elif t == "mouse_btn":
            ev_name = str(msg.get("ev", "click"))
            self._input.send_mouse(ev_name, button=msg.get("btn", "left"))
            if ev_name in ("click", "up", "mouse_up", "dblclick") and str(msg.get("btn", "left")).lower() == "left":
                self._notify_ime_click(None, None)
        elif t == "wheel":
            self._input.send_mouse("wheel", wheel=int(msg.get("dy", 0)), hwheel=int(msg.get("dx", 0)))
        elif t == "key":
            vk = self._input.resolve_vk(msg.get("k"))
            if vk:
                self._input.send_key_event(vk, action=msg.get("ev", "tap"), modifiers=msg.get("mods"))
        elif t == "text":
            self._input.send_unicode_text(str(msg.get("s", "")))
        elif t == "shortcut":
            self._input.run_system_action(str(msg.get("a", "")))
        elif t == "clip_set":
            self._input.set_clipboard_text(str(msg.get("s", "")))
        elif t == "clip_get":
            return {"t": "clip", "s": self._input.get_clipboard_text()}
        elif t == "stream_cfg":
            disp_i = int(msg["display_index"]) if "display_index" in msg else None
            fps_v = int(msg["fps"]) if "fps" in msg else None
            mw_v = int(msg["max_width"]) if "max_width" in msg else None
            q_v = int(msg["quality"]) if "quality" in msg else None
            br_v = int(msg["bitrate_kbps"]) if msg.get("bitrate_kbps") else None
            params: dict[str, Any] = {}
            if self._frame_hub is not None:
                self._frame_hub.set_stream_params(
                    display_index=disp_i,
                    max_width=mw_v,
                    quality=q_v,
                    fps=fps_v,
                    bitrate_kbps=br_v,
                )
                self._frame_hub.request_keyframe()
                params = self._frame_hub.get_stream_params()
            if state is not None:
                if disp_i is not None:
                    state.display_index = disp_i
                if fps_v is not None:
                    state.fps = fps_v
                if mw_v is not None:
                    state.max_width = mw_v
                if "bitrate_bps" in msg:
                    state.bitrate_bps = int(msg["bitrate_bps"])
            return {
                "t": "cfg_ack",
                **params,
                "bitrate_bps": state.bitrate_bps if state is not None else 0,
            }
        elif t == "p2p_offer":
            if self._p2p_offer_handler is not None:
                return self._p2p_offer_handler(msg)
            return {"ok": False, "error": "p2p_offer handler not registered"}
        elif t == "ping":
            ime_st = self._get_ime_state()
            if state is not None:
                fps_cap = (
                    self._frame_hub.get_stream_params()["fps"]
                    if self._frame_hub is not None
                    else getattr(state, "fps", 60)
                )
                return {
                    "t": "pong",
                    "ts": msg.get("ts"),
                    "fps": state.actual_fps,
                    "fps_cap": fps_cap,
                    "cap_ms": state.capture_ms,
                    "cap_ok": state.capture_ok,
                    "cursor": self._cursor_shape(),
                    "ime": ime_st,
                }
            st = self._frame_hub.get_stats() if self._frame_hub is not None else {}
            return {
                "t": "pong",
                "ts": msg.get("ts"),
                "ime": ime_st,
                **st,
            }
        return None


control_router = ControlRouter()


def dispatch_control(msg: dict, state: Any = None) -> Optional[dict]:
    return control_router.dispatch_control(msg, state=state)
