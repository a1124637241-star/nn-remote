import asyncio
from collections import deque
import fractions
import io
import ipaddress
import json
import re
import struct
import threading
import time
from typing import Optional

import av
import mss
import numpy as np
from PIL import Image, ImageDraw, ImageFont

from aiortc import (
    MediaStreamTrack,
    RTCConfiguration,
    RTCIceServer,
    RTCPeerConnection,
    RTCSessionDescription,
)
from aiortc.rtcrtpsender import RTCRtpSender

import control_router
import win_display
import win_input
try:
    import dxgi_capture
except Exception:
    dxgi_capture = None

CURSOR_NAMES = [
    "arrow", "ibeam", "wait", "cross", "up_arrow",
    "size_nwse", "size_nesw", "size_we", "size_ns", "size_all",
    "no", "hand", "app_starting", "help",
]
CURSOR_TO_ID = {name: i for i, name in enumerate(CURSOR_NAMES)}

NNF2_MAGIC = b"NNF2"
NNF3_MAGIC = b"NNF3"
NNF2_HEADER_STRUCT = struct.Struct("!4sI6HBBI")
FLAG_UNCHANGED = 0x01
FLAG_KEYFRAME = 0x02
FLAG_DELTA = 0x04


def _is_virtual_vpn_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        if isinstance(ip, ipaddress.IPv4Address):
            if ip in ipaddress.ip_network("100.64.0.0/10"):  # Tailscale / CGNAT
                return True
            if ip in ipaddress.ip_network("198.18.0.0/15"):  # Clash / proxy TUN
                return True
            if ip in ipaddress.ip_network("169.254.0.0/16"):
                return True
    except ValueError:
        pass
    return False


def _filter_sdp_candidates(sdp: str) -> str:
    """Remove Tailscale (100.64/10) and proxy TUN (198.18/15) ICE candidates so P2P uses physical / STUN / EasyTier paths only."""
    kept = []
    for line in sdp.splitlines():
        if line.startswith("a=candidate:"):
            parts = line.split()
            if len(parts) >= 5 and _is_virtual_vpn_ip(parts[4]):
                continue
        kept.append(line)
    return "\r\n".join(kept) + "\r\n"


def _is_black_bgra(arr_bgra: np.ndarray) -> bool:
    try:
        return int(arr_bgra[::16, ::16, :3].max()) <= 2
    except Exception:
        return False


def _is_black_image(img: Image.Image) -> bool:
    try:
        ext = img.getextrema()
        if isinstance(ext[0], tuple):
            return all(ch[1] <= 2 for ch in ext[:3])
        return ext[1] <= 2
    except Exception:
        return False


def _make_placeholder_image(
    w: int = 1280,
    h: int = 720,
    msg: str = "桌面待机或已锁屏 · 滑动或点击屏幕即可操作",
) -> Image.Image:
    w = max(2, int(w) & ~1)
    h = max(2, int(h) & ~1)
    img = Image.new("RGB", (w, h), (24, 32, 48))
    draw = ImageDraw.Draw(img)
    cw, ch = min(w - 60, 560), 148
    cx0, cy0 = (w - cw) // 2, (h - ch) // 2
    draw.rounded_rectangle(
        [cx0, cy0, cx0 + cw, cy0 + ch],
        radius=16,
        fill=(34, 46, 68),
        outline=(58, 123, 252),
        width=2,
    )
    try:
        font_title = ImageFont.truetype(r"C:\Windows\Fonts\msyh.ttc", max(20, w // 36))
        font_msg = ImageFont.truetype(r"C:\Windows\Fonts\msyh.ttc", max(14, w // 56))
    except Exception:
        font_title = ImageFont.load_default()
        font_msg = ImageFont.load_default()
    draw.text((cx0 + 28, cy0 + 30), "nn远程", fill=(96, 165, 250), font=font_title)
    draw.text((cx0 + 28, cy0 + 82), msg, fill=(235, 240, 248), font=font_msg)
    return img


def _ordered_monitors(sct: mss.mss) -> list[dict]:
    """Return physical monitors ordered with the primary display first (index 0)."""
    mons = sct.monitors[1:] if len(sct.monitors) > 1 else sct.monitors
    primary = [m for m in mons if m.get("is_primary")]
    others = [m for m in mons if not m.get("is_primary")]
    ordered = primary + others
    return ordered if ordered else sct.monitors


class DesktopCaptureState:
    def __init__(self):
        self.display_index: int = 0
        self.fps: int = 60
        self.max_width: int = 1920
        self.bitrate_bps: int = 8_000_000
        self.current_rect: tuple[int, int, int, int] = (0, 0, 2560, 1440)
        self.actual_fps: float = 0.0
        self.capture_ms: float = 0.0
        self.capture_ok: bool = True

    def get_monitor(self, sct: mss.mss) -> dict:
        ordered = _ordered_monitors(sct)
        idx = max(0, min(len(ordered) - 1, int(self.display_index)))
        mon = ordered[idx]
        self.current_rect = (mon["left"], mon["top"], mon["width"], mon["height"])
        return mon


class DesktopVideoTrack(MediaStreamTrack):
    kind = "video"

    def __init__(self, state: DesktopCaptureState):
        super().__init__()
        self.state = state
        self._start_time = time.perf_counter()
        self._frame_count = 0
        self._fps_window_t = time.perf_counter()
        self._fps_window_n = 0

        self._latest_frame: Optional[av.VideoFrame] = None
        self._frame_cond = threading.Condition()
        self._stopped = False
        self._thread = threading.Thread(target=self._capture_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stopped = True
        with self._frame_cond:
            self._frame_cond.notify_all()
        super().stop()

    def _capture_loop(self):
        with mss.mss() as sct:
            while not self._stopped:
                t0 = time.perf_counter()
                try:
                    mon = self.state.get_monitor(sct)
                    shot = sct.grab(mon)
                    img = Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")
                    w, h = img.size
                    max_w = max(640, int(self.state.max_width))
                    if w > max_w:
                        scale = max_w / float(w)
                        nw = int(round(w * scale)) & ~1
                        nh = int(round(h * scale)) & ~1
                        img = img.resize((max(2, nw), max(2, nh)), Image.Resampling.BILINEAR)
                    else:
                        nw = w & ~1
                        nh = h & ~1
                        if nw != w or nh != h:
                            img = img.resize((nw, nh), Image.Resampling.NEAREST)

                    vf = av.VideoFrame.from_image(img)
                    self.state.capture_ok = True
                    t1 = time.perf_counter()
                    self.state.capture_ms = round((t1 - t0) * 1000.0, 1)

                    with self._frame_cond:
                        self._latest_frame = vf
                        self._frame_cond.notify_all()
                except Exception:
                    self.state.capture_ok = False
                    img = _make_placeholder_image(1280, 720, f"Display Standby - {time.strftime('%H:%M:%S')}")
                    with self._frame_cond:
                        self._latest_frame = av.VideoFrame.from_image(img)
                        self._frame_cond.notify_all()
                    time.sleep(0.25)
                    continue

                target_fps = max(10, min(120, int(self.state.fps)))
                elapsed = time.perf_counter() - t0
                sleep_s = max(0.002, (1.0 / target_fps) - elapsed)
                time.sleep(sleep_s)

    async def recv(self) -> av.VideoFrame:
        target_fps = max(10, min(120, int(self.state.fps)))
        frame_interval = 1.0 / target_fps

        next_t = self._start_time + self._frame_count * frame_interval
        now = time.perf_counter()
        if next_t > now:
            await asyncio.sleep(next_t - now)

        def wait_frame():
            with self._frame_cond:
                if self._latest_frame is None and not self._stopped:
                    self._frame_cond.wait(timeout=0.5)
                return self._latest_frame

        loop = asyncio.get_running_loop()
        frame = await loop.run_in_executor(None, wait_frame)
        if frame is None:
            frame = av.VideoFrame.from_image(_make_placeholder_image(1280, 720))

        pts = int((time.perf_counter() - self._start_time) * 90000)
        frame.pts = max(self._frame_count + 1, pts)
        frame.time_base = fractions.Fraction(1, 90000)
        self._frame_count += 1
        self._fps_window_n += 1
        dt = time.perf_counter() - self._fps_window_t
        if dt >= 1.0:
            self.state.actual_fps = round(self._fps_window_n / dt, 1)
            self._fps_window_t = time.perf_counter()
            self._fps_window_n = 0
        return frame


_CURSOR_HANDLE_MAP: dict[int, str] = {}
_CURSOR_U32 = None


def get_cursor_shape() -> str:
    global _CURSOR_U32
    try:
        import ctypes
        from ctypes import wintypes

        class CURSORINFO(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("flags", wintypes.DWORD),
                ("hCursor", wintypes.HANDLE),
                ("ptScreenPos", wintypes.POINT),
            ]

        if _CURSOR_U32 is None:
            _CURSOR_U32 = ctypes.WinDLL("user32", use_last_error=False)
        u32 = _CURSOR_U32
        if not _CURSOR_HANDLE_MAP:
            mapping = {
                32512: "arrow",
                32513: "ibeam",
                32514: "wait",
                32515: "cross",
                32516: "up_arrow",
                32642: "size_nwse",
                32643: "size_nesw",
                32644: "size_we",
                32645: "size_ns",
                32646: "size_all",
                32648: "no",
                32649: "hand",
                32650: "app_starting",
                32651: "help",
            }
            for cid, name in mapping.items():
                hc = u32.LoadCursorW(None, cid)
                if hc:
                    _CURSOR_HANDLE_MAP[int(hc)] = name

        ci = CURSORINFO()
        ci.cbSize = ctypes.sizeof(CURSORINFO)
        if not u32.GetCursorInfo(ctypes.byref(ci)) or not ci.hCursor:
            return "arrow"
        return _CURSOR_HANDLE_MAP.get(int(ci.hCursor), "arrow")
    except Exception:
        pass
    return "arrow"


def get_cursor_id(shape: Optional[str] = None) -> int:
    name = shape if shape is not None else get_cursor_shape()
    return CURSOR_TO_ID.get(name, 0)


def _grab_or_wake_raw(
    sct: mss.mss,
    display_index: int,
    last_wake_ref: list[float],
    cooldown_sec: float = 3.0,
    fast_gdi: Optional["_FastGdiGrabber"] = None,
) -> tuple[Optional[np.ndarray], int, int, str]:
    ordered = _ordered_monitors(sct)
    idx = max(0, min(len(ordered) - 1, int(display_index)))
    mon = ordered[idx]
    ow = int(mon["width"])
    oh = int(mon["height"])

    arr_bgra = None
    if fast_gdi is not None and not win_display.privacy_overlay.status().get("enabled"):
        try:
            g_arr = fast_gdi.grab(mon["left"], mon["top"], ow, oh)
            if g_arr is not None and not _is_black_bgra(g_arr):
                return g_arr, ow, oh, get_cursor_shape()
        except Exception:
            pass

    shot = None
    try:
        shot = sct.grab(mon)
    except Exception:
        now = time.monotonic()
        if (now - last_wake_ref[0]) >= cooldown_sec:
            last_wake_ref[0] = now
            win_input.wake_display()
            time.sleep(0.25)
            try:
                shot = sct.grab(mon)
            except Exception:
                shot = None

    if shot is None:
        return None, 1280, 720, "arrow"

    ow, oh = shot.size
    arr_bgra = np.frombuffer(shot.bgra, dtype=np.uint8).reshape(oh, ow, 4)

    if _is_black_bgra(arr_bgra) and not win_display.privacy_overlay.status().get("enabled"):
        now = time.monotonic()
        if (now - last_wake_ref[0]) >= cooldown_sec:
            last_wake_ref[0] = now
            win_input.wake_display()
            time.sleep(0.35)
            try:
                shot2 = sct.grab(mon)
                ow, oh = shot2.size
                arr_bgra = np.frombuffer(shot2.bgra, dtype=np.uint8).reshape(oh, ow, 4)
            except Exception:
                return None, 1280, 720, "arrow"

    if _is_black_bgra(arr_bgra) and not win_display.privacy_overlay.status().get("enabled"):
        return None, 1280, 720, "arrow"

    return arr_bgra, ow, oh, get_cursor_shape()


def _grab_or_wake_image(
    sct: mss.mss,
    display_index: int,
    fallback_w: int,
    fallback_h: int,
    last_wake_ref: list[float],
    cooldown_sec: float = 3.0,
) -> tuple[Image.Image, int, int, str]:
    arr_bgra, ow, oh, cur = _grab_or_wake_raw(sct, display_index, last_wake_ref, cooldown_sec)
    if arr_bgra is None:
        return _make_placeholder_image(fallback_w, fallback_h), fallback_w, fallback_h, cur
    img = Image.fromarray(np.ascontiguousarray(arr_bgra[:, :, 2::-1]), mode="RGB")
    return img, ow, oh, cur


def _fast_bgrx_to_rgb_resized(arr_bgra: np.ndarray, fw: int, fh: int) -> np.ndarray:
    vf = av.VideoFrame.from_ndarray(arr_bgra, format="bgra")
    if vf.width != fw or vf.height != fh:
        return vf.reformat(width=fw, height=fh, format="rgb24").to_ndarray()
    return vf.reformat(format="rgb24").to_ndarray()


class _FastGdiGrabber:
    """Persistent DIBSection BitBlt(SRCCOPY) grabber; avoids mss CAPTUREBLT DWM compositor stalls."""

    def __init__(self):
        import ctypes
        from ctypes import wintypes

        class BITMAPINFOHEADER(ctypes.Structure):
            _fields_ = [
                ("biSize", wintypes.DWORD),
                ("biWidth", wintypes.LONG),
                ("biHeight", wintypes.LONG),
                ("biPlanes", wintypes.WORD),
                ("biBitCount", wintypes.WORD),
                ("biCompression", wintypes.DWORD),
                ("biSizeImage", wintypes.DWORD),
                ("biXPelsPerMeter", wintypes.LONG),
                ("biYPelsPerMeter", wintypes.LONG),
                ("biClrUsed", wintypes.DWORD),
                ("biClrImportant", wintypes.DWORD),
            ]

        self._ctypes = ctypes
        self._wintypes = wintypes
        self._bmi_cls = BITMAPINFOHEADER
        u32 = ctypes.WinDLL("user32", use_last_error=False)
        g32 = ctypes.WinDLL("gdi32", use_last_error=False)

        u32.GetDC.argtypes = [wintypes.HWND]
        u32.GetDC.restype = wintypes.HDC
        u32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
        u32.ReleaseDC.restype = ctypes.c_int

        g32.CreateCompatibleDC.argtypes = [wintypes.HDC]
        g32.CreateCompatibleDC.restype = wintypes.HDC
        g32.DeleteDC.argtypes = [wintypes.HDC]
        g32.DeleteDC.restype = wintypes.BOOL
        g32.CreateDIBSection.argtypes = [
            wintypes.HDC, ctypes.c_void_p, wintypes.UINT,
            ctypes.POINTER(ctypes.c_void_p), wintypes.HANDLE, wintypes.DWORD,
        ]
        g32.CreateDIBSection.restype = wintypes.HBITMAP
        g32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
        g32.SelectObject.restype = wintypes.HGDIOBJ
        g32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
        g32.DeleteObject.restype = wintypes.BOOL
        g32.BitBlt.argtypes = [
            wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            wintypes.HDC, ctypes.c_int, ctypes.c_int, wintypes.DWORD,
        ]
        g32.BitBlt.restype = wintypes.BOOL

        self._u32 = u32
        self._g32 = g32
        self._scr_dc = None
        self._mem_dc = None
        self._hbmp = None
        self._old_obj = None
        self._arr: Optional[np.ndarray] = None
        self._wh = (0, 0)

    def _ensure_dc(self, w: int, h: int) -> bool:
        if self._scr_dc is None:
            self._scr_dc = self._u32.GetDC(None)
        if not self._scr_dc:
            return False
        if self._wh == (w, h) and self._mem_dc and self._hbmp and self._arr is not None:
            return True
        self._free_surface()
        self._mem_dc = self._g32.CreateCompatibleDC(self._scr_dc)
        if not self._mem_dc:
            return False
        bmi = self._bmi_cls()
        bmi.biSize = self._ctypes.sizeof(self._bmi_cls)
        bmi.biWidth = w
        bmi.biHeight = -h
        bmi.biPlanes = 1
        bmi.biBitCount = 32
        bmi.biCompression = 0  # BI_RGB
        bits_ptr = self._ctypes.c_void_p()
        self._hbmp = self._g32.CreateDIBSection(
            self._mem_dc, self._ctypes.byref(bmi), 0, self._ctypes.byref(bits_ptr), None, 0
        )
        if not self._hbmp or not bits_ptr.value:
            self._free_surface()
            return False
        self._old_obj = self._g32.SelectObject(self._mem_dc, self._hbmp)
        buf = (self._ctypes.c_uint8 * (w * h * 4)).from_address(bits_ptr.value)
        self._arr = np.ctypeslib.as_array(buf).reshape(h, w, 4)
        self._wh = (w, h)
        return True

    def _free_surface(self):
        if self._mem_dc and self._old_obj:
            try:
                self._g32.SelectObject(self._mem_dc, self._old_obj)
            except Exception:
                pass
        self._old_obj = None
        if self._hbmp:
            try:
                self._g32.DeleteObject(self._hbmp)
            except Exception:
                pass
        self._hbmp = None
        if self._mem_dc:
            try:
                self._g32.DeleteDC(self._mem_dc)
            except Exception:
                pass
        self._mem_dc = None
        self._arr = None
        self._wh = (0, 0)

    def grab(self, left: int, top: int, w: int, h: int) -> Optional[np.ndarray]:
        if w <= 0 or h <= 0 or not self._ensure_dc(w, h):
            return None
        ok = self._g32.BitBlt(self._mem_dc, 0, 0, w, h, self._scr_dc, int(left), int(top), 0x00CC0020)
        if not ok:
            return None
        return self._arr

    def close(self):
        self._free_surface()
        if self._scr_dc:
            try:
                self._u32.ReleaseDC(None, self._scr_dc)
            except Exception:
                pass
            self._scr_dc = None


class _HighResSleeper:
    """Win10/11 CREATE_WAITABLE_TIMER_HIGH_RESOLUTION kernel timer (~0.5ms precision, immune to Task Scheduler coalescing)."""

    def __init__(self):
        import ctypes
        from ctypes import wintypes

        self._ctypes = ctypes
        self._handle = None
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=False)
            self._k32 = k32
            k32.GetCurrentProcess.restype = wintypes.HANDLE
            k32.SetPriorityClass.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            k32.SetPriorityClass.restype = wintypes.BOOL
            k32.SetPriorityClass(k32.GetCurrentProcess(), 0x00008000)  # ABOVE_NORMAL_PRIORITY_CLASS

            # Disable Windows 11 EcoQoS / IgnoreTimerResolution throttling for this process
            class _PPT_STATE(ctypes.Structure):
                _fields_ = [("Version", wintypes.DWORD), ("ControlMask", wintypes.DWORD), ("StateMask", wintypes.DWORD)]
            try:
                k32.SetProcessInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
                k32.SetProcessInformation.restype = wintypes.BOOL
                ppt = _PPT_STATE(1, 0x1 | 0x4, 0)  # EXECUTION_SPEED | IGNORE_TIMER_RESOLUTION = off
                k32.SetProcessInformation(k32.GetCurrentProcess(), 4, ctypes.byref(ppt), ctypes.sizeof(ppt))
            except Exception:
                pass

            k32.CreateWaitableTimerExW.argtypes = [
                ctypes.c_void_p, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
            ]
            k32.CreateWaitableTimerExW.restype = wintypes.HANDLE
            k32.SetWaitableTimer.argtypes = [
                wintypes.HANDLE, ctypes.POINTER(ctypes.c_int64), wintypes.LONG,
                ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL,
            ]
            k32.SetWaitableTimer.restype = wintypes.BOOL
            k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            k32.WaitForSingleObject.restype = wintypes.DWORD
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL

            # CREATE_WAITABLE_TIMER_HIGH_RESOLUTION = 0x00000002, TIMER_ALL_ACCESS = 0x1F0003
            h = k32.CreateWaitableTimerExW(None, None, 0x00000002, 0x1F0003)
            if h:
                self._handle = h
        except Exception:
            self._handle = None

    def sleep(self, seconds: float) -> None:
        if seconds <= 0.0004:
            return
        if self._handle:
            due = self._ctypes.c_int64(-int(seconds * 10_000_000))
            if self._k32.SetWaitableTimer(self._handle, self._ctypes.byref(due), 0, None, None, False):
                self._k32.WaitForSingleObject(self._handle, 1000)
                return
        time.sleep(seconds)

    def close(self) -> None:
        if self._handle:
            try:
                self._k32.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None


class _FastMjpegEncoder:
    """Single-pass FFmpeg SIMD MJPEG encoder with inter-frame adaptive qscale budget control."""

    def __init__(self):
        self._ctx = None
        self._cfg = (0, 0, 0)
        self._bias = 0

    def encode_bgra(self, arr_bgra: np.ndarray, fw: int, fh: int, quality: int) -> bytes:
        base_qs = max(2, min(14, int(round(16.0 - (max(25, min(95, int(quality))) / 7.5)))))
        qs = max(2, min(18, base_qs + self._bias))
        cfg = (fw, fh, qs)
        if self._ctx is None or self._cfg != cfg:
            enc = av.CodecContext.create("mjpeg", "w")
            enc.width = fw
            enc.height = fh
            enc.pix_fmt = "yuvj420p"
            enc.time_base = fractions.Fraction(1, 60)
            enc.qmin = qs
            enc.qmax = qs
            enc.open()
            self._ctx = enc
            self._cfg = cfg
        vf = av.VideoFrame.from_ndarray(arr_bgra, format="bgra")
        yuv = vf.reformat(width=fw, height=fh, format="yuvj420p")
        pkts = self._ctx.encode(yuv)
        data = bytes(pkts[0]) if pkts else b""
        budget = 78_000 if fw <= 1600 else 118_000
        if len(data) > budget and self._bias < 5:
            self._bias += 1
        elif len(data) < budget * 0.55 and self._bias > 0:
            self._bias -= 1
        return data


def _resize_bgra_to_rgb(arr_bgra: np.ndarray, ow: int, oh: int, max_w: int) -> tuple[np.ndarray, int, int]:
    if ow > max_w:
        fw = max(2, int(max_w) & ~1)
        fh = max(2, int(round(oh * (fw / float(ow)))) & ~1)
    else:
        fw = max(2, ow & ~1)
        fh = max(2, oh & ~1)
    return _fast_bgrx_to_rgb_resized(arr_bgra, fw, fh), fw, fh


def _encode_jpeg_rgb(rgb_arr: np.ndarray, quality: int) -> bytes:
    buf = io.BytesIO()
    Image.fromarray(rgb_arr, mode="RGB").save(buf, format="JPEG", quality=quality, subsampling=2)
    return buf.getvalue()


def _encode_keyframe_jpeg(rgb_arr: np.ndarray, quality: int, fw: int) -> bytes:
    # Keep keyframes bounded so slow cellular/relay links never suffer head-of-line stalls
    q = min(int(quality), 74 if fw <= 1600 else 78)
    data = _encode_jpeg_rgb(rgb_arr, q)
    budget = 72_000 if fw <= 1600 else 105_000
    if len(data) > budget and q > 48:
        q2 = max(44, q - 14)
        data2 = _encode_jpeg_rgb(rgb_arr, q2)
        if len(data2) < len(data):
            return data2
    return data


class _FastH264Encoder:
    """Zero-latency hardware H.264 encoder (h264_nvenc preferred, libx264 fallback) emitting Annex-B frames."""

    def __init__(self):
        self._ctx = None
        self._cfg = (0, 0, 0, 0, False)
        self._pix_fmt = "nv12"
        self._bgr0_vf = None
        self._codec_name = "none"
        self._pts = 0
        self._bitrate_kbps = 0

    @property
    def codec_name(self) -> str:
        return self._codec_name

    @property
    def bitrate_kbps(self) -> int:
        return self._bitrate_kbps

    @staticmethod
    def _calc_bitrate_bps(fw: int, quality: int, fps: int, cap_bps: int = 0) -> int:
        if int(quality) > 100 and cap_bps > 0:
            # 调用方已算好目标码率（客户端档位 ∧ 带宽估计）
            return max(1_400_000, min(60_000_000, int(cap_bps)))
        q_norm = max(0.0, min(1.0, (int(quality) - 35.0) / 60.0))
        if fw <= 1280:
            lo, hi = 3_000_000, 6_000_000
        elif fw <= 1600:
            lo, hi = 4_500_000, 9_000_000
        elif fw <= 1920:
            lo, hi = 6_000_000, 12_000_000
        else:
            lo, hi = 8_000_000, 18_000_000
        bps = int(lo + (hi - lo) * q_norm)
        if fps >= 90:
            bps = int(bps * 1.15)
        if cap_bps > 0:
            bps = min(bps, int(cap_bps))
        return max(1_400_000, min(60_000_000, bps))

    def _open_codec(self, fw: int, fh: int, bps: int, fps: int, direct_bgr0: bool) -> None:
        self.close()
        fps_i = max(15, min(144, int(fps)))
        gop = max(180, fps_i * 5)
        # 约 1.5 帧的 VBV：单帧大小受控（低延迟），给 IDR/滚动留少量余量
        vbv_buf = max(400_000, int(bps * 1.5 / fps_i))
        # 1. Preferred: NVIDIA NVENC strict CBR + VBV cap + refs=1 + zero-B-frame
        for try_fmt in (("bgr0", "nv12") if direct_bgr0 else ("nv12",)):
            try:
                ctx = av.CodecContext.create("h264_nvenc", "w")
                ctx.width = fw
                ctx.height = fh
                ctx.pix_fmt = try_fmt
                ctx.time_base = fractions.Fraction(1, fps_i)
                ctx.framerate = fractions.Fraction(fps_i, 1)
                ctx.bit_rate = bps
                ctx.qmin = 12
                ctx.qmax = 44
                ctx.gop_size = gop
                ctx.max_b_frames = 0
                ctx.options = {
                    "preset": "p3",
                    "tune": "ull",
                    "spatial-aq": "1",
                    "aq-strength": "8",
                    "zerolatency": "1",
                    "rc": "cbr",
                    "cbr": "1",
                    "maxrate": str(bps),
                    "bufsize": str(vbv_buf),
                    "delay": "0",
                    "forced-idr": "1",
                    "repeat-headers": "1",
                    "bf": "0",
                    "refs": "1",
                    "i_qfactor": "1.3",
                    "profile": "high",
                }
                ctx.open()
                self._ctx = ctx
                self._pix_fmt = try_fmt
                self._bgr0_vf = av.VideoFrame(fw, fh, "bgr0") if try_fmt == "bgr0" else None
                self._codec_name = f"h264_nvenc({try_fmt})"
                self._bitrate_kbps = bps // 1000
                self._pts = 0
                return
            except Exception:
                pass

        # 2. Fallback: libx264 ultrafast zerolatency with strict VBV cap
        ctx = av.CodecContext.create("libx264", "w")
        ctx.width = fw
        ctx.height = fh
        ctx.pix_fmt = "yuv420p"
        ctx.time_base = fractions.Fraction(1, fps_i)
        ctx.framerate = fractions.Fraction(fps_i, 1)
        ctx.bit_rate = bps
        ctx.gop_size = gop
        ctx.max_b_frames = 0
        ctx.thread_count = 4
        ctx.options = {
            "preset": "ultrafast",
            "tune": "zerolatency",
            "x264-params": f"repeat-headers=1:scenecut=0:bframes=0:ref=1:sliced-threads=1:vbv-maxrate={bps//1000}:vbv-bufsize={max(300, bps//5000)}",
        }
        ctx.open()
        self._ctx = ctx
        self._pix_fmt = "yuv420p"
        self._bgr0_vf = None
        self._codec_name = "libx264"
        self._bitrate_kbps = bps // 1000
        self._pts = 0

    def encode_bgra(
        self, arr_bgra: np.ndarray, fw: int, fh: int, quality: int, fps: int, force_idr: bool, cap_bps: int = 0
    ) -> tuple[bytes, bool]:
        bps = self._calc_bitrate_bps(fw, quality, fps, cap_bps=cap_bps)
        fps_bucket = 60 if fps <= 65 else (90 if fps <= 100 else 120)
        direct_bgr0 = (arr_bgra.ndim == 3 and arr_bgra.shape[1] == fw and arr_bgra.shape[0] == fh and arr_bgra.shape[2] == 4)
        # Only reopen NVENC if geometry/format changed OR bitrate shifted by >28% (avoids IDR burst on minor BWE step)
        prev_fw, prev_fh, prev_bps, prev_fps, prev_dir = self._cfg
        now_m = time.monotonic()
        rel = abs(bps - prev_bps) / float(max(1, prev_bps)) if prev_bps > 0 else 1.0
        since = now_m - getattr(self, "_last_bps_change", 0.0)
        bps_ratio_jump = (prev_bps <= 0) or (rel >= 0.35 and since >= 1.0) or (rel >= 0.15 and since >= 3.0)
        if bps_ratio_jump:
            self._last_bps_change = now_m
        elif prev_bps > 0:
            bps = prev_bps
        need_reopen = (
            self._ctx is None
            or (fw, fh, fps_bucket, direct_bgr0) != (prev_fw, prev_fh, prev_fps, prev_dir)
            or bps_ratio_jump
        )
        opened_fresh = False
        if need_reopen:
            self._open_codec(fw, fh, bps, fps_bucket, direct_bgr0)
            self._cfg = (fw, fh, bps, fps_bucket, direct_bgr0)
            opened_fresh = True
        else:
            try:
                self._ctx.bit_rate = bps
                self._bitrate_kbps = bps // 1000
            except Exception:
                pass
        if self._pix_fmt == "bgr0" and self._bgr0_vf is not None and direct_bgr0:
            vf = self._bgr0_vf
            src_arr = arr_bgra if arr_bgra.flags.c_contiguous else np.ascontiguousarray(arr_bgra)
            vf.planes[0].update(src_arr)
        else:
            vf = av.VideoFrame.from_ndarray(arr_bgra, format="bgra")
            if vf.width != fw or vf.height != fh or vf.format.name != self._pix_fmt:
                vf = vf.reformat(width=fw, height=fh, format=self._pix_fmt)
        vf.pts = self._pts
        self._pts += 1
        vf.pict_type = av.video.frame.PictureType.I if (force_idr or opened_fresh) else av.video.frame.PictureType.NONE
        pkts = self._ctx.encode(vf)
        if not pkts:
            return b"", False
        if len(pkts) == 1:
            return bytes(pkts[0]), bool(pkts[0].is_keyframe or force_idr or opened_fresh)
        out = b"".join(bytes(p) for p in pkts)
        is_kf = any(p.is_keyframe for p in pkts) or force_idr or opened_fresh
        return out, is_kf

    def close(self) -> None:
        self._ctx = None
        self._bgr0_vf = None
        self._cfg = (0, 0, 0, 0, False)


def _pack_nnf3(
    seq: int,
    orig_w: int,
    orig_h: int,
    frame_w: int,
    frame_h: int,
    cursor_id: int,
    flags: int,
    payload: bytes,
) -> bytes:
    hdr = NNF2_HEADER_STRUCT.pack(
        NNF3_MAGIC,
        seq & 0xFFFFFFFF,
        orig_w & 0xFFFF,
        orig_h & 0xFFFF,
        frame_w & 0xFFFF,
        frame_h & 0xFFFF,
        0,
        0,
        cursor_id & 0xFF,
        flags & 0xFF,
        len(payload),
    )
    return hdr + payload


def _pack_nnf2(
    seq: int,
    orig_w: int,
    orig_h: int,
    frame_w: int,
    frame_h: int,
    patch_x: int,
    patch_y: int,
    cursor_id: int,
    flags: int,
    payload: bytes,
) -> bytes:
    hdr = NNF2_HEADER_STRUCT.pack(
        NNF2_MAGIC,
        seq & 0xFFFFFFFF,
        orig_w & 0xFFFF,
        orig_h & 0xFFFF,
        frame_w & 0xFFFF,
        frame_h & 0xFFFF,
        patch_x & 0xFFFF,
        patch_y & 0xFFFF,
        cursor_id & 0xFF,
        flags & 0xFF,
        len(payload),
    )
    return hdr + payload


class LiveFrameHub:
    """On-demand high-FPS incremental NNF2 delta + JPEG frame hub; sleeps with 0% CPU after 5s idle."""

    def __init__(self):
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._running = False
        self._last_access = 0.0
        self._last_nnf2_access = 0.0
        self._last_h264_access = 0.0
        self._last_wake_ref = [0.0]
        self._last_keepawake = 0.0
        self._display_index = 0
        self._max_width = 1600
        self._quality = 70
        self._fps_cap = 60
        self._force_keyframe = True
        self._force_h264_kf = True

        self._seq = 0
        self._h264_seq = 0
        self._orig_w = 2560
        self._orig_h = 1440
        self._frame_w = 1600
        self._frame_h = 900
        self._cursor = "arrow"
        self._last_cursor_id = -1
        self._last_unchanged_emit = 0.0
        self._h264_last_emit = 0.0
        self._h264_last_cursor_id = -1

        self._prev_raw_sig: Optional[np.ndarray] = None
        self._prev_raw_wh: tuple[int, int] = (0, 0)
        self._prev_out_wh: tuple[int, int] = (0, 0)
        self._frames_since_kf = 0
        self._h264_frames_since_kf = 0
        self._h264_prev_wh: tuple[int, int] = (0, 0)
        self._h264_prev_sig: Optional[np.ndarray] = None

        self._latest_pkt = b""
        self._latest_pkt_flags = 0
        self._latest_keyframe_pkt = b""
        self._latest_h264_pkt = b""
        self._latest_h264_flags = 0
        self._latest_h264_kf_pkt = b""
        self._h264_ring: deque[tuple[int, int, bytes]] = deque(maxlen=24)
        self._latest_rgb: Optional[np.ndarray] = None
        self._rgb_dirty = False
        self._rgb_seq = 0
        self._latest_jpeg = b""
        self._latest_jpeg_seq = 0

        self._capture_ms = 0.0
        self._actual_fps = 0.0
        self._fps_win_t = time.monotonic()
        self._fps_win_n = 0
        self._motion_overlay_until = 0.0
        self._motion_tick = 0
        self._cap_src = "init"
        self._dxgi_err = ""
        self._active_codec = "nnf2"
        self._active_bitrate_kbps = 0
        # WAN adaptive BWE (starts conservative at 3.4Mbps for cellular 5G zero-drop, probes up to 6.5Mbps; LAN 15Mbps)
        self._bwe_cap_bps = 8_000_000
        self._target_bps = 0          # 客户端画质档位给的目标码率（0=按 quality 表）
        self._half_mode = False       # 广域网带宽不足时走 GPU 半分辨率（带迟滞）
        self._half_since = 0.0
        self._bwe_last_adj = 0.0
        self._bwe_is_lan = False
        self._last_input_mono = time.monotonic()

    def notify_user_input(self) -> None:
        with self._lock:
            self._last_input_mono = time.monotonic()
            self._cond.notify_all()

    def get_effective_bitrate_bps(self) -> int:
        with self._lock:
            if self._active_bitrate_kbps > 0:
                return self._active_bitrate_kbps * 1000
            return self._bwe_cap_bps

    WAN_BWE_START = 8_000_000
    WAN_BWE_CEIL = 30_000_000
    LAN_BWE_CEIL = 50_000_000

    def update_network_bwe(self, is_lan: bool, min_rtt_ms: int, cur_rtt_ms: int, loss_permille: int) -> None:
        now = time.monotonic()
        with self._lock:
            if is_lan != self._bwe_is_lan:
                self._bwe_is_lan = is_lan
                self._bwe_cap_bps = self.LAN_BWE_CEIL if is_lan else self.WAN_BWE_START
                self._bwe_last_adj = now
                return
            if is_lan:
                self._bwe_cap_bps = self.LAN_BWE_CEIL
                return
            if (now - self._bwe_last_adj) < 0.45:
                return
            ceil = self.WAN_BWE_CEIL
            if self._target_bps > 0:
                ceil = max(2_000_000, min(ceil, int(self._target_bps * 1.1)))
            rtt_inflate = (cur_rtt_ms - min_rtt_ms) if (min_rtt_ms > 0 and cur_rtt_ms > min_rtt_ms) else 0
            # 排队时延上升或丢包明显 → 乘性降
            if rtt_inflate > 24 or loss_permille > 55:
                factor = 0.72 if (rtt_inflate > 45 or loss_permille > 100) else 0.85
                self._bwe_cap_bps = max(1_600_000, int(self._bwe_cap_bps * factor))
                self._bwe_last_adj = now
            # 链路平稳 → 乘性探测（每 0.8s +8%），封顶 min(客户端目标×1.1, 30M)
            elif rtt_inflate <= 12 and loss_permille <= 25 and (now - self._bwe_last_adj) >= 0.80:
                self._bwe_cap_bps = min(ceil, max(self._bwe_cap_bps + 300_000, int(self._bwe_cap_bps * 1.08)))
                self._bwe_last_adj = now

    def set_motion_overlay(self, duration_sec: float = 0.0) -> dict:
        dur = max(0.0, min(15.0, float(duration_sec)))
        with self._lock:
            self._motion_overlay_until = (time.monotonic() + dur) if dur > 0 else 0.0
            self._force_keyframe = True
            self._force_h264_kf = True
            self._cond.notify_all()
        return {"ok": True, "enabled": dur > 0, "duration_sec": dur}

    def _start_if_needed(self):
        if not self._running:
            self._running = True
            self._force_keyframe = True
            self._force_h264_kf = True
            t = threading.Thread(target=self._capture_loop, daemon=True, name="LiveFrameHub")
            t.start()

    def request_keyframe(self):
        with self._lock:
            self._force_keyframe = True
            self._force_h264_kf = True
            self._cond.notify_all()

    def set_stream_params(
        self,
        display_index: Optional[int] = None,
        max_width: Optional[int] = None,
        quality: Optional[int] = None,
        fps: Optional[int] = None,
        bitrate_kbps: Optional[int] = None,
    ):
        with self._lock:
            changed_geom = False
            if bitrate_kbps is not None:
                self._target_bps = max(0, min(300_000, int(bitrate_kbps))) * 1000
            if display_index is not None:
                nd = max(0, int(display_index))
                if nd != self._display_index:
                    self._display_index = nd
                    changed_geom = True
            if max_width is not None:
                nw = max(320, min(2560, int(max_width))) & ~1
                if nw != self._max_width:
                    self._max_width = nw
                    changed_geom = True
            if quality is not None:
                nq = max(25, min(95, int(quality)))
                if nq != self._quality:
                    self._quality = nq
                    changed_geom = True
            if fps is not None:
                self._fps_cap = max(10, min(144, int(fps)))
            if changed_geom:
                self._force_keyframe = True
                self._force_h264_kf = True
                self._cond.notify_all()

    def get_stream_params(self) -> dict:
        with self._lock:
            return {
                "display_index": self._display_index,
                "max_width": self._max_width,
                "quality": self._quality,
                "fps": self._fps_cap,
            }

    def get_stats(self) -> dict:
        with self._lock:
            return {
                "fps": round(self._actual_fps, 1),
                "fps_cap": self._fps_cap,
                "cap_ms": round(self._capture_ms, 1),
                "cap_ok": True,
                "cap_src": self._cap_src,
                "dxgi_err": self._dxgi_err,
                "cursor": self._cursor,
                "codec": self._active_codec,
                "bitrate_kbps": self._active_bitrate_kbps,
            }

    def _compute_active_tracks(self, now_mono: Optional[float] = None) -> tuple[bool, bool]:
        """Return (need_h264, need_nnf2); both tracks may be active concurrently."""
        now = time.monotonic() if now_mono is None else float(now_mono)
        need_h264 = (now - self._last_h264_access) < 4.5
        need_nnf2 = (now - self._last_nnf2_access) < 4.5
        return need_h264, need_nnf2

    def _capture_loop(self):
        # 守护外壳：单帧异常（分辨率/缩放切换时的尺寸不一致等）不能让采集线程永久死掉，
        # 否则客户端会一直"待机 0 帧"黑屏
        while True:
            try:
                self._capture_loop_inner()
                return
            except Exception:
                import traceback
                traceback.print_exc()
                with self._lock:
                    self._prev_raw_sig = None
                    self._prev_raw_wh = (0, 0)
                    self._prev_out_wh = (0, 0)
                    self._h264_prev_sig = None
                time.sleep(0.3)

    def _capture_loop_inner(self):
        self._last_wake_ref[0] = time.monotonic()
        win_input.wake_display()
        self._last_keepawake = time.monotonic()
        next_tick = time.perf_counter()
        dxgi_dupl = dxgi_capture.DxgiDuplicator() if dxgi_capture is not None else None
        fast_gdi = _FastGdiGrabber()
        mjpeg_enc = _FastMjpegEncoder()
        h264_enc = _FastH264Encoder()
        sleeper = _HighResSleeper()
        motion_buf: Optional[np.ndarray] = None
        winmm = None
        try:
            import ctypes
            winmm = ctypes.WinDLL("winmm")
            winmm.timeBeginPeriod(1)
            k32 = ctypes.WinDLL("kernel32", use_last_error=False)
            k32.SetPriorityClass(k32.GetCurrentProcess(), 0x00000080)
            k32.SetThreadPriority(k32.GetCurrentThread(), 2)  # THREAD_PRIORITY_HIGHEST
        except Exception:
            winmm = None

        try:
            with mss.mss() as sct:
                while True:
                    t0 = time.perf_counter()
                    now_mono = time.monotonic()
                    with self._lock:
                        if now_mono - self._last_access > 8.0:
                            self._running = False
                            self._prev_raw_sig = None
                            self._prev_raw_wh = (0, 0)
                            self._prev_out_wh = (0, 0)
                            self._h264_prev_sig = None
                            self._h264_prev_wh = (0, 0)
                            return
                        disp_idx = self._display_index
                        max_w = self._max_width
                        qual = self._quality
                        fps_cap = self._fps_cap
                        force_kf = self._force_keyframe
                        self._force_keyframe = False
                        force_h264_kf = self._force_h264_kf
                        self._force_h264_kf = False
                        motion_until = self._motion_overlay_until
                        last_in_mono = self._last_input_mono
                        bwe_cap_bps = self._bwe_cap_bps
                        bwe_is_lan = self._bwe_is_lan
                        target_bps = self._target_bps
                        # 半分辨率迟滞：档位要求 <=1440 宽直接半分辨率；广域网带宽 <4.5M 持续 2s 进入，>=7M 持续 3s 退出
                        if max_w <= 1440:
                            self._half_mode = True
                            self._half_since = 0.0
                        elif bwe_is_lan:
                            self._half_mode = False
                            self._half_since = 0.0
                        elif self._half_mode:
                            if bwe_cap_bps >= 7_000_000:
                                if self._half_since <= 0:
                                    self._half_since = now_mono
                                elif now_mono - self._half_since >= 3.0:
                                    self._half_mode = False
                                    self._half_since = 0.0
                            else:
                                self._half_since = 0.0
                        else:
                            if bwe_cap_bps < 4_500_000:
                                if self._half_since <= 0:
                                    self._half_since = now_mono
                                elif now_mono - self._half_since >= 2.0:
                                    self._half_mode = True
                                    self._half_since = 0.0
                            else:
                                self._half_since = 0.0
                        half_mode = self._half_mode
                        need_h264, need_nnf2 = self._compute_active_tracks(now_mono)

                    if now_mono - self._last_keepawake >= 15.0:
                        self._last_keepawake = now_mono
                        try:
                            win_input.kernel32.SetThreadExecutionState(0x00000003)
                        except Exception:
                            pass

                    arr_bgra = None
                    dxgi_unchanged = False
                    cap_src = "gdi"
                    privacy_on = win_display.privacy_overlay.status().get("enabled")
                    # lock WAN H.264 on GPU 2x Mipmap downsample (1280x720)
                    # so MediaCodec NEVER reconfigures mid-stream while BWE adapts bitrate smoothly (1.6M..5.2M)!
                    want_gpu_half = bool(need_h264 and half_mode)
                    if dxgi_dupl is not None and not privacy_on:
                        try:
                            d_arr, d_ow, d_oh, d_changed = dxgi_dupl.grab(disp_idx, timeout_ms=0, want_half=want_gpu_half)
                            if d_arr is not None and d_ow > 0 and d_oh > 0:
                                arr_bgra = d_arr
                                ow, oh = d_ow, d_oh
                                cur = get_cursor_shape()
                                dxgi_unchanged = not d_changed
                                cap_src = "dxgi_half" if (d_arr.shape[1] < d_ow) else "dxgi"
                                self._dxgi_err = "ok"
                            else:
                                self._dxgi_err = getattr(dxgi_dupl, "last_error", "") or "empty"
                        except Exception as e:
                            self._dxgi_err = f"exc:{e}"
                            arr_bgra = None

                    if arr_bgra is None:
                        try:
                            arr_bgra, ow, oh, cur = _grab_or_wake_raw(
                                sct, disp_idx, self._last_wake_ref, cooldown_sec=3.0, fast_gdi=fast_gdi
                            )
                        except Exception:
                            cur = "arrow"
                            ow, oh = 1280, 720

                    motion_active = arr_bgra is not None and now_mono < motion_until
                    if motion_active:
                        need_copy_base = (
                            motion_buf is None
                            or motion_buf.shape != arr_bgra.shape
                            or (not dxgi_unchanged)
                        )
                        dxgi_unchanged = False
                        if cap_src == "dxgi" or not arr_bgra.flags.writeable:
                            if motion_buf is None or motion_buf.shape != arr_bgra.shape:
                                motion_buf = np.empty_like(arr_bgra)
                            if need_copy_base:
                                np.copyto(motion_buf, arr_bgra)
                            arr_bgra = motion_buf
                        self._motion_tick += 1
                        bw = min(260, max(64, ow // 7))
                        bh = min(76, max(32, oh // 12))
                        x_start = max(16, (ow - bw) // 2)
                        y_start = max(16, oh // 5)
                        phase = (self._motion_tick * 16) % max(16, bw - 32)
                        arr_bgra[y_start:y_start + bh, x_start:x_start + bw, :3] = (32, 24, 20)
                        bar_x0 = x_start + phase
                        bar_x1 = min(x_start + bw, bar_x0 + 32)
                        c_b = (self._motion_tick * 37) % 255
                        c_r = 255 - c_b
                        arr_bgra[y_start + 8:y_start + bh - 8, bar_x0:bar_x1, 0] = c_b
                        arr_bgra[y_start + 8:y_start + bh - 8, bar_x0:bar_x1, 1] = (self._motion_tick * 53) % 255
                        arr_bgra[y_start + 8:y_start + bh - 8, bar_x0:bar_x1, 2] = c_r

                    if arr_bgra is None:
                        fb = _make_placeholder_image(min(1280, max_w), max(360, int(round(min(1280, max_w) * 9 / 16))))
                        cur_rgb = np.asarray(fb, dtype=np.uint8)
                        fh, fw = cur_rgb.shape[:2]
                        nnf2_w, nnf2_h = fw, fh
                        src_w, src_h = fw, fh
                        ow, oh = fw, fh
                        raw_sig = None
                        bgra_for_h264 = np.empty((fh, fw, 4), dtype=np.uint8)
                        bgra_for_h264[:, :, 0] = cur_rgb[:, :, 2]
                        bgra_for_h264[:, :, 1] = cur_rgb[:, :, 1]
                        bgra_for_h264[:, :, 2] = cur_rgb[:, :, 0]
                        bgra_for_h264[:, :, 3] = 255
                    else:
                        buf_h, buf_w = arr_bgra.shape[:2]
                        src_w, src_h = buf_w, buf_h
                        if buf_w < ow and need_h264:
                            # Already GPU-downsampled to exact half-res BGRA -> feed straight into NVENC bgr0!
                            fw = max(2, buf_w & ~1)
                            fh = max(2, buf_h & ~1)
                        else:
                            eff_max_w = max_w
                            if need_h264:
                                # H.264 路径不做 CPU 缩放（太慢）：原生分辨率直送 NVENC
                                eff_max_w = max(ow, 2)
                            if ow > eff_max_w:
                                fw = max(2, int(eff_max_w) & ~1)
                                fh = max(2, int(round(oh * (fw / float(ow)))) & ~1)
                            else:
                                fw = max(2, ow & ~1)
                                fh = max(2, oh & ~1)
                        nnf2_cap_w = min(max_w, buf_w) if buf_w < ow else max_w
                        if ow > nnf2_cap_w:
                            nnf2_w = max(2, int(nnf2_cap_w) & ~1)
                            nnf2_h = max(2, int(round(oh * (nnf2_w / float(ow)))) & ~1)
                        else:
                            nnf2_w = max(2, ow & ~1)
                            nnf2_h = max(2, oh & ~1)
                        if need_h264 and not bwe_is_lan:
                            fps_cap = min(fps_cap, 60)
                        raw_sig = None if (not need_nnf2 or (dxgi_unchanged and not force_kf and self._prev_raw_sig is not None)) else np.ascontiguousarray(arr_bgra[::16, ::16, :3])
                        cur_rgb = None
                        bgra_for_h264 = arr_bgra

                    cursor_id = CURSOR_TO_ID.get(cur, 0)
                    emitted_real_frame = False

                    # ===== Track A: Hardware H.264 (NNF3) steady cadence (no frame dropper) =====
                    h264_pkt_bytes = b""
                    h264_pkt_flags = 0
                    h264_next_seq = self._h264_seq
                    h264_skip = True
                    if need_h264:
                        h264_need_idr = (
                            force_h264_kf
                            or self._h264_prev_wh != (fw, fh)
                            or self._h264_seq == 0
                            or self._h264_frames_since_kf >= max(300, fps_cap * 6)
                        )
                        # Steady cadence (no frame dropper):
                        # Full fps_cap (60/90/120Hz) during interaction or screen changes; steady 60Hz tiny skip-MB P-frames (~120B, <80kbps) when static!
                        interactive_active = (now_mono - last_in_mono) <= 3.0
                        idle_interval = 1.0 / float(max(30, min(60, fps_cap)))
                        periodic_flush = (now_mono - self._h264_last_emit) >= (idle_interval * 0.88)
                        should_encode_h264 = (
                            h264_need_idr
                            or (not dxgi_unchanged)
                            or interactive_active
                            or cursor_id != self._h264_last_cursor_id
                            or periodic_flush
                        )

                        if should_encode_h264:
                            try:
                                if target_bps > 0:
                                    # 客户端给了目标码率：quality 拉满让码率=min(目标, 带宽估计, 分辨率上限)
                                    px_cap = 60_000_000 if fw * fh > 1_500_000 else 20_000_000
                                    enc_cap = min(bwe_cap_bps, target_bps, px_cap)
                                    h264_raw, is_kf = h264_enc.encode_bgra(
                                        bgra_for_h264, fw, fh, 200, fps_cap, h264_need_idr, cap_bps=enc_cap
                                    )
                                else:
                                    h264_raw, is_kf = h264_enc.encode_bgra(
                                        bgra_for_h264, fw, fh, qual, fps_cap, h264_need_idr, cap_bps=bwe_cap_bps
                                    )
                                self._active_bitrate_kbps = h264_enc.bitrate_kbps
                            except Exception:
                                h264_raw, is_kf = b"", False
                            if h264_raw:
                                h264_pkt_flags = FLAG_KEYFRAME if is_kf else FLAG_DELTA
                                h264_next_seq = self._h264_seq + 1
                                h264_pkt_bytes = _pack_nnf3(
                                    h264_next_seq, ow, oh, fw, fh, cursor_id, h264_pkt_flags, h264_raw
                                )
                                self._h264_prev_wh = (fw, fh)
                                self._h264_frames_since_kf = 0 if is_kf else (self._h264_frames_since_kf + 1)
                                self._h264_last_emit = now_mono
                                self._h264_last_cursor_id = cursor_id
                                h264_skip = False
                                emitted_real_frame = True

                    # ===== Track B: NNF2 MJPEG/Delta (runs whenever HTTP/Web/Relay subscriber is active) =====
                    pkt_flags = FLAG_UNCHANGED
                    pkt_bytes = b""
                    full_jpg_bytes = None
                    skip_emit = True
                    next_seq = self._seq
                    if need_nnf2:
                        skip_emit = False
                        need_full_kf = (
                            force_kf
                            or arr_bgra is None
                            or self._prev_raw_sig is None
                            or (raw_sig is not None and raw_sig.shape != self._prev_raw_sig.shape)
                            or self._prev_raw_wh != (src_w, src_h)
                            or self._prev_out_wh != (nnf2_w, nnf2_h)
                            or self._frames_since_kf >= 240
                        )

                        if not need_full_kf and dxgi_unchanged and raw_sig is None:
                            if cursor_id == self._last_cursor_id and (now_mono - self._last_unchanged_emit) < 0.25:
                                skip_emit = True
                            else:
                                pkt_flags = FLAG_UNCHANGED
                                next_seq = self._seq + 1
                                pkt_bytes = _pack_nnf2(next_seq, ow, oh, nnf2_w, nnf2_h, 0, 0, cursor_id, FLAG_UNCHANGED, b"")
                                self._last_unchanged_emit = now_mono
                                self._last_cursor_id = cursor_id
                        elif not need_full_kf and raw_sig is not None:
                            diff = (
                                np.abs(
                                    raw_sig.astype(np.int16)
                                    - self._prev_raw_sig.astype(np.int16)
                                ).max(axis=2)
                                > 5
                            )
                            if not np.any(diff):
                                if cursor_id == self._last_cursor_id and (now_mono - self._last_unchanged_emit) < 0.25:
                                    skip_emit = True
                                else:
                                    pkt_flags = FLAG_UNCHANGED
                                    next_seq = self._seq + 1
                                    pkt_bytes = _pack_nnf2(next_seq, ow, oh, nnf2_w, nnf2_h, 0, 0, cursor_id, FLAG_UNCHANGED, b"")
                                    self._last_unchanged_emit = now_mono
                                    self._last_cursor_id = cursor_id
                            else:
                                ys, xs = np.where(diff)
                                rx0 = max(0, int(xs.min()) * 16 - 32)
                                ry0 = max(0, int(ys.min()) * 16 - 32)
                                rx1 = min(src_w, int(xs.max()) * 16 + 48)
                                ry1 = min(src_h, int(ys.max()) * 16 + 48)
                                sx = nnf2_w / float(max(1, src_w))
                                sy = nnf2_h / float(max(1, src_h))
                                x0 = max(0, int(rx0 * sx) & ~1)
                                y0 = max(0, int(ry0 * sy) & ~1)
                                x1 = min(nnf2_w, (int(rx1 * sx) + 2) & ~1)
                                y1 = min(nnf2_h, (int(ry1 * sy) + 2) & ~1)
                                if x1 - x0 < 32:
                                    x0 = max(0, min(nnf2_w - 32, x0) & ~1)
                                    x1 = min(nnf2_w, x0 + 32)
                                if y1 - y0 < 32:
                                    y0 = max(0, min(nnf2_h - 32, y0) & ~1)
                                    y1 = min(nnf2_h, y0 + 32)
                                if (x1 - x0) * (y1 - y0) > (nnf2_w * nnf2_h * 0.55):
                                    need_full_kf = True
                                else:
                                    ox0 = max(0, min(src_w - 2, int(round(x0 / sx))))
                                    oy0 = max(0, min(src_h - 2, int(round(y0 / sy))))
                                    ox1 = max(ox0 + 2, min(src_w, int(round(x1 / sx))))
                                    oy1 = max(oy0 + 2, min(src_h, int(round(y1 / sy))))
                                    sw, sh = ox1 - ox0, oy1 - oy0
                                    sub_bgra = np.ascontiguousarray(arr_bgra[oy0:oy1, ox0:ox1])
                                    patch_im = Image.frombuffer("RGB", (sw, sh), sub_bgra, "raw", "BGRX", 0, 1)
                                    pw, ph = x1 - x0, y1 - y0
                                    if sw != pw or sh != ph:
                                        patch_im = patch_im.resize((pw, ph), Image.Resampling.BILINEAR)
                                    pbuf = io.BytesIO()
                                    patch_im.save(pbuf, format="JPEG", quality=qual, subsampling=2)
                                    patch_jpg = pbuf.getvalue()
                                    pkt_flags = FLAG_DELTA
                                    next_seq = self._seq + 1
                                    pkt_bytes = _pack_nnf2(
                                        next_seq, ow, oh, nnf2_w, nnf2_h, x0, y0, cursor_id, FLAG_DELTA, patch_jpg
                                    )
                                    self._prev_raw_sig = raw_sig
                                    self._frames_since_kf += 1
                                    self._last_cursor_id = cursor_id
                                    self._last_unchanged_emit = now_mono
                                    emitted_real_frame = True

                        if need_full_kf:
                            if arr_bgra is not None:
                                if raw_sig is None:
                                    raw_sig = np.ascontiguousarray(arr_bgra[::16, ::16, :3])
                                full_jpg_bytes = mjpeg_enc.encode_bgra(arr_bgra, nnf2_w, nnf2_h, qual)
                            else:
                                full_jpg_bytes = _encode_keyframe_jpeg(cur_rgb, qual, nnf2_w)
                            pkt_flags = FLAG_KEYFRAME
                            next_seq = self._seq + 1
                            pkt_bytes = _pack_nnf2(
                                next_seq, ow, oh, nnf2_w, nnf2_h, 0, 0, cursor_id, FLAG_KEYFRAME, full_jpg_bytes
                            )
                            self._prev_raw_sig = raw_sig
                            self._prev_raw_wh = (src_w, src_h)
                            self._prev_out_wh = (nnf2_w, nnf2_h)
                            self._frames_since_kf = 0
                            self._last_cursor_id = cursor_id
                            self._last_unchanged_emit = now_mono
                            emitted_real_frame = True

                    if emitted_real_frame:
                        self._fps_win_n += 1

                    cap_ms = (time.perf_counter() - t0) * 1000.0
                    if (not skip_emit) or (not h264_skip):
                        with self._lock:
                            self._orig_w = ow
                            self._orig_h = oh
                            self._frame_w = fw
                            self._frame_h = fh
                            self._cursor = cur
                            self._capture_ms = cap_ms
                            self._cap_src = cap_src
                            if need_h264 and h264_enc.codec_name != "none":
                                self._active_codec = h264_enc.codec_name
                                self._active_bitrate_kbps = h264_enc.bitrate_kbps
                            else:
                                self._active_codec = "nnf2"
                                self._active_bitrate_kbps = 0
                            dt_win = now_mono - self._fps_win_t
                            if dt_win >= 1.0:
                                self._actual_fps = self._fps_win_n / dt_win
                                self._fps_win_t = now_mono
                                self._fps_win_n = 0
                            if not h264_skip:
                                self._h264_seq = h264_next_seq
                                self._latest_h264_pkt = h264_pkt_bytes
                                self._latest_h264_flags = h264_pkt_flags
                                if h264_pkt_flags == FLAG_KEYFRAME:
                                    self._latest_h264_kf_pkt = h264_pkt_bytes
                                    self._h264_ring.clear()
                                self._h264_ring.append((h264_next_seq, h264_pkt_flags, h264_pkt_bytes))
                            if not skip_emit:
                                self._seq = next_seq
                                self._latest_pkt = pkt_bytes
                                self._latest_pkt_flags = pkt_flags
                                if pkt_flags == FLAG_KEYFRAME:
                                    self._latest_keyframe_pkt = pkt_bytes
                                    self._latest_rgb = cur_rgb
                                    self._rgb_dirty = False
                                    self._rgb_seq = next_seq
                                elif pkt_flags == FLAG_DELTA:
                                    self._rgb_dirty = True
                                if full_jpg_bytes is not None:
                                    self._latest_jpeg = full_jpg_bytes
                                    self._latest_jpeg_seq = next_seq
                            self._cond.notify_all()
                    else:
                        dt_win = now_mono - self._fps_win_t
                        if dt_win >= 1.0:
                            with self._lock:
                                self._actual_fps = self._fps_win_n / dt_win
                                self._fps_win_t = now_mono
                                self._fps_win_n = 0

                    interval = 1.0 / max(10, min(144, fps_cap))
                    next_tick += interval
                    now_pc = time.perf_counter()
                    if next_tick < now_pc:
                        next_tick = now_pc
                    sleep_s = next_tick - now_pc
                    if sleep_s > 0.0005:
                        sleeper.sleep(sleep_s)
        finally:
            sleeper.close()
            h264_enc.close()
            if dxgi_dupl is not None:
                try:
                    dxgi_dupl.close()
                except Exception:
                    pass
            fast_gdi.close()
            if winmm is not None:
                try:
                    winmm.timeEndPeriod(1)
                except Exception:
                    pass

    def get_next_packet(
        self,
        last_seq: int = 0,
        wait_timeout: float = 0.25,
    ) -> tuple[bytes, int, int]:
        with self._lock:
            now = time.monotonic()
            self._last_access = now
            self._last_nnf2_access = now
            self._start_if_needed()
            if self._seq <= last_seq:
                self._cond.wait(timeout=wait_timeout)
            return self._latest_pkt, self._seq, self._latest_pkt_flags

    def get_next_h264_packet(
        self,
        last_seq: int = 0,
        wait_timeout: float = 0.25,
    ) -> tuple[bytes, int, int]:
        with self._lock:
            now = time.monotonic()
            self._last_access = now
            self._last_h264_access = now
            self._start_if_needed()
            if self._h264_seq <= last_seq:
                self._cond.wait(timeout=wait_timeout)
            if not self._h264_ring:
                return self._latest_h264_pkt, self._h264_seq, self._latest_h264_flags
            if last_seq <= 0:
                for r_seq, r_flags, r_pkt in reversed(self._h264_ring):
                    if r_flags == FLAG_KEYFRAME:
                        return r_pkt, r_seq, r_flags
                r_seq, r_flags, r_pkt = self._h264_ring[-1]
                return r_pkt, r_seq, r_flags
            # Prevent latency buildup: if consumer fell >10 frames behind, request clean IDR immediately
            if (self._h264_seq - last_seq) > 4:
                for r_seq, r_flags, r_pkt in reversed(self._h264_ring):
                    if r_seq > last_seq and r_flags == FLAG_KEYFRAME:
                        return r_pkt, r_seq, r_flags
                self._force_h264_kf = True
                self._cond.notify_all()
                r_seq, r_flags, r_pkt = self._h264_ring[-1]
                return r_pkt, r_seq, r_flags
            for r_seq, r_flags, r_pkt in self._h264_ring:
                if r_seq > last_seq:
                    return r_pkt, r_seq, r_flags
            return b"", last_seq, 0

    def get_latest_keyframe_packet(self) -> bytes:
        with self._lock:
            return self._latest_keyframe_pkt

    def get_latest_jpeg(
        self,
        display_index: int = 0,
        max_width: int = 1600,
        quality: int = 70,
        wait_seq: int = 0,
    ) -> tuple[bytes, int, int, int, str]:
        rgb_to_encode = None
        rgb_seq = 0
        with self._lock:
            self._last_access = time.monotonic()
            nd = max(0, int(display_index))
            nw = max(320, min(2560, int(max_width))) & ~1
            nq = max(25, min(95, int(quality)))
            if nd != self._display_index or nw != self._max_width:
                self._display_index = nd
                self._max_width = nw
                self._force_keyframe = True
            self._quality = nq
            self._start_if_needed()

            if self._seq == 0:
                self._cond.wait(timeout=1.2)
            elif wait_seq > 0 and self._seq <= wait_seq:
                self._cond.wait(timeout=0.045)

            if not self._rgb_dirty and self._latest_jpeg and self._latest_jpeg_seq == self._rgb_seq:
                return self._latest_jpeg, self._seq, self._orig_w, self._orig_h, self._cursor

            if not self._rgb_dirty and self._latest_rgb is not None:
                rgb_to_encode = self._latest_rgb
                rgb_seq = self._rgb_seq
                ow, oh, cur, seq = self._orig_w, self._orig_h, self._cursor, self._seq
            elif not self._rgb_dirty and self._latest_jpeg:
                return self._latest_jpeg, self._seq, self._orig_w, self._orig_h, self._cursor

        if rgb_to_encode is not None:
            jpg = _encode_jpeg_rgb(rgb_to_encode, nq)
            with self._lock:
                self._latest_jpeg = jpg
                self._latest_jpeg_seq = rgb_seq
                return jpg, seq, ow, oh, cur

        jpg = capture_preview_jpeg(display_index=display_index, max_width=max_width, quality=quality)
        with self._lock:
            return jpg, max(1, self._seq), self._orig_w, self._orig_h, self._cursor


live_frame_hub = LiveFrameHub()


def capture_preview_jpeg(display_index: int = 0, max_width: int = 640, quality: int = 72) -> bytes:
    fb_h = max(180, int(round(max_width * 9 / 16)))
    try:
        with mss.mss() as sct:
            img, _, _, _ = _grab_or_wake_image(
                sct, display_index, max_width, fb_h, [0.0], cooldown_sec=0.0
            )
            w, h = img.size
            if w > max_width:
                nh = int(round(h * (max_width / float(w))))
                img = img.resize((max_width, nh), Image.Resampling.BILINEAR)
    except Exception:
        img = _make_placeholder_image(max_width, fb_h)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=quality, subsampling=2)
    return buf.getvalue()


class WebRTCSessionManager:
    def __init__(self):
        self.sessions: dict[str, tuple[RTCPeerConnection, DesktopVideoTrack, DesktopCaptureState]] = {}
        self._displays_cache: list[dict] = []
        self._displays_cache_ts: float = 0.0

    def _ice_config(self) -> RTCConfiguration:
        """ICE 服务器来自 config.json 的 stun / turn；都没配时只用主机候选（局域网可用）。"""
        import nn_config
        cfg = nn_config.CONFIG
        servers = []
        stun_host = cfg["stun"]["host"] or cfg["relay"]["host"]
        if stun_host:
            servers.append(RTCIceServer(urls=[f"stun:{stun_host}:{cfg['stun']['port']}"]))
        turn = cfg.get("turn") or {}
        if turn.get("urls"):
            servers.append(RTCIceServer(urls=list(turn["urls"]),
                                        username=turn.get("username") or None,
                                        credential=turn.get("credential") or None))
        return RTCConfiguration(iceServers=servers)

    @staticmethod
    def _current_cursor_shape() -> str:
        return get_cursor_shape()

    def _get_display_rect(self, display_index: Optional[int]) -> Optional[tuple[int, int, int, int]]:
        if display_index is None:
            display_index = live_frame_hub.get_stream_params().get("display_index", 0)
        now = time.monotonic()
        if not self._displays_cache or (now - self._displays_cache_ts) > 2.0:
            try:
                self._displays_cache = win_display.list_displays()
                self._displays_cache_ts = now
            except Exception:
                pass
        idx = int(display_index)
        if 0 <= idx < len(self._displays_cache):
            d = self._displays_cache[idx]
            return (d["x"], d["y"], d["width"], d["height"])
        if self._displays_cache:
            d = self._displays_cache[0]
            return (d["x"], d["y"], d["width"], d["height"])
        return None

    async def handle_offer(self, session_id: str, sdp: str, sdp_type: str, params: dict) -> dict:
        await self.close_session(session_id)

        state = DesktopCaptureState()
        state.display_index = int(params.get("display_index", 0))
        state.fps = int(params.get("fps", 60))
        state.max_width = int(params.get("max_width", 1920))

        pc = RTCPeerConnection(configuration=self._ice_config())
        track = DesktopVideoTrack(state)
        pc.addTrack(track)

        try:
            caps = RTCRtpSender.getCapabilities("video")
            h264_codecs = [c for c in caps.codecs if c.mimeType.lower() == "video/h264"]
            other_codecs = [c for c in caps.codecs if c.mimeType.lower() != "video/h264"]
            for transceiver in pc.getTransceivers():
                if transceiver.kind == "video" and h264_codecs:
                    transceiver.setCodecPreferences(h264_codecs + other_codecs)
        except Exception:
            pass

        @pc.on("datachannel")
        def on_datachannel(channel):
            @channel.on("message")
            def on_message(message):
                try:
                    msg = json.loads(message)
                    resp = self.dispatch_control(msg, state)
                    if resp is not None and channel.readyState == "open":
                        channel.send(json.dumps(resp))
                except Exception:
                    pass

        @pc.on("connectionstatechange")
        async def on_state():
            if pc.connectionState in ("failed", "closed", "disconnected"):
                await self.close_session(session_id)

        await pc.setRemoteDescription(RTCSessionDescription(sdp=sdp, type=sdp_type))
        answer = await pc.createAnswer()
        await pc.setLocalDescription(answer)

        t_wait = time.perf_counter()
        while pc.iceGatheringState != "complete" and (time.perf_counter() - t_wait) < 1.8:
            await asyncio.sleep(0.05)

        self.sessions[session_id] = (pc, track, state)
        filtered_sdp = _filter_sdp_candidates(pc.localDescription.sdp)
        return {
            "session_id": session_id,
            "sdp": filtered_sdp,
            "type": pc.localDescription.type,
        }

    def dispatch_control(self, msg: dict, state: Optional[DesktopCaptureState] = None) -> Optional[dict]:
        return control_router.control_router.dispatch_control(msg, state=state)

    async def close_session(self, session_id: str):
        item = self.sessions.pop(session_id, None)
        if not item:
            return
        pc, track, _ = item
        try:
            track.stop()
        except Exception:
            pass
        try:
            await pc.close()
        except Exception:
            pass


rtc_manager = WebRTCSessionManager()
control_router.control_router.configure(
    frame_hub=live_frame_hub,
    get_display_rect=rtc_manager._get_display_rect,
    get_cursor_shape=get_cursor_shape,
)
