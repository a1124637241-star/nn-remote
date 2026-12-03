import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import subprocess
import threading
import time
from typing import Optional

import nn_config

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

CCHDEVICENAME = 32
CCHFORMNAME = 32

ENUM_CURRENT_SETTINGS = -1
CDS_UPDATEREGISTRY = 0x00000001
CDS_RESET = 0x40000000
CDS_SET_PRIMARY = 0x00000010
DISP_CHANGE_SUCCESSFUL = 0

DM_PELSWIDTH = 0x00080000
DM_PELSHEIGHT = 0x00100000
DM_DISPLAYFREQUENCY = 0x00400000
DM_POSITION = 0x00000020

DISPLAY_DEVICE_ATTACHED_TO_DESKTOP = 0x00000001
DISPLAY_DEVICE_PRIMARY_DEVICE = 0x00000004

WDA_NONE = 0x00000000
WDA_EXCLUDEFROMCAPTURE = 0x00000011


def _resolve_backup_file() -> str:
    configured = nn_config.CONFIG.get("display_backup_file")
    if configured:
        return str(Path(configured))
    cfg_path = getattr(nn_config, "CONFIG_PATH", None)
    if cfg_path:
        return str(Path(cfg_path).parent / "display_backup.json")
    return str(Path(nn_config.DATA_DIR) / "display_backup.json")


BACKUP_FILE = _resolve_backup_file()
SET_DPI_EXE = str(nn_config.CONFIG.get("set_dpi_exe") or r"C:\Program Files\Sunshine\tools\SetDpi.exe")


def _run_set_dpi(dpi_pct: int) -> bool:
    exe = SET_DPI_EXE
    if not exe or not os.path.isfile(exe):
        return False
    try:
        subprocess.Popen([exe, str(int(dpi_pct))], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception:
        return False


class POINTL(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


class DEVMODEW(ctypes.Structure):
    _fields_ = [
        ("dmDeviceName", wintypes.WCHAR * CCHDEVICENAME),
        ("dmSpecVersion", wintypes.WORD),
        ("dmDriverVersion", wintypes.WORD),
        ("dmSize", wintypes.WORD),
        ("dmDriverExtra", wintypes.WORD),
        ("dmFields", wintypes.DWORD),
        ("dmPosition", POINTL),
        ("dmDisplayOrientation", wintypes.DWORD),
        ("dmDisplayFixedOutput", wintypes.DWORD),
        ("dmColor", ctypes.c_short),
        ("dmDuplex", ctypes.c_short),
        ("dmYResolution", ctypes.c_short),
        ("dmTTOption", ctypes.c_short),
        ("dmCollate", ctypes.c_short),
        ("dmFormName", wintypes.WCHAR * CCHFORMNAME),
        ("dmLogPixels", wintypes.WORD),
        ("dmBitsPerPel", wintypes.DWORD),
        ("dmPelsWidth", wintypes.DWORD),
        ("dmPelsHeight", wintypes.DWORD),
        ("dmDisplayFlags", wintypes.DWORD),
        ("dmDisplayFrequency", wintypes.DWORD),
        ("dmICMMethod", wintypes.DWORD),
        ("dmICMIntent", wintypes.DWORD),
        ("dmMediaType", wintypes.DWORD),
        ("dmDitherType", wintypes.DWORD),
        ("dmReserved1", wintypes.DWORD),
        ("dmReserved2", wintypes.DWORD),
        ("dmPanningWidth", wintypes.DWORD),
        ("dmPanningHeight", wintypes.DWORD),
    ]


class DISPLAY_DEVICEW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("DeviceName", wintypes.WCHAR * 32),
        ("DeviceString", wintypes.WCHAR * 128),
        ("StateFlags", wintypes.DWORD),
        ("DeviceID", wintypes.WCHAR * 128),
        ("DeviceKey", wintypes.WCHAR * 128),
    ]


user32.EnumDisplayDevicesW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(DISPLAY_DEVICEW), wintypes.DWORD]
user32.EnumDisplayDevicesW.restype = wintypes.BOOL
user32.EnumDisplaySettingsW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(DEVMODEW)]
user32.EnumDisplaySettingsW.restype = wintypes.BOOL
user32.ChangeDisplaySettingsExW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(DEVMODEW), wintypes.HWND, wintypes.DWORD, wintypes.LPVOID]
user32.ChangeDisplaySettingsExW.restype = wintypes.LONG
user32.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
user32.SetWindowDisplayAffinity.restype = wintypes.BOOL


def list_displays() -> list[dict]:
    results = []
    idx = 0
    while True:
        dev = DISPLAY_DEVICEW()
        dev.cb = ctypes.sizeof(DISPLAY_DEVICEW)
        if not user32.EnumDisplayDevicesW(None, idx, ctypes.byref(dev), 0):
            break
        idx += 1
        if not (dev.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP):
            continue
        dm = DEVMODEW()
        dm.dmSize = ctypes.sizeof(DEVMODEW)
        if not user32.EnumDisplaySettingsW(dev.DeviceName, ctypes.c_uint32(ENUM_CURRENT_SETTINGS).value, ctypes.byref(dm)):
            continue

        # Monitor friendly string
        mon = DISPLAY_DEVICEW()
        mon.cb = ctypes.sizeof(DISPLAY_DEVICEW)
        mon_name = dev.DeviceString
        if user32.EnumDisplayDevicesW(dev.DeviceName, 0, ctypes.byref(mon), 0) and mon.DeviceString:
            mon_name = mon.DeviceString

        modes = set()
        m_idx = 0
        while True:
            mdm = DEVMODEW()
            mdm.dmSize = ctypes.sizeof(DEVMODEW)
            if not user32.EnumDisplaySettingsW(dev.DeviceName, m_idx, ctypes.byref(mdm)):
                break
            m_idx += 1
            if mdm.dmPelsWidth >= 800 and mdm.dmPelsHeight >= 600 and mdm.dmBitsPerPel == 32:
                modes.add((int(mdm.dmPelsWidth), int(mdm.dmPelsHeight), int(mdm.dmDisplayFrequency)))

        sorted_modes = sorted(modes, key=lambda x: (x[0] * x[1], x[2]), reverse=True)
        unique_res = []
        seen_wh = set()
        for w, h, f in sorted_modes:
            if (w, h) not in seen_wh:
                seen_wh.add((w, h))
                unique_res.append({"width": w, "height": h, "max_fps": f})

        results.append({
            "index": len(results),
            "device_name": dev.DeviceName,
            "name": mon_name,
            "primary": bool(dev.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE),
            "x": int(dm.dmPosition.x),
            "y": int(dm.dmPosition.y),
            "width": int(dm.dmPelsWidth),
            "height": int(dm.dmPelsHeight),
            "fps": int(dm.dmDisplayFrequency),
            "orientation": int(dm.dmDisplayOrientation),
            "resolutions": unique_res[:16],
        })
    return results


def _save_backup(displays: list[dict]):
    backup_path = Path(BACKUP_FILE)
    if backup_path.exists():
        return
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    data = {d["device_name"]: {"width": d["width"], "height": d["height"], "fps": d["fps"]} for d in displays}
    with open(backup_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def apply_resolution(device_name: str, width: int, height: int, fps: Optional[int] = None, save_backup: bool = True) -> dict:
    displays = list_displays()
    target = next((d for d in displays if d["device_name"] == device_name), None)
    if not target and displays:
        target = next((d for d in displays if d["primary"]), displays[0])
    if not target:
        return {"ok": False, "error": "No attached displays found"}

    if save_backup:
        _save_backup(displays)

    dm = DEVMODEW()
    dm.dmSize = ctypes.sizeof(DEVMODEW)
    if not user32.EnumDisplaySettingsW(target["device_name"], ctypes.c_uint32(ENUM_CURRENT_SETTINGS).value, ctypes.byref(dm)):
        return {"ok": False, "error": "EnumDisplaySettingsW failed"}

    dm.dmPelsWidth = int(width)
    dm.dmPelsHeight = int(height)
    dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT
    if fps:
        dm.dmDisplayFrequency = int(fps)
        dm.dmFields |= DM_DISPLAYFREQUENCY

    res = user32.ChangeDisplaySettingsExW(target["device_name"], ctypes.byref(dm), None, CDS_UPDATEREGISTRY, None)
    if res != DISP_CHANGE_SUCCESSFUL and fps:
        dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT
        res = user32.ChangeDisplaySettingsExW(target["device_name"], ctypes.byref(dm), None, CDS_UPDATEREGISTRY, None)

    return {
        "ok": res == DISP_CHANGE_SUCCESSFUL,
        "code": int(res),
        "device_name": target["device_name"],
        "width": int(width),
        "height": int(height),
    }


def adapt_for_phone(phone_w: int, phone_h: int, fps: Optional[int] = None, device_name: Optional[str] = None) -> dict:
    displays = list_displays()
    if not displays:
        return {"ok": False, "error": "No display"}
    target = next((d for d in displays if d["device_name"] == device_name), None) or next((d for d in displays if d["primary"]), displays[0])
    _save_backup(displays)

    pw = max(phone_w, phone_h)
    ph = min(phone_w, phone_h)
    target_ratio = pw / max(1, ph)

    # Pick closest resolution supported by adapter (prefer >= 1080 height or <= 2560 width for sharp mobile clarity)
    best = None
    best_score = 1e9
    for r in target["resolutions"]:
        w, h = r["width"], r["height"]
        if w < 1280 or h < 720:
            continue
        ratio = w / max(1, h)
        ratio_diff = abs(ratio - target_ratio)
        size_penalty = abs(h - 1080) / 3000.0
        score = ratio_diff * 10.0 + size_penalty
        if score < best_score:
            best_score = score
            best = r

    if not best:
        return {"ok": False, "error": "No suitable resolution mode found"}

    out = apply_resolution(target["device_name"], best["width"], best["height"], fps or best["max_fps"], save_backup=False)
    out["adapted_from"] = f"{pw}x{ph}"
    out["matched_mode"] = best
    if out.get("ok"):
        dpi_pct = 125 if best["height"] <= 1080 else 150
        _run_set_dpi(dpi_pct)
    return out


def restore_resolution() -> dict:
    if not os.path.exists(BACKUP_FILE):
        return {"ok": True, "message": "No backup resolution stored"}
    with open(BACKUP_FILE, "r", encoding="utf-8") as f:
        backup = json.load(f)
    results = []
    for dev_name, mode in backup.items():
        results.append(apply_resolution(dev_name, mode["width"], mode["height"], mode["fps"], save_backup=False))
    try:
        os.remove(BACKUP_FILE)
    except OSError:
        pass
    _run_set_dpi(150)
    return {"ok": all(r.get("ok") for r in results), "restored": results}


class PrivacyOverlay:
    """Covers physical displays with a black click-through window excluded from screen capture."""

    def __init__(self):
        self._lock = threading.Lock()
        self._active = False
        self._thread: Optional[threading.Thread] = None
        self._hwnds: list[int] = []
        self._stop_event = threading.Event()
        self._affinity_ok = False

    def status(self) -> dict:
        return {"enabled": self._active, "capture_excluded": self._affinity_ok}

    def set_enabled(self, enabled: bool) -> dict:
        with self._lock:
            if enabled and not self._active:
                self._stop_event.clear()
                ready = threading.Event()
                self._thread = threading.Thread(target=self._run_window, args=(ready,), daemon=True)
                self._thread.start()
                ready.wait(timeout=3.0)
                self._active = True
            elif not enabled and self._active:
                self._stop_event.set()
                for hw in list(self._hwnds):
                    try:
                        user32.PostMessageW(hw, 0x0010, 0, 0)  # WM_CLOSE
                    except Exception:
                        pass
                if self._thread:
                    self._thread.join(timeout=2.0)
                self._hwnds.clear()
                self._active = False
                self._affinity_ok = False
        return self.status()

    def _run_window(self, ready: threading.Event):
        try:
            import tkinter as tk

            vx = user32.GetSystemMetrics(76)
            vy = user32.GetSystemMetrics(77)
            vw = max(1920, user32.GetSystemMetrics(78))
            vh = max(1080, user32.GetSystemMetrics(79))

            root = tk.Tk()
            root.overrideredirect(True)
            root.configure(bg="#000000")
            root.geometry(f"{vw}x{vh}+{vx}+{vy}")
            root.attributes("-topmost", True)
            root.update_idletasks()

            hwnd = user32.GetParent(root.winfo_id()) or root.winfo_id()
            self._hwnds.append(hwnd)

            # Make window click-through (WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_TOOLWINDOW)
            GWL_EXSTYLE = -20
            ex_style = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
            user32.SetWindowLongW(hwnd, GWL_EXSTYLE, ex_style | 0x00000020 | 0x00080000 | 0x00000080)
            user32.SetLayeredWindowAttributes(hwnd, 0, 255, 0x02)

            self._affinity_ok = bool(user32.SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE))
            ready.set()

            def poll_stop():
                if self._stop_event.is_set():
                    root.destroy()
                else:
                    root.after(150, poll_stop)

            root.after(150, poll_stop)
            root.mainloop()
        except Exception:
            ready.set()


privacy_overlay = PrivacyOverlay()
