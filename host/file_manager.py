import os
from pathlib import Path
from typing import Optional

import nn_config

_HOME = Path(os.path.expanduser("~"))
# 手机端上传的文件默认放到桌面「nn快传」文件夹；可在 config.json 的 upload_dir 里改
UPLOAD_DIR = Path(nn_config.CONFIG.get("upload_dir") or (_HOME / "Desktop" / "nn快传"))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

# 文件管理只允许访问这些目录（及其子目录）；可在 config.json 的 file_roots 里追加
ALLOWED_ROOTS = [
    UPLOAD_DIR,
    _HOME / "Desktop",
    _HOME / "Downloads",
    _HOME / "Documents",
    *[Path(p) for p in nn_config.CONFIG.get("file_roots", [])],
]


def safe_resolve(path_str: Optional[str]) -> Path:
    if not path_str:
        return UPLOAD_DIR
    p = Path(path_str).resolve()
    for root in ALLOWED_ROOTS:
        try:
            r = root.resolve()
            if p == r or r in p.parents:
                return p
        except Exception:
            continue
    raise PermissionError(f"Access outside allowed roots: {path_str}")


def _shortcut_label(root: Path, resolved: Path) -> str:
    try:
        if resolved == UPLOAD_DIR.resolve():
            return "nn快传目录"
    except OSError:
        pass
    known = {
        _HOME / "Desktop": "桌面",
        _HOME / "Downloads": "下载",
        _HOME / "Documents": "文档",
    }
    for path_key, label in known.items():
        try:
            if resolved == path_key.resolve():
                return label
        except OSError:
            continue
    return root.name or str(resolved)


def _build_shortcuts() -> list[dict]:
    shortcuts: list[dict] = []
    seen: set[Path] = set()
    for root in ALLOWED_ROOTS:
        try:
            resolved = root.resolve()
            if resolved in seen or not resolved.exists() or not resolved.is_dir():
                continue
            safe_resolve(str(resolved))
            seen.add(resolved)
            shortcuts.append({
                "name": _shortcut_label(root, resolved),
                "path": str(resolved),
                "is_dir": True,
            })
        except (OSError, PermissionError):
            continue
    return shortcuts


def list_directory(path_str: Optional[str] = None) -> dict:
    if not path_str:
        return {
            "path": "",
            "shortcuts": _build_shortcuts(),
            "entries": list_directory(str(UPLOAD_DIR))["entries"],
        }

    target = safe_resolve(path_str)
    if not target.exists() or not target.is_dir():
        raise FileNotFoundError(f"Directory not found: {target}")

    entries = []
    for item in sorted(target.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
        if item.name.startswith("$") or item.name in ("System Volume Information",):
            continue
        try:
            st = item.stat()
            entries.append({
                "name": item.name,
                "path": str(item),
                "is_dir": item.is_dir(),
                "size": 0 if item.is_dir() else st.st_size,
                "mtime": int(st.st_mtime),
            })
        except OSError:
            continue
    return {
        "path": str(target),
        "parent": str(target.parent) if target.parent != target else "",
        "entries": entries[:300],
    }
