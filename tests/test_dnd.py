import ctypes
import os
import sys
import time
import tkinter as tk
from ctypes import wintypes

import pytest

from ssh_uploader import dnd
from ssh_uploader.ui import UploaderApp

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows 原生拖放测试")


class _DROPFILES(ctypes.Structure):
    _fields_ = [
        ("pFiles", wintypes.DWORD),
        ("pt", wintypes.POINT),
        ("fNC", wintypes.BOOL),
        ("fWide", wintypes.BOOL),
    ]


def _make_hdrop(paths):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    k32.GlobalAlloc.restype = wintypes.HGLOBAL
    k32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    k32.GlobalLock.restype = ctypes.c_void_p
    k32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]

    data = ("\0".join(paths) + "\0\0").encode("utf-16-le")
    header = _DROPFILES(pFiles=ctypes.sizeof(_DROPFILES), fWide=True)
    size = ctypes.sizeof(_DROPFILES) + len(data)
    handle = k32.GlobalAlloc(0x0042, size)  # GMEM_MOVEABLE | GMEM_ZEROINIT
    ptr = k32.GlobalLock(handle)
    assert ptr
    ctypes.memmove(ptr, ctypes.byref(header), ctypes.sizeof(_DROPFILES))
    ctypes.memmove(ptr + ctypes.sizeof(_DROPFILES), data, len(data))
    k32.GlobalUnlock(handle)
    return handle


def _post_drop(hwnd, paths):
    u32 = ctypes.WinDLL("user32", use_last_error=True)
    u32.PostMessageW.argtypes = [
        wintypes.HWND,
        wintypes.UINT,
        ctypes.c_size_t,
        ctypes.c_ssize_t,
    ]
    u32.PostMessageW.restype = wintypes.BOOL
    handle = _make_hdrop(paths)
    assert u32.PostMessageW(hwnd, dnd.WM_DROPFILES, handle, 0)


def _pump_until(root, predicate, timeout=2.0):
    deadline = time.monotonic() + timeout
    while not predicate() and time.monotonic() < deadline:
        root.update()
        time.sleep(0.01)
    root.update()


def test_synthetic_drop_delivers_files_and_folders(tmp_path):
    try:
        root = tk.Tk()
    except tk.TclError as exc:  # pragma: no cover - 无桌面会话时跳过
        pytest.skip(f"无法创建 Tk 窗口：{exc}")
    root.withdraw()
    target = None
    try:
        got = []
        target = dnd.register_file_drop(root, got.append)
        assert target is not None

        file_path = tmp_path / "报告 文件.txt"
        file_path.write_text("x", encoding="utf-8")
        folder_path = tmp_path / "子目录"
        folder_path.mkdir()
        expected = [str(file_path), str(folder_path)]

        _post_drop(target.hwnd, expected)
        _pump_until(root, lambda: bool(got))
        assert got == [expected]
    finally:
        if target is not None:
            target.close()
        root.destroy()


def test_close_restores_window_and_stops_polling(tmp_path):
    try:
        root = tk.Tk()
    except tk.TclError as exc:  # pragma: no cover
        pytest.skip(f"无法创建 Tk 窗口：{exc}")
    root.withdraw()
    got = []
    target = dnd.register_file_drop(root, got.append)
    try:
        assert target is not None
        target.close()
        target.close()  # 幂等
        _post_drop(target.hwnd, [str(tmp_path)])
        _pump_until(root, lambda: bool(got), timeout=0.2)
        assert got == []
    finally:
        root.destroy()


class _FakeApp:
    def __init__(self, items=None):
        self.uploading = False
        self.items = list(items or [])
        self.refresh_count = 0
        self.logs = []

    def _refresh_list(self):
        self.refresh_count += 1

    def _append_log(self, text):
        self.logs.append(text)


def test_add_items_detects_folder_and_skips_duplicates(tmp_path):
    file_path = tmp_path / "a.txt"
    file_path.write_text("hello", encoding="utf-8")
    folder_path = tmp_path / "sub"
    folder_path.mkdir()
    app = _FakeApp()

    added = UploaderApp._add_items(app, [str(file_path), str(folder_path)])

    assert added == 2
    assert app.items == [
        {"path": os.path.normpath(str(file_path)), "is_dir": False},
        {"path": os.path.normpath(str(folder_path)), "is_dir": True},
    ]
    assert app.refresh_count == 1

    # 同一路径换一种分隔符/尾斜杠也视为重复；空路径忽略
    dup = str(folder_path) + os.sep
    assert UploaderApp._add_items(app, [dup, str(file_path), ""]) == 0
    assert len(app.items) == 2
    assert app.refresh_count == 1


def test_drop_ignored_while_uploading(tmp_path):
    app = _FakeApp()
    app.uploading = True

    UploaderApp._on_drop_paths(app, [str(tmp_path)])

    assert app.items == []
    assert app.refresh_count == 0
    assert any("正在上传" in line for line in app.logs)
