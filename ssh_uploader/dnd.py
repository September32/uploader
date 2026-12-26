"""Windows 原生文件拖放支持（WM_DROPFILES），不依赖第三方库。

在窗口上注册后，从资源管理器把文件或文件夹拖入窗口，即可通过回调拿到
本地绝对路径列表。非 Windows 平台或注册失败时静默跳过，不影响程序运行。
"""

from __future__ import annotations

import ctypes
import sys
import traceback
from typing import Any, Callable

DropCallback = Callable[[list[str]], None]

WM_DROPFILES = 0x0233
GWLP_WNDPROC = -4
GA_ROOT = 2
POLL_INTERVAL_MS = 50

if sys.platform == "win32":
    from ctypes import wintypes

    _LRESULT = ctypes.c_ssize_t
    _WPARAM = ctypes.c_size_t
    _LPARAM = ctypes.c_ssize_t

    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _shell32 = ctypes.WinDLL("shell32", use_last_error=True)

    _WNDPROC = ctypes.WINFUNCTYPE(
        _LRESULT, wintypes.HWND, wintypes.UINT, _WPARAM, _LPARAM
    )

    _user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
    _user32.GetAncestor.restype = wintypes.HWND

    _user32.CallWindowProcW.argtypes = [
        ctypes.c_void_p,
        wintypes.HWND,
        wintypes.UINT,
        _WPARAM,
        _LPARAM,
    ]
    _user32.CallWindowProcW.restype = _LRESULT

    _set_window_long_ptr = getattr(_user32, "SetWindowLongPtrW", _user32.SetWindowLongW)
    _set_window_long_ptr.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
    _set_window_long_ptr.restype = ctypes.c_void_p

    _user32.IsWindow.argtypes = [wintypes.HWND]
    _user32.IsWindow.restype = wintypes.BOOL

    _shell32.DragAcceptFiles.argtypes = [wintypes.HWND, wintypes.BOOL]
    _shell32.DragAcceptFiles.restype = None

    _shell32.DragQueryFileW.argtypes = [
        wintypes.HANDLE,
        wintypes.UINT,
        wintypes.LPWSTR,
        wintypes.UINT,
    ]
    _shell32.DragQueryFileW.restype = wintypes.UINT

    _shell32.DragFinish.argtypes = [wintypes.HANDLE]
    _shell32.DragFinish.restype = None


def _query_drop_paths(hdrop: int) -> list[str]:
    """从 WM_DROPFILES 的 HDROP 句柄读出所有拖入的路径。"""
    count = _shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0)
    paths: list[str] = []
    for index in range(count):
        length = _shell32.DragQueryFileW(hdrop, index, None, 0)
        if not length:
            continue
        buf = ctypes.create_unicode_buffer(length + 1)
        _shell32.DragQueryFileW(hdrop, index, buf, length + 1)
        if buf.value:
            paths.append(buf.value)
    return paths


class FileDropTarget:
    """已注册的拖放目标；在主线程用 after 轮询并分发拖入的路径。"""

    def __init__(self, widget: Any, on_drop: DropCallback, hwnd: int, old_proc: int, proc: Any):
        self.hwnd = hwnd
        self._widget = widget
        self._on_drop = on_drop
        self._old_proc = old_proc
        self._proc = proc  # 保持回调引用，防止被垃圾回收导致窗口过程失效
        self._pending: list[list[str]] = []
        self._poll_id: str | None = None
        self._closed = False
        self._schedule_poll()

    def _schedule_poll(self) -> None:
        if self._closed:
            return
        try:
            self._poll_id = self._widget.after(POLL_INTERVAL_MS, self._poll)
        except Exception:
            self._poll_id = None

    def _poll(self) -> None:
        self._poll_id = None
        if self._closed:
            return
        pending, self._pending = self._pending, []
        for paths in pending:
            try:
                self._on_drop(paths)
            except Exception:
                traceback.print_exc()
        if not self._closed:
            try:
                if self._widget.winfo_exists():
                    self._schedule_poll()
            except Exception:
                pass

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._poll_id is not None:
            try:
                self._widget.after_cancel(self._poll_id)
            except Exception:
                pass
            self._poll_id = None
        self._pending.clear()
        if sys.platform != "win32":
            return
        try:
            if _user32.IsWindow(self.hwnd):
                _shell32.DragAcceptFiles(self.hwnd, False)
                _set_window_long_ptr(self.hwnd, GWLP_WNDPROC, self._old_proc)
        except Exception:
            pass


def register_file_drop(widget: Any, on_drop: DropCallback) -> FileDropTarget | None:
    """让 widget 所在的顶层窗口接受文件/文件夹拖放。

    拖入的路径先进入队列，随后在主线程的 Tk after 回调里调用 on_drop(paths)
    （避免在窗口过程内重入 Tcl/Tk）。返回值需保留引用，关闭时调用 close()；
    非 Windows 或注册失败返回 None。
    """
    if sys.platform != "win32":
        return None
    try:
        child_hwnd = int(widget.winfo_id())
        hwnd = int(_user32.GetAncestor(child_hwnd, GA_ROOT) or child_hwnd)
        target: FileDropTarget | None = None
        old_proc: Any = None

        def wndproc(win_hwnd, msg, wparam, lparam):
            if msg == WM_DROPFILES:
                try:
                    paths = _query_drop_paths(wparam)
                except Exception:
                    paths = []
                finally:
                    try:
                        _shell32.DragFinish(wparam)
                    except Exception:
                        pass
                if paths and target is not None:
                    target._pending.append(paths)
                return 0
            return _user32.CallWindowProcW(old_proc, win_hwnd, msg, wparam, lparam)

        proc = _WNDPROC(wndproc)
        old_proc = int(
            _set_window_long_ptr(hwnd, GWLP_WNDPROC, ctypes.cast(proc, ctypes.c_void_p))
            or 0
        )
        if not old_proc:
            return None
        try:
            _shell32.DragAcceptFiles(hwnd, True)
            target = FileDropTarget(widget, on_drop, hwnd, old_proc, proc)
        except Exception:
            _shell32.DragAcceptFiles(hwnd, False)
            _set_window_long_ptr(hwnd, GWLP_WNDPROC, old_proc)
            return None
        return target
    except Exception:
        return None
