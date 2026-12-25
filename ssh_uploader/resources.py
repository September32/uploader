"""随程序发布的资源（应用图标等）的定位与窗口图标设置。"""

from __future__ import annotations

import os
import sys
import tkinter as tk
from typing import Any

ICON_ICO = ("assets", "icon.ico")
ICON_PNG = ("assets", "icon.png")
APP_USER_MODEL_ID = "SSHUploader.App"


def _resource_roots() -> list[str]:
    """按优先级返回资源根目录：打包资源 → exe 所在目录；源码运行时为项目根目录。"""
    if getattr(sys, "frozen", False):
        roots: list[str] = []
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            roots.append(os.fspath(meipass))
        roots.append(os.path.dirname(os.path.abspath(sys.executable)))
        return roots
    # resources.py 位于 <root>/ssh_uploader/resources.py
    return [os.path.dirname(os.path.dirname(os.path.abspath(__file__)))]


def resource_path(*parts: str) -> str:
    """返回资源文件绝对路径：找到的第一个候选优先，全部不存在时返回首选候选路径。"""
    roots = _resource_roots()
    for root in roots:
        candidate = os.path.join(root, *parts)
        if os.path.isfile(candidate):
            return candidate
    return os.path.join(roots[0], *parts)


def apply_window_icon(win: Any) -> bool:
    """为 Tk 窗口设置标题栏/任务栏图标，成功返回 True。

    优先使用多尺寸的 icon.ico（Windows 原生图标，小尺寸更清晰），
    不可用时回退到 icon.png；资源缺失或加载失败时静默跳过，不影响程序启动。
    """
    ico = resource_path(*ICON_ICO)
    if os.path.isfile(ico):
        try:
            win.iconbitmap(ico)
            return True
        except tk.TclError:
            pass
    png = resource_path(*ICON_PNG)
    if os.path.isfile(png):
        try:
            photo = tk.PhotoImage(file=png)
            win.iconphoto(True, photo)
            setattr(win, "_icon_photo", photo)  # 保留引用，否则图标会被垃圾回收
            return True
        except tk.TclError:
            pass
    return False


def set_windows_app_user_model_id(app_id: str = APP_USER_MODEL_ID) -> None:
    """Windows 下设置 AppUserModelID，让任务栏按钮使用窗口图标（源码运行时也生效）。"""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        fn = ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID
        fn.argtypes = [ctypes.c_wchar_p]
        fn.restype = ctypes.c_long
        fn(app_id)
    except Exception:
        pass
