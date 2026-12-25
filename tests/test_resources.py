import os
import sys
import tkinter as tk
from pathlib import Path

from ssh_uploader import resources
from ssh_uploader.resources import apply_window_icon, resource_path


class FakeWindow:
    def __init__(self, fail_bitmap=False):
        self.fail_bitmap = fail_bitmap
        self.bitmap_paths = []
        self.photo_calls = []

    def iconbitmap(self, path):
        self.bitmap_paths.append(path)
        if self.fail_bitmap:
            raise tk.TclError("bitmap not supported")

    def iconphoto(self, default, photo):
        self.photo_calls.append((default, photo))


def test_source_tree_assets_are_present():
    root = Path(resources.__file__).resolve().parent.parent
    assert resource_path("assets", "icon.ico") == str(root / "assets" / "icon.ico")
    assert os.path.isfile(root / "assets" / "icon.ico")
    assert os.path.isfile(root / "assets" / "icon.png")
    assert os.path.isfile(root / "assets" / "icon.svg")


def test_frozen_resource_lookup_prefers_bundle_then_exe_dir(tmp_path, monkeypatch):
    meipass = tmp_path / "mei"
    exe_dir = tmp_path / "app"
    (meipass / "assets").mkdir(parents=True)
    (exe_dir / "assets").mkdir(parents=True)
    bundled = meipass / "assets" / "icon.ico"
    beside_exe = exe_dir / "assets" / "icon.ico"
    beside_exe.write_bytes(b"exe")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(meipass), raising=False)
    monkeypatch.setattr(sys, "executable", str(exe_dir / "ssh-uploader.exe"))

    # exe 所在目录的 assets 作为回退
    assert resource_path("assets", "icon.ico") == str(beside_exe)

    # 打包进 exe 的资源优先
    bundled.write_bytes(b"bundled")
    assert resource_path("assets", "icon.ico") == str(bundled)

    # 全部缺失时返回首选候选路径，供调用方判断是否存在
    missing = resource_path("assets", "missing.png")
    assert missing == str(meipass / "assets" / "missing.png")


def _patch_icon_paths(monkeypatch, ico, png):
    mapping = {resources.ICON_ICO: str(ico), resources.ICON_PNG: str(png)}
    monkeypatch.setattr(resources, "resource_path", lambda *parts: mapping[parts])


def test_apply_window_icon_prefers_ico(tmp_path, monkeypatch):
    ico = tmp_path / "icon.ico"
    png = tmp_path / "icon.png"
    ico.write_bytes(b"ico")
    png.write_bytes(b"png")
    _patch_icon_paths(monkeypatch, ico, png)

    win = FakeWindow()
    assert apply_window_icon(win) is True
    assert win.bitmap_paths == [str(ico)]
    assert win.photo_calls == []


def test_apply_window_icon_falls_back_to_png(tmp_path, monkeypatch):
    ico = tmp_path / "icon.ico"
    png = tmp_path / "icon.png"
    ico.write_bytes(b"ico")
    png.write_bytes(b"png")
    _patch_icon_paths(monkeypatch, ico, png)

    class FakePhoto:
        def __init__(self, file):
            self.file = file

    monkeypatch.setattr(resources.tk, "PhotoImage", FakePhoto)

    win = FakeWindow(fail_bitmap=True)
    assert apply_window_icon(win) is True
    assert win.bitmap_paths == [str(ico)]
    assert len(win.photo_calls) == 1
    default, photo = win.photo_calls[0]
    assert default is True
    assert isinstance(photo, FakePhoto)
    assert photo.file == str(png)
    # 保留引用，防止 PhotoImage 被垃圾回收后窗口图标失效
    assert win._icon_photo is photo


def test_apply_window_icon_skips_silently_when_assets_missing(tmp_path, monkeypatch):
    _patch_icon_paths(monkeypatch, tmp_path / "missing.ico", tmp_path / "missing.png")

    win = FakeWindow()
    assert apply_window_icon(win) is False
    assert win.bitmap_paths == []
    assert win.photo_calls == []
