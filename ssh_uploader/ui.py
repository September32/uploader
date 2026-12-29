"""Tkinter 界面。"""

from __future__ import annotations

import math
import os
import queue
import re
import threading
import time
import tkinter as tk
from copy import deepcopy
from tkinter import filedialog, font as tkfont, messagebox, ttk
from typing import Any

import paramiko

from .config import DEFAULT_REMOTE_DIR, ConfigStore
from .core import (
    ProgressInfo,
    UploadSummary,
    build_plan,
    fmt_duration,
    fmt_size,
    format_ssh_error,
    load_resume_records,
    test_connection,
    upload_files,
)
from .dnd import register_file_drop
from .resources import apply_window_icon, set_windows_app_user_model_id


def center_window(win: tk.Misc, width: int, height: int, parent: tk.Misc | None = None) -> None:
    win.update_idletasks()
    sw = win.winfo_screenwidth()
    sh = win.winfo_screenheight()
    if parent is not None and parent.winfo_exists():
        parent.update_idletasks()
        x = parent.winfo_rootx() + (parent.winfo_width() - width) // 2
        y = parent.winfo_rooty() + (parent.winfo_height() - height) // 2
    else:
        x = (sw - width) // 2
        y = (sh - height) // 3
    x = max(0, min(x, max(0, sw - width)))
    y = max(0, min(y, max(0, sh - height)))
    win.geometry(f"{width}x{height}+{x}+{y}")


def ask_centered_confirmation(parent: tk.Misc, title: str, message: str) -> bool:
    """显示原生确认框；Windows 上通过 CBT hook 将其居中到父窗口。"""
    parent.update_idletasks()
    if os.name != "nt":
        return messagebox.askyesno(title, message, parent=parent)

    import ctypes
    from ctypes import wintypes

    class RECT(ctypes.Structure):
        _fields_ = [
            ("left", wintypes.LONG),
            ("top", wintypes.LONG),
            ("right", wintypes.LONG),
            ("bottom", wintypes.LONG),
        ]

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    lresult = ctypes.c_ssize_t
    hook_proc_type = ctypes.WINFUNCTYPE(
        lresult, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM
    )
    hook_ref: dict[str, Any] = {"handle": None}

    user32.SetWindowsHookExW.argtypes = [
        ctypes.c_int,
        hook_proc_type,
        wintypes.HINSTANCE,
        wintypes.DWORD,
    ]
    user32.SetWindowsHookExW.restype = wintypes.HANDLE
    user32.CallNextHookEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.WPARAM,
        wintypes.LPARAM,
    ]
    user32.CallNextHookEx.restype = lresult
    user32.UnhookWindowsHookEx.argtypes = [wintypes.HANDLE]
    user32.UnhookWindowsHookEx.restype = wintypes.BOOL
    user32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
    user32.GetWindow.restype = wintypes.HWND
    user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(RECT)]
    user32.GetWindowRect.restype = wintypes.BOOL
    user32.SetWindowPos.argtypes = [
        wintypes.HWND,
        wintypes.HWND,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.UINT,
    ]
    user32.SetWindowPos.restype = wintypes.BOOL
    user32.GetClassNameW.argtypes = [
        wintypes.HWND,
        wintypes.LPWSTR,
        ctypes.c_int,
    ]
    user32.GetClassNameW.restype = ctypes.c_int
    kernel32.GetCurrentThreadId.restype = wintypes.DWORD

    def center_message_box(code, hwnd_value, _lparam):
        try:
            if code == 5:  # HCBT_ACTIVATE
                hwnd = wintypes.HWND(hwnd_value)
                class_name = ctypes.create_unicode_buffer(64)
                if user32.GetClassNameW(hwnd, class_name, len(class_name)) and class_name.value == "#32770":
                    owner = user32.GetWindow(hwnd, 4)  # GW_OWNER
                    owner_rect, dialog_rect = RECT(), RECT()
                    if (
                        owner
                        and user32.GetWindowRect(owner, ctypes.byref(owner_rect))
                        and user32.GetWindowRect(hwnd, ctypes.byref(dialog_rect))
                    ):
                        width = dialog_rect.right - dialog_rect.left
                        height = dialog_rect.bottom - dialog_rect.top
                        x = owner_rect.left + (owner_rect.right - owner_rect.left - width) // 2
                        y = owner_rect.top + (owner_rect.bottom - owner_rect.top - height) // 2
                        user32.SetWindowPos(hwnd, None, x, y, 0, 0, 0x0001 | 0x0004 | 0x0010)
        except Exception:
            pass
        return user32.CallNextHookEx(
            hook_ref["handle"], code, hwnd_value, _lparam
        )

    callback = hook_proc_type(center_message_box)
    hook = user32.SetWindowsHookExW(
        5, callback, None, kernel32.GetCurrentThreadId()  # WH_CBT, current UI thread
    )
    hook_ref["handle"] = hook
    if not hook:
        return messagebox.askyesno(title, message, parent=parent)
    try:
        return messagebox.askyesno(title, message, parent=parent)
    finally:
        user32.UnhookWindowsHookEx(hook)


def _shorten(text: str, limit: int) -> str:
    text = text.replace("\n", " ").strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


# ---------------------------------------------------------------------------
# 生成密钥对
# ---------------------------------------------------------------------------
class GenKeyDialog(tk.Toplevel):
    AUTH_CMD = "chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys"

    def __init__(self, master: "ConfigDialog", default_dir: str):
        super().__init__(master)
        self.master = master
        self.title("生成 SSH 密钥对")
        apply_window_icon(self)
        self.transient(master)
        self.resizable(False, False)

        self._q: queue.Queue = queue.Queue()
        self._poll_id: str | None = None
        self._copied_after_id: str | None = None
        self._pub_copied_after_id: str | None = None
        self._running = False
        self.pub_key = ""
        self.passphrase_used = ""

        self._bold_font = tkfont.nametofont("TkDefaultFont").copy()
        self._bold_font.configure(weight="bold")

        container = ttk.Frame(self, padding=(16, 14, 16, 14))
        container.pack(fill=tk.BOTH, expand=True)
        container.columnconfigure(0, weight=0)
        container.columnconfigure(1, weight=1)
        container.columnconfigure(2, weight=0, minsize=112)
        container.rowconfigure(6, weight=1)

        # ---- 第 1 部分：生成密钥 ----
        ttk.Label(
            container, text="1. 选择保存位置并生成密钥对（RSA 4096）", font=self._bold_font
        ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 10))

        ttk.Label(container, text="保存目录").grid(row=1, column=0, sticky="w", padx=(0, 10), pady=4)
        self.dir_var = tk.StringVar(value=default_dir)
        self.dir_entry = ttk.Entry(container, textvariable=self.dir_var)
        self.dir_entry.grid(row=1, column=1, sticky="ew", pady=4)
        ttk.Button(container, text="浏览...", command=self._browse_dir).grid(
            row=1, column=2, sticky="ew", padx=(10, 0), pady=4
        )

        ttk.Label(container, text="密钥文件名").grid(row=2, column=0, sticky="w", padx=(0, 10), pady=4)
        self.name_var = tk.StringVar(value="id_rsa_uploader")
        self.pass_var = tk.StringVar()
        name_row = ttk.Frame(container)
        name_row.grid(row=2, column=1, columnspan=2, sticky="ew", pady=4)
        self.name_entry = ttk.Entry(name_row, textvariable=self.name_var, width=14)
        self.name_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Label(name_row, text="私钥口令").pack(side=tk.LEFT, padx=(10, 6))
        self.pass_entry = ttk.Entry(name_row, textvariable=self.pass_var, width=20, show="*")
        self.pass_entry.pack(side=tk.LEFT)
        ttk.Label(name_row, text="（可空，留空表示私钥不加密）", foreground="#888").pack(
            side=tk.LEFT, padx=(8, 0)
        )

        self.status_var = tk.StringVar(value="尚未生成密钥对")
        ttk.Label(container, textvariable=self.status_var, foreground="#666").grid(
            row=3, column=0, columnspan=2, sticky="w", pady=(10, 0)
        )
        self.gen_btn = ttk.Button(container, text="生成密钥对", command=self._generate)
        self.gen_btn.grid(row=3, column=2, sticky="ew", padx=(10, 0), pady=(10, 0))

        ttk.Separator(container, orient="horizontal").grid(
            row=4, column=0, columnspan=3, sticky="ew", pady=(14, 12)
        )

        # ---- 第 2 部分：公钥 ----
        ttk.Label(
            container,
            text="2. 复制公钥并添加到服务器的 ~/.ssh/authorized_keys",
            font=self._bold_font,
        ).grid(row=5, column=0, columnspan=3, sticky="w", pady=(0, 6))

        pub_wrap = ttk.Frame(container)
        pub_wrap.grid(row=6, column=0, columnspan=3, sticky="nsew")
        pub_wrap.rowconfigure(0, weight=1)
        pub_wrap.columnconfigure(0, weight=1)
        self.pub_text = tk.Text(
            pub_wrap, height=6, width=64, wrap="char", relief="solid", borderwidth=1, padx=6, pady=4
        )
        self.pub_text.grid(row=0, column=0, sticky="nsew")
        pub_sb = ttk.Scrollbar(pub_wrap, orient="vertical", command=self.pub_text.yview)
        pub_sb.grid(row=0, column=1, sticky="ns")
        self.pub_text.config(state=tk.DISABLED, yscrollcommand=pub_sb.set)

        tip_frame = ttk.Frame(container)
        tip_frame.grid(row=7, column=0, columnspan=3, sticky="w", pady=(8, 0))
        tip = ttk.Label(
            tip_frame,
            foreground="#888",
            justify="left",
            wraplength=520,
            text="将公钥追加到 ~/.ssh/authorized_keys 后，在服务器上执行以下命令固定权限：",
        )
        tip.grid(row=0, column=0, columnspan=3, sticky="w")

        cmd_row = ttk.Frame(tip_frame)
        cmd_row.grid(row=1, column=0, columnspan=3, sticky="w", pady=(2, 0))
        ttk.Label(cmd_row, foreground="#888", text=self.AUTH_CMD).grid(row=0, column=0, sticky="w")
        self.cmd_copy_icon = self._make_copy_icon(cmd_row)
        self.cmd_copy_icon.grid(row=0, column=1, sticky="w", padx=(6, 0))
        self.cmd_copied_label = ttk.Label(cmd_row, text="", foreground="#3a7d44")
        self.cmd_copied_label.grid(row=0, column=2, sticky="w", padx=(4, 0))
        # ttk.Frame 的 <Configure> 宽度包含左右 padding（共 32px），预留少量余量避免末字被裁切
        container.bind("<Configure>", lambda e: tip.configure(wraplength=max(240, e.width - 36)))

        btn_row = ttk.Frame(container)
        btn_row.grid(row=8, column=0, columnspan=3, sticky="ew", pady=(12, 0))
        self.copy_btn = ttk.Button(
            btn_row, text="复制公钥", width=12, command=self._copy_pub, state=tk.DISABLED
        )
        self.copy_btn.pack(side=tk.LEFT)
        self.pub_copied_label = ttk.Label(btn_row, text="", foreground="#3a7d44")
        self.pub_copied_label.pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(btn_row, text="关闭", width=12, command=self._close).pack(side=tk.RIGHT)

        self.bind("<Destroy>", self._on_destroy)
        self.protocol("WM_DELETE_WINDOW", self._close)
        self.update_idletasks()
        center_window(
            self,
            max(620, self.winfo_reqwidth()),
            max(self.winfo_reqheight(), 460),
            parent=master,
        )
        self.after_idle(self.dir_entry.focus_set)

    def _make_copy_icon(self, parent: tk.Misc) -> tk.Canvas:
        """用两个错位矩形绘制小复制图标，点击复制权限命令。"""
        bg = ttk.Style(self).lookup("TFrame", "background") or "#f0f0f0"
        canvas = tk.Canvas(parent, width=18, height=18, highlightthickness=0, bd=0, bg=bg, cursor="hand2")
        back = canvas.create_rectangle(6, 2, 15, 12, outline="#888")
        front = canvas.create_rectangle(3, 6, 12, 16, outline="#888", fill=bg)
        canvas.bind("<Button-1>", lambda e: self._copy_command())
        canvas.bind("<Enter>", lambda e: [canvas.itemconfigure(i, outline="#333") for i in (back, front)])
        canvas.bind("<Leave>", lambda e: [canvas.itemconfigure(i, outline="#888") for i in (back, front)])
        return canvas

    def _copy_command(self) -> None:
        self.clipboard_clear()
        self.clipboard_append(self.AUTH_CMD)
        self.update()  # 确保关闭窗口后剪贴板内容仍然有效
        self.cmd_copied_label.config(text="已复制")
        if self._copied_after_id is not None:
            try:
                self.after_cancel(self._copied_after_id)
            except Exception:
                pass
        self._copied_after_id = self.after(1500, self._clear_copied_tip)

    def _clear_copied_tip(self) -> None:
        self._copied_after_id = None
        if self.winfo_exists():
            self.cmd_copied_label.config(text="")

    def _close(self) -> None:
        if self._running:
            if not messagebox.askyesno("提示", "正在生成密钥，确定要关闭吗？", parent=self):
                return
        self.destroy()

    def _browse_dir(self) -> None:
        raw = self.dir_var.get().strip()
        if not raw:
            raw = os.path.join(self.master.store.app_dir, ".ssh")
        initial_dir = os.path.abspath(os.path.expanduser(raw))
        if not os.path.isdir(initial_dir):
            try:
                os.makedirs(initial_dir, exist_ok=True)
                try:
                    os.chmod(initial_dir, 0o700)
                except OSError:
                    pass
            except OSError:
                app_dir = self.master.store.app_dir
                initial_dir = app_dir if os.path.isdir(app_dir) else ""
        d = filedialog.askdirectory(
            parent=self, title="选择密钥保存目录", initialdir=initial_dir or None
        )
        if d:
            self.dir_var.set(d)

    def _generate(self) -> None:
        if self._running:
            return
        d = self.dir_var.get().strip()
        name = self.name_var.get().strip() or "id_rsa_uploader"
        if not d:
            messagebox.showwarning("提示", "请选择保存目录", parent=self)
            return
        if any(sep in name for sep in ("/", "\\")) or name in (".", ".."):
            messagebox.showwarning("提示", "密钥文件名不能包含路径分隔符", parent=self)
            return
        created_dir = not os.path.isdir(d)
        try:
            os.makedirs(d, exist_ok=True)
            if created_dir:
                try:
                    os.chmod(d, 0o700)
                except OSError:
                    pass
        except OSError as exc:
            messagebox.showerror("失败", f"无法创建目录：{exc}", parent=self)
            return
        priv = os.path.join(d, name)
        pub = priv + ".pub"
        if os.path.exists(priv) and not messagebox.askyesno("覆盖确认", f"{priv} 已存在，是否覆盖？", parent=self):
            return
        if os.path.exists(pub) and not messagebox.askyesno("覆盖确认", f"{pub} 已存在，是否覆盖？", parent=self):
            return

        raw_pass = self.pass_var.get()
        self.passphrase_used = raw_pass
        passphrase = raw_pass or None
        self._running = True
        self.gen_btn.config(state=tk.DISABLED)
        self.status_var.set("正在生成 RSA 4096 密钥，可能需要数秒至数十秒，请稍候 ...")
        threading.Thread(
            target=self._gen_worker, args=(priv, pub, passphrase), daemon=True, name="gen-key"
        ).start()
        self._poll()

    def _gen_worker(self, priv: str, pub: str, passphrase: str | None) -> None:
        try:
            key = paramiko.RSAKey.generate(4096)
            key.write_private_key_file(priv, password=passphrase)
            try:
                os.chmod(priv, 0o600)
            except OSError:
                pass
            pub_content = f"{key.get_name()} {key.get_base64()}"
            user = os.path.basename(os.path.expanduser("~")) or "user"
            with open(pub, "w", encoding="utf-8") as f:
                f.write(f"{pub_content}  {user}@uploader\n")
        except Exception as exc:
            self._q.put(("err", str(exc)))
        else:
            self._q.put(("ok", priv, pub, pub_content, user))

    def _poll(self) -> None:
        self._poll_id = None
        try:
            kind, *payload = self._q.get_nowait()
        except queue.Empty:
            if self.winfo_exists():
                self._poll_id = self.after(100, self._poll)
            return
        self._running = False
        if not self.winfo_exists():
            return
        self.gen_btn.config(state=tk.NORMAL)
        if kind == "ok":
            priv, pub, pub_content, user = payload
            self.pub_key = pub_content
            self.copy_btn.config(state=tk.NORMAL)
            self.pub_text.config(state=tk.NORMAL)
            self.pub_text.delete("1.0", tk.END)
            self.pub_text.insert(tk.END, f"{pub_content}  {user}@uploader")
            self.pub_text.config(state=tk.DISABLED)
            # 生成成功后自动回填到配置对话框（私钥路径 + 生成时设置的口令）
            self.master.apply_key_path(priv, passphrase=self.passphrase_used, notify=False)
            self.status_var.set("已生成并自动填入配置")
        else:
            self.status_var.set("生成密钥失败")
            messagebox.showerror("失败", f"生成密钥失败：{payload[0]}", parent=self)

    def _copy_pub(self) -> None:
        if not self.pub_key:
            messagebox.showwarning("提示", "请先生成密钥对", parent=self)
            return
        self.clipboard_clear()
        self.clipboard_append(self.pub_key)
        self.update()  # 确保关闭窗口后剪贴板内容仍然有效
        self.pub_copied_label.config(text="已复制")
        if self._pub_copied_after_id is not None:
            try:
                self.after_cancel(self._pub_copied_after_id)
            except Exception:
                pass
        self._pub_copied_after_id = self.after(1500, self._clear_pub_copied_tip)

    def _clear_pub_copied_tip(self) -> None:
        self._pub_copied_after_id = None
        if self.winfo_exists():
            self.pub_copied_label.config(text="")

    def _on_destroy(self, event: tk.Event) -> None:
        if event.widget is not self:
            return
        if self._poll_id is not None:
            try:
                self.after_cancel(self._poll_id)
            except Exception:
                pass
            self._poll_id = None
        for attr in ("_copied_after_id", "_pub_copied_after_id"):
            after_id = getattr(self, attr)
            if after_id is not None:
                try:
                    self.after_cancel(after_id)
                except Exception:
                    pass
                setattr(self, attr, None)
        try:
            if self.master.winfo_exists():
                self.master.grab_set()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 服务器配置管理
# ---------------------------------------------------------------------------
class ConfigDialog(tk.Toplevel):
    REMOTE_HINT = "默认 /tmp"

    def __init__(self, master: tk.Misc, store: ConfigStore, cfg: dict[str, Any], msg_q: queue.Queue):
        super().__init__(master)
        self.master = master
        self.store = store
        self.cfg = cfg
        self.msg_q = msg_q
        self.title("服务器配置管理")
        apply_window_icon(self)
        self.transient(master)
        self._editing_name = ""
        self._testing = False
        self._test_q: queue.Queue = queue.Queue()
        self._test_poll_id: str | None = None
        self._remote_hint_active = False
        self._test_status_visible = False
        self._align_id: str | None = None
        self._aligning = False
        self._align_pending = False

        self.name_var = tk.StringVar()
        self.host_var = tk.StringVar()
        self.port_var = tk.StringVar(value="22")
        self.user_var = tk.StringVar()
        self.pass_var = tk.StringVar()
        self.key_path_var = tk.StringVar()
        self.key_pass_var = tk.StringVar()
        self.remote_var = tk.StringVar()
        self.trust_var = tk.BooleanVar(value=True)
        self.test_status_var = tk.StringVar(value="")

        self._build_ui()
        # 初始布局完成后再对齐（after_idle 时控件几何尺寸可能尚未生效）
        self.name_entry.bind("<Configure>", lambda _e: self._align_tab_fields())
        self.bind("<Destroy>", self._on_destroy)

        self._refresh_list()
        names = [p["name"] for p in self.cfg["profiles"]]
        if names:
            idx = names.index(self.cfg["current"]) if self.cfg["current"] in names else 0
            self.profiles_list.selection_set(idx)
            self._load_selected()
        else:
            self._new_profile()
        self._fit_window(center=True)
        self._align_id = self.after_idle(self._align_tab_fields)

    def _align_tab_fields(self) -> None:
        """让各登录页签内的输入框与表单半宽输入框对齐且等宽（不依赖固定字体宽度）。"""
        self._align_id = None
        if not self.winfo_exists():
            return
        if self._aligning:
            # _fit_window 内的 update_idletasks 会再次触发 <Configure>，等布局稳定后再对齐
            self._align_pending = True
            return
        self._aligning = True
        try:
            self.update_idletasks()
            target = self.name_entry.winfo_x()
            if target <= 0:
                return
            nb_x = self.auth_notebook.winfo_x()
            key_col = target - (nb_x + self.key_tab.winfo_x())
            pw_col = target - (nb_x + self.pw_tab.winfo_x() + self.pw_holder.winfo_x())
            half_w = self.name_entry.winfo_width()
            changed = False
            for widget, width in ((self.key_tab, key_col), (self.pw_holder, pw_col)):
                if width > 0 and int(widget.columnconfigure(0)["minsize"]) != width:
                    widget.columnconfigure(0, minsize=width)
                    changed = True
            # 口令输入框与上方半宽输入框（配置名/服务器/用户名）等宽且右侧对齐
            for holder, entry in ((self.pw_field, self.pw_entry), (self.key_pass_field, self.key_pass_entry)):
                if half_w > 1 and int(str(holder.cget("width"))) != half_w:
                    holder.pack_propagate(False)
                    holder.configure(width=half_w, height=entry.winfo_reqheight())
                    changed = True
            if changed:
                self._fit_window()
        finally:
            self._aligning = False
        if self._align_pending:
            self._align_pending = False
            self._align_id = self.after_idle(self._align_tab_fields)

    # ---------- 界面 ----------
    def _build_ui(self) -> None:
        left = ttk.Frame(self)
        left.pack(side=tk.LEFT, fill=tk.Y, padx=(10, 4), pady=10)
        ttk.Label(left, text="配置列表").pack(anchor="w")
        list_wrap = ttk.Frame(left)
        list_wrap.pack(fill=tk.Y, expand=True, pady=(2, 0))
        self.profiles_list = tk.Listbox(list_wrap, width=16, height=14, exportselection=False, activestyle="none")
        self.profiles_list.pack(side=tk.LEFT, fill=tk.Y)
        lb_sb = ttk.Scrollbar(list_wrap, orient="vertical", command=self.profiles_list.yview)
        lb_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.profiles_list.config(yscrollcommand=lb_sb.set)
        self.profiles_list.bind("<<ListboxSelect>>", lambda e: self._load_selected())
        lb_row = ttk.Frame(left)
        lb_row.pack(fill=tk.X, pady=(6, 0))
        ttk.Button(lb_row, text="新建", width=7, command=self._new_profile).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(lb_row, text="删除", width=7, command=self._delete).pack(side=tk.LEFT)

        right = ttk.Frame(self)
        right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(6, 14), pady=10)
        # 第 1、2 列等宽平分表单宽度：配置名/用户名只占第 1 列（一半宽度），其余行跨两列保持整宽
        right.columnconfigure(1, weight=1, uniform="half_field")
        right.columnconfigure(2, weight=1, uniform="half_field")

        ttk.Label(right, text="配置名:").grid(row=0, column=0, padx=(4, 10), pady=5, sticky="e")
        self.name_entry = ttk.Entry(right, textvariable=self.name_var, width=10)
        self.name_entry.grid(row=0, column=1, sticky="ew", pady=5)

        ttk.Label(right, text="服务器:").grid(row=1, column=0, padx=(4, 10), pady=5, sticky="e")
        ttk.Entry(right, textvariable=self.host_var, width=10).grid(row=1, column=1, sticky="ew", pady=5)
        port_row = ttk.Frame(right)
        port_row.grid(row=1, column=2, sticky="ew", pady=5)
        ttk.Label(port_row, text="端口:").pack(side=tk.LEFT, padx=(8, 4))
        ttk.Entry(port_row, textvariable=self.port_var, width=6).pack(side=tk.LEFT, fill=tk.X)

        ttk.Label(right, text="用户名:").grid(row=2, column=0, padx=(4, 10), pady=5, sticky="e")
        ttk.Entry(right, textvariable=self.user_var, width=10).grid(row=2, column=1, sticky="ew", pady=5)

        self.auth_notebook = ttk.Notebook(right)
        self.auth_notebook.grid(row=3, column=0, columnspan=3, pady=(8, 4), sticky="we")
        self.auth_notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)

        self.pw_tab = ttk.Frame(self.auth_notebook)
        self.auth_notebook.add(self.pw_tab, text=" 密码登录 ")
        self.pw_holder = ttk.Frame(self.pw_tab)
        self.pw_holder.pack(expand=True, fill=tk.BOTH, pady=10)
        self.pw_holder.columnconfigure(0, minsize=68)
        self.pw_holder.columnconfigure(1, weight=1)
        self.pw_holder.rowconfigure(0, weight=1)  # 让整行在页签区域内垂直居中
        ttk.Label(self.pw_holder, text="登录密码:").grid(row=0, column=0, padx=(0, 10), sticky="e")
        self.pw_field = ttk.Frame(self.pw_holder)
        self.pw_field.grid(row=0, column=1, sticky="w")
        self.pw_entry = ttk.Entry(self.pw_field, textvariable=self.pass_var, show="*", width=10)
        self.pw_entry.pack(fill=tk.BOTH, expand=True)

        self.key_tab = ttk.Frame(self.auth_notebook)
        self.auth_notebook.add(self.key_tab, text=" 免密登录 ")
        self.key_tab.columnconfigure(0, minsize=68)
        self.key_tab.columnconfigure(1, weight=1)
        ttk.Label(self.key_tab, text="私钥路径:").grid(row=0, column=0, padx=(0, 10), pady=(10, 4), sticky="e")
        krow = ttk.Frame(self.key_tab)
        krow.grid(row=0, column=1, sticky="ew", pady=(10, 4), padx=(0, 8))
        ttk.Entry(krow, textvariable=self.key_path_var).pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(krow, text="...", width=3, command=self._browse_key).pack(side=tk.LEFT, padx=(4, 0))
        ttk.Label(self.key_tab, text="私钥口令:").grid(row=1, column=0, padx=(0, 10), pady=(0, 10), sticky="e")
        key_pass_row = ttk.Frame(self.key_tab)
        key_pass_row.grid(row=1, column=1, sticky="ew", pady=(0, 10), padx=(0, 8))
        self.key_pass_field = ttk.Frame(key_pass_row)
        self.key_pass_field.pack(side=tk.LEFT)
        # 初始宽度仅用于首次布局估算，实际宽度由 _align_tab_fields 同步为半宽
        self.key_pass_entry = ttk.Entry(
            self.key_pass_field, textvariable=self.key_pass_var, show="*", width=18
        )
        self.key_pass_entry.pack(fill=tk.BOTH, expand=True)
        ttk.Label(key_pass_row, text="（可空）", foreground="#888").pack(side=tk.LEFT, padx=(4, 0))
        ttk.Button(key_pass_row, text="生成密钥", width=8, command=self._open_gen_key).pack(
            side=tk.RIGHT, padx=(3, 0)
        )

        ttk.Label(right, text="远程目录:").grid(row=4, column=0, padx=(4, 10), pady=5, sticky="e")
        self.remote_entry = ttk.Entry(right, textvariable=self.remote_var)
        self.remote_entry.grid(row=4, column=1, columnspan=2, sticky="ew", pady=5)
        self.remote_entry.bind("<FocusIn>", self._on_remote_focus_in)
        self.remote_entry.bind("<FocusOut>", self._on_remote_focus_out)

        ttk.Checkbutton(
            right,
            text="首次连接时信任并保存服务器主机密钥",
            variable=self.trust_var,
        ).grid(row=5, column=0, columnspan=3, sticky="w", pady=(8, 2))

        btn_row = ttk.Frame(right)
        btn_row.grid(row=6, column=0, columnspan=3, sticky="e", pady=(8, 0))
        self.test_btn = ttk.Button(btn_row, text="测试连接", command=self._test)
        self.test_btn.pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(btn_row, text="保存", command=self._save).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(btn_row, text="关闭", command=self.destroy).pack(side=tk.LEFT)

        self.test_status_label = ttk.Label(
            right, textvariable=self.test_status_var, foreground="#666", wraplength=430, justify="left"
        )
        self.test_status_label.grid(row=7, column=0, columnspan=3, sticky="w", pady=(6, 0))
        self.test_status_label.grid_remove()

    def _fit_window(self, *, center: bool = False) -> None:
        """按内容收紧尺寸；center=True 或窗口尚未显示时居中，否则保持当前窗口位置。"""
        self.update_idletasks()
        w = self.winfo_reqwidth()
        h = self.winfo_reqheight()
        if center or not self.winfo_ismapped():
            center_window(self, w, h, parent=self.master)
        else:
            # 从 geometry 字符串读取位置：窗口刚映射时 winfo_x/y 可能尚未更新为实际位置
            match = re.match(r"^\d+x\d+([+-]\d+)([+-]\d+)", self.geometry())
            pos = f"{match.group(1)}{match.group(2)}" if match else f"+{self.winfo_x()}+{self.winfo_y()}"
            self.geometry(f"{w}x{h}{pos}")

    def _set_test_status(self, text: str) -> None:
        """显示/隐藏测试状态行，并按内容收紧或扩展窗口。"""
        if text == self.test_status_var.get() and bool(text) == self._test_status_visible:
            return
        self.test_status_var.set(text)
        if text:
            if not self._test_status_visible:
                self.test_status_label.grid()
                self._test_status_visible = True
        elif self._test_status_visible:
            self.test_status_label.grid_remove()
            self._test_status_visible = False
        self._fit_window()

    # ---------- 列表与表单 ----------
    def _refresh_list(self) -> None:
        self.profiles_list.delete(0, tk.END)
        for p in self.cfg["profiles"]:
            self.profiles_list.insert(tk.END, p["name"])

    def _selected_index(self) -> int | None:
        sel = self.profiles_list.curselection()
        if not sel:
            return None
        idx = int(sel[0])
        return idx if 0 <= idx < len(self.cfg["profiles"]) else None

    def _set_mode(self, mode: str) -> None:
        self.auth_notebook.select(1 if mode == "key" else 0)

    def _on_tab_changed(self, _event: tk.Event | None = None) -> None:
        self._align_tab_fields()
        self._fit_window()

    def _load_selected(self) -> None:
        idx = self._selected_index()
        if idx is None:
            return
        p = self.cfg["profiles"][idx]
        self._editing_name = p["name"]
        self.name_var.set(p["name"])
        self.host_var.set(p["host"])
        self.port_var.set(str(p["port"]))
        self.user_var.set(p["user"])
        self.pass_var.set(p["password"])
        self.key_path_var.set(p["key_path"])
        self.key_pass_var.set(p["key_pass"])
        remote = p["remote"]
        self._remote_hint_active = False
        self.remote_entry.config(foreground="")
        self.remote_var.set(remote)
        self.trust_var.set(bool(p["trust_new_host"]))
        self._set_mode(p["auth_mode"])
        self._set_test_status("")
        if not remote:
            self._show_remote_hint()

    def _new_profile(self) -> None:
        self.name_var.set("")
        self.host_var.set("")
        self.port_var.set("22")
        self.user_var.set("")
        self.pass_var.set("")
        self.key_path_var.set("")
        self.key_pass_var.set("")
        self._remote_hint_active = False
        self.remote_var.set("")
        self._show_remote_hint()
        self.trust_var.set(True)
        self._set_mode("password")
        self._editing_name = ""
        self.profiles_list.selection_clear(0, tk.END)
        self._set_test_status("")

    def _show_remote_hint(self) -> None:
        self._remote_hint_active = True
        self.remote_var.set(self.REMOTE_HINT)
        self.remote_entry.config(foreground="#999")

    def _hide_remote_hint(self) -> None:
        if self._remote_hint_active:
            self._remote_hint_active = False
            self.remote_var.set("")
            self.remote_entry.config(foreground="")

    def _on_remote_focus_in(self, _event: tk.Event | None = None) -> None:
        self._hide_remote_hint()

    def _on_remote_focus_out(self, _event: tk.Event | None = None) -> None:
        if not self._remote_hint_active and not self.remote_var.get().strip():
            self._show_remote_hint()

    def _collect_form(self) -> dict[str, Any]:
        mode = "key" if self.auth_notebook.index("current") == 1 else "password"
        if self._remote_hint_active:
            remote = ""
        else:
            remote = self.remote_var.get().strip().replace("\\", "/")
        remote = remote or DEFAULT_REMOTE_DIR
        return {
            "name": self.name_var.get().strip(),
            "host": self.host_var.get().strip(),
            "port": self.port_var.get().strip() or "22",
            "user": self.user_var.get().strip(),
            "auth_mode": mode,
            "password": self.pass_var.get() if mode == "password" else "",
            "key_path": self.key_path_var.get().strip() if mode == "key" else "",
            "key_pass": self.key_pass_var.get() if mode == "key" else "",
            "remote": remote,
            "trust_new_host": bool(self.trust_var.get()),
        }

    def _validate(self, prof: dict[str, Any]) -> str | None:
        if not prof["host"]:
            return "请填写主机地址"
        if not prof["user"]:
            return "请填写用户名"
        try:
            port = int(prof["port"])
        except (TypeError, ValueError):
            return "端口必须是 1-65535 之间的整数"
        if not 1 <= port <= 65535:
            return "端口必须是 1-65535 之间的整数"
        prof["port"] = str(port)
        if prof["auth_mode"] == "key":
            if not prof["key_path"]:
                return "已选择公钥免密登录，但未指定私钥路径"
            if not os.path.isfile(os.path.expanduser(prof["key_path"])):
                return f"私钥文件不存在：{prof['key_path']}"
        return None

    def _browse_key(self) -> None:
        # 默认定位到应用所在目录下的 .ssh；不存在则先创建
        initial_dir = os.path.join(self.store.app_dir, ".ssh")
        try:
            if not os.path.isdir(initial_dir):
                os.makedirs(initial_dir, exist_ok=True)
                try:
                    os.chmod(initial_dir, 0o700)
                except OSError:
                    pass
        except OSError:
            initial_dir = self.store.app_dir
        p = filedialog.askopenfilename(
            parent=self,
            title="选择私钥文件",
            initialdir=initial_dir,
            filetypes=[("私钥文件", "id_* *.pem *.key"), ("所有文件", "*.*")],
        )
        if p:
            self.key_path_var.set(p)

    def _open_gen_key(self) -> None:
        dlg = GenKeyDialog(self, os.path.join(self.store.app_dir, ".ssh"))
        dlg.grab_set()
        self.wait_window(dlg)

    def apply_key_path(self, path: str, passphrase: str | None = None, notify: bool = True) -> None:
        self.key_path_var.set(path)
        self.key_pass_var.set(passphrase or "")
        self._set_mode("key")
        if notify:
            messagebox.showinfo("完成", f"私钥路径已填入：{path}", parent=self)

    # ---------- 保存 / 删除 ----------
    def _save(self) -> None:
        prof = self._collect_form()
        if not prof["name"]:
            messagebox.showwarning("提示", "请填写配置名称", parent=self)
            return
        err = self._validate(prof)
        if err:
            messagebox.showwarning("提示", err, parent=self)
            return
        if prof["auth_mode"] == "password" and not prof["password"]:
            if not messagebox.askyesno("提示", "未填写密码，仍要保存吗？", parent=self):
                return

        new_cfg = deepcopy(self.cfg)
        profiles = new_cfg["profiles"]
        pname = prof["name"]
        editing = self._editing_name
        if editing and any(p["name"] == editing for p in profiles):
            idx = next(i for i, p in enumerate(profiles) if p["name"] == editing)
            if pname != editing and any(p["name"] == pname for p in profiles):
                messagebox.showwarning("提示", f"已存在同名配置 [{pname}]，请换一个名称", parent=self)
                return
            profiles[idx] = prof
            if new_cfg["current"] == editing:
                new_cfg["current"] = pname
        else:
            existing = next((i for i, p in enumerate(profiles) if p["name"] == pname), None)
            if existing is not None:
                if not messagebox.askyesno("覆盖确认", f"已存在同名配置 [{pname}]，是否覆盖？", parent=self):
                    return
                profiles[existing] = prof
            else:
                profiles.append(prof)
        if not new_cfg["current"]:
            new_cfg["current"] = pname

        try:
            self.store.save(new_cfg)
        except Exception as exc:
            messagebox.showerror("保存失败", f"无法保存配置：{exc}", parent=self)
            return
        self.cfg.clear()
        self.cfg.update(new_cfg)
        self._editing_name = pname
        self._refresh_list()
        for i, p in enumerate(self.cfg["profiles"]):
            if p["name"] == pname:
                self.profiles_list.selection_set(i)
                self.profiles_list.see(i)
                break
        self.msg_q.put(("log", f"配置 [{pname}] 已保存"))
        self._set_test_status("")

    def _delete(self) -> None:
        idx = self._selected_index()
        if idx is None:
            messagebox.showwarning("提示", "请先在左侧列表中选择要删除的配置", parent=self)
            return
        name = self.cfg["profiles"][idx]["name"]
        if not messagebox.askyesno("确认删除", f"确定删除配置 [{name}] 吗？", parent=self):
            return
        new_cfg = deepcopy(self.cfg)
        new_cfg["profiles"] = [p for p in new_cfg["profiles"] if p["name"] != name]
        if new_cfg["current"] == name:
            new_cfg["current"] = new_cfg["profiles"][0]["name"] if new_cfg["profiles"] else ""
        try:
            self.store.save(new_cfg)
        except Exception as exc:
            messagebox.showerror("删除失败", f"无法保存配置：{exc}", parent=self)
            return
        self.cfg.clear()
        self.cfg.update(new_cfg)
        self._refresh_list()
        self._new_profile()
        self.msg_q.put(("log", f"配置 [{name}] 已删除"))

    # ---------- 测试连接 ----------
    def _test(self) -> None:
        if self._testing:
            return
        prof = self._collect_form()
        err = self._validate(prof)
        if err:
            messagebox.showwarning("提示", err, parent=self)
            return
        if prof["auth_mode"] == "password" and not prof["password"]:
            if not messagebox.askyesno("提示", "未填写密码，是否继续测试？", parent=self):
                return
        self._testing = True
        self.test_btn.config(state=tk.DISABLED)
        self._set_test_status("测试中 ...")
        q: queue.Queue = queue.Queue()
        self._test_q = q
        threading.Thread(
            target=self._test_worker, args=(prof, q), daemon=True, name="test-connection"
        ).start()
        self._poll_test()

    def _test_worker(self, prof: dict[str, Any], q: queue.Queue) -> None:
        def log(msg: str) -> None:
            self.msg_q.put(("log", msg))

        try:
            test_connection(prof, known_hosts_path=self.store.known_hosts_path, timeout=8.0, log=log)
        except Exception as exc:
            message = format_ssh_error(exc)
            self.msg_q.put(("log", f"连接失败：{message}"))
            q.put((False, message))
        else:
            q.put((True, "连接成功"))

    def _poll_test(self) -> None:
        self._test_poll_id = None
        try:
            ok, message = self._test_q.get_nowait()
        except queue.Empty:
            if self.winfo_exists():
                self._test_poll_id = self.after(80, self._poll_test)
            return
        self._testing = False
        if not self.winfo_exists():
            return
        self.test_btn.config(state=tk.NORMAL)
        if ok:
            self._set_test_status("连接成功")
        else:
            self._set_test_status("连接失败：" + _shorten(message, 80))
            messagebox.showwarning("连接失败", message, parent=self)

    def _on_destroy(self, event: tk.Event) -> None:
        if event.widget is not self:
            return
        if self._align_id is not None:
            try:
                self.after_cancel(self._align_id)
            except Exception:
                pass
            self._align_id = None
        if self._test_poll_id is not None:
            try:
                self.after_cancel(self._test_poll_id)
            except Exception:
                pass
            self._test_poll_id = None


# ---------------------------------------------------------------------------
# 主窗口
# ---------------------------------------------------------------------------
class UploaderApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SSH 上传工具")
        apply_window_icon(self)
        self.minsize(720, 600)
        center_window(self, 820, 720)

        self.store = ConfigStore()
        self.cfg, self._load_warning = self.store.load()
        self.items: list[dict[str, Any]] = []
        self.msg_q: queue.Queue = queue.Queue()
        self.cancel_flag = threading.Event()
        self.pause_flag = threading.Event()
        self.pause_ack_event = threading.Event()
        self.uploading = False
        self.paused = False
        self._resume_pending = False
        self._close_waiting_for_pause = False
        self._last_progress: ProgressInfo | None = None
        self._resume_record_path: str | None = None
        self._resume_target_identity: dict[str, str] | None = None

        self.target_var = tk.StringVar()
        self.speed_var = tk.StringVar(value="1024")
        self.speed_unit_var = tk.StringVar(value="KB/s")
        self.status_var = tk.StringVar(value="就绪")

        self._build_ui()
        self._drop_target = register_file_drop(self, self._on_drop_paths)
        self._refresh_targets()
        self._restore_resume_task()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(100, self._poll_queue)

        if self._load_warning:
            self._append_log("警告：" + self._load_warning)
            self.after(
                200, lambda: messagebox.showwarning("配置提示", self._load_warning, parent=self)
            )

    # ---------- 界面 ----------
    def _build_ui(self) -> None:
        form = ttk.Frame(self)
        form.pack(fill=tk.X, padx=10, pady=(8, 4))

        ttk.Label(form, text="目标机器:").grid(row=0, column=0, sticky="w")
        self.target_combo = ttk.Combobox(form, textvariable=self.target_var, state="readonly", width=30)
        self.target_combo.grid(row=0, column=1, sticky="w", padx=(6, 10))
        self.target_combo.bind("<<ComboboxSelected>>", lambda e: self._on_target_change())
        top_btns = ttk.Frame(form)
        top_btns.grid(row=0, column=2, sticky="w")
        self.config_btn = ttk.Button(top_btns, text="管理配置...", command=self._open_config_dialog)
        self.config_btn.pack(side=tk.LEFT)
        self.test_btn = ttk.Button(top_btns, text="测试连接", command=self._test_active)
        self.test_btn.pack(side=tk.LEFT, padx=(8, 0))

        ttk.Label(form, text="上传限速:").grid(row=1, column=0, sticky="w", pady=(4, 0))
        speed_fields = ttk.Frame(form)
        speed_fields.grid(row=1, column=1, sticky="ew", padx=(6, 10), pady=(4, 0))
        # 两个输入框平分目标机器下拉列表的宽度，右侧与下拉列表对齐
        speed_fields.columnconfigure(0, weight=1)
        speed_fields.columnconfigure(1, weight=1)
        self.speed_entry = ttk.Entry(speed_fields, textvariable=self.speed_var, width=10)
        self.speed_entry.grid(row=0, column=0, sticky="ew")
        self.speed_unit = ttk.Combobox(
            speed_fields,
            textvariable=self.speed_unit_var,
            values=["KB/s", "MB/s"],
            width=7,
            state="readonly",
        )
        self.speed_unit.grid(row=0, column=1, sticky="ew", padx=(6, 0))
        ttk.Label(form, text="0 或留空表示不限速，例如 500 KB/s", foreground="#888").grid(
            row=1, column=2, sticky="w", pady=(4, 0)
        )

        file_frame = ttk.LabelFrame(self, text="待上传内容")
        file_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=6)
        btn_row = ttk.Frame(file_frame)
        btn_row.pack(fill=tk.X, padx=6, pady=4)
        self.add_files_btn = ttk.Button(btn_row, text="添加文件", command=self._add_files)
        self.add_files_btn.pack(side=tk.LEFT, padx=(0, 6))
        self.add_folder_btn = ttk.Button(btn_row, text="添加文件夹", command=self._add_folder)
        self.add_folder_btn.pack(side=tk.LEFT, padx=(0, 6))
        self.remove_btn = ttk.Button(btn_row, text="移除选中", command=self._remove_selected)
        self.remove_btn.pack(side=tk.LEFT, padx=(0, 6))
        self.clear_btn = ttk.Button(btn_row, text="清空", command=self._clear_items)
        self.clear_btn.pack(side=tk.LEFT)
        ttk.Label(btn_row, text="可直接拖入文件或文件夹", foreground="#888").pack(side=tk.RIGHT)
        self.file_buttons = [self.add_files_btn, self.add_folder_btn, self.remove_btn, self.clear_btn]

        list_wrap = ttk.Frame(file_frame)
        list_wrap.pack(fill=tk.BOTH, expand=True, padx=6, pady=(0, 6))
        list_wrap.rowconfigure(0, weight=1)
        list_wrap.columnconfigure(0, weight=1)
        self.listbox = tk.Listbox(list_wrap, height=8, exportselection=False, activestyle="none")
        self.listbox.grid(row=0, column=0, sticky="nsew")
        vsb = ttk.Scrollbar(list_wrap, orient="vertical", command=self.listbox.yview)
        vsb.grid(row=0, column=1, sticky="ns")
        hsb = ttk.Scrollbar(list_wrap, orient="horizontal", command=self.listbox.xview)
        hsb.grid(row=1, column=0, sticky="ew")
        self.listbox.config(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.listbox.bind("<Delete>", lambda e: self._remove_selected())

        prog_frame = ttk.Frame(self)
        prog_frame.pack(fill=tk.X, padx=10, pady=4)
        self.progress = ttk.Progressbar(prog_frame, maximum=100)
        self.progress.pack(fill=tk.X)
        ttk.Label(prog_frame, textvariable=self.status_var).pack(anchor="w", pady=(4, 0))

        action_frame = ttk.Frame(self)
        action_frame.pack(fill=tk.X, padx=10, pady=4)
        self.upload_btn = ttk.Button(action_frame, text="开始上传", command=self._start_upload)
        self.upload_btn.pack(side=tk.LEFT, padx=(0, 6))
        self.pause_btn = ttk.Button(
            action_frame, text="暂停上传", state=tk.DISABLED, command=self._toggle_pause
        )
        self.pause_btn.pack(side=tk.LEFT, padx=(0, 6))
        self.cancel_btn = ttk.Button(
            action_frame, text="取消上传", state=tk.DISABLED, command=self._cancel_upload
        )
        self.cancel_btn.pack(side=tk.LEFT)
        self.clear_log_btn = ttk.Button(action_frame, text="清除日志", command=self._clear_log)
        self.clear_log_btn.pack(side=tk.RIGHT)

        log_frame = ttk.LabelFrame(self, text="日志")
        log_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=(4, 10))
        log_body = ttk.Frame(log_frame)
        log_body.pack(fill=tk.BOTH, expand=True)
        self.log_text = tk.Text(log_body, height=8, state=tk.DISABLED, wrap="word")
        self.log_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(6, 0), pady=6)
        log_sb = ttk.Scrollbar(log_body, command=self.log_text.yview)
        log_sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.log_text.config(yscrollcommand=log_sb.set)

    def _set_busy(self, busy: bool) -> None:
        can_repair_resume = (
            busy
            and self._resume_pending
            and not self._resume_target_matches()
        )
        self.upload_btn.config(state=tk.DISABLED if busy else tk.NORMAL)
        self.pause_btn.config(state=tk.NORMAL if busy else tk.DISABLED, text="暂停上传")
        self.cancel_btn.config(state=tk.NORMAL if busy else tk.DISABLED, text="取消上传")
        for btn in self.file_buttons:
            btn.config(state=tk.DISABLED if busy else tk.NORMAL)
        self.target_combo.config(
            state="readonly" if can_repair_resume or not busy else tk.DISABLED
        )
        self.config_btn.config(
            state=tk.NORMAL if can_repair_resume or not busy else tk.DISABLED
        )
        self.test_btn.config(state=tk.DISABLED if busy else tk.NORMAL)
        self.speed_entry.config(state=tk.DISABLED if busy else tk.NORMAL)
        self.speed_unit.config(state=tk.DISABLED if busy else "readonly")
        if busy and self._resume_pending:
            self.upload_btn.config(state=tk.DISABLED)
            self.pause_btn.config(state=tk.NORMAL, text="继续上传")

    # ---------- 日志与队列 ----------
    def _append_log(self, text: str) -> None:
        self.log_text.config(state=tk.NORMAL)
        self.log_text.insert(tk.END, f"[{time.strftime('%H:%M:%S')}] {text}\n")
        self.log_text.see(tk.END)
        self.log_text.config(state=tk.DISABLED)

    def _clear_log(self) -> None:
        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.config(state=tk.DISABLED)

    def _poll_queue(self) -> None:
        try:
            while True:
                msg = self.msg_q.get_nowait()
                kind = msg[0]
                if kind == "log":
                    self._append_log(msg[1])
                elif kind == "status":
                    self.status_var.set(msg[1])
                elif kind == "progress":
                    self._apply_progress(msg[1])
                elif kind == "done":
                    self._on_done(msg[1], msg[2])
                elif kind == "test_done":
                    self.test_btn.config(state=tk.DISABLED if self.uploading else tk.NORMAL)
                    self.status_var.set("连接成功" if msg[1] else "连接失败")
                    if not msg[1]:
                        messagebox.showwarning("连接失败", msg[2], parent=self)
        except queue.Empty:
            pass
        self.after(100, self._poll_queue)

    def _progress_text(self, p: ProgressInfo, paused: bool = False) -> str:
        name = p.current_file.rsplit("/", 1)[-1] if p.current_file else ""
        parts: list[str] = []
        if p.file_index:
            parts.append(f"[{p.file_index}/{p.file_count}] {name}")
        parts.append(f"{p.fraction * 100:.1f}%")
        parts.append(f"{fmt_size(p.done_bytes)} / {fmt_size(p.total_bytes)}")
        if p.speed_bps > 0:
            parts.append(f"{fmt_size(p.speed_bps)}/s")
        parts.append("耗时 " + fmt_duration(p.elapsed_seconds))
        if p.eta_seconds is not None and p.fraction < 1.0:
            parts.append("剩余 " + fmt_duration(p.eta_seconds))
        if paused:
            parts.append("已暂停")
        return "  |  ".join(parts)

    def _apply_progress(self, p: ProgressInfo) -> None:
        self._last_progress = p
        # 暂停期间冻结进度显示，避免队列中残留的旧进度覆盖“已暂停”状态
        if self.paused:
            return
        self.progress["value"] = p.fraction * 100.0
        self.status_var.set(self._progress_text(p))

    def _toggle_pause(self) -> None:
        if self._resume_pending:
            self._start_upload()
            return
        if not self.uploading:
            return
        if not self.paused:
            self.paused = True
            self.pause_ack_event.clear()
            self.pause_flag.set()
            self.pause_btn.config(text="继续上传")
            self._append_log("已暂停上传")
            if self._last_progress is not None:
                self.status_var.set(self._progress_text(self._last_progress, paused=True))
            else:
                self.status_var.set("已暂停上传，等待继续")
        else:
            self.paused = False
            self.pause_ack_event.clear()
            self.pause_flag.clear()
            self.pause_btn.config(text="暂停上传")
            self._append_log("继续上传")
            self.status_var.set("正在继续上传 ...")

    def _on_done(self, summary: UploadSummary | None, error: str | None) -> None:
        self.uploading = False
        self.paused = False
        self._resume_pending = False
        self.pause_flag.clear()
        self._last_progress = None
        self._set_busy(False)
        if self._resume_record_path and not os.path.isfile(self._resume_record_path):
            self._resume_record_path = None
            self._resume_target_identity = None
        if error is not None:
            self.status_var.set("上传失败")
            self._append_log(f"上传失败：{error}")
            messagebox.showwarning("上传失败", error, parent=self)
            return
        if summary is None:
            return
        if summary.cancelled:
            self.progress["value"] = 0
            self._append_log(
                f"已取消上传：完成 {summary.uploaded}/{summary.total_files} 个文件，"
                f"{fmt_size(summary.uploaded_bytes)}，用时 {fmt_duration(summary.elapsed)}"
            )
            self.status_var.set("已取消上传")
            return
        if summary.failed:
            self._append_log(
                f"上传结束：成功 {summary.uploaded} 个，失败 {len(summary.failed)} 个，"
                f"用时 {fmt_duration(summary.elapsed)}"
            )
            lines = [f"{rel}：{msg}" for rel, msg in summary.failed[:8]]
            if len(summary.failed) > 8:
                lines.append(f"... 另有 {len(summary.failed) - 8} 个失败，详见日志")
            detail = f"成功 {summary.uploaded} 个文件，失败 {len(summary.failed)} 个文件：\n\n" + "\n".join(lines)
            if summary.renamed:
                detail += f"\n\n其中 {len(summary.renamed)} 个同名文件已重命名"
            self.status_var.set(f"完成（成功 {summary.uploaded} 个 / 失败 {len(summary.failed)} 个）")
            messagebox.showwarning("上传未全部成功", detail, parent=self)
            return
        self.progress["value"] = 100
        renamed_note = f"，其中 {len(summary.renamed)} 个同名文件已重命名" if summary.renamed else ""
        msg = (
            f"全部上传完成：{summary.uploaded} 个文件，共 {fmt_size(summary.total_bytes)}，"
            f"用时 {fmt_duration(summary.elapsed)}{renamed_note}"
        )
        self._append_log(msg)
        self.status_var.set(
            f"上传完成：{summary.uploaded} 个文件，{fmt_size(summary.total_bytes)}，"
            f"用时 {fmt_duration(summary.elapsed)}"
        )
        messagebox.showinfo("完成", msg, parent=self)

    # ---------- 配置与目标 ----------
    def _save_config(self) -> bool:
        try:
            self.store.save(self.cfg)
            return True
        except Exception as exc:
            self._append_log(f"保存配置失败：{exc}")
            return False

    def _refresh_targets(self) -> None:
        names = [p["name"] for p in self.cfg["profiles"]]
        self.target_combo["values"] = names
        if self.cfg["current"] in names:
            self.target_var.set(self.cfg["current"])
        elif names:
            self.target_var.set(names[0])
            self.cfg["current"] = names[0]
            self._save_config()
        else:
            self.cfg["current"] = ""
            self.target_var.set("(无配置，请点击 管理配置...)")

    def _restore_resume_task(self) -> None:
        records = load_resume_records(os.path.join(self.store.app_dir, "upload-resume"))
        if not records:
            return
        record = records[0]
        task = record["checkpoint"].get("task", {})
        restored_items = [
            {"path": str(item["path"]), "is_dir": bool(item.get("is_dir"))}
            for item in task.get("items", [])
            if isinstance(item, dict) and item.get("path")
        ]
        if not restored_items:
            self._append_log("发现续传记录，但其中没有可恢复的本地文件列表")
            return

        self.items = restored_items
        self._refresh_list()
        self._resume_record_path = record["path"]

        saved_target = task.get("target") if isinstance(task.get("target"), dict) else {}
        saved_host = str(saved_target.get("host") or "").strip().lower()
        saved_port = str(saved_target.get("port") or "22").strip()
        saved_user = str(saved_target.get("user") or "").strip()
        saved_remote = str(saved_target.get("remote") or "").strip().replace("\\", "/")
        self._resume_target_identity = {
            "host": saved_host,
            "port": saved_port,
            "user": saved_user,
            "remote": saved_remote,
        }
        matches = [
            item
            for item in self.cfg["profiles"]
            if str(item.get("host") or "").strip().lower() == saved_host
            and str(item.get("port") or "22").strip() == saved_port
            and str(item.get("user") or "").strip() == saved_user
            and str(item.get("remote") or "").strip().replace("\\", "/") == saved_remote
        ]
        saved_name = str(saved_target.get("name") or "")
        profile = next((item for item in matches if item.get("name") == saved_name), None)
        if profile is None and len(matches) == 1:
            profile = matches[0]
        if profile is not None:
            self.target_var.set(profile["name"])
            self.cfg["current"] = profile["name"]
            self._save_config()
            target_note = f"目标 [{profile['name']}]"
        else:
            target_note = "未找到匹配的目标配置，请选择或恢复原目标配置后再开始"
            self._append_log(
                f"续传记录的目标为 {saved_user}@{saved_host}:{saved_port}，"
                "当前配置中没有匹配项"
            )
        if profile is not None:
            self.status_var.set("已恢复上次上传任务，已暂停")
        else:
            self.status_var.set("续传任务已暂停，请恢复原目标配置后继续")
        self._append_log(
            f"已恢复上次上传列表（{len(restored_items)} 项，{target_note}）；"
            "已上传文件和分块进度将从检查点继续"
        )
        states = record["checkpoint"].get("files", {}).values()
        completed_count = sum(
            1 for entry in states if isinstance(entry, dict) and entry.get("status") == "done"
        )
        active_entries = [
            entry for entry in record["checkpoint"].get("files", {}).values()
            if isinstance(entry, dict)
            and entry.get("status") in ("active", "committing")
        ]
        block_count = sum(
            len(entry.get("completed_blocks", []))
            for entry in active_entries
            if isinstance(entry.get("completed_blocks"), list)
        )
        partial_block_bytes = sum(
            max(0, int(offset))
            for entry in active_entries
            if isinstance(entry.get("block_offsets"), dict)
            for offset in entry["block_offsets"].values()
            if isinstance(offset, int)
        )
        def checkpoint_offset(entry: dict[str, Any]) -> int:
            try:
                return max(0, int(entry.get("offset") or 0))
            except (TypeError, ValueError):
                return 0

        sequential_bytes = sum(
            checkpoint_offset(entry)
            for entry in active_entries
            if not entry.get("completed_blocks")
        )
        self._append_log(
            f"续传检查点：已完成 {completed_count} 个文件，"
            f"当前任务已保存 {block_count} 个并行块、"
            f"{fmt_size(partial_block_bytes)} 并行块内数据、"
            f"{fmt_size(sequential_bytes)} 顺序数据"
        )
        if len(records) > 1:
            self._append_log(f"另有 {len(records) - 1} 条续传记录，当前自动恢复最近的一条")

        self.uploading = True
        self.paused = True
        self._resume_pending = True
        self._set_busy(True)
        self.pause_btn.config(text="继续上传")
        self._restore_checkpoint_progress(record["checkpoint"])

    def _restore_checkpoint_progress(self, checkpoint: dict[str, Any]) -> None:
        """按最近持久化的文件/分块检查点恢复界面进度。"""
        try:
            plan = build_plan(self.items)
        except Exception as exc:
            self._append_log(f"无法计算续传进度：{format_ssh_error(exc)}")
            return

        entries = checkpoint.get("files", {})
        done = 0
        current_file = ""
        file_done = 0
        file_size = 0
        file_index = 0

        def checkpoint_offset(entry: dict[str, Any]) -> int:
            try:
                return max(0, int(entry.get("offset") or 0))
            except (TypeError, ValueError):
                return 0

        for index, item in enumerate(plan.files):
            entry = entries.get(str(index), {})
            size = max(0, int(item.size))
            if isinstance(entry, dict) and entry.get("status") == "done":
                saved = size
            elif isinstance(entry, dict) and isinstance(entry.get("completed_blocks"), list):
                block_size = entry.get("block_size")
                if isinstance(block_size, int) and block_size > 0:
                    block_count = (size + block_size - 1) // block_size
                    blocks = {
                        block
                        for block in entry["completed_blocks"]
                        if isinstance(block, int) and 0 <= block < block_count
                    }
                    saved = sum(
                        min(block_size, size - block * block_size) for block in blocks
                    )
                    partial_offsets = entry.get("block_offsets", {})
                    if isinstance(partial_offsets, dict):
                        saved += sum(
                            min(
                                max(0, int(offset)),
                                min(block_size, size - int(block) * block_size),
                            )
                            for block, offset in partial_offsets.items()
                            if str(block).isdigit()
                            and 0 <= int(block) < block_count
                            and int(block) not in blocks
                        )
                else:
                    saved = max(0, min(size, checkpoint_offset(entry)))
            elif isinstance(entry, dict):
                saved = max(0, min(size, checkpoint_offset(entry)))
            else:
                saved = 0
            done += saved
            if not current_file and saved < size:
                current_file = item.remote_rel
                file_done = saved
                file_size = size
                file_index = index + 1

        if not current_file and plan.files:
            last = plan.files[-1]
            current_file = last.remote_rel
            file_done = last.size
            file_size = last.size
            file_index = len(plan.files)
        info = ProgressInfo(
            done_bytes=done,
            total_bytes=plan.total_bytes,
            current_file=current_file,
            file_done=file_done,
            file_size=file_size,
            file_index=file_index,
            file_count=len(plan.files),
        )
        self._last_progress = info
        self.progress["value"] = info.fraction * 100.0
        self.status_var.set(self._progress_text(info, paused=True))

    def _resume_target_matches(self, profile: dict[str, Any] | None = None) -> bool:
        if not self._resume_target_identity:
            return True
        profile = profile or self._get_active_profile()
        if profile is None:
            return False
        selected_identity = {
            "host": str(profile.get("host") or "").strip().lower(),
            "port": str(profile.get("port") or "22").strip(),
            "user": str(profile.get("user") or "").strip(),
            "remote": str(profile.get("remote") or "").strip().replace("\\", "/"),
        }
        return selected_identity == self._resume_target_identity

    def _on_target_change(self) -> None:
        name = self.target_var.get().strip()
        if name in [p["name"] for p in self.cfg["profiles"]]:
            self.cfg["current"] = name
            self._save_config()
            self._append_log(f"已切换目标：[{name}]")
            if self._resume_pending:
                self._set_busy(True)

    def _get_active_profile(self) -> dict[str, Any] | None:
        name = self.target_var.get().strip()
        for p in self.cfg["profiles"]:
            if p["name"] == name:
                return p
        return None

    def _open_config_dialog(self) -> None:
        if self.uploading and not (
            self._resume_pending and not self._resume_target_matches()
        ):
            messagebox.showinfo("提示", "正在上传，请等待完成后再修改配置", parent=self)
            return
        dlg = ConfigDialog(self, self.store, self.cfg, self.msg_q)
        dlg.grab_set()
        self.wait_window(dlg)
        self._refresh_targets()
        if self._resume_pending:
            self._set_busy(True)

    # ---------- 测试连接 ----------
    def _test_active(self) -> None:
        prof = self._get_active_profile()
        if not prof:
            messagebox.showwarning("提示", "当前没有可用的目标配置", parent=self)
            return
        prof = dict(prof)
        self.test_btn.config(state=tk.DISABLED)
        self.status_var.set("正在测试连接 ...")
        threading.Thread(
            target=self._test_active_worker, args=(prof,), daemon=True, name="test-connection"
        ).start()

    def _test_active_worker(self, prof: dict[str, Any]) -> None:
        q = self.msg_q

        def log(msg: str) -> None:
            q.put(("log", msg))

        try:
            test_connection(prof, known_hosts_path=self.store.known_hosts_path, timeout=8.0, log=log)
        except Exception as exc:
            message = format_ssh_error(exc)
            q.put(("log", f"连接失败：{message}"))
            q.put(("test_done", False, message))
        else:
            q.put(("test_done", True, ""))

    # ---------- 文件列表 ----------
    def _add_items(self, paths: list[str] | tuple[str, ...]) -> int:
        """把本地路径加入待上传列表（已存在或目录自动识别），返回新增数量。"""
        if self.uploading:
            return 0
        existing = {
            (os.path.normpath(str(it["path"])), bool(it["is_dir"])) for it in self.items
        }
        added = 0
        for raw in paths:
            if not raw:
                continue
            p = os.path.normpath(str(raw))
            is_dir = os.path.isdir(p)
            key = (p, is_dir)
            if key in existing:
                continue
            existing.add(key)
            self.items.append({"path": p, "is_dir": is_dir})
            added += 1
        if added:
            self._refresh_list()
        return added

    def _add_files(self) -> None:
        if self.uploading:
            return
        paths = filedialog.askopenfilenames(parent=self, title="选择要上传的文件")
        self._add_items(paths)

    def _add_folder(self) -> None:
        if self.uploading:
            return
        p = filedialog.askdirectory(parent=self, title="选择要上传的文件夹")
        if p:
            self._add_items([p])

    def _on_drop_paths(self, paths: list[str]) -> None:
        if self.uploading:
            self._append_log("正在上传，暂不能添加拖入的文件")
            return
        self._add_items(paths)

    def _remove_selected(self) -> None:
        if self.uploading:
            return
        for idx in reversed([int(i) for i in self.listbox.curselection()]):
            if 0 <= idx < len(self.items):
                del self.items[idx]
        self._refresh_list()

    def _clear_items(self) -> None:
        if self.uploading:
            return
        self.items = []
        self._refresh_list()

    def _refresh_list(self) -> None:
        self.listbox.delete(0, tk.END)
        for it in self.items:
            tag = "[文件夹] " if it["is_dir"] else "[文件] "
            self.listbox.insert(tk.END, tag + it["path"])

    # ---------- 上传 ----------
    def _parse_rate(self) -> tuple[float | None, str | None]:
        text = self.speed_var.get().strip()
        if not text:
            return 0.0, None
        try:
            value = float(text)
        except ValueError:
            return None, "限速值必须是数字（0 表示不限速）"
        if not math.isfinite(value) or value < 0:
            return None, "限速值不能为负数"
        if value == 0:
            return 0.0, None
        unit = self.speed_unit_var.get()
        return value * (1024 * 1024 if unit == "MB/s" else 1024), None

    def _start_upload(self) -> None:
        if self.uploading and not self._resume_pending:
            return
        if not self.items:
            messagebox.showwarning("提示", "请先添加要上传的文件或文件夹", parent=self)
            return
        prof = self._get_active_profile()
        if not prof:
            messagebox.showwarning(
                "提示", "当前没有选中的目标配置，请在上方下拉列表选择或点击 管理配置...", parent=self
            )
            return
        prof = dict(prof)
        if (
            self._resume_record_path
            and os.path.isfile(self._resume_record_path)
            and self._resume_target_identity
        ):
            selected_identity = {
                "host": str(prof.get("host") or "").strip().lower(),
                "port": str(prof.get("port") or "22").strip(),
                "user": str(prof.get("user") or "").strip(),
                "remote": str(prof.get("remote") or "").strip().replace("\\", "/"),
            }
            if selected_identity != self._resume_target_identity:
                messagebox.showwarning(
                    "续传目标不匹配",
                    "当前恢复记录属于另一台目标机器或远程目录。请选择原目标配置；"
                    "如果要改传到其他目标，请先取消当前续传任务。",
                    parent=self,
                )
                return
        if not prof.get("host") or not prof.get("user"):
            messagebox.showwarning("提示", "目标配置不完整，请在 管理配置... 中补全主机和用户名", parent=self)
            return
        rate, err = self._parse_rate()
        if err is not None:
            messagebox.showwarning("提示", err, parent=self)
            return
        assert rate is not None

        # 在主线程完成所有 Tk 变量与共享状态的快照，工作线程不访问 Tk
        is_resume = self._resume_pending
        items = [dict(it) for it in self.items]
        self.cancel_flag.clear()
        self.pause_flag.clear()
        self.pause_ack_event.clear()
        self.paused = False
        self._resume_pending = False
        if not is_resume:
            self._last_progress = None
        self.uploading = True
        self._set_busy(True)
        if not is_resume:
            self.progress["value"] = 0
        self.status_var.set("正在继续上传 ..." if is_resume else "正在准备 ...")
        threading.Thread(
            target=self._upload_thread, args=(prof, items, rate), daemon=True, name="upload"
        ).start()

    def _upload_thread(self, prof: dict[str, Any], items: list[dict[str, Any]], rate: float) -> None:
        q = self.msg_q

        def log(msg: str) -> None:
            q.put(("log", msg))

        def progress(info: ProgressInfo) -> None:
            q.put(("progress", info))

        try:
            plan = build_plan(items)
            summary = upload_files(
                prof,
                plan,
                known_hosts_path=self.store.known_hosts_path,
                rate_bps=rate,
                cancel_event=self.cancel_flag,
                pause_event=self.pause_flag,
                pause_ack_event=self.pause_ack_event,
                log=log,
                progress=progress,
                checkpoint_dir=os.path.join(self.store.app_dir, "upload-resume"),
                resume_metadata={
                    "target": {
                        "name": str(prof.get("name") or ""),
                        "host": str(prof.get("host") or ""),
                        "port": str(prof.get("port") or "22"),
                        "user": str(prof.get("user") or ""),
                        "remote": str(prof.get("remote") or ""),
                    },
                    "items": [
                        {
                            "path": os.path.abspath(str(item["path"])),
                            "is_dir": bool(item["is_dir"]),
                        }
                        for item in items
                    ],
                },
            )
        except Exception as exc:
            q.put(("done", None, format_ssh_error(exc)))
        else:
            q.put(("done", summary, None))

    def _cancel_upload(self) -> None:
        if not self.uploading:
            return
        if self._resume_pending:
            if not messagebox.askyesno(
                "取消续传",
                "确定取消这条续传任务吗？\n本地检查点将删除，服务器上的临时文件可能需要手动清理。",
                parent=self,
            ):
                return
            if self._resume_record_path:
                try:
                    os.remove(self._resume_record_path)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    messagebox.showerror("取消失败", f"无法删除续传检查点：{exc}", parent=self)
                    return
            self._resume_record_path = None
            self._resume_target_identity = None
            self.uploading = False
            self.paused = False
            self._resume_pending = False
            self.pause_flag.clear()
            self.cancel_flag.clear()
            self.progress["value"] = 0
            self._set_busy(False)
            self.status_var.set("已取消续传任务")
            self._append_log("已取消续传任务并删除本地检查点；服务器临时文件可能仍然保留")
            return
        self.cancel_flag.set()
        self.cancel_btn.config(state=tk.DISABLED, text="正在取消...")
        self.pause_btn.config(state=tk.DISABLED)
        self.status_var.set("正在取消上传 ...")
        self._append_log("正在取消 ...")

    def _on_close(self) -> None:
        if self.uploading and not self.paused:
            messagebox.showwarning(
                "提示",
                "正在上传，请先点击“暂停上传”或“取消上传”，然后再关闭程序。",
                parent=self,
            )
            return
        if (
            self.uploading
            and self.paused
            and not self._resume_pending
            and not self.pause_ack_event.is_set()
        ):
            if not self._close_waiting_for_pause:
                self._close_waiting_for_pause = True
                self.status_var.set("正在保存续传检查点，请稍候...")
                self.after(50, self._finish_close_after_pause)
            return
        self._confirm_close()

    def _finish_close_after_pause(self) -> None:
        if (
            self.uploading
            and self.paused
            and not self._resume_pending
            and not self.pause_ack_event.is_set()
        ):
            self.after(50, self._finish_close_after_pause)
            return
        self._close_waiting_for_pause = False
        self._confirm_close()

    def _confirm_close(self) -> None:
        if self.uploading:
            prompt = "当前上传已暂停。确定退出程序吗？续传进度会保留，下次启动可继续上传。"
        elif self._resume_record_path and os.path.isfile(self._resume_record_path):
            prompt = "还有待续传任务。确定退出程序吗？续传记录会保留。"
        else:
            prompt = "确定退出程序吗？"
        if not ask_centered_confirmation(self, "确认退出", prompt):
            return
        if self._drop_target is not None:
            self._drop_target.close()
        self.destroy()


def main() -> None:
    set_windows_app_user_model_id()
    app = UploaderApp()
    app.mainloop()
