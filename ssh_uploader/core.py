"""SSH/SFTP 上传核心逻辑（不依赖 Tkinter，便于测试与复用）。"""

from __future__ import annotations

import base64
import errno
import hashlib
import json
import os
import posixpath
import socket
import stat
import tempfile
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable

import paramiko

from . import DEFAULT_REMOTE_DIR

CHUNK_SIZE = 32 * 1024
DEFAULT_TIMEOUT = 15.0
PROGRESS_INTERVAL = 0.1
SPEED_WINDOW = 3.0  # 进度里的速度/剩余时间按最近约 3 秒的滑动窗口计算
PART_SUFFIX = ".uploading"
TIMESTAMP_FORMAT = "%Y%m%d%H%M%S"
KEEPALIVE_SECONDS = 30
# 大文件分段并行上传：达到该大小的文件拆成若干块，由多条独立 SSH/SFTP 连接并行写入
# 同一个远程临时文件的不同偏移；全局限速器共享，合计速率不超过设定上限。
PARALLEL_MIN_FILE_SIZE = 8 * 1024 * 1024
PARALLEL_BLOCK_SIZE = 2 * 1024 * 1024
MAX_PARALLEL_CONNECTIONS = 10
# 限速时单次写入约 0.1 秒的数据量，避免低速下首次写入等待过久、进度和取消响应迟钝
RATE_CHUNK_SECONDS = 0.1
# SFTP 通道读写超时：避免连接半开/服务器无响应时 Paramiko 调用无限阻塞（取消仍会主动中断连接）
SFTP_IO_TIMEOUT = 5.0
CHECKPOINT_INTERVAL = 1024 * 1024

LogFn = Callable[[str], None]
ProgressFn = Callable[["ProgressInfo"], None]


# ---------------------------------------------------------------------------
# 异常
# ---------------------------------------------------------------------------
class UploadError(Exception):
    """可直接展示给用户的上传/配置错误。"""


class UploadCancelled(Exception):
    """用户取消上传。"""


class _ParallelUploadError(Exception):
    """并行上传尝试失败；disable_parallel 表示应在本任务后续文件中禁用并行。"""

    def __init__(self, cause: BaseException, *, disable_parallel: bool):
        super().__init__(str(cause))
        self.cause = cause
        self.disable_parallel = disable_parallel


class UnknownHostKeyError(UploadError):
    """服务器主机密钥不在 known_hosts 中，且当前配置不允许自动信任。"""

    def __init__(self, hostname: str, key: paramiko.PKey):
        self.hostname = hostname
        self.key = key
        self.fingerprint = host_key_fingerprint(key)
        super().__init__(
            f"服务器 {hostname} 的主机密钥不在 known_hosts 中（{key.get_name()} {self.fingerprint}）"
        )


# ---------------------------------------------------------------------------
# 通用格式化
# ---------------------------------------------------------------------------
def fmt_size(n: float) -> str:
    """把字节数格式化为易读字符串。"""
    n = float(n)
    sign = "-" if n < 0 else ""
    n = abs(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            if unit == "B":
                return f"{sign}{int(round(n))} B"
            return f"{sign}{n:.1f} {unit}"
        n /= 1024
    return f"{sign}{n:.1f} TB"  # pragma: no cover


def fmt_duration(seconds: float | None) -> str:
    """把秒数格式化为 mm:ss 或 h:mm:ss；None/负数返回 --:--。"""
    if seconds is None or seconds != seconds or seconds < 0:
        return "--:--"
    total = int(round(seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def host_key_fingerprint(key: paramiko.PKey) -> str:
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def resolve_auth_mode(profile: dict[str, Any]) -> str:
    return "key" if profile["auth_mode"] == "key" else "password"


def auth_label(profile: dict[str, Any]) -> str:
    return "私钥" if resolve_auth_mode(profile) == "key" else "密码"


def format_ssh_error(exc: BaseException) -> str:
    """把底层异常转换为面向用户的中文错误说明。"""
    if isinstance(exc, UploadCancelled):
        return "已取消上传"
    if isinstance(exc, UnknownHostKeyError):
        return (
            f"{exc}。\n该主机尚未被信任：可勾选配置中的“首次连接时信任并保存主机密钥”后重试，"
            "或先手动把服务器主机密钥写入 known_hosts。"
        )
    if isinstance(exc, paramiko.BadHostKeyException):
        return (
            f"主机密钥校验失败：{exc.hostname} 的主机密钥与已知记录不一致"
            f"（收到 {host_key_fingerprint(exc.key)}，已知记录为 {host_key_fingerprint(exc.expected_key)}）。\n"
            "可能存在中间人攻击；若确认服务器重装或更换了密钥，"
            "请从 known_hosts 中删除对应条目后重试。"
        )
    if isinstance(exc, paramiko.PasswordRequiredException):
        return f"私钥已加密，需要提供正确的私钥口令（{exc}）"
    if isinstance(exc, paramiko.AuthenticationException):
        return f"认证失败：{exc}\n请检查用户名、密码或私钥及口令是否正确。"
    if isinstance(exc, socket.gaierror):
        return f"无法解析主机名：{exc}"
    if isinstance(exc, ConnectionRefusedError):
        return "连接被拒绝，请检查主机地址、端口以及服务器 SSH 服务是否开启。"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "连接超时，请检查网络、主机地址和端口。"
    if isinstance(exc, FileNotFoundError):
        return f"本地文件不存在：{exc}"
    if isinstance(exc, paramiko.SSHException):
        return f"SSH 错误：{exc}"
    if isinstance(exc, UploadError):
        return str(exc)
    if isinstance(exc, OSError):
        return f"网络或文件错误：{exc}"
    return f"{type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# 上传计划
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PlannedFile:
    local_path: str
    remote_rel: str
    size: int


@dataclass
class UploadPlan:
    dirs: list[str] = field(default_factory=list)
    files: list[PlannedFile] = field(default_factory=list)
    duplicates: list[str] = field(default_factory=list)

    @property
    def total_bytes(self) -> int:
        return sum(f.size for f in self.files)


def _clean_rel(value: str) -> str:
    value = value.replace("\\", "/")
    return "/".join(p for p in value.split("/") if p not in ("", "."))


def _join_rel(*parts: str) -> str:
    cleaned = [_clean_rel(p) for p in parts if p]
    return "/".join(p for p in cleaned if p)


def build_plan(items: list[dict[str, Any]]) -> UploadPlan:
    """把界面上的待上传项展开为目录列表和文件列表。

    文件夹项会保留文件夹名作为远程路径前缀；重复的远程路径只保留第一个；
    本地文件缺失时抛出 UploadError，而不是在上传中途失败。
    """
    plan = UploadPlan()
    dir_seen: set[str] = set()
    rel_seen: set[str] = set()
    missing: list[str] = []

    def add_dir(rel: str) -> None:
        rel = _clean_rel(rel)
        if rel and rel not in dir_seen:
            dir_seen.add(rel)
            plan.dirs.append(rel)

    def add_file(local_path: str, rel: str) -> None:
        rel = _clean_rel(rel)
        if not rel:
            return
        if rel in rel_seen:
            plan.duplicates.append(rel)
            return
        try:
            st = os.stat(local_path)
        except OSError:
            missing.append(local_path)
            return
        if not stat.S_ISREG(st.st_mode):
            return
        rel_seen.add(rel)
        plan.files.append(PlannedFile(local_path=local_path, remote_rel=rel, size=st.st_size))

    for item in items:
        path = str(item.get("path") or "")
        if not path:
            continue
        if item.get("is_dir"):
            if not os.path.isdir(path):
                missing.append(path)
                continue
            base = os.path.basename(os.path.normpath(path))
            if base in (".", ".."):
                base = ""
            if base:
                add_dir(base)

            def on_walk_error(err: OSError) -> None:
                missing.append(f"{err.filename}（{err.strerror}）")

            for root, subdirs, filenames in os.walk(path, onerror=on_walk_error):
                subdirs.sort()
                filenames.sort()
                rel_root = os.path.relpath(root, path)
                rel_root = "" if rel_root == "." else rel_root
                for d in subdirs:
                    add_dir(_join_rel(base, rel_root, d))
                for fn in filenames:
                    add_file(os.path.join(root, fn), _join_rel(base, rel_root, fn))
        else:
            add_file(path, os.path.basename(os.path.normpath(path)))

    if missing:
        shown = "\n".join(missing[:10])
        more = f"\n... 另有 {len(missing) - 10} 个文件" if len(missing) > 10 else ""
        raise UploadError(f"以下本地文件不存在或无法读取：\n{shown}{more}")
    return plan


# ---------------------------------------------------------------------------
# 远程路径处理
# ---------------------------------------------------------------------------
def normalize_remote_dir(path: str | None) -> str:
    return str(path or "").strip().replace("\\", "/")


def remote_join(base: str, rel: str) -> str:
    """拼接远程目录与相对路径。

    base 为空时返回相对路径（相对登录用户的主目录）；base 为 "/" 时返回绝对路径；
    base 为 "~" 或 "~/xxx" 时保留前缀，由 expand_remote_dir 在连接后展开。
    """
    base = normalize_remote_dir(base).strip()
    rel = normalize_remote_dir(rel).strip("/")
    if not rel:
        if base == "/":
            return "/"
        return base.rstrip("/")
    if not base:
        return rel
    if base == "/":
        return "/" + rel
    return f"{base.rstrip('/')}/{rel}"


def expand_remote_dir(sftp: Any, remote_base: str) -> str:
    """把 "~" / "~/xxx" 展开为服务器上的绝对路径，其余原样返回。"""
    base = normalize_remote_dir(remote_base).strip()
    if base == "~" or base.startswith("~/"):
        try:
            home = sftp.normalize(".")
        except OSError:
            return base
        home = str(home or "/").rstrip("/")
        if base == "~":
            return home or "/"
        return home + base[1:]
    return base


def ensure_remote_dir(sftp: Any, path: str, cache: set[str] | None = None) -> None:
    """逐级确保远程目录存在；cache 用于避免重复 stat/mkdir。"""
    raw = normalize_remote_dir(path)
    if not raw or raw in (".", "/"):
        return
    absolute = raw.startswith("/")
    parts = [p for p in raw.split("/") if p and p != "."]
    cur = ""
    for part in parts:
        if cur:
            cur = cur + "/" + part
        else:
            cur = ("/" + part) if absolute else part
        if cache is not None and cur in cache:
            continue
        attrs = None
        try:
            attrs = sftp.stat(cur)
        except OSError:
            try:
                sftp.mkdir(cur)
            except OSError as exc:
                try:
                    attrs = sftp.stat(cur)
                except OSError:
                    raise UploadError(f"无法创建远程目录 {cur}：{exc}") from exc
        if attrs is not None and not stat.S_ISDIR(attrs.st_mode):
            raise UploadError(f"远程路径已存在但不是目录：{cur}")
        if cache is not None:
            cache.add(cur)


def _remove_quietly(sftp: Any, path: str) -> None:
    try:
        sftp.remove(path)
    except Exception:
        pass


def _close_quietly(obj: Any) -> None:
    try:
        obj.close()
    except Exception:
        pass


def _open_sftp_session(client: paramiko.SSHClient, timeout: float = DEFAULT_TIMEOUT) -> Any:
    """打开 SFTP 会话并设置通道读写超时，防止半开连接下无限阻塞。"""
    session = client.open_sftp()
    try:
        io_timeout = max(1.0, min(float(timeout), SFTP_IO_TIMEOUT))
        session.sock.settimeout(io_timeout)
    except BaseException:
        _close_quietly(session)
        raise
    return session


def format_timestamp(timestamp: float | None = None) -> str:
    """返回 YYYYMMDDHHMMSS 格式的本地时间戳。"""
    if timestamp is None:
        timestamp = time.time()
    return time.strftime(TIMESTAMP_FORMAT, time.localtime(timestamp))


def timestamped_remote_path(remote_path: str, timestamp: str | None = None) -> str:
    """在完整文件名后追加 .YYYYMMDDHHMMSS 时间戳。

    a.txt -> a.txt.20261225143005；a.tar.gz -> a.tar.gz.20261225143005；
    无扩展名的文件 -> name.20261225143005。
    """
    directory, name = posixpath.split(remote_path)
    if name in ("", ".", ".."):
        return remote_path
    stamp = timestamp or format_timestamp()
    renamed = f"{name}.{stamp}"
    return posixpath.join(directory, renamed) if directory else renamed


def _remote_exists(sftp: Any, path: str) -> bool:
    """判断远程路径是否存在（lstat 优先，避免悬空符号链接被误判为不存在）。"""
    lstat = getattr(sftp, "lstat", None)
    probe = lstat if callable(lstat) else sftp.stat
    try:
        probe(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if getattr(exc, "errno", None) == errno.ENOENT:
            return False
        raise
    return True


def resolve_remote_target(
    sftp: Any, remote_path: str, *, timestamp: str | None = None
) -> tuple[str, bool]:
    """目标已存在时返回追加时间戳且不冲突的新路径，否则原样返回。

    返回 (最终远程路径, 是否重命名)。若带时间戳的名称仍冲突（例如同一秒内
    多次上传或此前已生成过同名文件），继续追加 _2、_3 ... 直到不冲突。
    """
    if not _remote_exists(sftp, remote_path):
        return remote_path, False
    stamp = timestamp or format_timestamp()
    candidate = timestamped_remote_path(remote_path, stamp)
    suffix = 2
    while _remote_exists(sftp, candidate):
        candidate = timestamped_remote_path(remote_path, f"{stamp}_{suffix}")
        suffix += 1
    return candidate, True


def _resolve_staging_path(sftp: Any, remote_path: str, timestamp: str) -> str:
    """为每次上传分配带时间戳且未被占用的暂存目标路径。"""
    suffix = 1
    while True:
        stamp = timestamp if suffix == 1 else f"{timestamp}_{suffix}"
        candidate = timestamped_remote_path(remote_path, stamp)
        if not _remote_exists(sftp, candidate) and not _remote_exists(
            sftp, candidate + PART_SUFFIX
        ):
            return candidate
        suffix += 1


def _commit_uploaded_file(
    sftp: Any,
    tmp_path: str,
    requested_path: str,
    staging_path: str,
    timestamp: str,
    before_commit: Callable[[str], None] | None = None,
) -> str:
    """完成上传时优先使用原名，否则保留唯一时间戳名；不主动覆盖目标。"""
    candidate = requested_path if not _remote_exists(sftp, requested_path) else staging_path
    while True:
        if candidate != requested_path and _remote_exists(sftp, candidate):
            candidate = _resolve_staging_path(sftp, requested_path, timestamp)
        if before_commit is not None:
            before_commit(candidate)
        try:
            # SFTP rename 不替换已存在的目标；目标在检查后被并发创建时，改用时间戳名。
            sftp.rename(tmp_path, candidate)
            return candidate
        except OSError:
            if _remote_exists(sftp, candidate):
                candidate = _resolve_staging_path(sftp, requested_path, timestamp)
                continue
            raise


def _relative_to_base(base: str, path: str) -> str:
    base = base.rstrip("/")
    if base:
        prefix = base + "/"
        return path[len(prefix):] if path.startswith(prefix) else path
    return path[1:] if path.startswith("/") else path


# ---------------------------------------------------------------------------
# 限速
# ---------------------------------------------------------------------------
class RateLimiter:
    """按预约发送时刻限速；线程安全，等待期间可被 cancel_event 立即打断。

    consume(n) 为 n 字节预约下一个可发送时刻，并等待到该时刻（调用方应在写入前调用）。
    多个线程共享时按预约顺序依次发送，合计速率不超过设定值；空闲或建立连接期间不累计
    “额度”，因此不会在停顿后突发超速。
    """

    def __init__(self, bytes_per_sec: float = 0.0, clock: Callable[[], float] = time.monotonic):
        self.rate = max(0.0, float(bytes_per_sec or 0.0))
        self._clock = clock
        self._next: float | None = None
        self._lock = threading.Lock()

    def start(self) -> None:
        with self._lock:
            self._next = self._clock()

    def consume(self, n: int, cancel_event: threading.Event | None = None) -> None:
        if self.rate <= 0 or n <= 0:
            return
        if cancel_event is not None and cancel_event.is_set():
            raise UploadCancelled()
        with self._lock:
            now = self._clock()
            base = self._next if self._next is not None else now
            if base < now:
                base = now
            target = base + n / self.rate
            self._next = target
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise UploadCancelled()
            delay = target - self._clock()
            if delay <= 0:
                return
            step = min(delay, 0.2)
            if cancel_event is not None:
                cancel_event.wait(step)
            else:
                time.sleep(step)


class _AnyEvent:
    """把多个 Event 合并成一个等待对象：任意一个被置位即视为已停止。"""

    def __init__(self, *events: threading.Event):
        self._events = events

    def is_set(self) -> bool:
        return any(e.is_set() for e in self._events)

    def wait(self, timeout: float | None = None) -> bool:
        deadline = None if timeout is None else time.monotonic() + timeout
        while not self.is_set():
            step = 0.05
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                step = min(remaining, step)
            self._events[0].wait(step)
        return True


def _check_cancel(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise UploadCancelled()


class _PauseGate:
    """线程安全的暂停闸门：暂停时阻塞调用线程，继续后放行，取消时抛出 UploadCancelled。

    同时累计暂停时长，供进度耗时统计剔除暂停时间；多个并行上传线程共享同一实例。
    """

    def __init__(
        self,
        pause_event: threading.Event | None,
        cancel_event: threading.Event | None,
        clock: Callable[[], float],
        pause_ack_event: threading.Event | None = None,
    ):
        self.pause_event = pause_event
        self.cancel_event = cancel_event
        self.pause_ack_event = pause_ack_event
        self._clock = clock
        self._lock = threading.Lock()
        self._paused_since: float | None = None
        self._paused_total = 0.0
        self._ever_paused = False
        self._pause_participants = 1
        self._paused_threads: set[threading.Thread] = set()
        self._finished_threads: set[threading.Thread] = set()

    def set_pause_participants(self, count: int) -> None:
        with self._lock:
            self._pause_participants = max(1, int(count))
            self._paused_threads.clear()
            self._finished_threads.clear()
            self._update_pause_ack_locked()

    def participant_finished(self) -> None:
        with self._lock:
            self._finished_threads.add(threading.current_thread())
            self._update_pause_ack_locked()

    def _update_pause_ack_locked(self) -> None:
        if self.pause_ack_event is None:
            return
        if self.pause_event is None or not self.pause_event.is_set():
            self.pause_ack_event.clear()
            return
        ready = len(self._paused_threads | self._finished_threads) >= self._pause_participants
        if ready:
            self.pause_ack_event.set()

    def paused_ever(self) -> bool:
        with self._lock:
            return self._ever_paused

    def paused_seconds(self) -> float:
        with self._lock:
            total = self._paused_total
            if self._paused_since is not None:
                total += max(0.0, self._clock() - self._paused_since)
            return total

    def _close_pause_interval(self) -> None:
        with self._lock:
            if self._paused_since is None:
                return
            self._paused_total += max(0.0, self._clock() - self._paused_since)
            self._paused_since = None

    def wait(
        self,
        abort_event: threading.Event | None = None,
        on_pause: Callable[[], None] | None = None,
    ) -> None:
        """若已暂停则等待继续；取消立即抛出；abort_event 置位时安静返回。"""
        _check_cancel(self.cancel_event)
        if self.pause_event is None or not self.pause_event.is_set():
            if self._paused_since is not None:
                self._close_pause_interval()
            return
        thread = threading.current_thread()
        pause_callback_done = False
        while self.pause_event.is_set():
            _check_cancel(self.cancel_event)
            if abort_event is not None and abort_event.is_set():
                # 其他连接出错导致中止：结束暂停计时后由调用方按 stop 退出
                self._close_pause_interval()
                return
            if not pause_callback_done and on_pause is not None:
                on_pause()
                pause_callback_done = True
            now = self._clock()
            with self._lock:
                self._ever_paused = True
                if self._paused_since is None:
                    self._paused_since = now
                self._paused_threads.add(thread)
                self._update_pause_ack_locked()
            # 休眠片段保持很短，暂停期间点击取消也能迅速响应
            if self.cancel_event is not None:
                self.cancel_event.wait(0.02)
            else:
                time.sleep(0.02)
        with self._lock:
            self._paused_threads.discard(thread)
            self._update_pause_ack_locked()
        self._close_pause_interval()


class _ConnectionAborts:
    """记录本次上传的 SSH 连接，取消时从独立线程强制关闭以打断阻塞的 Paramiko I/O。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._clients: list[paramiko.SSHClient] = []
        self._aborted = False

    def add(self, client: paramiko.SSHClient) -> None:
        with self._lock:
            if not self._aborted:
                self._clients.append(client)
                return
        self._close_client(client)

    def abort(self) -> None:
        with self._lock:
            self._aborted = True
            clients = list(self._clients)
            self._clients.clear()
        for client in clients:
            self._close_client(client)

    @staticmethod
    def _close_client(client: paramiko.SSHClient) -> None:
        try:
            transport = client.get_transport()
            if transport is not None:
                transport.close()
        except Exception:
            pass
        try:
            client.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# SSH 连接与主机密钥校验
# ---------------------------------------------------------------------------
def ssh_connect_kwargs(profile: dict[str, Any], timeout: float = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """根据配置生成 paramiko.connect 参数，禁用无关的 agent/本地密钥尝试。"""
    host = str(profile.get("host") or "").strip()
    user = str(profile.get("user") or "").strip()
    if not host or not user:
        raise UploadError("配置不完整：请填写主机地址和用户名")
    port_text = str(profile.get("port") or "22").strip() or "22"
    try:
        port = int(port_text)
    except ValueError as exc:
        raise UploadError(f"端口号无效：{port_text!r}") from exc
    if not 1 <= port <= 65535:
        raise UploadError(f"端口号超出范围（1-65535）：{port}")

    kwargs: dict[str, Any] = {
        "hostname": host,
        "port": port,
        "username": user,
        "timeout": timeout,
        "banner_timeout": timeout,
        "auth_timeout": timeout,
        "allow_agent": False,
        "look_for_keys": False,
    }
    if resolve_auth_mode(profile) == "key":
        key_path = os.path.expanduser(str(profile.get("key_path") or "").strip())
        if not key_path:
            raise UploadError("已选择公钥免密登录，但未指定私钥路径")
        if not os.path.isfile(key_path):
            raise UploadError(f"私钥文件不存在：{key_path}")
        kwargs["key_filename"] = key_path
        key_pass = profile.get("key_pass") or ""
        if key_pass:
            kwargs["passphrase"] = key_pass
    else:
        kwargs["password"] = profile.get("password") or ""
    return kwargs


def _save_host_keys(host_keys: paramiko.HostKeys, path: str) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".known_hosts-", dir=directory)
    os.close(fd)
    try:
        host_keys.save(tmp_path)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise


class _TOFUPolicy(paramiko.MissingHostKeyPolicy):
    """未知主机密钥策略：允许时信任并保存（TOFU），否则拒绝并抛出带指纹的错误。"""

    def __init__(
        self,
        app_keys: paramiko.HostKeys,
        save_path: str,
        allow_new: bool,
        log: LogFn | None = None,
    ):
        self._app_keys = app_keys
        self._save_path = save_path
        self._allow_new = allow_new
        self._log = log or (lambda _msg: None)

    def missing_host_key(self, client: paramiko.SSHClient, hostname: str, key: paramiko.PKey) -> None:
        if not self._allow_new:
            raise UnknownHostKeyError(hostname, key)
        client.get_host_keys().add(hostname, key.get_name(), key)
        self._app_keys.add(hostname, key.get_name(), key)
        self._log(
            f"首次连接 {hostname}，已信任并记录主机密钥 {key.get_name()} {host_key_fingerprint(key)}"
        )
        if not self._save_path:
            return
        try:
            _save_host_keys(self._app_keys, self._save_path)
        except OSError as exc:
            self._log(f"警告：无法保存主机密钥到 {self._save_path}：{exc}")


def connect_ssh(
    profile: dict[str, Any],
    *,
    known_hosts_path: str,
    timeout: float = DEFAULT_TIMEOUT,
    log: LogFn | None = None,
) -> paramiko.SSHClient:
    """建立 SSH 连接，校验主机密钥并设置心跳保活。失败时抛出原始异常。"""
    log = log or (lambda _msg: None)
    kwargs = ssh_connect_kwargs(profile, timeout)

    app_keys = paramiko.HostKeys()
    if known_hosts_path and os.path.exists(known_hosts_path):
        try:
            app_keys.load(known_hosts_path)
        except (OSError, paramiko.SSHException) as exc:
            log(f"警告：无法读取 {known_hosts_path}：{exc}")

    client = paramiko.SSHClient()
    try:
        client.load_system_host_keys()
    except Exception as exc:  # 系统 known_hosts 不可读不应阻止启动
        log(f"警告：无法读取系统 known_hosts：{exc}")
    # 按“主机 -> 密钥类型”逐项合并，避免应用 known_hosts 覆盖系统记录里的其他密钥类型
    try:
        for hostname, keys in app_keys.items():
            for key_type, key in keys.items():
                client.get_host_keys().add(hostname, key_type, key)
    except Exception:
        pass
    client.set_missing_host_key_policy(
        _TOFUPolicy(app_keys, known_hosts_path, bool(profile["trust_new_host"]), log)
    )
    try:
        client.connect(**kwargs)
    except BaseException:
        try:
            client.close()
        except Exception:
            pass
        raise
    transport = client.get_transport()
    if transport is not None:
        transport.set_keepalive(KEEPALIVE_SECONDS)
    return client


def test_connection(
    profile: dict[str, Any],
    *,
    known_hosts_path: str,
    timeout: float = 8.0,
    log: LogFn | None = None,
) -> None:
    """测试连接；成功时通过 log 输出服务器主机密钥指纹，失败抛出异常。"""
    log = log or (lambda _msg: None)
    log(
        f"正在测试连接（{auth_label(profile)}）"
        f"{profile.get('user')}@{profile.get('host')}:{profile.get('port') or '22'} ..."
    )
    ssh = connect_ssh(profile, known_hosts_path=known_hosts_path, timeout=timeout, log=log)
    try:
        transport = ssh.get_transport()
        if transport is not None:
            key = transport.get_remote_server_key()
            log(f"连接成功（主机密钥 {key.get_name()} {host_key_fingerprint(key)}）")
        else:
            log("连接成功")
    finally:
        try:
            ssh.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 上传
# ---------------------------------------------------------------------------
@dataclass
class ProgressInfo:
    done_bytes: int
    total_bytes: int
    current_file: str = ""
    file_done: int = 0
    file_size: int = 0
    speed_bps: float = 0.0
    eta_seconds: float | None = None
    elapsed_seconds: float = 0.0
    file_index: int = 0
    file_count: int = 0

    @property
    def fraction(self) -> float:
        if self.total_bytes <= 0:
            return 1.0
        return max(0.0, min(1.0, self.done_bytes / self.total_bytes))


@dataclass
class UploadSummary:
    total_files: int = 0
    total_bytes: int = 0
    uploaded: int = 0
    uploaded_bytes: int = 0
    elapsed: float = 0.0
    cancelled: bool = False
    failed: list[tuple[str, str]] = field(default_factory=list)
    duplicates: list[str] = field(default_factory=list)
    renamed: list[tuple[str, str]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.cancelled and not self.failed


def _upload_job_key(profile: dict[str, Any], remote_base: str, plan: UploadPlan) -> str:
    """生成不含凭据的任务标识；文件大小和修改时间变化时视为新任务。"""
    files = []
    for item in plan.files:
        try:
            st = os.stat(item.local_path)
            mtime_ns = st.st_mtime_ns
            if st.st_size != item.size:
                raise UploadError(f"本地文件在准备上传时发生变化：{item.local_path}")
            size = item.size
        except OSError:
            mtime_ns = None
            size = item.size
        files.append(
            {
                "path": os.path.normcase(os.path.abspath(item.local_path)),
                "remote": item.remote_rel,
                "size": size,
                "mtime_ns": mtime_ns,
            }
        )
    identity = {
        "host": str(profile.get("host") or "").strip().lower(),
        "port": str(profile.get("port") or "22").strip(),
        "user": str(profile.get("user") or "").strip(),
        "remote_base": normalize_remote_dir(remote_base),
        "files": files,
    }
    encoded = json.dumps(identity, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _write_checkpoint(path: str, data: dict[str, Any]) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    data["updated_at"] = time.time()
    fd, tmp_path = tempfile.mkstemp(prefix=".upload-checkpoint-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, ensure_ascii=False, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise


def _sha256_local_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while True:
            data = stream.read(1024 * 1024)
            if not data:
                break
            digest.update(data)
    return digest.hexdigest()


def _sha256_remote_file(sftp: Any, path: str) -> str:
    digest = hashlib.sha256()
    with sftp.open(path, "rb") as stream:
        while True:
            data = stream.read(1024 * 1024)
            if not data:
                break
            digest.update(data)
    return digest.hexdigest()


def _read_checkpoint(path: str, job_key: str) -> dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as stream:
            data = json.load(stream)
    except FileNotFoundError:
        return {"version": 1, "job_key": job_key, "files": {}}
    except (OSError, ValueError) as exc:
        raise UploadError(f"无法读取续传检查点 {path}：{exc}") from exc
    if not isinstance(data, dict) or data.get("version") != 1 or data.get("job_key") != job_key:
        # 路径按任务标识区分；发现异常内容时不覆盖，避免误用或丢失已有进度。
        raise UploadError(f"续传检查点无效或与当前上传任务不匹配：{path}")
    files = data.get("files")
    if not isinstance(files, dict):
        raise UploadError(f"续传检查点格式无效：{path}")
    for key, entry in files.items():
        if (
            not isinstance(key, str)
            or not key.isdigit()
            or not isinstance(entry, dict)
            or entry.get("status") not in ("active", "committing", "done")
            or not isinstance(entry.get("remote_path"), str)
            or not isinstance(entry.get("offset"), int)
            or entry["offset"] < 0
            or (
                "final_path" in entry
                and not isinstance(entry["final_path"], str)
            )
            or (
                "sha256" in entry
                and (
                    not isinstance(entry["sha256"], str)
                    or len(entry["sha256"]) != 64
                    or any(char not in "0123456789abcdef" for char in entry["sha256"])
                )
            )
            or (
                "block_offsets" in entry
                and (
                    not isinstance(entry["block_offsets"], dict)
                    or any(
                        not isinstance(block, str)
                        or not block.isdigit()
                        or not isinstance(offset, int)
                        or offset < 0
                        for block, offset in entry["block_offsets"].items()
                    )
                )
            )
            or (
                "completed_blocks" in entry
                and (
                    not isinstance(entry["completed_blocks"], list)
                    or any(
                        not isinstance(block, int) or block < 0
                        for block in entry["completed_blocks"]
                    )
                )
            )
            or (
                "block_size" in entry
                and (
                    not isinstance(entry["block_size"], int)
                    or entry["block_size"] < 1
                )
            )
        ):
            raise UploadError(f"续传检查点内容无效：{path}")
    return data


def load_resume_records(checkpoint_dir: str) -> list[dict[str, Any]]:
    """读取包含任务快照的续传记录，按最近更新时间倒序返回。"""
    try:
        paths = [
            os.path.join(checkpoint_dir, name)
            for name in os.listdir(checkpoint_dir)
            if name.endswith(".json")
        ]
    except FileNotFoundError:
        return []
    records: list[dict[str, Any]] = []
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8") as stream:
                data = json.load(stream)
        except (OSError, ValueError):
            continue
        task = data.get("task") if isinstance(data, dict) else None
        if (
            not isinstance(data, dict)
            or data.get("version") != 1
            or not isinstance(data.get("job_key"), str)
            or not isinstance(data.get("files"), dict)
            or not isinstance(task, dict)
            or not isinstance(task.get("items"), list)
        ):
            continue
        records.append({"path": path, "checkpoint": data})
    def updated_at(record: dict[str, Any]) -> float:
        try:
            return float(record["checkpoint"].get("updated_at") or 0)
        except (TypeError, ValueError):
            return 0.0

    records.sort(key=updated_at, reverse=True)
    return records


def upload_with_sftp(
    sftp: Any,
    remote_base: str,
    plan: UploadPlan,
    *,
    summary: UploadSummary | None = None,
    rate_bps: float = 0.0,
    cancel_event: threading.Event | None = None,
    pause_event: threading.Event | None = None,
    log: LogFn | None = None,
    progress: ProgressFn | None = None,
    chunk_size: int = CHUNK_SIZE,
    clock: Callable[[], float] = time.monotonic,
    progress_interval: float = PROGRESS_INTERVAL,
    now: Callable[[], float] = time.time,
    open_extra_sftp: Callable[[], Any] | None = None,
    reconnect_sftp: Callable[[], Any] | None = None,
    active_tmp: list[str | None] | None = None,
    _pause_gate: _PauseGate | None = None,
    parallel_min_size: int = PARALLEL_MIN_FILE_SIZE,
    parallel_block_size: int = PARALLEL_BLOCK_SIZE,
    parallel_connections: int = MAX_PARALLEL_CONNECTIONS,
    checkpoint: dict[str, Any] | None = None,
    checkpoint_path: str | None = None,
    pause_ack_event: threading.Event | None = None,
) -> UploadSummary:
    """在已打开的 SFTP 会话上执行上传计划。

    目标位置已存在同名文件时不会覆盖，而是将上传文件重命名为
    "<原名><扩展名>.YYYYMMDDHHMMSS"；若该名称仍冲突则继续追加 _2、_3 ...
    每个文件先写入 "<最终目标>.uploading" 临时文件，完成后再替换最终目标文件；
    取消或单文件失败时会清理临时文件，不会留下半截的目标文件，也不会破坏已有文件。
    单个文件失败会记录到 summary.failed 并继续上传其余文件；取消时抛出 UploadCancelled。

    pause_event 置位时暂停上传（阻塞在写入循环中，保留连接与已写进度），清零后继续；
    暂停期间耗时统计不累计暂停时间，取消在暂停中同样立即生效。
    若提供 reconnect_sftp 且暂停后连接已断开，会重新连接并从头重传当前文件，
    之前已完成的文件不会重传。

    大文件（>= parallel_min_size）在提供 open_extra_sftp 时按块拆给多条独立
    SSH/SFTP 连接并行写入同一临时文件的不同偏移，像 Beyond Compare 一样用并发
    连接跑满带宽/限速上限；额外连接建立失败会自动退回已有连接继续上传。
    """
    log = log or (lambda _msg: None)
    if summary is None:
        summary = UploadSummary(
            total_files=len(plan.files),
            total_bytes=plan.total_bytes,
            duplicates=list(plan.duplicates),
        )

    base = expand_remote_dir(sftp, normalize_remote_dir(remote_base) or DEFAULT_REMOTE_DIR)
    log(f"远程目录：{base}")
    dir_cache: set[str] = set()
    gate = _pause_gate or _PauseGate(
        pause_event, cancel_event, clock, pause_ack_event=pause_ack_event
    )
    for rel_dir in plan.dirs:
        gate.wait()
        ensure_remote_dir(sftp, remote_join(base, rel_dir), dir_cache)

    checkpoint_files: dict[str, Any] = (
        checkpoint.setdefault("files", {}) if checkpoint is not None else {}
    )
    checkpoint_lock = threading.Lock()
    source_hashes: dict[int, str] = {}
    if checkpoint is not None:
        # A completed file must match both its size and content hash. Older
        # checkpoints without a hash are safely re-uploaded rather than trusted.
        changed_checkpoint = False
        for key, entry in checkpoint_files.items():
            if not isinstance(entry, dict) or entry.get("status") != "done":
                continue
            try:
                file_index = int(key)
            except (TypeError, ValueError):
                continue
            if not 0 <= file_index < len(plan.files):
                continue
            remote_path = entry.get("remote_path")
            try:
                source_hash = _sha256_local_file(plan.files[file_index].local_path)
            except OSError:
                source_hash = None
            if source_hash is not None:
                source_hashes[file_index] = source_hash
            try:
                attrs = (
                    sftp.stat(remote_path)
                    if isinstance(remote_path, str) and remote_path
                    else None
                )
            except OSError as exc:
                if not isinstance(exc, FileNotFoundError) and getattr(exc, "errno", None) != errno.ENOENT:
                    raise
                attrs = None
            expected_hash = entry.get("sha256")
            valid_remote = (
                attrs is None
                or not stat.S_ISREG(getattr(attrs, "st_mode", 0))
                or int(getattr(attrs, "st_size", -1)) != plan.files[file_index].size
                or not isinstance(expected_hash, str)
                or expected_hash != source_hash
            )
            if not valid_remote:
                valid_remote = _sha256_remote_file(sftp, remote_path) != expected_hash
            if valid_remote:
                entry["status"] = "active"
                entry["offset"] = 0
                entry.pop("remote_path", None)
                entry.pop("sha256", None)
                entry.pop("completed_blocks", None)
                entry.pop("block_size", None)
                changed_checkpoint = True
        if changed_checkpoint and checkpoint_path:
            _write_checkpoint(checkpoint_path, checkpoint)
    total = plan.total_bytes
    completed_indices = {
        int(key)
        for key, entry in checkpoint_files.items()
        if isinstance(entry, dict) and entry.get("status") == "done"
    }
    done = sum(plan.files[i].size for i in completed_indices if 0 <= i < len(plan.files))
    if summary.uploaded == 0 and summary.uploaded_bytes == 0 and completed_indices:
        summary.uploaded = len(completed_indices)
        summary.uploaded_bytes = done
    started = clock()
    last_emit = float("-inf")
    state = {"index": 0, "name": "", "file_done": 0, "file_size": 0}
    state_lock = threading.Lock()
    emit_lock = threading.Lock()
    speed_samples: deque[tuple[float, int]] = deque([(started, 0)])

    def emit(force: bool = False) -> None:
        nonlocal last_emit
        if progress is None:
            return
        with emit_lock:
            now = clock()
            if not force and now - last_emit < progress_interval:
                return
            last_emit = now
            with state_lock:
                done_now = done
                name = state["name"]
                file_done = state["file_done"]
                file_size = state["file_size"]
                file_index = state["index"]
                speed_samples.append((now, done_now))
                while len(speed_samples) > 1 and now - speed_samples[0][0] > SPEED_WINDOW:
                    speed_samples.popleft()
                base_time, base_done = speed_samples[0]
            elapsed = now - base_time
            speed = (
                (done_now - base_done) / elapsed
                if elapsed > 0 and done_now > base_done
                else 0.0
            )
            if done_now >= total:
                eta: float | None = 0.0
            elif speed > 0:
                eta = (total - done_now) / speed
            else:
                eta = None
            # 在 emit_lock 内调用，保证并行线程不会并发或乱序回调进度
            progress(
                ProgressInfo(
                    done_bytes=done_now,
                    total_bytes=total,
                    current_file=name,
                    file_done=file_done,
                    file_size=file_size,
                    speed_bps=speed,
                    eta_seconds=eta,
                    elapsed_seconds=max(0.0, now - started - gate.paused_seconds()),
                    file_index=file_index,
                    file_count=len(plan.files),
                )
            )

    limiter = RateLimiter(rate_bps, clock=clock)
    limiter.start()
    if not plan.files:
        emit(force=True)

    if rate_bps and rate_bps > 0:
        chunk_size = max(1, min(int(chunk_size), int(rate_bps * RATE_CHUNK_SECONDS)))

    def set_pipelined(dst: Any) -> None:
        # 管道化写入：连续发送多个 32KB 写请求而不用等待每个请求的确认，
        # 否则吞吐会被“32KB / 往返时延”卡死（高延迟链路下只有约 100KB/s）。
        fn = getattr(dst, "set_pipelined", None)
        if callable(fn):
            fn(True)

    def persist_checkpoint() -> None:
        if checkpoint is not None and checkpoint_path:
            _write_checkpoint(checkpoint_path, checkpoint)

    def upload_single(item: PlannedFile, tmp_path: str) -> None:
        nonlocal done
        file_index = state["index"] - 1
        entry = checkpoint_files.get(str(file_index), {}) if checkpoint is not None else {}
        offset = max(0, min(int(entry.get("offset") or 0), item.size))
        if offset:
            try:
                remote_size = int(sftp.stat(tmp_path).st_size)
                offset = min(offset, remote_size)
            except (OSError, AttributeError, TypeError, ValueError):
                offset = 0
        with state_lock:
            done += offset - state["file_done"]
            state["file_done"] = offset
        emit(force=True)
        with open(item.local_path, "rb") as src:
            src.seek(offset)
            mode = "r+" if offset else "wb"
            try:
                dst_context = sftp.open(tmp_path, mode)
            except OSError:
                if not offset:
                    raise
                # Some SFTP servers allow creating/truncating uploads but reject
                # read/write mode. In that case discard this file's resume offset
                # and safely restart it from the beginning.
                with state_lock:
                    done -= state["file_done"]
                    state["file_done"] = 0
                offset = 0
                src.seek(0)
                if checkpoint is not None:
                    entry["offset"] = 0
                    entry.pop("completed_blocks", None)
                    entry.pop("block_offsets", None)
                    entry.pop("block_size", None)
                    checkpoint_files[str(file_index)] = entry
                    persist_checkpoint()
                log(f"服务器不支持从断点继续写入，改为从头上传：{item.remote_rel}")
                dst_context = sftp.open(tmp_path, "wb")
            with dst_context as dst:
                if offset:
                    dst.seek(offset)
                set_pipelined(dst)

                def checkpoint_on_pause() -> None:
                    flush = getattr(dst, "flush", None)
                    if callable(flush):
                        flush()
                    with state_lock:
                        current_offset = state["file_done"]
                    if checkpoint is not None:
                        entry["status"] = "active"
                        entry["remote_path"] = tmp_path[: -len(PART_SUFFIX)]
                        entry["offset"] = current_offset
                        checkpoint_files[str(file_index)] = entry
                        persist_checkpoint()

                while True:
                    gate.wait(on_pause=checkpoint_on_pause)
                    data = src.read(chunk_size)
                    if not data:
                        break
                    n = len(data)
                    limiter.consume(n, cancel_event)
                    gate.wait(on_pause=checkpoint_on_pause)
                    dst.write(data)
                    with state_lock:
                        done += n
                        state["file_done"] += n
                        current_offset = state["file_done"]
                    if checkpoint is not None:
                        entry["status"] = "active"
                        entry["remote_path"] = tmp_path[: -len(PART_SUFFIX)]
                        if current_offset - int(entry.get("offset") or 0) >= CHECKPOINT_INTERVAL:
                            flush = getattr(dst, "flush", None)
                            if callable(flush):
                                flush()
                            entry["offset"] = current_offset
                            checkpoint_files[str(file_index)] = entry
                            persist_checkpoint()
                    emit()
                if checkpoint is not None:
                    flush = getattr(dst, "flush", None)
                    if callable(flush):
                        flush()
                    truncate = getattr(dst, "truncate", None)
                    if callable(truncate):
                        truncate(item.size)
                    entry["offset"] = item.size
                    entry["status"] = "active"
                    entry["remote_path"] = tmp_path[: -len(PART_SUFFIX)]
                    checkpoint_files[str(file_index)] = entry
                    persist_checkpoint()

    def upload_parallel(
        item: PlannedFile,
        tmp_path: str,
        worker_sftps: list[Any],
        *,
        completed_blocks: set[int] | None = None,
        block_offsets: dict[int, int] | None = None,
        on_block_progress: Callable[[int, int], bool] | None = None,
        on_block_checkpoint: Callable[[int, int], None] | None = None,
        on_block_complete: Callable[[int], None] | None = None,
    ) -> None:
        """多条独立 SFTP 连接分块并行写入同一临时文件；共享同一个全局限速器。"""
        size = item.size
        block_size = max(1, int(parallel_block_size))
        block_count = (size + block_size - 1) // block_size
        next_block = [0]
        if completed_blocks is None:
            completed_blocks = set()
        if block_offsets is None:
            block_offsets = {}
        block_lock = threading.Lock()
        abort = threading.Event()
        stop_events = [e for e in (cancel_event, abort) if e is not None]
        stop: Any = _AnyEvent(*stop_events) if len(stop_events) > 1 else stop_events[0]
        errors: list[tuple[Any, BaseException]] = []
        error_lock = threading.Lock()

        def take_block() -> tuple[int, int, int] | None:
            with block_lock:
                while next_block[0] in completed_blocks:
                    next_block[0] += 1
                idx = next_block[0]
                if idx >= block_count:
                    return None
                next_block[0] = idx + 1
            start = idx * block_size
            return idx, start, min(block_size, size - start)

        def worker(wsftp: Any) -> None:
            nonlocal done
            try:
                with open(item.local_path, "rb") as src, wsftp.open(tmp_path, "r+") as dst:
                    set_pipelined(dst)
                    while True:
                        gate.wait(stop)
                        if stop.is_set():
                            break
                        block = take_block()
                        if block is None:
                            break
                        block_idx, start, length = block
                        block_done = max(0, min(block_offsets.get(block_idx, 0), length))
                        src.seek(start + block_done)
                        dst.seek(start + block_done)
                        remaining = length - block_done

                        last_checkpointed_offset = block_done

                        def checkpoint_on_pause() -> None:
                            nonlocal last_checkpointed_offset
                            if (
                                gate.pause_event is None
                                or not gate.pause_event.is_set()
                                or (cancel_event is not None and cancel_event.is_set())
                                or on_block_checkpoint is None
                                or block_done <= last_checkpointed_offset
                            ):
                                return
                            flush = getattr(dst, "flush", None)
                            if callable(flush):
                                flush()
                            on_block_checkpoint(block_idx, block_done)
                            last_checkpointed_offset = block_done

                        while remaining > 0:
                            gate.wait(stop, on_pause=checkpoint_on_pause)
                            if stop.is_set():
                                break
                            data = src.read(min(chunk_size, remaining))
                            if not data:
                                raise UploadError(
                                    f"读取本地文件失败或内容不完整：{item.local_path}"
                                )
                            n = len(data)
                            try:
                                limiter.consume(n, stop)
                            except UploadCancelled:
                                if cancel_event is not None and cancel_event.is_set():
                                    raise
                                # 其他连接出错触发的内部中止：安静退出
                                return
                            gate.wait(stop, on_pause=checkpoint_on_pause)
                            if stop.is_set():
                                break
                            dst.write(data)
                            remaining -= n
                            block_done += n
                            with state_lock:
                                done += n
                                state["file_done"] += n
                            if (
                                on_block_progress is not None
                                and on_block_progress(block_idx, block_done)
                            ):
                                flush = getattr(dst, "flush", None)
                                if callable(flush):
                                    flush()
                                if on_block_checkpoint is not None:
                                    on_block_checkpoint(block_idx, block_done)
                                    last_checkpointed_offset = block_done
                            emit()
                        if remaining == 0:
                            flush = getattr(dst, "flush", None)
                            if callable(flush):
                                flush()
                            if on_block_complete is not None:
                                on_block_complete(block_idx)
            except UploadCancelled:
                if cancel_event is not None and cancel_event.is_set():
                    raise
            except Exception as exc:
                if cancel_event is not None and cancel_event.is_set():
                    # 取消时强制关闭连接会让阻塞中的读写/关闭抛错，统一按取消处理
                    raise UploadCancelled() from exc
                with error_lock:
                    errors.append((wsftp, exc))
                abort.set()
            finally:
                gate.participant_finished()

        def thread_entry(wsftp: Any) -> None:
            try:
                worker(wsftp)
            except UploadCancelled:
                abort.set()
            except Exception as exc:  # pragma: no cover - 兜底
                with error_lock:
                    errors.append((wsftp, exc))
                abort.set()

        gate.set_pause_participants(len(worker_sftps))
        threads = [
            threading.Thread(
                target=thread_entry, args=(w,), daemon=True, name=f"upload-worker-{i}"
            )
            for i, w in enumerate(worker_sftps[1:], 1)
        ]
        for t in threads:
            t.start()
        cancelled = False
        try:
            worker(worker_sftps[0])
        except UploadCancelled:
            cancelled = True
            abort.set()
        finally:
            for t in threads:
                if cancelled or (cancel_event is not None and cancel_event.is_set()):
                    # 取消时连接已被强制关闭，不让个别卡死的线程永久阻塞取消流程
                    t.join(2.0)
                else:
                    t.join()
            gate.set_pause_participants(1)
        if cancelled or (cancel_event is not None and cancel_event.is_set()):
            raise UploadCancelled()
        if errors:
            failed_conns: list[Any] = []
            for wsftp, _exc in errors:
                if wsftp is not sftp and wsftp not in failed_conns:
                    failed_conns.append(wsftp)
            for conn in failed_conns:
                try:
                    extra_sftps.remove(conn)
                except ValueError:
                    pass
                _close_quietly(conn)
            # 主连接也失败或不止一条连接出错，多半是服务器不支持多句柄随机写入，
            # 后续大文件直接走单连接，避免每个文件都重复失败重试。
            disable = len(errors) >= 2 or errors[0][0] is sftp
            raise _ParallelUploadError(errors[0][1], disable_parallel=disable)
        with state_lock:
            got = state["file_done"]
        if got != size:
            raise _ParallelUploadError(
                UploadError(
                    f"上传数据不完整：{item.remote_rel} 仅写入 {fmt_size(got)} / {fmt_size(size)}"
                ),
                disable_parallel=True,
            )

    extra_sftps: list[Any] = []
    extra_unavailable = False
    parallel_disabled = False

    def rollback_current_file() -> None:
        nonlocal done
        with emit_lock:
            with state_lock:
                done = max(0, done - state["file_done"])
                state["file_done"] = 0
                # 重置测速窗口，避免回退后沿用失败尝试的采样
                speed_samples.clear()
                speed_samples.append((clock(), done))

    def close_extras() -> None:
        while extra_sftps:
            conn = extra_sftps.pop()
            if cancel_event is not None and cancel_event.is_set():
                # 取消时连接可能卡在未完成响应上，放到后台关闭，不阻塞取消返回
                threading.Thread(target=_close_quietly, args=(conn,), daemon=True).start()
            else:
                _close_quietly(conn)

    def open_extra_connections(count: int) -> tuple[list[Any], list[BaseException]]:
        opener = open_extra_sftp
        if opener is None:
            return [], []
        opened: list[Any] = []
        failures: list[BaseException] = []
        lock = threading.Lock()
        abandoned = threading.Event()

        def abandon() -> None:
            abandoned.set()
            with lock:
                conns = list(opened)
                opened.clear()
            for conn in conns:
                _close_quietly(conn)

        def connect_one() -> None:
            try:
                conn = opener()
            except Exception as exc:
                with lock:
                    if not abandoned.is_set():
                        failures.append(exc)
                return
            with lock:
                close_now = abandoned.is_set()
                if not close_now:
                    opened.append(conn)
            if close_now:
                _close_quietly(conn)

        conn_threads = [
            threading.Thread(target=connect_one, daemon=True, name=f"upload-connect-{i}")
            for i in range(count)
        ]
        for t in conn_threads:
            t.start()
        for t in conn_threads:
            while t.is_alive():
                if cancel_event is not None and cancel_event.is_set():
                    abandon()
                    raise UploadCancelled()
                t.join(0.05)
        if cancel_event is not None and cancel_event.is_set():
            abandon()
            raise UploadCancelled()
        with lock:
            return list(opened), list(failures)

    try:
        for idx, item in enumerate(plan.files, 1):
            file_index = idx - 1
            if checkpoint is not None and file_index not in source_hashes:
                try:
                    source_hashes[file_index] = _sha256_local_file(item.local_path)
                except OSError as exc:
                    message = format_ssh_error(exc)
                    summary.failed.append((item.remote_rel, message))
                    log(f"失败：{item.remote_rel} - {message}")
                    continue
            existing_entry = checkpoint_files.get(str(file_index), {})
            requested_remote = remote_join(base, item.remote_rel)
            if (
                isinstance(existing_entry, dict)
                and existing_entry.get("status") == "committing"
            ):
                stage_path = existing_entry.get("remote_path")
                final_path = existing_entry.get("final_path")
                expected_hash = existing_entry.get("sha256")
                if (
                    isinstance(stage_path, str)
                    and stage_path
                    and isinstance(final_path, str)
                    and final_path
                    and isinstance(expected_hash, str)
                    and expected_hash == source_hashes[file_index]
                    and _remote_exists(sftp, final_path)
                    and not _remote_exists(sftp, stage_path + PART_SUFFIX)
                ):
                    attrs = sftp.stat(final_path)
                    if (
                        stat.S_ISREG(getattr(attrs, "st_mode", 0))
                        and int(getattr(attrs, "st_size", -1)) == item.size
                        and _sha256_remote_file(sftp, final_path) == expected_hash
                    ):
                        existing_entry["status"] = "done"
                        existing_entry["remote_path"] = final_path
                        existing_entry["offset"] = item.size
                        existing_entry.pop("final_path", None)
                        persist_checkpoint()
                        with state_lock:
                            done += item.size
                            state.update(
                                index=idx,
                                name=item.remote_rel,
                                file_done=item.size,
                                file_size=item.size,
                            )
                        summary.uploaded += 1
                        summary.uploaded_bytes += item.size
                        if final_path != requested_remote:
                            summary.renamed.append(
                                (item.remote_rel, _relative_to_base(base, final_path))
                            )
                        emit(force=True)
                        continue
                existing_entry["status"] = "active"
                existing_entry.pop("final_path", None)
                existing_entry.pop("sha256", None)
                persist_checkpoint()
            if isinstance(existing_entry, dict) and existing_entry.get("status") == "done":
                saved_remote = str(existing_entry.get("remote_path") or "")
                if saved_remote and saved_remote != requested_remote:
                    summary.renamed.append(
                        (item.remote_rel, _relative_to_base(base, saved_remote))
                    )
                with state_lock:
                    state.update(index=idx, name=item.remote_rel, file_done=item.size, file_size=item.size)
                emit(force=True)
                continue
            gate.wait()
            _check_cancel(cancel_event)
            has_block_checkpoint = (
                checkpoint is not None
                and isinstance(existing_entry, dict)
                and (
                    isinstance(existing_entry.get("completed_blocks"), list)
                    or isinstance(existing_entry.get("block_offsets"), dict)
                )
            )
            offset = (
                0
                if has_block_checkpoint
                else int(existing_entry.get("offset") or 0)
                if isinstance(existing_entry, dict)
                else 0
            )
            with state_lock:
                state.update(index=idx, name=item.remote_rel, file_done=offset, file_size=item.size)
            if offset:
                done += min(offset, item.size)
            retried_after_reconnect = False
            remote_path: str | None = (
                str(existing_entry.get("remote_path"))
                if isinstance(existing_entry, dict) and existing_entry.get("remote_path")
                else None
            )
            stage_timestamp = format_timestamp(now())
            renamed = False
            while True:
                tmp_path: str | None = None
                try:
                    requested_path = remote_join(base, item.remote_rel)
                    ensure_remote_dir(sftp, posixpath.dirname(requested_path), dir_cache)
                    if remote_path is None:
                        # 先始终上传到唯一的时间戳暂存名，成功后再按最终目标状态决定文件名。
                        remote_path = _resolve_staging_path(
                            sftp, requested_path, stage_timestamp
                        )
                        if checkpoint is not None:
                            checkpoint_files[str(file_index)] = {
                                "status": "active",
                                "remote_path": remote_path,
                                "offset": offset,
                            }
                    if checkpoint is not None:
                        checkpoint_files.setdefault(
                            str(file_index),
                            {
                                "status": "active",
                                "remote_path": remote_path,
                                "offset": offset,
                            },
                        )
                        persist_checkpoint()
                    log(
                        f"[{idx}/{len(plan.files)}] 上传 {item.remote_rel}（{fmt_size(item.size)}）"
                    )
                    tmp_path = remote_path + PART_SUFFIX
                    if active_tmp is not None:
                        active_tmp[0] = tmp_path
                    use_parallel = (
                        open_extra_sftp is not None
                        and not parallel_disabled
                        and parallel_connections > 1
                        and item.size >= parallel_min_size
                    )
                    if use_parallel:
                        block_size = max(1, int(parallel_block_size))
                        wanted = min(
                            max(1, int(parallel_connections)),
                            (item.size + block_size - 1) // block_size,
                        )
                        needed = max(0, wanted - 1 - len(extra_sftps))
                        if needed > 0 and not extra_unavailable:
                            opened, failures = open_extra_connections(needed)
                            extra_sftps.extend(opened)
                            if failures:
                                extra_unavailable = True
                                log(
                                    f"有 {len(failures)} 条额外并行连接建立失败，改用 "
                                    f"{1 + len(extra_sftps)} 个连接继续：{format_ssh_error(failures[0])}"
                                )
                        workers = [sftp] + extra_sftps[: max(0, wanted - 1)]
                        if len(workers) <= 1:
                            if checkpoint is not None and has_block_checkpoint:
                                rollback_current_file()
                                checkpoint_files[str(file_index)] = {
                                    "status": "active",
                                    "remote_path": remote_path,
                                    "offset": 0,
                                    "completed_blocks": [],
                                    "block_offsets": {},
                                }
                                persist_checkpoint()
                            upload_single(item, tmp_path)
                        else:
                            _check_cancel(cancel_event)
                            log(f"大文件并行上传：{len(workers)} 个连接，分块 {fmt_size(block_size)}")
                            completed_blocks: set[int] = set()
                            partial_offsets: dict[int, int] = {}
                            if checkpoint is not None:
                                entry = checkpoint_files[str(file_index)]
                                if offset:
                                    # 旧版顺序检查点不能直接等价为并行块进度，退回文件起点。
                                    rollback_current_file()
                                    offset = 0
                                    entry["offset"] = 0
                                raw_blocks = entry.get("completed_blocks", [])
                                if isinstance(raw_blocks, list):
                                    completed_blocks = {
                                        int(block)
                                        for block in raw_blocks
                                        if 0 <= int(block) < (item.size + block_size - 1) // block_size
                                    }
                                raw_offsets = entry.get("block_offsets", {})
                                if isinstance(raw_offsets, dict):
                                    for raw_block, raw_offset in raw_offsets.items():
                                        try:
                                            block = int(raw_block)
                                            block_offset = int(raw_offset)
                                        except (TypeError, ValueError):
                                            continue
                                        if (
                                            0 <= block < (item.size + block_size - 1) // block_size
                                            and block_offset > 0
                                        ):
                                            partial_offsets[block] = block_offset
                                if entry.get("block_size") != block_size:
                                    completed_blocks.clear()
                                    partial_offsets.clear()
                                # 只信任服务器临时文件中仍有完整落盘范围的块。
                                try:
                                    remote_size = int(sftp.stat(tmp_path).st_size)
                                except (OSError, AttributeError, TypeError, ValueError):
                                    remote_size = 0
                                completed_blocks = {
                                    block
                                    for block in completed_blocks
                                    if min(item.size, (block + 1) * block_size) <= remote_size
                                }
                                partial_offsets = {
                                    block: min(
                                        offset,
                                        min(block_size, item.size - block * block_size),
                                    )
                                    for block, offset in partial_offsets.items()
                                    if block not in completed_blocks
                                    and block * block_size + offset <= remote_size
                                }
                                fully_saved_offsets = {
                                    block
                                    for block, offset in partial_offsets.items()
                                    if offset >= min(block_size, item.size - block * block_size)
                                }
                                completed_blocks.update(fully_saved_offsets)
                                partial_offsets = {
                                    block: offset
                                    for block, offset in partial_offsets.items()
                                    if block not in fully_saved_offsets
                                }
                                if not completed_blocks and not partial_offsets:
                                    # 没有可安全复用的完整块或局部偏移：从空临时文件重新开始。
                                    with sftp.open(tmp_path, "wb"):
                                        pass
                                entry["offset"] = 0
                                entry["block_size"] = block_size
                                entry["completed_blocks"] = sorted(completed_blocks)
                                entry["block_offsets"] = {
                                    str(block): offset
                                    for block, offset in partial_offsets.items()
                                }
                                entry["status"] = "active"
                                entry["remote_path"] = remote_path
                                persist_checkpoint()
                                already_done = sum(
                                    min(block_size, item.size - block * block_size)
                                    for block in completed_blocks
                                ) + sum(partial_offsets.values())
                                with state_lock:
                                    state["file_done"] = already_done
                                    done += already_done
                            else:
                                # 新建空临时文件，各连接随机写入各自负责的偏移区间。
                                with sftp.open(tmp_path, "wb"):
                                    pass

                            emit(force=True)

                            def mark_block_complete(block: int) -> None:
                                if checkpoint is None:
                                    return
                                with checkpoint_lock:
                                    completed_blocks.add(block)
                                    partial_offsets.pop(block, None)
                                    live_block_offsets.pop(block, None)
                                    persisted_block_offsets.pop(block, None)
                                    entry["completed_blocks"] = sorted(completed_blocks)
                                    entry["block_offsets"] = {
                                        str(block_idx): offset
                                        for block_idx, offset in persisted_block_offsets.items()
                                        if offset > 0
                                    }
                                    entry["offset"] = 0
                                    entry["block_size"] = block_size
                                    entry["status"] = "active"
                                    entry["remote_path"] = remote_path
                                    persist_checkpoint()

                            live_block_offsets = dict(partial_offsets)
                            persisted_block_offsets = dict(partial_offsets)

                            def should_checkpoint_block(block: int, offset: int) -> bool:
                                if checkpoint is None:
                                    return False
                                with checkpoint_lock:
                                    live_block_offsets[block] = offset
                                    uncheckpointed = sum(
                                        max(0, current - persisted_block_offsets.get(block_idx, 0))
                                        for block_idx, current in live_block_offsets.items()
                                    )
                                    return uncheckpointed >= CHECKPOINT_INTERVAL

                            def persist_block_offset(block: int, offset: int) -> None:
                                if checkpoint is None:
                                    return
                                with checkpoint_lock:
                                    persisted_block_offsets[block] = offset
                                    entry["block_offsets"] = {
                                        str(block_idx): saved_offset
                                        for block_idx, saved_offset in persisted_block_offsets.items()
                                        if saved_offset > 0
                                    }
                                    entry["status"] = "active"
                                    entry["remote_path"] = remote_path
                                    persist_checkpoint()

                            try:
                                upload_parallel(
                                    item,
                                    tmp_path,
                                    workers,
                                    completed_blocks=completed_blocks,
                                    block_offsets=partial_offsets,
                                    on_block_progress=should_checkpoint_block
                                    if checkpoint is not None
                                    else None,
                                    on_block_checkpoint=persist_block_offset
                                    if checkpoint is not None
                                    else None,
                                    on_block_complete=mark_block_complete
                                    if checkpoint is not None
                                    else None,
                                )
                            except UploadCancelled:
                                raise
                            except _ParallelUploadError as exc:
                                # 例如服务器不支持多句柄 r+ 写入：退回单连接从头重传
                                log(f"并行上传失败，改用单连接重试：{format_ssh_error(exc.cause)}")
                                if exc.disable_parallel:
                                    parallel_disabled = True
                                    extra_unavailable = True
                                    close_extras()
                                if checkpoint is not None:
                                    checkpoint_files[str(file_index)] = {
                                        "status": "active",
                                        "remote_path": remote_path,
                                        "offset": 0,
                                        "completed_blocks": [],
                                        "block_offsets": {},
                                    }
                                    persist_checkpoint()
                                rollback_current_file()
                                upload_single(item, tmp_path)
                    else:
                        upload_single(item, tmp_path)
                    gate.wait()

                    def before_commit(final_path: str) -> None:
                        if checkpoint is None:
                            return
                        entry = checkpoint_files[str(file_index)]
                        entry["status"] = "committing"
                        entry["remote_path"] = remote_path
                        entry["final_path"] = final_path
                        entry["offset"] = item.size
                        entry["sha256"] = source_hashes[file_index]
                        persist_checkpoint()

                    remote_path = _commit_uploaded_file(
                        sftp,
                        tmp_path,
                        requested_path,
                        remote_path,
                        format_timestamp(now()),
                        before_commit=before_commit if checkpoint is not None else None,
                    )
                    renamed = remote_path != requested_path
                    if renamed:
                        log(
                            f"目标已存在，重命名：{item.remote_rel} -> "
                            f"{_relative_to_base(base, remote_path)}"
                        )
                except UploadCancelled:
                    if tmp_path is not None:
                        _remove_quietly(sftp, tmp_path)
                    if checkpoint is not None:
                        checkpoint_files.pop(str(file_index), None)
                        persist_checkpoint()
                    raise
                except Exception as exc:
                    if tmp_path is not None:
                        _remove_quietly(sftp, tmp_path)
                    if cancel_event is not None and cancel_event.is_set():
                        # 取消时强制关闭连接导致的 I/O 异常统一按取消处理，避免误记为失败
                        raise UploadCancelled() from exc
                    if active_tmp is not None:
                        active_tmp[0] = None
                    if checkpoint is not None:
                        checkpoint_files.pop(str(file_index), None)
                        persist_checkpoint()
                    rollback_current_file()
                    if (
                        reconnect_sftp is not None
                        and not retried_after_reconnect
                        and gate.paused_ever()
                        and not (cancel_event is not None and cancel_event.is_set())
                    ):
                        # 暂停期间连接可能已被服务器/NAT 断开：重连并从头重传当前文件
                        retried_after_reconnect = True
                        close_extras()
                        log(
                            f"暂停后连接已断开，正在重新连接并重传当前文件：{item.remote_rel}"
                            f"（{format_ssh_error(exc)}）"
                        )
                        emit(force=True)
                        try:
                            _close_quietly(sftp)
                            sftp = reconnect_sftp()
                            dir_cache.clear()
                            extra_unavailable = False
                        except UploadCancelled:
                            raise
                        except Exception as reconnect_exc:
                            reconnect_message = format_ssh_error(reconnect_exc)
                            reconnect_sftp = None
                            summary.failed.append((item.remote_rel, reconnect_message))
                            log(f"失败：{item.remote_rel} - 重连失败：{reconnect_message}")
                            emit(force=True)
                            break
                        continue
                    message = format_ssh_error(exc)
                    summary.failed.append((item.remote_rel, message))
                    log(f"失败：{item.remote_rel} - {message}")
                    emit(force=True)
                    break
                else:
                    if active_tmp is not None:
                        active_tmp[0] = None
                    if renamed:
                        summary.renamed.append((item.remote_rel, _relative_to_base(base, remote_path)))
                    summary.uploaded += 1
                    summary.uploaded_bytes += item.size
                    if checkpoint is not None:
                        checkpoint_files[str(file_index)] = {
                            "status": "done",
                            "remote_path": remote_path,
                            "offset": item.size,
                            "sha256": source_hashes[file_index],
                        }
                        persist_checkpoint()
                    emit(force=True)
                    break

        if checkpoint is not None:
            if len(completed_indices | {
                int(key) for key, entry in checkpoint_files.items()
                if isinstance(entry, dict) and entry.get("status") == "done"
            }) >= len(plan.files):
                if checkpoint_path:
                    try:
                        os.remove(checkpoint_path)
                    except FileNotFoundError:
                        pass
        return summary
    except UploadCancelled:
        if checkpoint_path:
            try:
                os.remove(checkpoint_path)
            except FileNotFoundError:
                pass
        raise
    finally:
        close_extras()


class _ExtraSFTP:
    """并行上传用的额外 SFTP 会话，关闭时连同其 SSH 客户端一并释放。"""

    def __init__(self, sftp: Any, ssh: paramiko.SSHClient):
        self._sftp = sftp
        self._ssh = ssh
        self._closed = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sftp, name)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._sftp.close()
        finally:
            self._ssh.close()


def upload_files(
    profile: dict[str, Any],
    plan: UploadPlan,
    *,
    known_hosts_path: str,
    rate_bps: float = 0.0,
    cancel_event: threading.Event | None = None,
    pause_event: threading.Event | None = None,
    log: LogFn | None = None,
    progress: ProgressFn | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    now: Callable[[], float] = time.time,
    checkpoint_dir: str | None = None,
    resume_metadata: dict[str, Any] | None = None,
    pause_ack_event: threading.Event | None = None,
) -> UploadSummary:
    """连接服务器并上传计划中的所有文件，返回上传摘要。

    连接/准备阶段的错误会抛出；连接成功后的取消与单文件失败通过摘要返回。
    pause_event 用于暂停/继续当前会话内的上传；暂停后若连接断开，
    恢复时会自动重连并重传当前文件（已完成文件不重传）。
    取消时会强制关闭所有活动连接以打断阻塞中的读写/等待，尽快返回取消摘要。
    """
    log = log or (lambda _msg: None)
    if not plan.files:
        raise UploadError("所选内容中没有可上传的文件")

    for dup in plan.duplicates:
        log(f"跳过重复的远程路径：{dup}")
    log(f"共 {len(plan.files)} 个文件，{fmt_size(plan.total_bytes)}")
    if rate_bps and rate_bps > 0:
        log(f"限速：{fmt_size(rate_bps)}/s")
    log(
        f"正在连接（{auth_label(profile)}）"
        f"{profile.get('user')}@{profile.get('host')}:{profile.get('port') or '22'} ..."
    )

    started = time.monotonic()
    pause_gate = _PauseGate(
        pause_event,
        cancel_event,
        time.monotonic,
        pause_ack_event=pause_ack_event,
    )
    summary = UploadSummary(
        total_files=len(plan.files),
        total_bytes=plan.total_bytes,
        duplicates=list(plan.duplicates),
    )
    checkpoint: dict[str, Any] | None = None
    checkpoint_path: str | None = None
    if checkpoint_dir:
        job_key = _upload_job_key(profile, str(profile.get("remote") or ""), plan)
        checkpoint_path = os.path.join(checkpoint_dir, f"{job_key}.json")
        checkpoint = _read_checkpoint(checkpoint_path, job_key)
        if resume_metadata is not None:
            checkpoint["task"] = resume_metadata
        _write_checkpoint(checkpoint_path, checkpoint)
    ssh: paramiko.SSHClient | None = None
    sftp: Any = None
    active_tmp: list[str | None] = [None]
    aborts = _ConnectionAborts()
    watch_stop = threading.Event()

    def watch_cancel() -> None:
        assert cancel_event is not None
        while not watch_stop.is_set():
            if cancel_event.wait(0.05):
                if not watch_stop.is_set():
                    aborts.abort()
                return

    if cancel_event is not None:
        threading.Thread(target=watch_cancel, daemon=True, name="upload-cancel-watch").start()

    def cleanup_orphan_tmp(path: str) -> threading.Thread:
        """取消时连接已被强制关闭，用独立短连接尽力删除残留的 .uploading 文件。"""

        def worker() -> None:
            cleanup_ssh: paramiko.SSHClient | None = None
            try:
                cleanup_timeout = max(1.0, min(float(timeout), 4.0))
                cleanup_ssh = connect_ssh(
                    profile, known_hosts_path=known_hosts_path, timeout=cleanup_timeout
                )
                cleanup_sftp = _open_sftp_session(cleanup_ssh, timeout=cleanup_timeout)
                try:
                    deadline = time.monotonic() + 1.5
                    while True:
                        try:
                            cleanup_sftp.remove(path)
                        except FileNotFoundError:
                            pass
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise
                            time.sleep(0.1)
                            continue
                        break
                finally:
                    _close_quietly(cleanup_sftp)
            except Exception as exc:
                log(
                    f"取消后清理临时文件失败（服务器上可能残留 {PART_SUFFIX} 文件）："
                    f"{format_ssh_error(exc)}"
                )
            else:
                log(f"已清理未完成的临时文件：{path}")
            finally:
                if cleanup_ssh is not None:
                    _close_quietly(cleanup_ssh)

        thread = threading.Thread(target=worker, daemon=True, name="upload-cleanup")
        thread.start()
        return thread

    def connect_session() -> tuple[paramiko.SSHClient, Any]:
        client = connect_ssh(profile, known_hosts_path=known_hosts_path, timeout=timeout, log=log)
        aborts.add(client)
        try:
            transport = client.get_transport()
            if transport is not None:
                key = transport.get_remote_server_key()
                log(f"连接成功（主机密钥 {key.get_name()} {host_key_fingerprint(key)}）")
            _check_cancel(cancel_event)
            session = _open_sftp_session(client, timeout)
        except BaseException:
            _close_quietly(client)
            raise
        return client, session

    def reconnect_sftp() -> Any:
        nonlocal ssh, sftp
        old_ssh = ssh
        ssh = None
        if sftp is not None:
            _close_quietly(sftp)
            sftp = None
        _close_quietly(old_ssh)
        _check_cancel(cancel_event)
        new_ssh, new_sftp = connect_session()
        ssh, sftp = new_ssh, new_sftp
        return new_sftp

    def open_extra_sftp() -> Any:
        # 供大文件分段并行上传使用的额外独立 SSH/SFTP 连接
        extra_ssh = connect_ssh(profile, known_hosts_path=known_hosts_path, timeout=timeout)
        aborts.add(extra_ssh)
        try:
            extra_sftp = _open_sftp_session(extra_ssh, timeout)
        except BaseException:
            _close_quietly(extra_ssh)
            raise
        return _ExtraSFTP(extra_sftp, extra_ssh)

    cleanup_thread: threading.Thread | None = None
    try:
        ssh, sftp = connect_session()
        upload_with_sftp(
            sftp,
            profile.get("remote", ""),
            plan,
            summary=summary,
            rate_bps=rate_bps,
            cancel_event=cancel_event,
            pause_event=pause_event,
            log=log,
            progress=progress,
            now=now,
            open_extra_sftp=open_extra_sftp,
            reconnect_sftp=reconnect_sftp,
            active_tmp=active_tmp,
            _pause_gate=pause_gate,
            checkpoint=checkpoint,
            checkpoint_path=checkpoint_path,
            pause_ack_event=pause_ack_event,
        )
    except UploadCancelled:
        summary.cancelled = True
    except Exception:
        if cancel_event is not None and cancel_event.is_set():
            summary.cancelled = True
        else:
            raise
    finally:
        watch_stop.set()
        if summary.cancelled:
            # 直接中断连接，不能依赖监视线程在 watch_stop 置位前抢先调度。
            aborts.abort()
            if active_tmp[0]:
                cleanup_thread = cleanup_orphan_tmp(active_tmp[0])
        else:
            if sftp is not None:
                _close_quietly(sftp)
            if ssh is not None:
                _close_quietly(ssh)
        summary.elapsed = max(
            0.0, time.monotonic() - started - pause_gate.paused_seconds()
        )
    if cleanup_thread is not None:
        # 本地/正常网络下清理通常立即完成；较慢时不等它，由后台线程继续
        cleanup_thread.join(0.3)
    return summary
