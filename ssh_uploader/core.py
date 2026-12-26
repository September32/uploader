"""SSH/SFTP 上传核心逻辑（不依赖 Tkinter，便于测试与复用）。"""

from __future__ import annotations

import base64
import errno
import hashlib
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


def replace_remote_file(sftp: Any, tmp_path: str, remote_path: str) -> None:
    """用临时文件原子替换目标文件；服务器不支持 posix-rename 时退回 remove+rename。"""
    posix_rename = getattr(sftp, "posix_rename", None)
    if posix_rename is not None:
        try:
            posix_rename(tmp_path, remote_path)
            return
        except OSError:
            pass
    try:
        sftp.remove(remote_path)
    except OSError:
        pass
    sftp.rename(tmp_path, remote_path)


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


def upload_with_sftp(
    sftp: Any,
    remote_base: str,
    plan: UploadPlan,
    *,
    summary: UploadSummary | None = None,
    rate_bps: float = 0.0,
    cancel_event: threading.Event | None = None,
    log: LogFn | None = None,
    progress: ProgressFn | None = None,
    chunk_size: int = CHUNK_SIZE,
    clock: Callable[[], float] = time.monotonic,
    progress_interval: float = PROGRESS_INTERVAL,
    now: Callable[[], float] = time.time,
    open_extra_sftp: Callable[[], Any] | None = None,
    parallel_min_size: int = PARALLEL_MIN_FILE_SIZE,
    parallel_block_size: int = PARALLEL_BLOCK_SIZE,
    parallel_connections: int = MAX_PARALLEL_CONNECTIONS,
) -> UploadSummary:
    """在已打开的 SFTP 会话上执行上传计划。

    目标位置已存在同名文件时不会覆盖，而是将上传文件重命名为
    "<原名><扩展名>.YYYYMMDDHHMMSS"；若该名称仍冲突则继续追加 _2、_3 ...
    每个文件先写入 "<最终目标>.uploading" 临时文件，完成后再替换最终目标文件；
    取消或单文件失败时会清理临时文件，不会留下半截的目标文件，也不会破坏已有文件。
    单个文件失败会记录到 summary.failed 并继续上传其余文件；取消时抛出 UploadCancelled。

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
    for rel_dir in plan.dirs:
        _check_cancel(cancel_event)
        ensure_remote_dir(sftp, remote_join(base, rel_dir), dir_cache)

    total = plan.total_bytes
    done = 0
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
                    elapsed_seconds=now - started,
                    file_index=file_index,
                    file_count=len(plan.files),
                )
            )

    limiter = RateLimiter(rate_bps, clock=clock)
    limiter.start()
    emit(force=True)

    if rate_bps and rate_bps > 0:
        chunk_size = max(1, min(int(chunk_size), int(rate_bps * RATE_CHUNK_SECONDS)))

    def set_pipelined(dst: Any) -> None:
        # 管道化写入：连续发送多个 32KB 写请求而不用等待每个请求的确认，
        # 否则吞吐会被“32KB / 往返时延”卡死（高延迟链路下只有约 100KB/s）。
        fn = getattr(dst, "set_pipelined", None)
        if callable(fn):
            fn(True)

    def upload_single(item: PlannedFile, tmp_path: str) -> None:
        nonlocal done
        with open(item.local_path, "rb") as src, sftp.open(tmp_path, "wb") as dst:
            set_pipelined(dst)
            while True:
                _check_cancel(cancel_event)
                data = src.read(chunk_size)
                if not data:
                    break
                n = len(data)
                limiter.consume(n, cancel_event)
                dst.write(data)
                with state_lock:
                    done += n
                    state["file_done"] += n
                emit()

    def upload_parallel(item: PlannedFile, tmp_path: str, worker_sftps: list[Any]) -> None:
        """多条独立 SFTP 连接分块并行写入同一临时文件；共享同一个全局限速器。"""
        size = item.size
        block_size = max(1, int(parallel_block_size))
        block_count = (size + block_size - 1) // block_size
        next_block = [0]
        block_lock = threading.Lock()
        abort = threading.Event()
        stop_events = [e for e in (cancel_event, abort) if e is not None]
        stop: Any = _AnyEvent(*stop_events) if len(stop_events) > 1 else stop_events[0]
        errors: list[tuple[Any, BaseException]] = []
        error_lock = threading.Lock()

        def take_block() -> tuple[int, int] | None:
            with block_lock:
                idx = next_block[0]
                if idx >= block_count:
                    return None
                next_block[0] = idx + 1
            start = idx * block_size
            return start, min(block_size, size - start)

        def worker(wsftp: Any) -> None:
            nonlocal done
            try:
                with open(item.local_path, "rb") as src, wsftp.open(tmp_path, "r+") as dst:
                    set_pipelined(dst)
                    while True:
                        if stop.is_set():
                            break
                        block = take_block()
                        if block is None:
                            break
                        start, length = block
                        src.seek(start)
                        dst.seek(start)
                        remaining = length
                        while remaining > 0:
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
                            dst.write(data)
                            remaining -= n
                            with state_lock:
                                done += n
                                state["file_done"] += n
                            emit()
            except UploadCancelled:
                if cancel_event is not None and cancel_event.is_set():
                    raise
            except Exception as exc:
                with error_lock:
                    errors.append((wsftp, exc))
                abort.set()

        def thread_entry(wsftp: Any) -> None:
            try:
                worker(wsftp)
            except UploadCancelled:
                abort.set()
            except Exception as exc:  # pragma: no cover - 兜底
                with error_lock:
                    errors.append((wsftp, exc))
                abort.set()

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
                t.join()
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
            _close_quietly(extra_sftps.pop())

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
            _check_cancel(cancel_event)
            with state_lock:
                state.update(index=idx, name=item.remote_rel, file_done=0, file_size=item.size)
            requested_path = remote_join(base, item.remote_rel)
            ensure_remote_dir(sftp, posixpath.dirname(requested_path), dir_cache)
            tmp_path: str | None = None
            try:
                remote_path, renamed = resolve_remote_target(
                    sftp, requested_path, timestamp=format_timestamp(now())
                )
                if renamed:
                    log(
                        f"目标已存在，重命名：{item.remote_rel} -> "
                        f"{_relative_to_base(base, remote_path)}"
                    )
                log(f"[{idx}/{len(plan.files)}] 上传 {item.remote_rel}（{fmt_size(item.size)}）")
                emit(force=True)
                tmp_path = remote_path + PART_SUFFIX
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
                        upload_single(item, tmp_path)
                    else:
                        _check_cancel(cancel_event)
                        log(f"大文件并行上传：{len(workers)} 个连接，分块 {fmt_size(block_size)}")
                        # 先创建空临时文件，各连接再用 "r+" 打开并写入各自负责的偏移区间
                        with sftp.open(tmp_path, "wb"):
                            pass
                        try:
                            upload_parallel(item, tmp_path, workers)
                        except UploadCancelled:
                            raise
                        except _ParallelUploadError as exc:
                            # 例如服务器不支持多句柄 r+ 写入：退回单连接从头重传
                            log(f"并行上传失败，改用单连接重试：{format_ssh_error(exc.cause)}")
                            if exc.disable_parallel:
                                parallel_disabled = True
                                extra_unavailable = True
                                close_extras()
                            rollback_current_file()
                            upload_single(item, tmp_path)
                else:
                    upload_single(item, tmp_path)
                replace_remote_file(sftp, tmp_path, remote_path)
            except UploadCancelled:
                if tmp_path is not None:
                    _remove_quietly(sftp, tmp_path)
                raise
            except Exception as exc:
                if tmp_path is not None:
                    _remove_quietly(sftp, tmp_path)
                rollback_current_file()
                message = format_ssh_error(exc)
                summary.failed.append((item.remote_rel, message))
                log(f"失败：{item.remote_rel} - {message}")
                emit(force=True)
                continue
            if renamed:
                summary.renamed.append((item.remote_rel, _relative_to_base(base, remote_path)))
            summary.uploaded += 1
            summary.uploaded_bytes += item.size
            emit(force=True)

        return summary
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
    log: LogFn | None = None,
    progress: ProgressFn | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    now: Callable[[], float] = time.time,
) -> UploadSummary:
    """连接服务器并上传计划中的所有文件，返回上传摘要。

    连接/准备阶段的错误会抛出；连接成功后的取消与单文件失败通过摘要返回。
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
    summary = UploadSummary(
        total_files=len(plan.files),
        total_bytes=plan.total_bytes,
        duplicates=list(plan.duplicates),
    )
    ssh = connect_ssh(profile, known_hosts_path=known_hosts_path, timeout=timeout, log=log)

    def open_extra_sftp() -> Any:
        # 供大文件分段并行上传使用的额外独立 SSH/SFTP 连接
        extra_ssh = connect_ssh(profile, known_hosts_path=known_hosts_path, timeout=timeout)
        try:
            extra_sftp = extra_ssh.open_sftp()
        except BaseException:
            _close_quietly(extra_ssh)
            raise
        return _ExtraSFTP(extra_sftp, extra_ssh)

    try:
        transport = ssh.get_transport()
        if transport is not None:
            key = transport.get_remote_server_key()
            log(f"连接成功（主机密钥 {key.get_name()} {host_key_fingerprint(key)}）")
        _check_cancel(cancel_event)
        with ssh.open_sftp() as sftp:
            upload_with_sftp(
                sftp,
                profile.get("remote", ""),
                plan,
                summary=summary,
                rate_bps=rate_bps,
                cancel_event=cancel_event,
                log=log,
                progress=progress,
                now=now,
                open_extra_sftp=open_extra_sftp,
            )
    except UploadCancelled:
        summary.cancelled = True
    finally:
        _close_quietly(ssh)
        summary.elapsed = time.monotonic() - started
    return summary
