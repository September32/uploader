"""基于 paramiko 本地 SFTP 服务的端到端测试（真实 SSH/SFTP 协议路径）。"""

import errno
import os
import socket
import threading
import time

import paramiko
import pytest

from ssh_uploader import core


class _Server(paramiko.ServerInterface):
    def __init__(self, username: str, password: str):
        self.username = username
        self.password = password

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        if username == self.username and password == self.password:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED


class _RootedSFTP(paramiko.SFTPServerInterface):
    """把虚拟根目录 "/" 映射到本地 root 目录，模拟 chroot 后的用户主目录。"""

    def __init__(self, server, *args, **kwargs):
        self.root = os.path.abspath(kwargs.pop("root"))
        super().__init__(server, *args, **kwargs)

    def _real(self, path):
        real = os.path.abspath(os.path.join(self.root, str(path).lstrip("/")))
        if real != self.root and not real.startswith(self.root + os.sep):
            raise OSError(errno.EACCES, "access denied")
        return real

    def canonicalize(self, path):
        real = self._real(path)
        rel = os.path.relpath(real, self.root).replace(os.sep, "/")
        return "/" if rel == "." else "/" + rel

    def stat(self, path):
        try:
            return paramiko.SFTPAttributes.from_stat(os.stat(self._real(path)))
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)

    def lstat(self, path):
        try:
            return paramiko.SFTPAttributes.from_stat(os.lstat(self._real(path)))
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)

    def mkdir(self, path, attr):
        try:
            os.mkdir(self._real(path))
            return paramiko.SFTP_OK
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)

    def remove(self, path):
        try:
            os.remove(self._real(path))
            return paramiko.SFTP_OK
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)

    def rename(self, oldpath, newpath):
        try:
            os.rename(self._real(oldpath), self._real(newpath))
            return paramiko.SFTP_OK
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)

    def open(self, path, flags, attr):
        try:
            fd = os.open(self._real(path), flags | getattr(os, "O_BINARY", 0), 0o644)
            if flags & os.O_RDWR:
                mode = "r+b"
            elif flags & os.O_WRONLY:
                mode = "wb"
            else:
                mode = "rb"
            fobj = os.fdopen(fd, mode, buffering=0)
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)
        handle = paramiko.SFTPHandle(flags)
        handle.readfile = fobj
        handle.writefile = fobj
        handle.filename = path
        return handle


class LocalSFTPServer:
    def __init__(self, root: str, username: str = "tester", password: str = "secret"):
        self.root = os.path.abspath(root)
        self.host_key = paramiko.RSAKey.generate(2048)
        self._username = username
        self._password = password
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(10)
        self.port = self._sock.getsockname()[1]
        self._transports: list[paramiko.Transport] = []
        self._stop = False
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self):
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        transport = paramiko.Transport(conn)
        transport.add_server_key(self.host_key)
        transport.set_subsystem_handler(
            "sftp", paramiko.SFTPServer, _RootedSFTP, root=self.root
        )
        self._transports.append(transport)
        try:
            transport.start_server(server=_Server(self._username, self._password))
            chan = transport.accept(30)
            if chan is None:
                return
            while transport.is_active() and not self._stop:
                time.sleep(0.05)
        except Exception:
            pass
        finally:
            try:
                transport.close()
            except Exception:
                pass

    def stop(self):
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass
        for transport in self._transports:
            try:
                transport.close()
            except Exception:
                pass


@pytest.fixture
def local_server(tmp_path):
    root = tmp_path / "remote_root"
    root.mkdir()
    server = LocalSFTPServer(str(root))
    try:
        yield server, root
    finally:
        server.stop()
        time.sleep(0.1)


def make_profile(server: LocalSFTPServer, **overrides):
    profile = {
        "name": "local",
        "host": "127.0.0.1",
        "port": str(server.port),
        "user": "tester",
        "auth_mode": "password",
        "password": "secret",
        "remote": "/srv/app",
        "trust_new_host": True,
    }
    profile.update(overrides)
    return profile


def test_real_connection_host_key_and_auth(local_server, tmp_path):
    server, _root = local_server
    known_hosts = str(tmp_path / "known_hosts")
    permissive = make_profile(server)
    strict = make_profile(server, trust_new_host=False)

    # 严格模式：未知主机必须被拒绝，且不写入 known_hosts
    with pytest.raises(core.UnknownHostKeyError):
        core.test_connection(strict, known_hosts_path=known_hosts)
    assert not os.path.exists(known_hosts)

    # TOFU：首次信任并保存指纹
    logs: list[str] = []
    core.test_connection(permissive, known_hosts_path=known_hosts, log=logs.append)
    assert any("首次连接" in line for line in logs)
    assert os.path.exists(known_hosts)
    saved = paramiko.HostKeys()
    saved.load(known_hosts)
    assert saved.lookup(f"[127.0.0.1]:{server.port}") is not None

    # 再次连接（严格模式）不再触发首次信任
    logs.clear()
    core.test_connection(strict, known_hosts_path=known_hosts, log=logs.append)
    assert not any("首次连接" in line for line in logs)
    assert any("连接成功" in line for line in logs)

    # 密码错误 -> AuthenticationException
    with pytest.raises(paramiko.AuthenticationException):
        core.test_connection(
            make_profile(server, password="wrong", trust_new_host=False), known_hosts_path=known_hosts
        )

    # 服务器主机密钥与已知记录不一致 -> BadHostKeyException
    bad_known_hosts = tmp_path / "known_hosts_bad"
    other_key = paramiko.RSAKey.generate(2048)
    bad_known_hosts.write_text(
        f"[127.0.0.1]:{server.port} ssh-rsa {other_key.get_base64()}\n", encoding="utf-8"
    )
    with pytest.raises(paramiko.BadHostKeyException) as excinfo:
        core.test_connection(permissive, known_hosts_path=str(bad_known_hosts))
    message = core.format_ssh_error(excinfo.value)
    assert "主机密钥校验失败" in message and "中间人" in message


def test_real_upload_folder_rename_conflicts_and_tilde(local_server, tmp_path):
    server, root = local_server
    known_hosts = str(tmp_path / "known_hosts")
    profile = make_profile(server)

    src = tmp_path / "src"
    (src / "sub" / "empty").mkdir(parents=True)
    (src / "a.txt").write_bytes(b"hello world")
    payload = os.urandom(70000)
    (src / "sub" / "b.bin").write_bytes(payload)

    plan = core.build_plan([{"path": str(src), "is_dir": True}])
    summary = core.upload_files(profile, plan, known_hosts_path=known_hosts)
    assert summary.ok and summary.uploaded == 2 and summary.total_bytes == 11 + len(payload)
    assert (root / "srv" / "app" / "src" / "a.txt").read_bytes() == b"hello world"
    assert (root / "srv" / "app" / "src" / "sub" / "b.bin").read_bytes() == payload
    assert (root / "srv" / "app" / "src" / "sub" / "empty").is_dir()
    assert not any(p.name.endswith(core.PART_SUFFIX) for p in (root / "srv" / "app" / "src").rglob("*"))

    # 目标已存在同名文件：不覆盖，重命名为 原名<扩展名>.YYYYMMDDHHMMSS
    existing = root / "srv" / "app" / "a.txt"
    existing.write_bytes(b"OLD-CONTENT")
    plan_file = core.build_plan([{"path": str(src / "a.txt"), "is_dir": False}])
    fixed = 1767225600.0
    stamp = core.format_timestamp(fixed)
    summary = core.upload_files(profile, plan_file, known_hosts_path=known_hosts, now=lambda: fixed)
    assert summary.ok and summary.uploaded == 1
    assert existing.read_bytes() == b"OLD-CONTENT"
    renamed = root / "srv" / "app" / f"a.txt.{stamp}"
    assert renamed.read_bytes() == b"hello world"
    assert summary.renamed == [("a.txt", f"a.txt.{stamp}")]
    assert not (root / "srv" / "app" / "a.txt.uploading").exists()
    assert not (root / "srv" / "app" / f"a.txt.{stamp}.uploading").exists()

    # 同一秒再次上传：带时间戳的名称也已存在，继续追加 _2
    summary = core.upload_files(profile, plan_file, known_hosts_path=known_hosts, now=lambda: fixed)
    assert summary.ok and summary.uploaded == 1
    assert (root / "srv" / "app" / f"a.txt.{stamp}_2").read_bytes() == b"hello world"
    assert summary.renamed == [("a.txt", f"a.txt.{stamp}_2")]

    # 远程目录留空 -> 默认 /tmp；"~" 与 "~/inbox" 展开到用户主目录（本测试服务虚拟根 "/"）
    summary = core.upload_files(dict(profile, remote=""), plan_file, known_hosts_path=known_hosts)
    assert summary.ok and (root / "tmp" / "a.txt").read_bytes() == b"hello world"

    summary = core.upload_files(dict(profile, remote="~"), plan_file, known_hosts_path=known_hosts)
    assert summary.ok and (root / "a.txt").read_bytes() == b"hello world"

    summary = core.upload_files(dict(profile, remote="~/inbox"), plan_file, known_hosts_path=known_hosts)
    assert summary.ok and (root / "inbox" / "a.txt").read_bytes() == b"hello world"


def test_real_upload_large_file_pipelined(local_server, tmp_path):
    """大文件（>100 个 32KB 写请求）走管道化写入，内容需完整且无临时文件残留。"""
    server, root = local_server
    known_hosts = str(tmp_path / "known_hosts")
    profile = make_profile(server)

    payload = os.urandom(4 * 1024 * 1024 + 12345)
    src = tmp_path / "large.bin"
    src.write_bytes(payload)
    plan = core.build_plan([{"path": str(src), "is_dir": False}])

    summary = core.upload_files(profile, plan, known_hosts_path=known_hosts)
    assert summary.ok and summary.uploaded == 1 and summary.uploaded_bytes == len(payload)
    target = root / "srv" / "app" / "large.bin"
    assert target.read_bytes() == payload
    assert not (root / "srv" / "app" / "large.bin.uploading").exists()


def test_real_upload_parallel_segmented_large_file(local_server, tmp_path, monkeypatch):
    server, root = local_server
    known_hosts = str(tmp_path / "known_hosts")
    profile = make_profile(server)

    payload = os.urandom(9 * 1024 * 1024 + 777)  # 超过并行阈值，分成 5 个块
    src = tmp_path / "parallel.bin"
    src.write_bytes(payload)
    plan = core.build_plan([{"path": str(src), "is_dir": False}])

    calls = []
    real_connect = core.connect_ssh

    def counting_connect(*args, **kwargs):
        client = real_connect(*args, **kwargs)
        calls.append(client)
        return client

    monkeypatch.setattr(core, "connect_ssh", counting_connect)
    summary = core.upload_files(profile, plan, known_hosts_path=known_hosts)
    assert summary.ok and summary.uploaded == 1 and summary.uploaded_bytes == len(payload)
    target = root / "srv" / "app" / "parallel.bin"
    assert target.read_bytes() == payload
    assert not (root / "srv" / "app" / "parallel.bin.uploading").exists()
    assert len(calls) >= 2  # 真的建立了额外并行连接分段写入


def test_real_upload_parallel_respects_rate_limit(local_server, tmp_path):
    """并行上传同样受全局限速约束：总耗时不低于 大小/限速，进度速度不超限。"""
    server, root = local_server
    known_hosts = str(tmp_path / "known_hosts")
    profile = make_profile(server)

    rate = 16 * 1024 * 1024
    payload = os.urandom(8 * 1024 * 1024 + 123)
    src = tmp_path / "parallel_rate.bin"
    src.write_bytes(payload)
    plan = core.build_plan([{"path": str(src), "is_dir": False}])

    progresses: list[core.ProgressInfo] = []
    t0 = time.monotonic()
    summary = core.upload_files(
        profile,
        plan,
        known_hosts_path=known_hosts,
        rate_bps=rate,
        progress=progresses.append,
    )
    elapsed = time.monotonic() - t0
    assert summary.ok and summary.uploaded_bytes == len(payload)
    expected = len(payload) / rate
    assert elapsed >= expected * 0.9, elapsed
    assert max(p.speed_bps for p in progresses) <= rate * 1.2
    assert (root / "srv" / "app" / "parallel_rate.bin").read_bytes() == payload
    assert not (root / "srv" / "app" / "parallel_rate.bin.uploading").exists()


def test_real_upload_parallel_cancel_cleans_temp(local_server, tmp_path):
    server, root = local_server
    known_hosts = str(tmp_path / "known_hosts")
    profile = make_profile(server)

    src = tmp_path / "parallel.bin"
    src.write_bytes(os.urandom(9 * 1024 * 1024))
    plan = core.build_plan([{"path": str(src), "is_dir": False}])
    cancel = threading.Event()

    def on_progress(info: core.ProgressInfo) -> None:
        if info.done_bytes > 1024 * 1024:
            cancel.set()

    summary = core.upload_files(
        profile,
        plan,
        known_hosts_path=known_hosts,
        rate_bps=4 * 1024 * 1024,
        cancel_event=cancel,
        progress=on_progress,
    )
    assert summary.cancelled and summary.uploaded == 0 and summary.failed == []
    assert not (root / "srv" / "app" / "parallel.bin").exists()
    assert not (root / "srv" / "app" / "parallel.bin.uploading").exists()


def test_real_upload_rate_limit_and_cancel(local_server, tmp_path):
    server, root = local_server
    known_hosts = str(tmp_path / "known_hosts")
    profile = make_profile(server)

    data = os.urandom(30000)
    src = tmp_path / "rate.bin"
    src.write_bytes(data)
    plan = core.build_plan([{"path": str(src), "is_dir": False}])

    # 30 KB @ 60 KB/s 至少约 0.5 秒
    t0 = time.monotonic()
    summary = core.upload_files(
        dict(profile, remote="/srv/rate"), plan, known_hosts_path=known_hosts, rate_bps=60000
    )
    elapsed = time.monotonic() - t0
    assert summary.ok
    assert elapsed >= 0.4, elapsed
    assert (root / "srv" / "rate" / "rate.bin").read_bytes() == data

    # 取消：已有远程文件保持不变，临时文件被清理
    existing = root / "srv" / "app" / "big.bin"
    existing.parent.mkdir(parents=True, exist_ok=True)
    existing.write_bytes(b"OLD-BIG")
    big = tmp_path / "big.bin"
    big.write_bytes(os.urandom(200000))
    plan_big = core.build_plan([{"path": str(big), "is_dir": False}])
    cancel = threading.Event()

    def on_progress(info: core.ProgressInfo) -> None:
        if info.done_bytes > 0:
            cancel.set()

    summary = core.upload_files(
        profile,
        plan_big,
        known_hosts_path=known_hosts,
        rate_bps=100000,
        cancel_event=cancel,
        progress=on_progress,
    )
    assert summary.cancelled and summary.uploaded == 0 and summary.failed == []
    assert existing.read_bytes() == b"OLD-BIG"
    assert not (root / "srv" / "app" / "big.bin.uploading").exists()
