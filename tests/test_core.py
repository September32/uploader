import errno
import socket
import stat
import threading
import time

import paramiko
import pytest

from ssh_uploader import core


# ---------------------------------------------------------------------------
# 测试替身
# ---------------------------------------------------------------------------
class FakeAttrs:
    def __init__(self, mode: int, size: int = 0):
        self.st_mode = mode
        self.st_size = size


class FakeRemoteFile:
    def __init__(self, sftp: "FakeSFTP", path: str, mode: str = "wb"):
        self.sftp = sftp
        self.path = path
        self.buf = bytearray(
            sftp.files.get(path, b"") if mode in ("r+", "rb") else b""
        )
        self.offset = 0
        self.closed = False
        self.pipelined = False

    def set_pipelined(self, pipelined: bool = True) -> None:
        self.pipelined = pipelined
        self.sftp.pipelined_paths[self.path] = pipelined

    def write(self, data: bytes) -> int:
        if self.sftp.fail_on_write == self.path:
            raise OSError(errno.EIO, "Input/output error", self.path)
        current = bytearray(self.sftp.files.get(self.path, b""))
        end = self.offset + len(data)
        if self.offset > len(current):
            current.extend(b"\0" * (self.offset - len(current)))
        if end > len(current):
            current.extend(b"\0" * (end - len(current)))
        current[self.offset:end] = data
        self.sftp.files[self.path] = bytes(current)
        self.buf = current
        self.offset = end
        if self.sftp.on_write is not None:
            self.sftp.on_write(self.path, len(data))
        return len(data)

    def read(self, size: int = -1) -> bytes:
        if size < 0:
            size = len(self.buf) - self.offset
        data = bytes(self.buf[self.offset : self.offset + size])
        self.offset += len(data)
        return data

    def seek(self, offset: int) -> None:
        self.offset = offset

    def truncate(self, size: int) -> None:
        current = bytearray(self.sftp.files.get(self.path, bytes(self.buf)))
        del current[size:]
        if len(current) < size:
            current.extend(b"\0" * (size - len(current)))
        self.sftp.files[self.path] = bytes(current)
        self.buf = current

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> "FakeRemoteFile":
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class FakeSFTP:
    """内存版 SFTP：路径均规范化为绝对路径，初始包含 /、/home、家目录。"""

    def __init__(
        self,
        home: str = "/home/user",
        support_posix_rename: bool = True,
        supports_rplus: bool = False,
    ):
        self.home = home
        self.support_posix_rename = support_posix_rename
        self.supports_rplus = supports_rplus
        self.dirs = {"/", "/home", home}
        self.files: dict[str, bytes] = {}
        self.on_write = None
        self.fail_on_write: str | None = None
        self.fail_open_contains: str | None = None
        self.stat_calls = 0
        self.mkdir_calls = 0
        self.pipelined_paths: dict[str, bool] = {}
        self.rplus_attempts = 0

    def _norm(self, path: str) -> str:
        p = str(path).replace("\\", "/")
        if not p.startswith("/"):
            p = self.home.rstrip("/") + "/" + p
        parts: list[str] = []
        for part in p.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(part)
        return "/" + "/".join(parts)

    def normalize(self, path: str) -> str:
        if path in (".", "./"):
            return self.home
        return self._norm(path)

    def stat(self, path: str) -> FakeAttrs:
        self.stat_calls += 1
        p = self._norm(path)
        if p in self.dirs:
            return FakeAttrs(stat.S_IFDIR | 0o755)
        if p in self.files:
            return FakeAttrs(stat.S_IFREG | 0o644, len(self.files[p]))
        raise FileNotFoundError(errno.ENOENT, "No such file", path)

    def mkdir(self, path: str) -> None:
        self.mkdir_calls += 1
        p = self._norm(path)
        if p in self.dirs or p in self.files:
            raise OSError(errno.EEXIST, "File exists", path)
        parent = p.rsplit("/", 1)[0] or "/"
        if parent not in self.dirs:
            raise FileNotFoundError(errno.ENOENT, "No such file", path)
        self.dirs.add(p)

    def open(self, path: str, mode: str = "rb") -> FakeRemoteFile:
        p = self._norm(path)
        if mode == "rb":
            if p not in self.files:
                raise FileNotFoundError(errno.ENOENT, "No such file", path)
            return FakeRemoteFile(self, p, mode)
        if mode == "r+":
            self.rplus_attempts += 1
            if not self.supports_rplus:
                raise OSError(errno.EACCES, "random write not supported", path)
            if p not in self.files:
                raise FileNotFoundError(errno.ENOENT, "No such file", path)
        else:
            assert mode == "wb"
            self.files[p] = b""
        if self.fail_open_contains and self.fail_open_contains in p:
            raise OSError(errno.EACCES, "Permission denied", path)
        parent = p.rsplit("/", 1)[0] or "/"
        if parent not in self.dirs:
            raise FileNotFoundError(errno.ENOENT, "No such file", path)
        return FakeRemoteFile(self, p, mode)

    def remove(self, path: str) -> None:
        p = self._norm(path)
        if p in self.files:
            del self.files[p]
            return
        raise FileNotFoundError(errno.ENOENT, "No such file", path)

    def rename(self, old: str, new: str) -> None:
        o, n = self._norm(old), self._norm(new)
        if o not in self.files:
            raise FileNotFoundError(errno.ENOENT, "No such file", old)
        if n in self.files:
            raise OSError(errno.EEXIST, "File exists", new)
        self.files[n] = self.files.pop(o)

    def posix_rename(self, old: str, new: str) -> None:
        if not self.support_posix_rename:
            raise OSError(errno.ENOSYS, "Operation not supported", old)
        o, n = self._norm(old), self._norm(new)
        if o not in self.files:
            raise FileNotFoundError(errno.ENOENT, "No such file", old)
        self.files[n] = self.files.pop(o)


@pytest.fixture(scope="module")
def rsa_key() -> paramiko.RSAKey:
    return paramiko.RSAKey.generate(2048)


def make_file(path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


# ---------------------------------------------------------------------------
# 格式化函数
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "value,expected",
    [
        (0, "0 B"),
        (512, "512 B"),
        (1023, "1023 B"),
        (1024, "1.0 KB"),
        (1536, "1.5 KB"),
        (1024**2, "1.0 MB"),
        (5 * 1024**3, "5.0 GB"),
        (2 * 1024**4, "2.0 TB"),
    ],
)
def test_fmt_size(value, expected):
    assert core.fmt_size(value) == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        (None, "--:--"),
        (-1, "--:--"),
        (float("nan"), "--:--"),
        (0, "00:00"),
        (9.4, "00:09"),
        (59.6, "01:00"),
        (65, "01:05"),
        (3600, "1:00:00"),
        (3661, "1:01:01"),
    ],
)
def test_fmt_duration(value, expected):
    assert core.fmt_duration(value) == expected


# ---------------------------------------------------------------------------
# 远程路径
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "base,rel,expected",
    [
        ("", "a.txt", "a.txt"),
        ("/", "a/b.txt", "/a/b.txt"),
        ("/srv/upload/", "a/b.txt", "/srv/upload/a/b.txt"),
        ("upload", "a/b.txt", "upload/a/b.txt"),
        ("upload/", "a.txt", "upload/a.txt"),
        ("~", "a.txt", "~/a.txt"),
        ("~/inbox", "a.txt", "~/inbox/a.txt"),
        ("/srv/upload/", "", "/srv/upload"),
        ("/", "", "/"),
        ("", "", ""),
        ("D:\\data\\", "sub\\a.txt", "D:/data/sub/a.txt"),
    ],
)
def test_remote_join(base, rel, expected):
    assert core.remote_join(base, rel) == expected


def test_ensure_remote_dir_creates_nested_and_uses_cache():
    sftp = FakeSFTP()
    cache: set[str] = set()
    core.ensure_remote_dir(sftp, "/a/b/c", cache)
    assert {"/a", "/a/b", "/a/b/c"} <= sftp.dirs
    assert {"/a", "/a/b", "/a/b/c"} <= cache

    calls = sftp.stat_calls
    core.ensure_remote_dir(sftp, "/a/b/c", cache)
    assert sftp.stat_calls == calls  # 缓存命中，不再往返

    core.ensure_remote_dir(sftp, "relative/dir", set())
    assert "/home/user/relative/dir" in sftp.dirs


def test_ensure_remote_dir_rejects_existing_file():
    sftp = FakeSFTP()
    sftp.files["/home/user/occupied"] = b"x"
    with pytest.raises(core.UploadError, match="不是目录"):
        core.ensure_remote_dir(sftp, "occupied/sub", set())


def test_expand_remote_dir_tilde():
    sftp = FakeSFTP(home="/home/alice")
    assert core.expand_remote_dir(sftp, "~") == "/home/alice"
    assert core.expand_remote_dir(sftp, "~/inbox") == "/home/alice/inbox"
    assert core.expand_remote_dir(sftp, "/data") == "/data"
    assert core.expand_remote_dir(sftp, "") == ""


# ---------------------------------------------------------------------------
# 上传计划
# ---------------------------------------------------------------------------
def test_build_plan_folder_dirs_dedupe_and_missing(tmp_path):
    root = tmp_path / "proj"
    (root / "empty").mkdir(parents=True)
    (root / "sub").mkdir()
    make_file(root / "b.txt", b"12")
    make_file(root / "a.txt", b"1")
    make_file(root / "sub" / "c.txt", b"123")
    dup = make_file(tmp_path / "a.txt", b"dup")

    plan = core.build_plan(
        [
            {"path": str(root), "is_dir": True},
            {"path": str(dup), "is_dir": False},
            {"path": str(root / "a.txt"), "is_dir": False},  # 远程路径 a.txt 重复
        ]
    )
    assert [f.remote_rel for f in plan.files] == ["proj/a.txt", "proj/b.txt", "proj/sub/c.txt", "a.txt"]
    assert plan.dirs == ["proj", "proj/empty", "proj/sub"]
    assert plan.total_bytes == 1 + 2 + 3 + 3
    assert plan.duplicates == ["a.txt"]
    assert all("\\" not in f.remote_rel for f in plan.files)

    with pytest.raises(core.UploadError) as excinfo:
        core.build_plan([{"path": str(tmp_path / "nope.txt"), "is_dir": False}])
    assert "不存在" in str(excinfo.value)


def test_build_plan_ignores_empty_file_items(tmp_path):
    plan = core.build_plan([{"path": "", "is_dir": False}])
    assert plan.files == [] and plan.dirs == []


def test_build_plan_missing_folder_is_reported(tmp_path):
    with pytest.raises(core.UploadError) as excinfo:
        core.build_plan([{"path": str(tmp_path / "no_such_dir"), "is_dir": True}])
    assert "不存在" in str(excinfo.value)


# ---------------------------------------------------------------------------
# 限速
# ---------------------------------------------------------------------------
def test_rate_limiter_enforces_rate_and_cancel():
    limiter = core.RateLimiter(1000)  # 1000 B/s
    limiter.start()
    t0 = time.monotonic()
    limiter.consume(200)  # 应为 0.2s
    elapsed = time.monotonic() - t0
    assert 0.15 <= elapsed < 1.5

    # 不限速立即返回
    t0 = time.monotonic()
    core.RateLimiter(0).consume(10**9)
    assert time.monotonic() - t0 < 0.05

    # 极低速率 + 已取消：立即抛 UploadCancelled，而不是等 10 秒
    cancel = threading.Event()
    cancel.set()
    slow = core.RateLimiter(10)
    slow.start()
    t0 = time.monotonic()
    with pytest.raises(core.UploadCancelled):
        slow.consume(100, cancel)
    assert time.monotonic() - t0 < 0.3


def test_rate_limiter_shared_across_threads_keeps_total_rate():
    limiter = core.RateLimiter(40_000)  # 40 KB/s，共 8 次 × 10KB = 80KB -> 约 2s
    limiter.start()
    errors: list[BaseException] = []

    def worker():
        try:
            for _ in range(2):
                limiter.consume(10_000)
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    t0 = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.monotonic() - t0
    assert not errors
    assert 1.6 <= elapsed < 4.0, elapsed


def test_rate_limiter_idle_does_not_accumulate_burst_credit():
    limiter = core.RateLimiter(1000)  # 1000 B/s
    limiter.start()
    time.sleep(0.3)  # 空闲期间不应攒下 0.3 秒的发送额度
    t0 = time.monotonic()
    limiter.consume(100)  # 仍需完整等待约 0.1s
    elapsed = time.monotonic() - t0
    assert elapsed >= 0.08, elapsed


def test_upload_speed_uses_recent_window_not_cumulative_average(tmp_path):
    f = make_file(tmp_path / "burst.bin", b"x" * 20)
    plan = core.build_plan([{"path": str(f), "is_dir": False}])
    sftp = FakeSFTP()
    fake_now = [0.0]
    writes = [0]

    def clock() -> float:
        return fake_now[0]

    def on_write(_path: str, _n: int) -> None:
        writes[0] += 1
        fake_now[0] += 0.01 if writes[0] <= 10 else 0.5

    sftp.on_write = on_write
    progresses: list[core.ProgressInfo] = []
    core.upload_with_sftp(
        sftp,
        "/data",
        plan,
        chunk_size=1,
        progress=progresses.append,
        progress_interval=0,
        clock=clock,
    )
    # 前 10 字节很快、后 10 字节每 0.5 秒才 1 字节：最终速度应反映最近窗口（约 2 B/s），
    # 而不是全程平均（20 B / 5.1 s ≈ 3.9 B/s）。
    assert progresses[-1].speed_bps == pytest.approx(2.0, abs=0.4)
    assert progresses[-1].eta_seconds == 0.0


# ---------------------------------------------------------------------------
# 上传
# ---------------------------------------------------------------------------
def test_upload_success_nested_and_empty_dirs(tmp_path):
    root = tmp_path / "src"
    (root / "sub" / "empty").mkdir(parents=True)
    make_file(root / "a.txt", b"hello")
    make_file(root / "sub" / "b.bin", b"x" * 10)
    plan = core.build_plan([{"path": str(root), "is_dir": True}])

    sftp = FakeSFTP()
    logs: list[str] = []
    progresses: list[core.ProgressInfo] = []
    summary = core.upload_with_sftp(
        sftp,
        "/srv/app",
        plan,
        log=logs.append,
        progress=progresses.append,
        chunk_size=4,
        progress_interval=0,
    )
    assert summary.ok
    assert summary.uploaded == 2 and summary.uploaded_bytes == 15
    assert summary.failed == []
    assert sftp.files["/srv/app/src/a.txt"] == b"hello"
    assert sftp.files["/srv/app/src/sub/b.bin"] == b"x" * 10
    assert "/srv/app/src/sub/empty" in sftp.dirs
    assert not any(p.endswith(core.PART_SUFFIX) for p in sftp.files)
    assert progresses[-1].fraction == 1.0
    assert progresses[-1].done_bytes == 15
    assert progresses[-1].eta_seconds == 0.0
    # 依次创建 /srv、/srv/app、/srv/app/src、/srv/app/src/sub、/srv/app/src/sub/empty
    assert sftp.mkdir_calls == 5
    assert any("上传 src/a.txt" in line for line in logs)
    # 写入开启管道化，避免每个 32KB 分片都等待一次 RTT 确认
    assert any(
        path.startswith("/srv/app/src/a.txt.") and path.endswith(core.PART_SUFFIX)
        for path, pipelined in sftp.pipelined_paths.items()
        if pipelined
    )


def test_upload_default_tmp_home_and_tilde_base(tmp_path):
    f = make_file(tmp_path / "a.txt", b"abc")
    plan = core.build_plan([{"path": str(f), "is_dir": False}])

    # 远程目录留空时默认上传到 /tmp
    sftp = FakeSFTP(home="/home/alice")
    core.upload_with_sftp(sftp, "", plan)
    assert sftp.files["/tmp/a.txt"] == b"abc"

    # "~" 与 "~/xxx" 展开到用户主目录
    sftp.files.clear()
    core.upload_with_sftp(sftp, "~", plan)
    assert sftp.files["/home/alice/a.txt"] == b"abc"

    sftp.files.clear()
    core.upload_with_sftp(sftp, "~/inbox", plan)
    assert sftp.files["/home/alice/inbox/a.txt"] == b"abc"


@pytest.mark.parametrize(
    "remote_path,timestamp,expected",
    [
        ("/srv/app/a.txt", "20261225143005", "/srv/app/a.txt.20261225143005"),
        ("a.tar.gz", "20261225143005", "a.tar.gz.20261225143005"),
        ("README", "20261225143005", "README.20261225143005"),
        (".bashrc", "20261225143005", ".bashrc.20261225143005"),
        ("dir/", "20261225143005", "dir/"),
        ("/", "20261225143005", "/"),
    ],
)
def test_timestamped_remote_path(remote_path, timestamp, expected):
    assert core.timestamped_remote_path(remote_path, timestamp) == expected


def test_format_timestamp_uses_local_yyyyMMddHHmmss():
    stamp = core.format_timestamp(1767225600)
    assert len(stamp) == 14 and stamp.isdigit()
    assert stamp == time.strftime("%Y%m%d%H%M%S", time.localtime(1767225600))


def test_resolve_remote_target_keeps_missing_path_and_renames_existing():
    sftp = FakeSFTP()
    sftp.dirs.add("/home/user/data")
    sftp.files["/home/user/data/a.txt"] = b"old"

    path, renamed = core.resolve_remote_target(
        sftp, "/home/user/data/a.txt", timestamp="20261225143005"
    )
    assert (path, renamed) == ("/home/user/data/a.txt.20261225143005", True)

    path, renamed = core.resolve_remote_target(
        sftp, "/home/user/data/new.txt", timestamp="20261225143005"
    )
    assert (path, renamed) == ("/home/user/data/new.txt", False)

    # 已存在目录也算冲突，避免上传文件时把目录当作覆盖目标
    assert "/home/user/data" in sftp.dirs
    path, renamed = core.resolve_remote_target(
        sftp, "/home/user/data", timestamp="20261225143005"
    )
    assert (path, renamed) == ("/home/user/data.20261225143005", True)


def test_resolve_remote_target_appends_counter_when_renamed_name_exists():
    sftp = FakeSFTP()
    sftp.files["/d/a.txt"] = b"old"
    sftp.files["/d/a.txt.20261225143005"] = b"already renamed"
    sftp.files["/d/a.txt.20261225143005_2"] = b"again"

    path, renamed = core.resolve_remote_target(sftp, "/d/a.txt", timestamp="20261225143005")
    assert renamed and path == "/d/a.txt.20261225143005_3"


@pytest.mark.parametrize("support_posix_rename", [True, False])
def test_upload_renames_existing_remote_file(tmp_path, support_posix_rename):
    f = make_file(tmp_path / "a.txt", b"new")
    plan = core.build_plan([{"path": str(f), "is_dir": False}])
    sftp = FakeSFTP(support_posix_rename=support_posix_rename)
    sftp.dirs.add("/home/user/data")
    sftp.files["/home/user/data/a.txt"] = b"old"

    fixed = 1767225600.0
    stamp = core.format_timestamp(fixed)
    logs: list[str] = []
    summary = core.upload_with_sftp(sftp, "data", plan, log=logs.append, now=lambda: fixed)

    renamed_path = f"/home/user/data/a.txt.{stamp}"
    assert summary.uploaded == 1 and summary.failed == []
    assert sftp.files["/home/user/data/a.txt"] == b"old"  # 原文件不被覆盖
    assert sftp.files[renamed_path] == b"new"
    assert summary.renamed == [("a.txt", f"a.txt.{stamp}")]
    assert renamed_path + core.PART_SUFFIX not in sftp.files
    assert any("重命名" in line and f"a.txt.{stamp}" in line for line in logs)


def test_upload_uses_timestamped_staging_then_restores_original_name_when_available(
    tmp_path,
):
    f = make_file(tmp_path / "fresh.txt", b"payload")
    plan = core.build_plan([{"path": str(f), "is_dir": False}])
    sftp = FakeSFTP()
    sftp.dirs.add("/home/user/data")
    fixed = 1767225600.0
    stamp = core.format_timestamp(fixed)
    write_paths = []
    sftp.on_write = lambda path, _size: write_paths.append(path)

    summary = core.upload_with_sftp(
        sftp, "data", plan, now=lambda: fixed, progress_interval=0
    )

    assert summary.ok and summary.renamed == []
    assert sftp.files["/home/user/data/fresh.txt"] == b"payload"
    assert f"/home/user/data/fresh.txt.{stamp}{core.PART_SUFFIX}" in write_paths
    assert f"/home/user/data/fresh.txt.{stamp}" not in sftp.files


def test_upload_keeps_timestamped_name_if_original_appears_during_upload(tmp_path):
    f = make_file(tmp_path / "raced.txt", b"new payload")
    plan = core.build_plan([{"path": str(f), "is_dir": False}])
    sftp = FakeSFTP()
    sftp.dirs.add("/home/user/data")
    fixed = 1767225600.0
    stamp = core.format_timestamp(fixed)
    created = []

    def create_competing_target(path: str, _size: int) -> None:
        if not created and path.endswith(core.PART_SUFFIX):
            sftp.files["/home/user/data/raced.txt"] = b"other upload"
            created.append(True)

    sftp.on_write = create_competing_target
    summary = core.upload_with_sftp(
        sftp, "data", plan, now=lambda: fixed, progress_interval=0
    )

    timestamped = f"/home/user/data/raced.txt.{stamp}"
    assert summary.ok and summary.renamed == [("raced.txt", f"raced.txt.{stamp}")]
    assert sftp.files["/home/user/data/raced.txt"] == b"other upload"
    assert sftp.files[timestamped] == b"new payload"
    assert timestamped + core.PART_SUFFIX not in sftp.files


def test_resume_finishes_checkpointed_commit_without_duplicate_upload(tmp_path):
    payload = b"already committed"
    source = make_file(tmp_path / "committing.txt", payload)
    plan = core.build_plan([{"path": str(source), "is_dir": False}])
    sftp = FakeSFTP()
    remote_path = "/data/committing.txt"
    sftp.files[remote_path] = payload
    checkpoint_path = str(tmp_path / "committing-resume.json")
    checkpoint = {
        "version": 1,
        "job_key": "commit-recovery",
        "files": {
            "0": {
                "status": "committing",
                "remote_path": "/data/committing.txt.20261225143005",
                "final_path": remote_path,
                "offset": len(payload),
                "sha256": core._sha256_local_file(str(source)),
            }
        },
    }

    summary = core.upload_with_sftp(
        sftp,
        "/data",
        plan,
        checkpoint=checkpoint,
        checkpoint_path=checkpoint_path,
    )

    assert summary.ok and summary.uploaded == 1
    assert summary.renamed == []
    assert sftp.files == {remote_path: payload}
    assert not (tmp_path / "committing-resume.json").exists()


def test_resume_does_not_accept_same_size_competing_commit_target(tmp_path):
    payload = b"our content"
    competing_content = b"other text!"
    assert len(competing_content) == len(payload)
    source = make_file(tmp_path / "commit-race.txt", payload)
    plan = core.build_plan([{"path": str(source), "is_dir": False}])
    sftp = FakeSFTP()
    final_path = "/data/commit-race.txt"
    sftp.files[final_path] = competing_content
    staging_path = "/data/commit-race.txt.20261225143005"
    checkpoint = {
        "version": 1,
        "job_key": "commit-race",
        "files": {
            "0": {
                "status": "committing",
                "remote_path": staging_path,
                "final_path": final_path,
                "offset": len(payload),
                "sha256": core._sha256_local_file(str(source)),
            }
        },
    }

    summary = core.upload_with_sftp(sftp, "/data", plan, checkpoint=checkpoint)

    assert summary.ok and summary.uploaded == 1
    assert sftp.files[final_path] == competing_content
    assert sftp.files[staging_path] == payload


def test_upload_existing_files_in_nested_folder_are_renamed_individually(tmp_path):
    root = tmp_path / "src"
    make_file(root / "same.txt", b"new-same")
    make_file(root / "sub" / "only.txt", b"new-only")
    plan = core.build_plan([{"path": str(root), "is_dir": True}])
    sftp = FakeSFTP()
    sftp.files["/home/user/data/src/same.txt"] = b"old-same"

    fixed = 1767225600.0
    stamp = core.format_timestamp(fixed)
    summary = core.upload_with_sftp(sftp, "data", plan, now=lambda: fixed)

    assert summary.ok and summary.uploaded == 2
    assert sftp.files["/home/user/data/src/same.txt"] == b"old-same"
    assert sftp.files[f"/home/user/data/src/same.txt.{stamp}"] == b"new-same"
    assert sftp.files["/home/user/data/src/sub/only.txt"] == b"new-only"
    assert summary.renamed == [("src/same.txt", f"src/same.txt.{stamp}")]


def test_upload_renames_repeatedly_when_timestamped_name_already_exists(tmp_path):
    f = make_file(tmp_path / "a.txt", b"third")
    plan = core.build_plan([{"path": str(f), "is_dir": False}])
    sftp = FakeSFTP()
    sftp.dirs.add("/home/user/d")
    fixed = 1767225600.0
    stamp = core.format_timestamp(fixed)
    sftp.files["/home/user/d/a.txt"] = b"first"
    sftp.files[f"/home/user/d/a.txt.{stamp}"] = b"second"

    summary = core.upload_with_sftp(sftp, "d", plan, now=lambda: fixed)
    assert summary.ok and summary.uploaded == 1
    assert sftp.files["/home/user/d/a.txt"] == b"first"
    assert sftp.files[f"/home/user/d/a.txt.{stamp}"] == b"second"
    assert sftp.files[f"/home/user/d/a.txt.{stamp}_2"] == b"third"
    assert summary.renamed == [("a.txt", f"a.txt.{stamp}_2")]


def test_cancel_cleans_temp_file_and_preserves_existing_target(tmp_path):
    big = make_file(tmp_path / "big.bin", b"z" * 64)
    plan = core.build_plan([{"path": str(big), "is_dir": False}])
    sftp = FakeSFTP()
    sftp.dirs.add("/home/user/out")
    sftp.files["/home/user/out/big.bin"] = b"old"

    cancel = threading.Event()

    def on_write(path: str, _n: int) -> None:
        cancel.set()

    sftp.on_write = on_write
    with pytest.raises(core.UploadCancelled):
        core.upload_with_sftp(
            sftp, "out", plan, cancel_event=cancel, chunk_size=8, progress_interval=0
        )
    assert sftp.files["/home/user/out/big.bin"] == b"old"
    assert "/home/user/out/big.bin" + core.PART_SUFFIX not in sftp.files
    assert list(sftp.files) == ["/home/user/out/big.bin"]  # 临时文件已清理，未生成重命名文件


def test_single_file_failure_is_recorded_and_others_continue(tmp_path):
    bad = make_file(tmp_path / "bad.txt", b"no")
    good = make_file(tmp_path / "good.txt", b"ok")
    plan = core.UploadPlan(
        files=[
            core.PlannedFile(str(bad), "sub/bad.txt", 2),
            core.PlannedFile(str(good), "sub/good.txt", 2),
        ]
    )
    sftp = FakeSFTP()
    sftp.fail_open_contains = "bad.txt"
    summary = core.upload_with_sftp(sftp, "/data", plan, progress_interval=0)

    assert summary.uploaded == 1 and summary.uploaded_bytes == 2
    assert [rel for rel, _ in summary.failed] == ["sub/bad.txt"]
    assert "Permission denied" in summary.failed[0][1]
    assert sftp.files["/data/sub/good.txt"] == b"ok"
    assert not any(core.PART_SUFFIX in p for p in sftp.files)


def test_write_failure_cleans_temp_and_records_failure(tmp_path):
    f = make_file(tmp_path / "x.bin", b"0123456789")
    plan = core.build_plan([{"path": str(f), "is_dir": False}])
    sftp = FakeSFTP()
    sftp.dirs.add("/home/user/d")
    sftp.files["/home/user/d/x.bin"] = b"old"
    fixed = 1767225600.0
    renamed = f"/home/user/d/x.bin.{core.format_timestamp(fixed)}"
    sftp.fail_on_write = renamed + core.PART_SUFFIX

    summary = core.upload_with_sftp(sftp, "d", plan, chunk_size=4, now=lambda: fixed)
    assert summary.uploaded == 0 and len(summary.failed) == 1
    assert summary.renamed == []
    assert sftp.files["/home/user/d/x.bin"] == b"old"
    assert renamed not in sftp.files
    assert renamed + core.PART_SUFFIX not in sftp.files


def test_parallel_failure_falls_back_to_single_and_disables_parallel(tmp_path):
    first = make_file(tmp_path / "a.bin", b"A" * 10)
    second = make_file(tmp_path / "b.bin", b"B" * 12)
    plan = core.UploadPlan(
        files=[
            core.PlannedFile(str(first), "a.bin", 10),
            core.PlannedFile(str(second), "b.bin", 12),
        ]
    )
    sftp = FakeSFTP()

    class RejectingExtra:
        def __init__(self):
            self.open_attempts = 0
            self.closed = False

        def open(self, path, mode="rb"):
            self.open_attempts += 1
            raise OSError(errno.EACCES, "random write not supported", path)

        def close(self):
            self.closed = True

    extra = RejectingExtra()
    open_calls = []

    def open_extra():
        open_calls.append(1)
        return extra

    logs: list[str] = []
    summary = core.upload_with_sftp(
        sftp,
        "/data",
        plan,
        log=logs.append,
        open_extra_sftp=open_extra,
        parallel_min_size=1,
        parallel_block_size=4,
        parallel_connections=2,
        progress_interval=0,
    )
    assert summary.ok and summary.uploaded == 2
    assert sftp.files["/data/a.bin"] == b"A" * 10
    assert sftp.files["/data/b.bin"] == b"B" * 12
    assert not any(p.endswith(core.PART_SUFFIX) for p in sftp.files)
    # 只尝试建立一次额外连接；并行失败后第二个大文件直接走单连接
    assert len(open_calls) == 1
    assert extra.closed
    assert sftp.rplus_attempts == 1
    assert sum("并行上传失败" in line for line in logs) == 1
    assert sum("大文件并行上传" in line for line in logs) == 1


def test_cancel_during_parallel_connect_is_prompt_and_cleans_up(tmp_path):
    f = make_file(tmp_path / "x.bin", b"x" * 12)
    plan = core.build_plan([{"path": str(f), "is_dir": False}])
    sftp = FakeSFTP()
    cancel = threading.Event()
    started = threading.Event()
    gate = threading.Event()
    created = []

    class SlowConn:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    def open_extra():
        started.set()
        gate.wait(5)
        conn = SlowConn()
        created.append(conn)
        return conn

    def trigger():
        if started.wait(1):
            time.sleep(0.05)
            cancel.set()

    trigger_thread = threading.Thread(target=trigger, daemon=True)
    trigger_thread.start()
    t0 = time.monotonic()
    try:
        with pytest.raises(core.UploadCancelled):
            core.upload_with_sftp(
                sftp,
                "/data",
                plan,
                cancel_event=cancel,
                open_extra_sftp=open_extra,
                parallel_min_size=1,
                parallel_block_size=4,
                parallel_connections=2,
                progress_interval=0,
            )
        elapsed = time.monotonic() - t0
        assert elapsed < 1.0, elapsed
        assert "/data/x.bin.uploading" not in sftp.files
    finally:
        gate.set()
        trigger_thread.join(1)
    deadline = time.monotonic() + 1.0
    while not created and time.monotonic() < deadline:
        time.sleep(0.01)
    assert created and created[0].closed


def test_upload_files_rejects_empty_plan_without_connecting(tmp_path):
    plan = core.UploadPlan(dirs=["empty"])
    with pytest.raises(core.UploadError, match="没有可上传的文件"):
        core.upload_files(
            {"host": "127.0.0.1", "user": "u", "auth_mode": "password", "password": "p"},
            plan,
            known_hosts_path=str(tmp_path / "known_hosts"),
        )


def test_upload_files_cancel_closes_connection_even_if_watcher_is_behind(monkeypatch, tmp_path):
    f = make_file(tmp_path / "cancel.bin", b"x")
    plan = core.build_plan([{"path": str(f), "is_dir": False}])
    watcher_waiting = threading.Event()
    release_watcher = threading.Event()

    class DelayedCancel:
        def is_set(self):
            return True

        def wait(self, _timeout=None):
            watcher_waiting.set()
            release_watcher.wait(2)
            return True

    class FakeClient:
        closed = False

        def get_transport(self):
            return None

        def close(self):
            self.closed = True

    client = FakeClient()

    def connect(*_args, **_kwargs):
        assert watcher_waiting.wait(1)
        return client

    monkeypatch.setattr(core, "connect_ssh", connect)
    monkeypatch.setattr(core, "_open_sftp_session", lambda *_args, **_kwargs: FakeSFTP())

    try:
        summary = core.upload_files(
            {"host": "127.0.0.1", "user": "u", "auth_mode": "password", "password": "p"},
            plan,
            known_hosts_path=str(tmp_path / "known_hosts"),
            cancel_event=DelayedCancel(),
        )
        assert watcher_waiting.is_set()
        assert summary.cancelled
        assert client.closed
    finally:
        release_watcher.set()


def test_pause_and_resume_upload_preserves_progress_and_excludes_pause_time(tmp_path):
    data = bytes(range(64))
    f = make_file(tmp_path / "p.bin", data)
    plan = core.build_plan([{"path": str(f), "is_dir": False}])
    sftp = FakeSFTP()
    pause = threading.Event()
    pause_ack = threading.Event()
    checkpoint_path = str(tmp_path / "pause-checkpoint.json")
    checkpoint = {"version": 1, "job_key": "pause-checkpoint", "files": {}}
    reached = threading.Event()
    writes = [0]
    triggered = [False]

    def on_write(_path: str, n: int) -> None:
        writes[0] += n
        if writes[0] >= 8 and not triggered[0]:
            triggered[0] = True
            pause.set()
            reached.set()

    sftp.on_write = on_write
    progresses: list[core.ProgressInfo] = []
    result: dict = {}
    wall = [0.0]

    def run() -> None:
        t0 = time.monotonic()
        try:
            result["summary"] = core.upload_with_sftp(
                sftp,
                "data",
                plan,
                pause_event=pause,
                pause_ack_event=pause_ack,
                progress=progresses.append,
                chunk_size=4,
                progress_interval=0,
                checkpoint=checkpoint,
                checkpoint_path=checkpoint_path,
            )
        except BaseException as exc:  # pragma: no cover - 失败时输出
            result["error"] = exc
        wall[0] = time.monotonic() - t0

    thread = threading.Thread(target=run)
    thread.start()
    assert reached.wait(2)
    assert pause_ack.wait(2)
    time.sleep(0.3)
    assert thread.is_alive()
    assert writes[0] == 8
    saved = core._read_checkpoint(checkpoint_path, "pause-checkpoint")
    assert saved["files"]["0"]["offset"] == 8
    assert "/home/user/data/p.bin" not in sftp.files
    pause.clear()
    thread.join(5)
    assert not thread.is_alive()
    assert "error" not in result, result.get("error")
    summary = result["summary"]
    assert summary.ok and summary.uploaded == 1 and summary.uploaded_bytes == len(data)
    assert sftp.files["/home/user/data/p.bin"] == data
    assert "/home/user/data/p.bin.uploading" not in sftp.files
    assert writes[0] == len(data)
    assert wall[0] >= 0.25
    # 进度里的耗时剔除暂停时间
    assert progresses[-1].elapsed_seconds <= wall[0] - 0.2


def test_cancel_while_paused_cleans_temp_and_preserves_target(tmp_path):
    f = make_file(tmp_path / "p.bin", b"z" * 64)
    plan = core.build_plan([{"path": str(f), "is_dir": False}])
    sftp = FakeSFTP()
    sftp.dirs.add("/home/user/out")
    sftp.files["/home/user/out/p.bin"] = b"old"
    pause = threading.Event()
    cancel = threading.Event()
    reached = threading.Event()
    writes = [0]

    def on_write(_path: str, n: int) -> None:
        writes[0] += n
        if writes[0] >= 8 and not reached.is_set():
            pause.set()
            reached.set()

    sftp.on_write = on_write
    errors: list[BaseException] = []

    def run() -> None:
        try:
            core.upload_with_sftp(
                sftp,
                "out",
                plan,
                cancel_event=cancel,
                pause_event=pause,
                chunk_size=4,
                progress_interval=0,
            )
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=run)
    thread.start()
    assert reached.wait(2)
    time.sleep(0.15)
    t0 = time.monotonic()
    cancel.set()
    thread.join(2)
    assert not thread.is_alive() and time.monotonic() - t0 < 1.0
    assert len(errors) == 1 and isinstance(errors[0], core.UploadCancelled)
    assert sftp.files == {"/home/user/out/p.bin": b"old"}


def test_upload_resumes_from_durable_checkpoint_and_skips_completed_files(tmp_path, monkeypatch):
    first = make_file(tmp_path / "first.bin", b"first")
    second_data = b"0123456789abcdef"
    second = make_file(tmp_path / "second.bin", second_data)
    plan = core.build_plan(
        [
            {"path": str(first), "is_dir": False},
            {"path": str(second), "is_dir": False},
        ]
    )
    sftp = FakeSFTP(supports_rplus=True)
    checkpoint_path = str(tmp_path / "resume.json")
    checkpoint = {"version": 1, "job_key": "test", "files": {}}
    monkeypatch.setattr(core, "CHECKPOINT_INTERVAL", 4)
    writes: dict[str, int] = {}

    def interrupt_after_checkpoint(path: str, size: int) -> None:
        writes[path] = writes.get(path, 0) + size
        if "second.bin." in path and path.endswith(core.PART_SUFFIX) and writes[path] >= 12:
            raise KeyboardInterrupt()

    sftp.on_write = interrupt_after_checkpoint
    with pytest.raises(KeyboardInterrupt):
        core.upload_with_sftp(
            sftp,
            "/data",
            plan,
            chunk_size=4,
            checkpoint=checkpoint,
            checkpoint_path=checkpoint_path,
        )

    saved = core._read_checkpoint(checkpoint_path, "test")
    assert saved["files"]["0"]["status"] == "done"
    assert saved["files"]["1"]["offset"] == 8
    second_tmp = next(
        path
        for path in sftp.files
        if path.startswith("/data/second.bin.") and path.endswith(core.PART_SUFFIX)
    )
    assert sftp.files[second_tmp] == second_data[:12]

    sftp.on_write = None
    summary = core.upload_with_sftp(
        sftp,
        "/data",
        plan,
        chunk_size=4,
        checkpoint=saved,
        checkpoint_path=checkpoint_path,
    )
    assert summary.ok and summary.uploaded == 2
    assert sftp.files["/data/first.bin"] == b"first"
    assert sftp.files["/data/second.bin"] == second_data
    assert sum(
        size
        for path, size in writes.items()
        if path.startswith("/data/first.bin.") and path.endswith(core.PART_SUFFIX)
    ) == len(b"first")
    assert not any(
        path.startswith("/data/second.bin.") and path.endswith(core.PART_SUFFIX)
        for path in sftp.files
    )
    assert not (tmp_path / "resume.json").exists()


@pytest.mark.parametrize("remote_data", [None, b"x"])
def test_resume_reuploads_done_file_when_remote_final_is_missing_or_truncated(
    tmp_path, remote_data
):
    payload = b"complete payload"
    source = make_file(tmp_path / "done-file.bin", payload)
    plan = core.build_plan([{"path": str(source), "is_dir": False}])
    remote_path = "/data/done-file.bin"
    sftp = FakeSFTP()
    if remote_data is not None:
        sftp.files[remote_path] = remote_data
    checkpoint = {
        "version": 1,
        "job_key": "done-file",
        "files": {
            "0": {
                "status": "done",
                "remote_path": remote_path,
                "offset": len(payload),
            }
        },
    }
    checkpoint_path = str(tmp_path / "done-file-resume.json")

    summary = core.upload_with_sftp(
        sftp,
        "/data",
        plan,
        checkpoint=checkpoint,
        checkpoint_path=checkpoint_path,
    )

    assert summary.ok and summary.uploaded == 1
    if remote_data is None:
        assert sftp.files[remote_path] == payload
    else:
        assert sftp.files[remote_path] == remote_data
        timestamped = next(
            path
            for path, data in sftp.files.items()
            if path.startswith(remote_path + ".") and data == payload
        )
        assert sftp.files[timestamped] == payload
    assert not (tmp_path / "done-file-resume.json").exists()


def test_resume_reuploads_done_file_when_same_size_remote_content_changed(tmp_path):
    payload = b"expected bytes"
    competing_content = b"other content!"
    assert len(competing_content) == len(payload)
    source = make_file(tmp_path / "changed-done.bin", payload)
    plan = core.build_plan([{"path": str(source), "is_dir": False}])
    remote_path = "/data/changed-done.bin"
    sftp = FakeSFTP()
    sftp.files[remote_path] = competing_content
    checkpoint = {
        "version": 1,
        "job_key": "changed-done",
        "files": {
            "0": {
                "status": "done",
                "remote_path": remote_path,
                "offset": len(payload),
                "sha256": core._sha256_local_file(str(source)),
            }
        },
    }

    summary = core.upload_with_sftp(sftp, "/data", plan, checkpoint=checkpoint)

    assert summary.ok and summary.uploaded == 1
    assert sftp.files[remote_path] == competing_content
    assert any(
        name.startswith(remote_path + ".")
        and data == payload
        for name, data in sftp.files.items()
    )


def test_sequential_resume_restarts_when_server_rejects_rplus(tmp_path):
    payload = b"resume with a write-only SFTP server"
    source = make_file(tmp_path / "rplus-fallback.bin", payload)
    plan = core.build_plan([{"path": str(source), "is_dir": False}])
    sftp = FakeSFTP(supports_rplus=False)
    remote_path = "/data/rplus-fallback.bin"
    sftp.files[remote_path + ".uploading"] = payload[:8]
    checkpoint = {
        "version": 1,
        "job_key": "rplus-fallback",
        "files": {
            "0": {
                "status": "active",
                "remote_path": remote_path,
                "offset": 8,
            }
        },
    }

    summary = core.upload_with_sftp(
        sftp,
        "/data",
        plan,
        checkpoint=checkpoint,
        checkpoint_path=str(tmp_path / "rplus-fallback.json"),
        chunk_size=4,
    )

    assert summary.ok and summary.uploaded == 1
    assert sftp.rplus_attempts == 1
    assert sftp.files[remote_path] == payload
    assert remote_path + ".uploading" not in sftp.files


def test_resume_progress_callback_starts_at_saved_offset(tmp_path):
    payload = b"0123456789"
    source = make_file(tmp_path / "progress-resume.bin", payload)
    plan = core.build_plan([{"path": str(source), "is_dir": False}])
    sftp = FakeSFTP(supports_rplus=True)
    remote_path = "/data/progress-resume.bin"
    sftp.files[remote_path + ".uploading"] = payload[:4]
    checkpoint = {
        "version": 1,
        "job_key": "progress-resume",
        "files": {
            "0": {
                "status": "active",
                "remote_path": remote_path,
                "offset": 4,
            }
        },
    }
    progresses = []

    summary = core.upload_with_sftp(
        sftp,
        "/data",
        plan,
        checkpoint=checkpoint,
        checkpoint_path=str(tmp_path / "progress-resume.json"),
        progress=progresses.append,
        progress_interval=0,
        chunk_size=2,
    )

    assert summary.ok
    assert progresses
    assert progresses[0].done_bytes == 4
    assert progresses[0].file_done == 4


def test_parallel_upload_resumes_only_incomplete_blocks(tmp_path):
    payload = b"abcdefgh"
    source = make_file(tmp_path / "parallel-resume.bin", payload)
    plan = core.build_plan([{"path": str(source), "is_dir": False}])
    sftp = FakeSFTP(supports_rplus=True)
    tmp_remote = "/data/parallel-resume.bin.uploading"
    sftp.files[tmp_remote] = payload[:4]
    checkpoint_path = str(tmp_path / "parallel-resume.json")
    checkpoint = {
        "version": 1,
        "job_key": "parallel-test",
        "files": {
            "0": {
                "status": "active",
                "remote_path": "/data/parallel-resume.bin",
                "offset": 0,
                "block_size": 4,
                "completed_blocks": [0],
            }
        },
    }
    written = [0]
    progresses = []
    sftp.on_write = lambda _path, size: written.__setitem__(0, written[0] + size)

    summary = core.upload_with_sftp(
        sftp,
        "/data",
        plan,
        chunk_size=4,
        parallel_min_size=1,
        parallel_block_size=4,
        parallel_connections=2,
        open_extra_sftp=lambda: sftp,
        checkpoint=checkpoint,
        checkpoint_path=checkpoint_path,
        progress=progresses.append,
        progress_interval=0,
    )

    assert summary.ok and summary.uploaded == 1
    assert progresses and progresses[0].done_bytes == 4
    assert progresses[0].file_done == 4
    assert sftp.files["/data/parallel-resume.bin"] == payload
    assert written[0] == len(payload) - 4
    assert not (tmp_path / "parallel-resume.json").exists()


def test_parallel_upload_resumes_from_saved_partial_block_offsets(tmp_path):
    payload = b"abcdefghij"
    source = make_file(tmp_path / "parallel-partial-resume.bin", payload)
    plan = core.build_plan([{"path": str(source), "is_dir": False}])
    sftp = FakeSFTP(supports_rplus=True)
    tmp_remote = "/data/parallel-partial-resume.bin.uploading"
    sftp.files[tmp_remote] = payload[:5]
    checkpoint = {
        "version": 1,
        "job_key": "parallel-partial-test",
        "files": {
            "0": {
                "status": "active",
                "remote_path": "/data/parallel-partial-resume.bin",
                "offset": 0,
                "block_size": 4,
                "completed_blocks": [],
                "block_offsets": {"0": 2, "1": 1},
            }
        },
    }
    written = [0]
    progresses = []
    sftp.on_write = lambda _path, size: written.__setitem__(0, written[0] + size)

    summary = core.upload_with_sftp(
        sftp,
        "/data",
        plan,
        chunk_size=1,
        parallel_min_size=1,
        parallel_block_size=4,
        parallel_connections=2,
        open_extra_sftp=lambda: sftp,
        checkpoint=checkpoint,
        checkpoint_path=str(tmp_path / "parallel-partial-resume.json"),
        progress=progresses.append,
        progress_interval=0,
    )

    assert summary.ok and summary.uploaded == 1
    assert progresses and progresses[0].done_bytes == 3
    assert progresses[0].file_done == 3
    assert written[0] == len(payload) - 3
    assert sftp.files["/data/parallel-partial-resume.bin"] == payload


# ---------------------------------------------------------------------------
# 连接参数与错误信息
# ---------------------------------------------------------------------------
def test_ssh_connect_kwargs_password_mode():
    kw = core.ssh_connect_kwargs(
        {"host": "h", "user": "u", "port": "2222", "auth_mode": "password", "password": "pw"}, 5
    )
    assert kw["hostname"] == "h" and kw["port"] == 2222 and kw["username"] == "u"
    assert kw["password"] == "pw" and kw["timeout"] == 5
    assert kw["allow_agent"] is False and kw["look_for_keys"] is False
    assert "key_filename" not in kw and "passphrase" not in kw


def test_ssh_connect_kwargs_key_mode(tmp_path):
    key_file = tmp_path / "id_test"
    key_file.write_text("dummy", encoding="utf-8")
    kw = core.ssh_connect_kwargs(
        {"host": "h", "user": "u", "auth_mode": "key", "key_path": str(key_file), "key_pass": "pp"}
    )
    assert kw["key_filename"] == str(key_file)
    assert kw["passphrase"] == "pp"
    assert "password" not in kw

    kw_empty_pass = core.ssh_connect_kwargs(
        {"host": "h", "user": "u", "auth_mode": "key", "key_path": str(key_file), "key_pass": ""}
    )
    assert "passphrase" not in kw_empty_pass


def test_ssh_connect_kwargs_validation(tmp_path):
    with pytest.raises(core.UploadError, match="配置不完整"):
        core.ssh_connect_kwargs({"host": "", "user": "u"})
    with pytest.raises(core.UploadError, match="端口"):
        core.ssh_connect_kwargs({"host": "h", "user": "u", "port": "abc"})
    with pytest.raises(core.UploadError, match="端口"):
        core.ssh_connect_kwargs({"host": "h", "user": "u", "port": "70000"})
    with pytest.raises(core.UploadError, match="未指定私钥路径"):
        core.ssh_connect_kwargs({"host": "h", "user": "u", "auth_mode": "key", "key_path": ""})
    with pytest.raises(core.UploadError, match="私钥文件不存在"):
        core.ssh_connect_kwargs(
            {"host": "h", "user": "u", "auth_mode": "key", "key_path": str(tmp_path / "missing")}
        )


def test_format_ssh_error_mapping(rsa_key):
    assert core.format_ssh_error(core.UploadCancelled()) == "已取消上传"
    assert "认证失败" in core.format_ssh_error(paramiko.AuthenticationException("Authentication failed."))
    pwd_required = core.format_ssh_error(paramiko.PasswordRequiredException("Private key file is encrypted"))
    assert "私钥口令" in pwd_required and "认证失败" not in pwd_required
    assert "解析主机名" in core.format_ssh_error(socket.gaierror(-2, "Name or service not known"))
    assert "超时" in core.format_ssh_error(socket.timeout("timed out"))
    assert "超时" in core.format_ssh_error(TimeoutError("timed out"))
    assert "拒绝" in core.format_ssh_error(ConnectionRefusedError("refused"))
    assert core.format_ssh_error(core.UploadError("自定义错误")) == "自定义错误"
    assert "文件不存在" in core.format_ssh_error(FileNotFoundError("x"))

    got = paramiko.RSAKey.generate(2048)
    bad = paramiko.BadHostKeyException("example.com", got, rsa_key)
    msg = core.format_ssh_error(bad)
    assert "主机密钥校验失败" in msg and "中间人" in msg
    assert core.host_key_fingerprint(got) in msg and core.host_key_fingerprint(rsa_key) in msg


def test_host_key_fingerprint(rsa_key):
    fp = core.host_key_fingerprint(rsa_key)
    assert fp.startswith("SHA256:") and "=" not in fp and len(fp) > 20


# ---------------------------------------------------------------------------
# 主机密钥策略（TOFU）
# ---------------------------------------------------------------------------
def test_tofu_policy_rejects_unknown_host_when_not_allowed(rsa_key, tmp_path):
    known_hosts = tmp_path / "known_hosts"
    policy = core._TOFUPolicy(paramiko.HostKeys(), str(known_hosts), allow_new=False)
    with pytest.raises(core.UnknownHostKeyError) as excinfo:
        policy.missing_host_key(paramiko.SSHClient(), "[example.com]:2222", rsa_key)
    assert core.host_key_fingerprint(rsa_key) in str(excinfo.value)
    assert not known_hosts.exists()
    assert "首次连接" in core.format_ssh_error(excinfo.value)


def test_tofu_policy_trusts_and_persists_host_key(rsa_key, tmp_path):
    known_hosts = tmp_path / "known_hosts"
    app_keys = paramiko.HostKeys()
    client = paramiko.SSHClient()
    logs: list[str] = []
    policy = core._TOFUPolicy(app_keys, str(known_hosts), allow_new=True, log=logs.append)

    policy.missing_host_key(client, "[example.com]:2222", rsa_key)

    assert known_hosts.exists()
    assert client.get_host_keys().lookup("[example.com]:2222")["ssh-rsa"] == rsa_key
    loaded = paramiko.HostKeys()
    loaded.load(str(known_hosts))
    entry = loaded.lookup("[example.com]:2222")
    assert entry is not None and entry.get("ssh-rsa") == rsa_key
    assert any("首次连接" in line and "SHA256:" in line for line in logs)
    leftovers = [p.name for p in tmp_path.iterdir() if p.name != "known_hosts"]
    assert leftovers == []
