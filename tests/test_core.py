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
    def __init__(self, mode: int):
        self.st_mode = mode


class FakeRemoteFile:
    def __init__(self, sftp: "FakeSFTP", path: str):
        self.sftp = sftp
        self.path = path
        self.buf = bytearray()
        self.closed = False
        self.pipelined = False

    def set_pipelined(self, pipelined: bool = True) -> None:
        self.pipelined = pipelined
        self.sftp.pipelined_paths[self.path] = pipelined

    def write(self, data: bytes) -> int:
        if self.sftp.fail_on_write == self.path:
            raise OSError(errno.EIO, "Input/output error", self.path)
        self.buf.extend(data)
        if self.sftp.on_write is not None:
            self.sftp.on_write(self.path, len(data))
        return len(data)

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self.sftp.files[self.path] = bytes(self.buf)

    def __enter__(self) -> "FakeRemoteFile":
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class FakeSFTP:
    """内存版 SFTP：路径均规范化为绝对路径，初始包含 /、/home、家目录。"""

    def __init__(self, home: str = "/home/user", support_posix_rename: bool = True):
        self.home = home
        self.support_posix_rename = support_posix_rename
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
            return FakeAttrs(stat.S_IFREG | 0o644)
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
        if mode == "r+":
            self.rplus_attempts += 1
            raise OSError(errno.EACCES, "random write not supported", path)
        assert mode == "wb"
        if self.fail_open_contains and self.fail_open_contains in p:
            raise OSError(errno.EACCES, "Permission denied", path)
        parent = p.rsplit("/", 1)[0] or "/"
        if parent not in self.dirs:
            raise FileNotFoundError(errno.ENOENT, "No such file", path)
        return FakeRemoteFile(self, p)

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
    assert sftp.pipelined_paths.get("/srv/app/src/a.txt.uploading") is True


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
                progress=progresses.append,
                chunk_size=4,
                progress_interval=0,
            )
        except BaseException as exc:  # pragma: no cover - 失败时输出
            result["error"] = exc
        wall[0] = time.monotonic() - t0

    thread = threading.Thread(target=run)
    thread.start()
    assert reached.wait(2)
    time.sleep(0.3)
    assert thread.is_alive()
    assert writes[0] == 8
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
