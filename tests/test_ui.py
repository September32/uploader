import threading
from types import SimpleNamespace

from ssh_uploader import core, ui
from ssh_uploader.ui import UploaderApp


class _Var:
    def __init__(self):
        self.value = ""

    def set(self, value):
        self.value = value


class _Button:
    def __init__(self):
        self.options = {}

    def config(self, **kwargs):
        self.options.update(kwargs)


def test_close_is_blocked_while_upload_is_running(monkeypatch):
    warnings = []
    destroyed = []
    app = SimpleNamespace(
        uploading=True,
        paused=False,
        _drop_target=None,
        destroy=lambda: destroyed.append(True),
    )
    monkeypatch.setattr(ui.messagebox, "showwarning", lambda *args, **kwargs: warnings.append(args))

    UploaderApp._on_close(app)

    assert destroyed == []
    assert len(warnings) == 1
    assert "暂停上传" in warnings[0][1]
    assert "取消上传" in warnings[0][1]


def test_close_is_allowed_after_upload_is_paused(monkeypatch):
    closed = []
    destroyed = []
    monkeypatch.setattr(ui, "ask_centered_confirmation", lambda *args: True)
    pause_ack_event = threading.Event()
    pause_ack_event.set()
    app = SimpleNamespace(
        uploading=True,
        paused=True,
        _resume_pending=False,
        pause_ack_event=pause_ack_event,
        _resume_record_path=None,
        _drop_target=SimpleNamespace(close=lambda: closed.append(True)),
        destroy=lambda: destroyed.append(True),
    )
    app._confirm_close = lambda: UploaderApp._confirm_close(app)

    UploaderApp._on_close(app)

    assert closed == [True]
    assert destroyed == [True]


def test_close_waits_until_pause_checkpoint_is_acknowledged():
    callbacks = []
    confirmed = []
    pause_ack_event = threading.Event()
    app = SimpleNamespace(
        uploading=True,
        paused=True,
        _resume_pending=False,
        pause_ack_event=pause_ack_event,
        _resume_record_path=None,
        _close_waiting_for_pause=False,
        status_var=_Var(),
        after=lambda _delay, callback: callbacks.append(callback),
        _confirm_close=lambda: confirmed.append(True),
    )
    app._finish_close_after_pause = lambda: UploaderApp._finish_close_after_pause(app)

    UploaderApp._on_close(app)

    assert confirmed == []
    assert len(callbacks) == 1
    pause_ack_event.set()
    callbacks.pop()()
    assert confirmed == [True]
    assert not app._close_waiting_for_pause


def test_close_can_be_cancelled_from_confirmation(monkeypatch):
    destroyed = []
    app = SimpleNamespace(
        uploading=False,
        _resume_record_path=None,
        _drop_target=None,
        destroy=lambda: destroyed.append(True),
    )
    app._confirm_close = lambda: UploaderApp._confirm_close(app)
    monkeypatch.setattr(ui, "ask_centered_confirmation", lambda *args: False)

    UploaderApp._on_close(app)

    assert destroyed == []


def test_restore_resume_task_restores_files_and_matching_target(tmp_path):
    first_path = tmp_path / "first.dat"
    first_path.write_bytes(b"123456")
    assets = tmp_path / "assets"
    assets.mkdir()
    asset_path = assets / "asset.bin"
    asset_path.write_bytes(b"1234")
    task = {
        "target": {
            "name": "build",
            "host": "build.example",
            "port": "2222",
            "user": "deploy",
            "remote": "/srv/releases",
        },
        "items": [
            {"path": str(first_path), "is_dir": False},
            {"path": str(assets), "is_dir": True},
        ],
    }
    record_path = tmp_path / "upload-resume" / "job.json"
    core._write_checkpoint(
        str(record_path),
        {
            "version": 1,
            "job_key": "test-job",
            "files": {
                "0": {"status": "done", "remote_path": "/srv/releases/first.dat", "offset": 6},
                "1": {
                    "status": "active",
                    "remote_path": "/srv/releases/assets/asset.bin",
                    "offset": 0,
                    "block_size": 2,
                    "completed_blocks": [0],
                    "block_offsets": {"1": 1},
                },
            },
            "task": task,
        },
    )
    refreshed = []
    logs = []
    busy_states = []
    pause_btn = _Button()
    profile = {
        "name": "build",
        "host": "build.example",
        "port": "2222",
        "user": "deploy",
        "remote": "/srv/releases",
    }
    duplicate_profile = dict(profile, name="build-alt")
    app = SimpleNamespace(
        store=SimpleNamespace(app_dir=str(tmp_path)),
        cfg={"profiles": [duplicate_profile, profile], "current": ""},
        items=[],
        target_var=_Var(),
        status_var=_Var(),
        _refresh_list=lambda: refreshed.append(True),
        _append_log=logs.append,
        _save_config=lambda: True,
        _set_busy=lambda busy: busy_states.append(busy),
        _restore_checkpoint_progress=lambda checkpoint: UploaderApp._restore_checkpoint_progress(
            app, checkpoint
        ),
        progress={},
        _progress_text=lambda info, paused=False: UploaderApp._progress_text(
            app, info, paused
        ),
        pause_btn=pause_btn,
    )

    UploaderApp._restore_resume_task(app)

    assert app.items == [
        {"path": str(first_path), "is_dir": False},
        {"path": str(assets), "is_dir": True},
    ]
    assert app.target_var.value == "build"
    assert app.cfg["current"] == "build"
    assert app._resume_record_path == str(record_path)
    assert refreshed == [True]
    assert any("已恢复上次上传列表" in line for line in logs)
    assert app.uploading and app.paused and app._resume_pending
    assert busy_states == [True]
    assert pause_btn.options == {"text": "继续上传"}
    assert app.progress["value"] == 90
    assert "已暂停" in app.status_var.value


def test_continue_from_restored_paused_state_starts_resume():
    started = []
    app = SimpleNamespace(
        uploading=True,
        paused=True,
        _resume_pending=True,
        _start_upload=lambda: started.append(True),
    )

    UploaderApp._toggle_pause(app)

    assert started == [True]


def test_cancelled_upload_resets_progress():
    progress = {"value": 15}
    status_var = _Var()
    app = SimpleNamespace(
        uploading=True,
        paused=False,
        _resume_pending=False,
        pause_flag=threading.Event(),
        _last_progress=object(),
        _resume_record_path=None,
        progress=progress,
        status_var=status_var,
        _set_busy=lambda _busy: None,
        _append_log=lambda _text: None,
    )

    UploaderApp._on_done(app, core.UploadSummary(cancelled=True), None)

    assert progress["value"] == 0
    assert status_var.value == "已取消上传"


def test_starting_restored_resume_keeps_progress_visible(monkeypatch):
    class _Thread:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def start(self):
            pass

    monkeypatch.setattr(ui.threading, "Thread", _Thread)
    progress = core.ProgressInfo(
        done_bytes=60,
        total_bytes=100,
        current_file="file.bin",
        file_done=60,
        file_size=100,
        file_index=1,
        file_count=1,
    )
    app = SimpleNamespace(
        uploading=True,
        _resume_pending=True,
        items=[{"path": "file.bin", "is_dir": False}],
        _get_active_profile=lambda: {"host": "build.example", "user": "deploy"},
        _resume_record_path=None,
        _resume_target_identity=None,
        _parse_rate=lambda: (0.0, None),
        cancel_flag=threading.Event(),
        pause_flag=threading.Event(),
        pause_ack_event=threading.Event(),
        paused=True,
        _last_progress=progress,
        _set_busy=lambda _busy: None,
        progress={"value": 60},
        status_var=_Var(),
        _upload_thread=lambda *_args: None,
    )

    UploaderApp._start_upload(app)

    assert app.progress["value"] == 60
    assert app._last_progress is progress
    assert app.status_var.value == "正在继续上传 ..."
    assert not app._resume_pending


def test_cancel_pending_resume_deletes_checkpoint(monkeypatch, tmp_path):
    record = tmp_path / "resume.json"
    record.write_text("{}", encoding="utf-8")
    logs = []
    app = SimpleNamespace(
        uploading=True,
        paused=True,
        _resume_pending=True,
        _resume_record_path=str(record),
        _resume_target_identity={"host": "build.example"},
        pause_flag=threading.Event(),
        cancel_flag=threading.Event(),
        _set_busy=lambda _busy: None,
        progress={"value": 90},
        status_var=_Var(),
        _append_log=logs.append,
    )
    monkeypatch.setattr(ui.messagebox, "askyesno", lambda *args, **kwargs: True)

    UploaderApp._cancel_upload(app)

    assert not record.exists()
    assert app._resume_record_path is None
    assert not app.uploading and not app.paused and not app._resume_pending
    assert app.progress["value"] == 0
    assert any("已取消续传任务" in line for line in logs)


def test_start_upload_blocks_mismatched_resume_target(monkeypatch, tmp_path):
    record = tmp_path / "resume.json"
    record.write_text("{}", encoding="utf-8")
    warnings = []
    app = SimpleNamespace(
        uploading=False,
        items=[{"path": "/local/file.bin", "is_dir": False}],
        _get_active_profile=lambda: {
            "host": "other.example",
            "port": "22",
            "user": "deploy",
            "remote": "/tmp",
        },
        _resume_record_path=str(record),
        _resume_pending=True,
        _resume_target_identity={
            "host": "build.example",
            "port": "22",
            "user": "deploy",
            "remote": "/tmp",
        },
    )
    monkeypatch.setattr(ui.messagebox, "showwarning", lambda *args, **kwargs: warnings.append(args))

    UploaderApp._start_upload(app)

    assert len(warnings) == 1
    assert warnings[0][0] == "续传目标不匹配"


def test_busy_resume_allows_repairing_missing_target_but_keeps_files_locked():
    upload_btn = _Button()
    pause_btn = _Button()
    cancel_btn = _Button()
    file_btn = _Button()
    target_combo = _Button()
    config_btn = _Button()
    test_btn = _Button()
    speed_entry = _Button()
    speed_unit = _Button()
    app = SimpleNamespace(
        _resume_pending=True,
        _resume_target_matches=lambda: False,
        upload_btn=upload_btn,
        pause_btn=pause_btn,
        cancel_btn=cancel_btn,
        file_buttons=[file_btn],
        target_combo=target_combo,
        config_btn=config_btn,
        test_btn=test_btn,
        speed_entry=speed_entry,
        speed_unit=speed_unit,
    )

    UploaderApp._set_busy(app, True)

    assert target_combo.options["state"] == "readonly"
    assert config_btn.options["state"] == ui.tk.NORMAL
    assert file_btn.options["state"] == ui.tk.DISABLED
    assert upload_btn.options["state"] == ui.tk.DISABLED
