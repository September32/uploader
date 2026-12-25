import base64
import hashlib
import os
import stat
import sys
import uuid

import pytest
from cryptography.fernet import Fernet

from ssh_uploader.config import (
    KEY_LEN,
    ConfigStore,
    atomic_write,
    empty_config,
    normalize_config,
    normalize_profile,
    resolve_app_dir,
)


def make_profile(**overrides):
    profile = {
        "name": "srv",
        "host": "example.com",
        "port": "22",
        "user": "alice",
        "auth_mode": "password",
        "password": "secret",
        "key_path": "",
        "key_pass": "",
        "remote": "/data",
        "trust_new_host": True,
    }
    profile.update(overrides)
    return profile


def test_roundtrip_and_encrypted_at_rest(tmp_path):
    store = ConfigStore(str(tmp_path))
    cfg = {
        "profiles": [
            make_profile(),
            make_profile(
                name="key",
                auth_mode="key",
                password="",
                key_path="C:/keys/id_rsa",
                key_pass="pp",
                trust_new_host=False,
            ),
        ],
        "current": "key",
    }
    store.save(cfg)
    assert os.path.exists(store.enc_path)
    assert not os.path.exists(os.path.join(str(tmp_path), "config.key"))

    raw = open(store.enc_path, "rb").read()
    assert b"example.com" not in raw
    assert b"secret" not in raw
    assert b"alice" not in raw
    # 前 KEY_LEN 个字符是去掉横杠的 UUID，其后为密文
    key, token = raw[:KEY_LEN], raw[KEY_LEN:]
    assert len(key) == KEY_LEN == 32
    key_text = key.decode("ascii")
    assert "-" not in key_text and uuid.UUID(key_text).hex == key_text
    fernet_key = base64.urlsafe_b64encode(hashlib.sha256(key).digest())
    assert "example.com" in Fernet(fernet_key).decrypt(token).decode("utf-8")

    loaded, warning = store.load()
    assert warning is None
    assert loaded == normalize_config(cfg)


@pytest.mark.skipif(os.name != "posix", reason="POSIX 文件权限检查")
def test_config_permissions(tmp_path):
    store = ConfigStore(str(tmp_path))
    store.save({"profiles": [], "current": ""})
    assert stat.S_IMODE(os.stat(store.enc_path).st_mode) == 0o600
    assert not os.path.exists(os.path.join(str(tmp_path), "config.key"))


def test_corrupt_config_returns_warning_and_keeps_backup(tmp_path):
    store = ConfigStore(str(tmp_path))
    store.save({"profiles": [make_profile()], "current": "srv"})
    corrupted = b"not-a-valid-fernet-token"
    with open(store.enc_path, "wb") as f:
        f.write(corrupted)

    loaded, warning = store.load()
    assert loaded == empty_config()
    assert warning is not None and "损坏" in warning
    # 读取失败不应改动原文件
    assert open(store.enc_path, "rb").read() == corrupted

    # 用户再次保存时，先备份损坏的原文件
    store.save({"profiles": [], "current": ""})
    assert open(store.enc_path + ".bak", "rb").read() == corrupted
    loaded_again, warning_again = store.load()
    assert warning_again is None
    assert loaded_again == empty_config()


def test_embedded_key_is_regenerated_on_each_save(tmp_path):
    store = ConfigStore(str(tmp_path))
    cfg = {"profiles": [make_profile()], "current": "srv"}
    store.save(cfg)
    first = open(store.enc_path, "rb").read()
    store.save(cfg)
    second = open(store.enc_path, "rb").read()
    assert first[:KEY_LEN] != second[:KEY_LEN]
    loaded, warning = store.load()
    assert warning is None
    assert loaded["profiles"][0]["password"] == "secret"


def test_truncated_config_warns_without_creating_key_file(tmp_path):
    store = ConfigStore(str(tmp_path))
    with open(store.enc_path, "wb") as f:
        f.write(b"short")
    loaded, warning = store.load()
    assert loaded == empty_config()
    assert warning is not None and "损坏" in warning
    assert not os.path.exists(os.path.join(str(tmp_path), "config.key"))


def test_wrong_key_or_tampered_ciphertext_warns_and_keeps_file(tmp_path):
    store = ConfigStore(str(tmp_path))
    store.save({"profiles": [make_profile()], "current": "srv"})
    raw = open(store.enc_path, "rb").read()
    tampered = raw[:KEY_LEN] + b"x" + raw[KEY_LEN + 1 :]
    with open(store.enc_path, "wb") as f:
        f.write(tampered)

    loaded, warning = store.load()
    assert loaded == empty_config()
    assert warning is not None and "损坏" in warning
    assert open(store.enc_path, "rb").read() == tampered


def test_atomic_write_overwrites_and_leaves_no_temp_files(tmp_path):
    target = tmp_path / "sub" / "data.bin"
    atomic_write(str(target), b"first")
    atomic_write(str(target), b"second")
    assert target.read_bytes() == b"second"
    leftovers = [p.name for p in target.parent.iterdir() if p.name != "data.bin"]
    assert leftovers == []


def test_normalize_profile_rules():
    assert normalize_profile("not-a-dict") is None
    assert normalize_profile({"name": "   "}) is None

    default_pw = normalize_profile(
        {"name": " a ", "host": " h ", "port": "", "user": "u", "key_path": " C:/k ", "remote": "\\data\\x"}
    )
    assert default_pw["name"] == "a"
    assert default_pw["host"] == "h"
    assert default_pw["port"] == "22"
    assert default_pw["auth_mode"] == "password"  # 未指定认证方式时默认为密码
    assert default_pw["key_path"] == ""  # 密码模式下不保留私钥字段
    assert default_pw["password"] == ""
    assert default_pw["remote"] == "/data/x"
    assert default_pw["trust_new_host"] is False

    key = normalize_profile(
        {"name": "k", "auth_mode": "key", "key_path": " /home/u/.ssh/id_rsa ", "key_pass": "pp", "password": "p"}
    )
    assert key["auth_mode"] == "key"
    assert key["key_path"] == "/home/u/.ssh/id_rsa"
    assert key["key_pass"] == "pp"
    assert key["password"] == ""
    assert key["trust_new_host"] is False

    pw = normalize_profile({"name": "b", "auth_mode": "weird", "key_path": "", "password": "p"})
    assert pw["auth_mode"] == "password"
    assert pw["password"] == "p"
    assert pw["key_pass"] == ""

    assert normalize_profile({"name": "c", "trust_new_host": True})["trust_new_host"] is True
    assert normalize_profile({"name": "c"})["trust_new_host"] is False
    # 远程目录留空时默认为 /tmp
    assert normalize_profile({"name": "z"})["remote"] == "/tmp"
    assert normalize_profile({"name": "z", "remote": "   "})["remote"] == "/tmp"


def test_normalize_config_dedupes_and_fixes_current():
    cfg = normalize_config(
        {
            "profiles": [
                {"name": "a", "password": "first"},
                {"name": "a", "password": "second"},
                "garbage",
                {"name": "b"},
            ],
            "current": "missing",
        }
    )
    assert [p["name"] for p in cfg["profiles"]] == ["a", "b"]
    assert cfg["profiles"][0]["password"] == "first"
    assert cfg["current"] == "a"

    assert normalize_config(None) == empty_config()
    assert normalize_config({"profiles": [], "current": "x"})["current"] == ""
    assert normalize_config({"profiles": "bad"}) == empty_config()


def test_resolve_app_dir_source_and_frozen(monkeypatch, tmp_path):
    source_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    monkeypatch.delattr(sys, "frozen", raising=False)
    assert resolve_app_dir() == source_root

    exe = tmp_path / "dist" / "ssh-uploader.exe"
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    assert resolve_app_dir() == str(exe.parent)
