"""配置持久化：加密读写、原子写入、配置项规范化。"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
import uuid
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from . import DEFAULT_REMOTE_DIR

ENC_CONFIG_NAME = "config.enc"
KNOWN_HOSTS_NAME = "known_hosts"

# 密钥直接写在 config.enc 开头：前 KEY_LEN 个字符为去掉横杠的 UUID，其余为密文。
KEY_LEN = 32


def generate_key() -> str:
    """生成去掉横杠的 UUID 作为密钥（32 位十六进制字符）。"""
    return uuid.uuid4().hex


def _fernet_key(key: bytes) -> bytes:
    """把 32 位十六进制密钥派生为 Fernet 使用的 urlsafe base64 密钥。"""
    digest = hashlib.sha256(key).digest()
    return base64.urlsafe_b64encode(digest)

AUTH_MODES = ("password", "key")


class ConfigError(Exception):
    """配置读写失败。"""


def resolve_app_dir() -> str:
    """返回配置目录：打包后为 exe 所在目录，源码运行为项目根目录。"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    # config.py 位于 <root>/ssh_uploader/config.py
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def empty_config() -> dict[str, Any]:
    return {"profiles": [], "current": ""}


def normalize_profile(raw: Any) -> dict[str, Any] | None:
    """修正单条配置的类型与缺省值；名称缺失则丢弃。"""
    if not isinstance(raw, dict):
        return None
    name = str(raw.get("name") or "").strip()
    if not name:
        return None
    mode = raw.get("auth_mode")
    if mode not in AUTH_MODES:
        mode = "password"
    port = str(raw.get("port") or "22").strip() or "22"
    return {
        "name": name,
        "host": str(raw.get("host") or "").strip(),
        "port": port,
        "user": str(raw.get("user") or "").strip(),
        "auth_mode": mode,
        "password": str(raw.get("password") or "") if mode == "password" else "",
        "key_path": str(raw.get("key_path") or "").strip() if mode == "key" else "",
        "key_pass": str(raw.get("key_pass") or "") if mode == "key" else "",
        "remote": str(raw.get("remote") or "").strip().replace("\\", "/") or DEFAULT_REMOTE_DIR,
        "trust_new_host": bool(raw.get("trust_new_host", False)),
    }


def normalize_config(data: Any) -> dict[str, Any]:
    config = empty_config()
    if not isinstance(data, dict):
        return config
    seen: set[str] = set()
    for raw in data.get("profiles") or []:
        prof = normalize_profile(raw)
        if prof and prof["name"] not in seen:
            seen.add(prof["name"])
            config["profiles"].append(prof)
    current = str(data.get("current") or "")
    names = [p["name"] for p in config["profiles"]]
    config["current"] = current if current in names else (names[0] if names else "")
    return config


def atomic_write(path: str, data: bytes, mode: int | None = None) -> None:
    """先写临时文件再原子替换，避免写入过程中崩溃导致文件损坏。"""
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if mode is not None:
            try:
                os.chmod(tmp_path, mode)
            except OSError:
                pass
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise


class ConfigStore:
    """管理配置目录下的 config.enc / known_hosts。"""

    def __init__(self, app_dir: str | None = None):
        self.app_dir = os.path.abspath(app_dir or resolve_app_dir())
        self.enc_path = os.path.join(self.app_dir, ENC_CONFIG_NAME)
        self.known_hosts_path = os.path.join(self.app_dir, KNOWN_HOSTS_NAME)
        self._preserve_backup = False

    # ---------- 加解密 ----------
    def _decrypt(self, raw: bytes) -> bytes:
        """按“前 KEY_LEN 个字符为 UUID 密钥、其余为密文”的格式解密。"""
        if len(raw) <= KEY_LEN:
            raise ConfigError("配置内容不完整")
        key, token = raw[:KEY_LEN], raw[KEY_LEN:]
        try:
            return Fernet(_fernet_key(key)).decrypt(token)
        except (ValueError, InvalidToken) as exc:
            raise ConfigError("密钥或密文无效") from exc

    # ---------- 读取 ----------
    def load(self) -> tuple[dict[str, Any], str | None]:
        """读取配置，返回 (配置, 警告信息)。读取失败时返回空配置且不改动磁盘文件。"""
        if os.path.exists(self.enc_path):
            try:
                with open(self.enc_path, "rb") as f:
                    raw = f.read()
                plain = self._decrypt(raw)
                data = json.loads(plain.decode("utf-8"))
                config = normalize_config(data)
            except Exception as exc:
                self._preserve_backup = True
                return empty_config(), (
                    f"配置文件无法解密或已损坏（{exc}）。已使用空配置启动，原文件未被修改；"
                    "再次保存配置前会将原文件备份为 config.enc.bak。"
                )
            return config, None

        return empty_config(), None

    # ---------- 保存 ----------
    def save(self, data: dict[str, Any]) -> None:
        config = normalize_config(data)
        if self._preserve_backup and os.path.exists(self.enc_path):
            try:
                shutil.copy2(self.enc_path, self.enc_path + ".bak")
            except OSError:
                pass
        payload = json.dumps(config, ensure_ascii=False, indent=2).encode("utf-8")
        # 每次保存随机生成去掉横杠的 UUID 密钥，与密文拼接后写入同一个文件
        key = generate_key()
        token = Fernet(_fernet_key(key.encode("ascii"))).encrypt(payload)
        atomic_write(self.enc_path, key.encode("ascii") + token, mode=0o600)
        self._preserve_backup = False
