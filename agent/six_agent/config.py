"""Local state: ``$SIX_AGENT_HOME`` (default ``~/.six-agent``), directory 0700, files 0600.

* ``config.json`` — controller URL, pinned certificate fingerprint, agent id, enabled operations,
  owner-approved third-party endpoints, the consent the owner gave.
* ``device.key`` — the Ed25519 private key (PKCS#8 PEM). It never leaves this device.
* ``activity.log`` — JSON lines, one per operation run (local transparency record).
"""

from __future__ import annotations

import json
import os
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class ConfigError(Exception):
    pass


def home() -> Path:
    return Path(os.environ.get("SIX_AGENT_HOME") or Path.home() / ".six-agent")


@dataclass
class Config:
    controller_url: str
    fingerprint: str
    capabilities: list[str]
    agent_id: str | None = None
    endpoint_id: str | None = None
    approved_ip_echo: list[str] = field(default_factory=list)
    approved_stun: list[str] = field(default_factory=list)
    consent: dict[str, Any] = field(default_factory=dict)


def _write_private(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def _ensure_dir(d: Path) -> None:
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)


def _check_private(path: Path) -> None:
    if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ConfigError(f"{path} is readable by other users; run `chmod 600 {path}`")


def save_config(cfg: Config, d: Path | None = None) -> None:
    d = d or home()
    _ensure_dir(d)
    _write_private(d / "config.json", json.dumps(asdict(cfg), indent=2).encode())


def load_config(d: Path | None = None) -> Config:
    d = d or home()
    p = d / "config.json"
    if not p.exists():
        raise ConfigError(f"not paired (no {p}); run `six-agent enroll '<enrollment string>'`")
    _check_private(p)
    return Config(**json.loads(p.read_text()))


def new_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def save_key(key: Ed25519PrivateKey, d: Path | None = None) -> None:
    d = d or home()
    _ensure_dir(d)
    _write_private(d / "device.key", key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))


def load_key(d: Path | None = None) -> Ed25519PrivateKey:
    d = d or home()
    p = d / "device.key"
    if not p.exists():
        raise ConfigError(f"device key missing ({p}); enroll again")
    _check_private(p)
    key = serialization.load_pem_private_key(p.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ConfigError("device key is not an Ed25519 key")
    return key


def public_key_b64(key: Ed25519PrivateKey) -> str:
    import base64

    return base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def forget(d: Path | None = None) -> list[str]:
    d = d or home()
    removed = []
    for name in ("config.json", "device.key"):
        p = d / name
        if p.exists():
            p.unlink()
            removed.append(str(p))
    return removed
