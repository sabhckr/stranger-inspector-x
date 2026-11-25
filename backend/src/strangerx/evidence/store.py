"""Immutable, content-addressed evidence store.

Layout: ``<data_dir>/evidence/sha256/<aa>/<bb>/<digest>[.enc]``. The digest is
always of the *plaintext*; encrypted blobs are AES-256-GCM
(``b"SIXE1" + nonce(12) + ciphertext||tag``). Files are written to a private
temp file, fsynced, made read-only (0400) and renamed into place, so a file
that exists is complete. Rows in ``evidence`` are append-only.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy.orm import Session

from strangerx.core.errors import EvidenceIntegrityError, NotFound
from strangerx.core.ids import new_id
from strangerx.db.models import Evidence

MAGIC = b"SIXE1"


@dataclass(frozen=True)
class EvidenceRef:
    id: str
    sha256: str
    size: int


class EvidenceStore:
    def __init__(self, data_dir: Path) -> None:
        self.root = data_dir / "evidence" / "sha256"
        self.root.mkdir(parents=True, exist_ok=True)
        secrets_dir = data_dir / "secrets"
        secrets_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(secrets_dir, 0o700)
        key_path = secrets_dir / "evidence.key"
        if not key_path.exists():
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(AESGCM.generate_key(bit_length=256))
        self._aead = AESGCM(key_path.read_bytes())

    def _path(self, digest: str, encrypted: bool) -> Path:
        return self.root / digest[:2] / digest[2:4] / (digest + (".enc" if encrypted else ""))

    def _write_blob(self, digest: str, data: bytes, encrypted: bool) -> None:
        path = self._path(digest, encrypted)
        if path.exists():
            return  # content-addressed: identical bytes are already stored
        path.parent.mkdir(parents=True, exist_ok=True)
        blob = data
        if encrypted:
            nonce = secrets.token_bytes(12)
            blob = MAGIC + nonce + self._aead.encrypt(nonce, data, digest.encode())
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(blob)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o400)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def put(self, session: Session, data: bytes, *, media_type: str, kind: str, source: str,
            description: str = "", encrypted: bool = False, project_id: str | None = None,
            assessment_id: str | None = None, endpoint_id: str | None = None) -> Evidence:
        digest = hashlib.sha256(data).hexdigest()
        self._write_blob(digest, data, encrypted)
        row = Evidence(id=new_id("ev"), sha256=digest, size=len(data), media_type=media_type,
                       kind=kind, source=source, description=description[:500],
                       encrypted=encrypted, project_id=project_id,
                       assessment_id=assessment_id, endpoint_id=endpoint_id)
        session.add(row)
        session.flush()
        return row

    def read(self, row: Evidence) -> bytes:
        path = self._path(row.sha256, row.encrypted)
        if not path.exists():
            raise NotFound(f"evidence blob for {row.id} is missing",
                           hint="the evidence directory may have been moved or pruned",
                           evidence_id=row.id)
        blob = path.read_bytes()
        if row.encrypted:
            if not blob.startswith(MAGIC):
                raise EvidenceIntegrityError(f"evidence {row.id} has a bad header")
            nonce, ct = blob[5:17], blob[17:]
            try:
                blob = self._aead.decrypt(nonce, ct, row.sha256.encode())
            except Exception as exc:
                raise EvidenceIntegrityError(
                    f"evidence {row.id} failed authenticated decryption",
                    hint="the file was modified or the evidence key changed",
                ) from exc
        return blob

    def verify(self, row: Evidence) -> dict[str, Any]:
        try:
            data = self.read(row)
        except (NotFound, EvidenceIntegrityError) as exc:
            return {"ok": False, "evidence_id": row.id, "error": exc.to_dict()}
        actual = hashlib.sha256(data).hexdigest()
        return {"ok": actual == row.sha256 and len(data) == row.size, "evidence_id": row.id,
                "expected_sha256": row.sha256, "actual_sha256": actual, "size": len(data)}
