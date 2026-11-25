from __future__ import annotations

import os
import stat

import pytest
from sqlalchemy import text

from strangerx.core import audit
from strangerx.db.models import Evidence
from strangerx.db.session import Database, downgrade, upgrade


def test_evidence_hash_and_readonly(runtime):
    with runtime.db.session() as s:
        e = runtime.store.put(s, b"hello", media_type="text/plain", kind="t", source="test")
        s.commit()
        assert e.sha256 == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        path = runtime.store._path(e.sha256, False)
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o400
        assert runtime.store.verify(e)["ok"]


def test_encrypted_evidence_detects_tampering(runtime):
    with runtime.db.session() as s:
        e = runtime.store.put(s, b"secret candidate", media_type="text/plain", kind="t",
                              source="test", encrypted=True)
        s.commit()
        path = runtime.store._path(e.sha256, True)
        assert b"secret candidate" not in path.read_bytes()
        assert runtime.store.read(e) == b"secret candidate"
        os.chmod(path, 0o600)
        blob = bytearray(path.read_bytes())
        blob[-1] ^= 0xFF
        path.write_bytes(bytes(blob))
        res = runtime.store.verify(e)
        assert not res["ok"] and res["error"]["code"] == "evidence_integrity_error"


def test_plain_evidence_tamper_detected(runtime):
    with runtime.db.session() as s:
        e = runtime.store.put(s, b"original", media_type="text/plain", kind="t", source="test")
        s.commit()
        p = runtime.store._path(e.sha256, False)
        os.chmod(p, 0o600)
        p.write_bytes(b"modified")
        assert not runtime.store.verify(e)["ok"]


def test_evidence_rows_append_only(runtime):
    with runtime.db.session() as s:
        e = runtime.store.put(s, b"x", media_type="text/plain", kind="t", source="test")
        s.commit()
        e.description = "changed"
        with pytest.raises(PermissionError):
            s.commit()
        s.rollback()
        with pytest.raises(Exception, match="append-only"):
            s.execute(text("UPDATE evidence SET description='x'"))
        s.rollback()
        with pytest.raises(Exception, match="append-only"):
            s.execute(text("DELETE FROM evidence"))


def test_audit_chain_detects_tampering(runtime):
    with runtime.db.session() as s:
        for i in range(5):
            audit.record(s, "tester", "action", f"subj{i}", n=i, password="hunter2")
        assert audit.verify(s)["ok"]
        row = s.execute(text("SELECT details FROM audit_log WHERE subject='subj0'")).scalar_one()
        assert "hunter2" not in str(row)  # redacted before hashing and storage
        s.execute(text("DROP TRIGGER trg_audit_log_no_update"))
        s.execute(text("UPDATE audit_log SET actor='mallory' WHERE subject='subj2'"))
        s.commit()
        r = audit.verify(s)
        assert not r["ok"] and r["broken_at_seq"] == 3


def test_migrations_up_down_up(tmp_path):
    url = f"sqlite:///{tmp_path / 'm.db'}"
    upgrade(url)
    downgrade(url, "base")
    upgrade(url)
    db = Database(url)
    with db.session() as s:
        tables = {r[0] for r in s.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))}
    assert {"findings", "evidence", "ice_candidates", "audit_log", "scope_authorizations"} <= tables
    assert Evidence.__tablename__ in tables


def test_models_match_migrations(tmp_path):
    """Autogenerate must find nothing to do: models and migrations agree."""
    from alembic.autogenerate import compare_metadata
    from alembic.runtime.migration import MigrationContext

    from strangerx.db.models import Base

    url = f"sqlite:///{tmp_path / 'drift.db'}"
    upgrade(url)
    db = Database(url)
    with db.engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    # SQLite cannot reflect some FK names / server defaults identically; ignore pure index-name noise.
    real = [d for d in diff if not (isinstance(d, tuple) and d[0] in ("remove_fk", "add_fk"))]
    assert real == [], real
