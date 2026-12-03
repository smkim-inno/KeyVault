"""Offline restore and key rotation publish new files without overwriting the running vault."""

import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import tempfile
import time
from contextlib import ExitStack, closing
from datetime import UTC, datetime
from pathlib import Path

from .web_store import WebVault


def content_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def signature(key, metadata):
    signing_key = hmac.digest(key, b"keyvault:backup:manifest:v1", "sha256")
    encoded = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode()
    return hmac.digest(signing_key, encoded, "sha256").hex()


def temp_file(stack, parent):
    with tempfile.NamedTemporaryFile(dir=parent, delete=False) as stream:
        path = Path(stream.name)
    stack.callback(path.unlink, missing_ok=True)
    return path


def snapshot(source, target):
    if not source.is_file():
        raise ValueError("백업 DB를 찾을 수 없습니다.")
    deadline = time.monotonic() + 120

    def progress(status, remaining, total):
        if time.monotonic() >= deadline:
            raise TimeoutError("SQLite 백업 시간 초과")

    with (
        closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as src,
        closing(sqlite3.connect(target)) as dest,
    ):
        src.backup(dest, pages=256, progress=progress)
        if dest.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("SQLite 무결성 검사 실패")


def check_payloads(vault, replacement=None):
    """Authenticate all records. Optionally reseal the copied snapshot under a new key."""
    old = vault._cipher()
    with vault.transaction() as db:
        records = [
            ("metadata", "id", "verifier", lambda r: b"keyvault:check:v1"),
            (
                "profiles",
                "alias",
                "payload",
                lambda r: vault._aad(r["alias"], r["target"]),
            ),
            ("web_admin", "id", "seed", lambda r: b"web:admin:otp:v1"),
            ("web_setup", "id", "seed", lambda r: b"web:admin:otp:v1"),
            ("otp_change", "id", "seed", lambda r: b"web:admin:otp:v1"),
            (
                "web_items",
                "id",
                "payload",
                lambda r: ("web:item:v1:" + r["id"]).encode(),
            ),
        ]
        for table, ident, column, aad in records:
            for row in db.execute(f"SELECT * FROM {table} WHERE {column} IS NOT NULL"):
                binding = aad(row)
                plain = vault._open(old, row[column], binding)
                if replacement is not None:
                    db.execute(
                        f"UPDATE {table} SET {column}=? WHERE {ident}=?",
                        (vault._seal(replacement, plain, binding), row[ident]),
                    )
        if replacement is not None:
            db.execute("UPDATE crypto_state SET generation=generation+1")


def maintain(action, source, database, key):
    database, key = Path(database).resolve(), Path(key).resolve()
    manifest = database.with_name(database.name + ".manifest.json")
    if database.parent == key.parent or not database.parent.is_dir() or not key.parent.is_dir():
        raise ValueError("DB와 키 대상에 서로 다른 기존 디렉터리를 지정하세요.")
    if {database, key} & {source.database, source.key_file}:
        raise ValueError("원래 DB와 키에서 분리된 새 경로가 필요합니다.")
    targets = [database, key] + ([manifest] if action == "backup" else [])
    if any(p.exists() for p in targets):
        raise ValueError("대상 파일이 이미 있습니다.")
    if action != "restore":
        source.check()
    if action == "restore":
        record = json.loads(
            source.database.with_name(source.database.name + ".manifest.json").read_text("utf8")
        )
        if not isinstance(record, dict):
            raise ValueError("잘못된 백업 매니페스트")
        mac = record.pop("mac", "")
        if (
            not isinstance(mac, str)
            or not mac.isascii()
            or not hmac.compare_digest(signature(source.key_file.read_bytes(), record), mac)
            or record.get("format") != 1
            or record.get("sha256") != content_hash(source.database)
        ):
            raise ValueError("백업 매니페스트 또는 DB 해시 불일치")
    with ExitStack() as stage:
        dbtmp, keytmp = temp_file(stage, database.parent), temp_file(stage, key.parent)
        keytmp.write_bytes(source.key_file.read_bytes())
        if action == "restore":
            # Restore exactly the signed database image, independently of any adjacent WAL.
            shutil.copyfile(source.database, dbtmp)
            if record["sha256"] != content_hash(dbtmp):
                raise ValueError("복구 중 백업 파일이 변경되었습니다.")
        else:
            snapshot(source.database, dbtmp)
        vault = WebVault(dbtmp, keytmp)
        vault.migrate()
        if action == "restore":
            with vault.transaction() as db:
                db.execute("UPDATE clients SET revoked=1")
                db.execute(
                    "UPDATE service_keys SET revoked=coalesce(revoked,?)",
                    (int(time.time()),),
                )
                for table in (
                    "web_sessions",
                    "recovery_codes",
                    "web_setup",
                    "otp_change",
                ):
                    db.execute("DELETE FROM " + table)
                vault._audit(db, "backup.restore", "ok")
        if action == "rotate-key":
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            new = AESGCM.generate_key(bit_length=256)
            check_payloads(vault, AESGCM(new))
            keytmp.write_bytes(new)
            with vault.transaction() as db:
                vault._audit(db, "master.rotate", "ok")
        with closing(vault._connect()) as db:
            db.execute("PRAGMA journal_mode=DELETE")
            if action in ("restore", "rotate-key"):
                db.execute("VACUUM")
            if (
                db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
                or db.execute("PRAGMA foreign_key_check").fetchone()
            ):
                raise ValueError("복원 또는 백업 DB의 구조 무결성 검사 실패")
        vault.check()
        check_payloads(vault)
        with vault.transaction() as db:
            version = db.execute("SELECT generation FROM crypto_state").fetchone()[0]
        publications = [(keytmp, key), (dbtmp, database)]
        if action == "backup":
            report = temp_file(stage, database.parent)
            metadata = {
                "format": 1,
                "schema": 2,
                "key_generation": version,
                "created": datetime.now(UTC).isoformat(),
                "sha256": content_hash(dbtmp),
            }
            metadata["mac"] = signature(keytmp.read_bytes(), metadata)
            report.write_text(json.dumps(metadata), encoding="utf8")
            publications.append((report, manifest))
        with ExitStack() as rollback:
            for private, final in publications:
                with private.open("rb+") as stream:
                    stream.flush()
                    os.fsync(stream.fileno())
                os.link(private, final)
                rollback.callback(final.unlink)
            rollback.pop_all()
    return {"result": "ok", "operation": action, "key_generation": version}
