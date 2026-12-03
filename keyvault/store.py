import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import closing
from contextvars import ContextVar
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .profile import validate_profile

audit_peer = ContextVar("audit_peer", default=None)


class Store:
    def __init__(self, database, key_file):
        self.database = Path(database).resolve()
        self.key_file = Path(key_file).resolve()
        if self.database == self.key_file:
            raise ValueError("DB 파일과 마스터키 파일 경로를 분리하세요.")

    def _cipher(self):
        key = self.key_file.read_bytes()
        if len(key) != 32:
            raise ValueError("마스터키는 32바이트여야 합니다.")
        return AESGCM(key)

    def _connect(self):
        db = sqlite3.connect(self.database.as_uri() + "?mode=rw", uri=True, timeout=5)
        db.execute("PRAGMA foreign_keys=ON")
        return db

    @staticmethod
    def _seal(cipher, value, aad):
        nonce = secrets.token_bytes(12)
        return nonce + cipher.encrypt(nonce, value, aad)

    @staticmethod
    def _open(cipher, value, aad):
        return cipher.decrypt(value[:12], value[12:], aad)

    def initialize(self):
        if self.database.exists():
            raise ValueError("기존 DB가 있습니다. 초기화를 중단합니다.")
        if not self.key_file.exists():
            with open_exclusive(self.key_file) as key:
                key.write(AESGCM.generate_key(bit_length=256))
        cipher = self._cipher()
        with open_exclusive(self.database):
            pass
        with closing(self._connect()) as db, db:
            db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE metadata (id INTEGER PRIMARY KEY, verifier BLOB NOT NULL);
                CREATE TABLE profiles (
                    alias TEXT PRIMARY KEY, target TEXT NOT NULL CHECK(target IN ('dev','prod')),
                    payload BLOB NOT NULL);
                CREATE TABLE clients (
                    cid TEXT PRIMARY KEY, skey_hash BLOB NOT NULL, alias TEXT NOT NULL REFERENCES profiles(alias),
                    expires_at INTEGER, revoked INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE audit (
                    at INTEGER NOT NULL, action TEXT NOT NULL, cid TEXT, alias TEXT, result TEXT NOT NULL);
            """)
            db.execute("INSERT INTO metadata VALUES (1,?)",
                       (self._seal(cipher, b"keyvault-v1", b"keyvault:check:v1"),))

    def check(self):
        with closing(self._connect()) as db:
            row = db.execute("SELECT verifier FROM metadata WHERE id=1").fetchone()
            if not row or self._open(self._cipher(), row[0], b"keyvault:check:v1") != b"keyvault-v1":
                raise ValueError("마스터키와 DB를 확인하세요.")

    @staticmethod
    def _aad(alias, target):
        return f"keyvault:ssh:v1:{target}:{alias}".encode()

    @staticmethod
    def _audit(db, action, result, cid=None, alias=None):
        values = (int(time.time()), action, cid, alias, result)
        peer = audit_peer.get()
        if peer:
            db.execute("INSERT INTO audit(at,action,cid,alias,result,peer) VALUES (?,?,?,?,?,?)", (*values,peer))
        else:
            db.execute("INSERT INTO audit(at,action,cid,alias,result) VALUES (?,?,?,?,?)", values)

    def put_profile(self, profile, password):
        self.check()
        validate_profile(profile)
        if not password:
            raise ValueError("서버 비밀번호가 비어 있습니다.")
        alias, target = profile["alias"], profile["target"]
        data = json.dumps({**profile, "password": password}, ensure_ascii=False).encode()
        payload = self._seal(self._cipher(), data, self._aad(alias, target))
        with closing(self._connect()) as db, db:
            saved = db.execute("""INSERT INTO profiles(alias,target,payload) VALUES (?,?,?) ON CONFLICT(alias)
                DO UPDATE SET payload=excluded.payload WHERE profiles.target=excluded.target""",
                               (alias, target, payload))
            if not saved.rowcount:
                raise ValueError("기존 별칭의 환경을 변경할 수 없습니다.")
            self._audit(db, "profile.put", "ok", alias=alias)

    def issue(self, alias, expires_at):
        self.check()
        if expires_at is not None and expires_at <= time.time():
            raise ValueError("미래의 만료 시각을 지정하세요.")
        cid, skey = secrets.token_hex(16), secrets.token_urlsafe(32)
        with closing(self._connect()) as db, db:
            db.execute("INSERT INTO clients (cid,skey_hash,alias,expires_at) VALUES (?,?,?,?)",
                       (cid, hashlib.sha256(skey.encode()).digest(), alias, expires_at))
            self._audit(db, "client.issue", "ok", cid, alias)
        return cid, skey

    def revoke(self, cid):
        with closing(self._connect()) as db, db:
            if not db.execute("UPDATE clients SET revoked=1 WHERE cid=?", (cid,)).rowcount:
                raise ValueError("등록된 cid가 없습니다.")
            self._audit(db, "client.revoke", "ok", cid)

    def read(self, cid, skey, alias):
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT c.skey_hash, c.expires_at, c.revoked, p.alias, p.target, p.payload
                FROM clients c JOIN profiles p ON p.alias=c.alias WHERE c.cid=?""", (cid,)).fetchone()
            digest = hashlib.sha256(skey.encode()).digest()
            if (not hmac.compare_digest(digest, row[0] if row else bytes(32)) or not row
                    or row[2] or (row[1] is not None and row[1] <= time.time())):
                self._audit(db, "secret.read", "unauthorized", cid if row else None)
                return 401, None
            if row[3] != alias:
                if alias is None:
                    self._audit(db, "secret.list", "ok", cid, row[3])
                    return 200, {"items": [{"id": row[3], "alias": row[3], "type": "ssh", "name": row[3]}]}
                self._audit(db, "secret.read", "denied", cid)
                return 404, None
            data = json.loads(self._open(self._cipher(), row[5], self._aad(alias, row[4])))
            self._audit(db, "secret.read", "ok", cid, alias)
            return 200, {"alias": alias, "type": "ssh", "data": data}


def open_exclusive(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb")


def configured_store():
    return Store(os.environ["KEYVAULT_DB_PATH"], os.environ["KEYVAULT_MASTER_KEY_FILE"])
