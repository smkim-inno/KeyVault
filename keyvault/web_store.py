"""Single-administrator web vault backed by the existing encrypted store."""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.twofactor.totp import TOTP

from .store import Store

TYPES = {"server":"서버", "web": "웹 계정", "api_key": "API 키", "ssh": "SSH", "windows": "Windows 서버",
         "linux": "Linux 서버", "database": "데이터베이스", "file": "키 파일",
         "env": "환경변수", "custom": "기타"}
TOKEN = re.compile(r"[a-zA-Z0-9_-]{43}")
AUTH_ERROR = "아이디, 비밀번호 또는 인증 코드를 확인하세요."
IDLE = 30 * 60
LIFETIME = 12 * 3600


class WebError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def digest(value):
    return hashlib.sha256(value.encode()).digest()


def password_matches(encoded, password):
    if len(password) > 256 or not password:
        return False
    try:
        Argon2id.verify_phc_encoded(password.encode(), encoded)
        return True
    except InvalidKey:
        return False


PASSWORD_MIN_LENGTH = 8


def hash_password(password):
    if not PASSWORD_MIN_LENGTH <= len(password) <= 256:
        raise WebError(f"새 비밀번호는 {PASSWORD_MIN_LENGTH}~256자로 입력하세요.")
    return Argon2id(salt=os.urandom(16), length=32, iterations=3, lanes=1,
                    memory_cost=65536).derive_phc_encoded(password.encode())


def otp_step(seed, code, now):
    if re.fullmatch(r"[0-9]{6}", code):
        totp = TOTP(seed, 6, hashes.SHA1(), 30)
        for step in (now // 30, now // 30 - 1, now // 30 + 1):
            if hmac.compare_digest(totp.generate(step * 30), code.encode()):
                return step
    return -1


class WebVault(Store):
    def migrate(self):
        self.check()
        with closing(self._connect()) as db, db:
            db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS web_admin (
                    id INTEGER PRIMARY KEY CHECK(id=1), username TEXT NOT NULL,
                    password TEXT NOT NULL, seed BLOB NOT NULL, last_step INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS web_setup (
                    id INTEGER PRIMARY KEY CHECK(id=1), code BLOB, enrollment BLOB,
                    seed BLOB, expires INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS web_sessions (
                    token BLOB PRIMARY KEY, created INTEGER NOT NULL, seen INTEGER NOT NULL,
                    unlock_until INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS web_limits (
                    bucket TEXT PRIMARY KEY, since INTEGER NOT NULL, attempts INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS web_items (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL,
                    created INTEGER NOT NULL, payload BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS service_keys (
                    cid TEXT PRIMARY KEY, verifier BLOB NOT NULL, service TEXT NOT NULL,
                    item_id TEXT REFERENCES web_items(id) ON DELETE CASCADE,
                    profile TEXT REFERENCES profiles(alias) ON DELETE CASCADE,
                    issued INTEGER NOT NULL, expires INTEGER, revoked INTEGER, used INTEGER,
                    network TEXT, operation TEXT NOT NULL UNIQUE, owner INTEGER NOT NULL DEFAULT 1,
                    CHECK ((item_id IS NULL) <> (profile IS NULL)));
                CREATE INDEX IF NOT EXISTS service_scope ON service_keys(item_id,profile);
                CREATE TABLE IF NOT EXISTS item_shares (
                    id TEXT PRIMARY KEY, operation TEXT NOT NULL, recipient TEXT NOT NULL REFERENCES service_keys(cid) ON DELETE CASCADE,
                    item_id TEXT REFERENCES web_items(id) ON DELETE CASCADE, profile TEXT REFERENCES profiles(alias) ON DELETE CASCADE,
                    revision TEXT NOT NULL, source_revision TEXT NOT NULL, expires INTEGER NOT NULL, revoked INTEGER,
                    CHECK ((item_id IS NULL) != (profile IS NULL)));
                CREATE INDEX IF NOT EXISTS item_shares_operation ON item_shares(operation);
                CREATE INDEX IF NOT EXISTS item_shares_item ON item_shares(item_id,profile);
                CREATE TABLE IF NOT EXISTS deploy_launches (
                    verifier BLOB PRIMARY KEY, session BLOB NOT NULL REFERENCES web_sessions(token) ON DELETE CASCADE,
                    item_id TEXT NOT NULL REFERENCES web_items(id) ON DELETE CASCADE, revision INTEGER NOT NULL,
                    target TEXT NOT NULL, expires INTEGER NOT NULL, peer TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS recovery_codes (verifier BLOB PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS otp_change (
                    id INTEGER PRIMARY KEY CHECK(id=1), token BLOB NOT NULL, seed BLOB NOT NULL,
                    expires INTEGER NOT NULL, session BLOB);
                CREATE TABLE IF NOT EXISTS crypto_state (
                    id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL);
                INSERT OR IGNORE INTO crypto_state VALUES (1,1);
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(web_items)")}
            for name, declaration in [("alias", "TEXT"), ("tags", "TEXT NOT NULL DEFAULT ''"),
                                      ("revision", "INTEGER NOT NULL DEFAULT 1"),
                                      ("owner", "INTEGER NOT NULL DEFAULT 1")]:
                if name not in columns:
                    db.execute("ALTER TABLE web_items ADD COLUMN " + name + " " + declaration)
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS web_item_alias ON web_items(alias)")
            for table in ("profiles","clients","audit"):
                fields = {row[1] for row in db.execute("PRAGMA table_info("+table+")")}
                if "owner" not in fields:
                    db.execute("ALTER TABLE "+table+" ADD COLUMN owner INTEGER NOT NULL DEFAULT 1")
                if table=="audit" and "peer" not in fields:
                    db.execute("ALTER TABLE audit ADD COLUMN peer TEXT")
            if db.execute("PRAGMA user_version").fetchone()[0] > 2:
                raise ValueError("더 최근 버전의 DB입니다.")
            db.execute("PRAGMA user_version=2")

    @contextmanager
    def transaction(self):
        with closing(self._connect()) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE")
            yield db

    def initialized(self):
        with closing(self._connect()) as db:
            return bool(db.execute("SELECT 1 FROM web_admin").fetchone())

    def issue_setup(self):
        self.migrate()
        code = secrets.token_urlsafe(32)
        with self.transaction() as db:
            if db.execute("SELECT 1 FROM web_admin").fetchone():
                raise WebError("이미 관리자 계정이 등록되어 있습니다.")
            db.execute("INSERT OR REPLACE INTO web_setup VALUES (1,?,NULL,NULL,?)",
                       (digest(code), int(time.time()) + 900))
        return code

    def begin_setup(self, code):
        token = secrets.token_urlsafe(32)
        with self.transaction() as db:
            seed = self._seal(self._cipher(), os.urandom(20), b"web:admin:otp:v1")
            updated = db.execute("""UPDATE web_setup SET code=NULL, enrollment=?, seed=?
                WHERE id=1 AND code=? AND expires>?""", (digest(token), seed, digest(code), int(time.time())))
            if not updated.rowcount:
                raise WebError("초기 설정 코드가 올바르지 않거나 만료되었습니다.", 403)
        return token

    def enrollment_seed(self, db, token):
        row = db.execute("SELECT seed FROM web_setup WHERE enrollment=? AND expires>?",
                         (digest(token), int(time.time()))).fetchone()
        if not row:
            raise WebError("초기 설정이 만료되었습니다. 서버에서 새 코드를 발급하세요.", 403)
        return self._open(self._cipher(), row[0], b"web:admin:otp:v1")

    def take_attempt(self, bucket):
        now = int(time.time())
        with self.transaction() as db:
            row = db.execute("SELECT since,attempts FROM web_limits WHERE bucket=?", (bucket,)).fetchone()
            if not row or now >= row[0] + 300:
                db.execute("INSERT OR REPLACE INTO web_limits VALUES (?,?,1)", (bucket, now))
            elif row[1] >= 10:
                raise WebError("잠시 후 다시 시도하세요. 5분 동안의 인증 시도 한도에 도달했습니다.", 429)
            else:
                db.execute("UPDATE web_limits SET attempts=attempts+1 WHERE bucket=?", (bucket,))

    def enroll(self, token, user, password, code):
        if not re.fullmatch(r"[\w.@-]{2,64}", user):
            raise WebError("아이디는 2~64자로 입력하세요.")
        self.take_attempt("enrollment")
        with self.transaction() as db:
            seed = self.enrollment_seed(db, token)
            now = int(time.time())
            step = otp_step(seed, code, now)
            if step < 0:
                raise WebError("인증 앱의 6자리 코드를 확인하세요.", 403)
            encoded = hash_password(password)
            db.execute("INSERT INTO web_admin SELECT 1,?,?,seed,? FROM web_setup", (user, encoded, step))
            db.execute("DELETE FROM web_setup")
            self._audit(db, "web.enroll", "ok")
            return self.new_session(db, now)

    @staticmethod
    def new_session(db, now):
        token = secrets.token_urlsafe(32)
        db.execute("DELETE FROM web_sessions WHERE seen<=? OR created<=?", (now-IDLE, now-LIFETIME))
        db.execute("INSERT INTO web_sessions VALUES (?,?,?,0)", (digest(token), now, now))
        return token

    def login(self, user, password, code):
        self.take_attempt("login")
        with self.transaction() as db:
            admin = db.execute("SELECT * FROM web_admin").fetchone()
            now = int(time.time())
            if admin and password_matches(admin["password"], password) and user == admin["username"]:
                seed = self._open(self._cipher(), admin["seed"], b"web:admin:otp:v1")
                step = otp_step(seed, code, now)
                if step > admin["last_step"]:
                    db.execute("UPDATE web_admin SET last_step=?", (step,))
                    db.execute("DELETE FROM web_limits WHERE bucket='login'")
                    self._audit(db, "web.login", "ok")
                    return self.new_session(db, now)
            self._audit(db, "web.login", "denied")
        raise WebError(AUTH_ERROR, 403)

    @staticmethod
    def active(db, token):
        if not token or not TOKEN.fullmatch(token):
            return None
        now = int(time.time())
        return db.execute("""SELECT s.*,a.username FROM web_sessions s CROSS JOIN web_admin a
            WHERE token=? AND seen>? AND created>?""", (digest(token), now-IDLE, now-LIFETIME)).fetchone()

    def session(self, token):
        if not token:
            return None
        with self.transaction() as db:
            row = self.active(db, token)
            if row:
                db.execute("UPDATE web_sessions SET seen=? WHERE token=?", (int(time.time()), row["token"]))
            return row

    def logout(self, token):
        with self.transaction() as db:
            db.execute("DELETE FROM web_sessions WHERE token=?", (digest(token),))
            self._audit(db, "web.logout", "ok")

    def unlock(self, token, password):
        self.take_attempt("unlock")
        with self.transaction() as db:
            session = self.active(db, token)
            if not session:
                raise WebError("다시 로그인하세요.", 401)
            if password_matches(db.execute("SELECT password FROM web_admin").fetchone()[0], password):
                db.execute("UPDATE web_sessions SET unlock_until=? WHERE token=?",
                           (int(time.time())+300, session["token"]))
                db.execute("DELETE FROM web_limits WHERE bucket='unlock'")
                self._audit(db, "web.reauth", "ok")
                return
            self._audit(db, "web.reauth", "denied")
        raise WebError("비밀번호를 확인하세요.", 403)

    def items(self):
        with closing(self._connect()) as db:
            db.row_factory = sqlite3.Row
            db.create_function("profile_revision", 1, lambda blob: hashlib.sha256(blob).hexdigest())
            return db.execute("""SELECT id,name,kind,created,alias,tags,revision FROM web_items WHERE owner=1 UNION ALL
                SELECT 'profile-' || alias,alias,'profile',0,alias,'',profile_revision(payload) FROM profiles WHERE owner=1
                ORDER BY created DESC,name""").fetchall()

    def reveal(self, token, ident):
        with self.transaction() as db:
            session = self.active(db, token)
            if not session:
                raise WebError("다시 로그인하세요.", 401)
            now = int(time.time())
            if session["unlock_until"] <= now:
                raise WebError("원문을 확인하려면 로그인 비밀번호를 다시 입력하세요.", 428)
            if ident.startswith("profile-"):
                row = db.execute("SELECT alias,target,payload FROM profiles WHERE alias=?", (ident[8:],)).fetchone()
                if not row:
                    raise WebError("항목을 찾을 수 없습니다.", 404)
                profile = json.loads(self._open(self._cipher(), row[2], self._aad(row[0], row[1])))
                data = dict(address=profile["host"]+":"+str(profile["port"]), account=profile["username"],
                            secret=profile["password"], notes=profile["repository"])
            else:
                row = db.execute("SELECT payload FROM web_items WHERE id=?", (ident,)).fetchone()
                if not row:
                    raise WebError("항목을 찾을 수 없습니다.", 404)
                data = json.loads(self._open(self._cipher(), row[0], ("web:item:v1:"+ident).encode()))
            self._audit(db, "web.item.reveal", "ok", alias=ident)
            return data, min(session["unlock_until"], session["created"]+LIFETIME)-now
