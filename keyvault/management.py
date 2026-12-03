"""Authenticated management operations for the single-owner vault."""

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import time

from . import sharing
from .profile import server_profile
from .store import audit_peer
from .web_store import (
    IDLE,
    LIFETIME,
    WebError,
    WebVault,
    digest,
    hash_password,
    otp_step,
    password_matches,
)


class ManagedVault(WebVault):
    def authorized(self, db, token, *, fresh=False):
        session = self.active(db, token)
        if not session:
            raise WebError("다시 로그인하세요.", 401)
        if fresh and session["unlock_until"] <= int(time.time()):
            raise WebError("로그인 비밀번호로 다시 인증하세요.", 428)
        return session

    @staticmethod
    def item(db, ident):
        if ident.startswith("profile-"):
            row = db.execute(
                """SELECT 'profile-'||alias AS id,alias AS name,'profile' AS kind,
                alias,'' AS tags,0 AS revision FROM profiles WHERE alias=?""",
                (ident[8:],),
            ).fetchone()
        else:
            row = db.execute(
                "SELECT id,name,kind,alias,tags,revision FROM web_items WHERE owner=1 AND id=?",
                (ident,),
            ).fetchone()
        if not row:
            raise WebError("항목을 찾을 수 없습니다.", 404)
        return row

    def change_item(self, token, ident, revision, *, values=None, remove=()):
        with self.transaction() as db:
            self.authorized(db, token, fresh=True)
            item = self.item(db, ident)
            if item["kind"] == "profile":
                raise WebError("배포 프로필은 서버 관리 명령에서 변경하세요.", 403)
            if revision != item["revision"]:
                raise WebError("다른 창에서 변경한 항목입니다. 다시 열어 확인하세요.", 409)
            if values is None:
                db.execute("DELETE FROM web_items WHERE id=?", (ident,))
                self._audit(db, "web.item.delete", "ok", alias=ident)
                return
            name, kind, alias, tags, changes = values
            aad = ("web:item:v1:" + ident).encode()
            blob = db.execute("SELECT payload FROM web_items WHERE id=?", (ident,)).fetchone()[0]
            data = json.loads(self._open(self._cipher(), blob, aad))
            old_target = (data.get("deployment") or {}).get("target")
            for field in remove:
                data.pop(field, None)
            data.update(changes)
            if data.get("deployment") and kind not in ("server", "ssh", "linux", "windows"):
                raise WebError("배포 설정을 사용하는 항목은 서버 유형이어야 합니다.")
            self.validate_deployment(data, alias or ident)
            new_target = (data.get("deployment") or {}).get("target")
            if old_target and old_target != new_target:
                db.execute(
                    "UPDATE service_keys SET revoked=? WHERE item_id=? AND revoked IS NULL",
                    (int(time.time()), ident),
                )
                self._audit(db, "deploy.keys.revoke", "ok", alias=ident)
            if kind not in ("server", "ssh", "linux", "windows") and not any(
                data.get(k) for k in ("secret", "attachment", "extra")
            ):
                raise WebError("비밀값 또는 파일 한 개 이상이 필요합니다.")
            payload = self._seal(self._cipher(), json.dumps(data, ensure_ascii=False).encode(), aad)
            db.execute(
                """UPDATE web_items SET name=?,kind=?,alias=?,tags=?,payload=?,revision=revision+1
                WHERE id=?""",
                (name, kind, alias, tags, payload, ident),
            )
            self._audit(db, "web.item.update", "ok", alias=ident)
            if new_target and new_target != old_target:
                now = int(time.time())
                if not db.execute(
                    "SELECT 1 FROM service_keys WHERE item_id=? AND revoked IS NULL AND (expires IS NULL OR expires>?)",
                    (ident, now),
                ).fetchone():
                    expires = now + 30 * 86400
                    return (
                        *self._issue_key(
                            db, self.item(db, ident), "기본 키", expires, "", secrets.token_hex(16)
                        ),
                        expires,
                    )

    @staticmethod
    def validate_deployment(data, alias):
        if data.get("deployment") is None:
            data.pop("deployment", None)
            return
        try:
            server_profile(data, alias)
        except (ValueError, TypeError, KeyError) as exc:
            raise WebError(str(exc) if isinstance(exc, ValueError) else "배포 설정을 확인하세요.") from None

    def launch(self, token, ident, revision, target):
        now = int(time.time())
        peer = audit_peer.get()
        if not peer:
            raise WebError("실행기 연결 주소를 확인할 수 없습니다.", 403)
        with self.transaction() as db:
            session = self.authorized(db, token, fresh=True)
            item = self.item(db, ident)
            if item["kind"] not in ("server", "ssh", "linux", "windows"):
                raise WebError("배포 설정을 저장한 서버를 선택하세요.", 409)
            if item["revision"] != revision:
                raise WebError("저장된 설정이 변경되었습니다. 서버를 다시 여세요.", 409)
            blob = db.execute("SELECT payload FROM web_items WHERE id=?", (ident,)).fetchone()[0]
            data = json.loads(self._open(self._cipher(), blob, ("web:item:v1:" + ident).encode()))
            if target not in ("dev", "prod") or (data.get("deployment") or {}).get("target") != target:
                raise WebError("저장된 배포 환경을 확인하세요.", 409)
            code = secrets.token_urlsafe(32)
            db.execute(
                "DELETE FROM deploy_launches WHERE expires<=? OR (session=? AND item_id=?)",
                (now, session["token"], ident),
            )
            db.execute(
                "INSERT INTO deploy_launches VALUES (?,?,?,?,?,?,?)",
                (
                    digest(code),
                    session["token"],
                    ident,
                    revision,
                    target,
                    min(now + 120, session["unlock_until"]),
                    peer,
                ),
            )
            self._audit(db, "deploy.launch", "ok", alias=ident)
            return code

    def redeem_launch(self, code, target):
        with self.transaction() as db:
            now = int(time.time())
            row = db.execute(
                """SELECT i.id,i.alias,i.name,i.kind,i.payload FROM deploy_launches t
                JOIN web_items i ON i.id=t.item_id AND i.revision=t.revision
                JOIN web_sessions s ON s.token=t.session
                WHERE t.verifier=? AND t.target=? AND t.expires>? AND s.unlock_until>? AND t.peer=?
                AND s.created>? AND s.seen>?""",
                (digest(code), target, now, now, audit_peer.get(), now - LIFETIME, now - IDLE),
            ).fetchone()
            if not row:
                return 401, None
            db.execute("DELETE FROM deploy_launches WHERE verifier=?", (digest(code),))
            data = json.loads(
                self._open(self._cipher(), row["payload"], ("web:item:v1:" + row["id"]).encode())
            )
            self._audit(db, "deploy.redeem", "ok", alias=row["id"])
            return 200, {
                "type": row["kind"],
                "name": row["name"],
                "alias": row["alias"] or row["id"],
                "data": data,
            }

    def profile_version(self, db, ident):
        row = db.execute("SELECT target,payload FROM profiles WHERE alias=?", (ident[8:],)).fetchone()
        if not row:
            raise WebError("배포 프로필을 찾을 수 없습니다.", 404)
        return row, hashlib.sha256(row["payload"]).hexdigest()

    def change_profile(self, token, ident, revision, password=None):
        with self.transaction() as db:
            self.authorized(db, token, fresh=True)
            row, current = self.profile_version(db, ident)
            if revision != current:
                raise WebError("다른 창에서 변경한 프로필입니다. 다시 열어 확인하세요.", 409)
            alias = ident[8:]
            if password is None:
                db.execute("DELETE FROM clients WHERE alias=?", (alias,))
                db.execute("DELETE FROM profiles WHERE alias=?", (alias,))
                self._audit(db, "profile.delete", "ok", alias=alias)
                return
            if not 0 < len(password) <= 2048:
                raise WebError("새 SSH 비밀번호를 입력하세요.")
            cipher = self._cipher()
            aad = self._aad(alias, row["target"])
            data = json.loads(self._open(cipher, row["payload"], aad))
            data["password"] = password
            blob = self._seal(cipher, json.dumps(data).encode(), aad)
            db.execute("UPDATE profiles SET payload=? WHERE alias=?", (blob, alias))
            self._audit(db, "profile.put", "ok", alias=alias)

    def keys_for(self, db, item):
        keys = list(
            db.execute(
                """SELECT cid,service,issued,expires,revoked,used,network FROM service_keys
            WHERE item_id=? OR profile=? ORDER BY issued DESC""",
                (
                    item["id"] if item["kind"] != "profile" else None,
                    item["alias"] if item["kind"] == "profile" else None,
                ),
            )
        )
        if item["kind"] == "profile":
            keys.extend(
                db.execute(
                    """SELECT cid,'호스트 발급 키' AS service,NULL AS issued,
                expires_at AS expires,revoked,NULL AS used,NULL AS network FROM clients WHERE alias=?""",
                    (item["alias"],),
                )
            )
        return keys

    def issue_key(self, token, ident, service, expires, network, operation, replace=None, *, revision=None):
        with self.transaction() as db:
            self.authorized(db, token, fresh=True)
            item = self.item(db, ident)
            if revision is not None and item["revision"] != revision:
                raise WebError("서버 설정이 변경되었습니다. 키 관리 화면을 다시 여세요.", 409)
            return self._issue_key(db, item, service, expires, network, operation, replace)

    def add_with_key(self, token, values, expires, network, operation):
        name, kind, alias, tags, data = values
        with self.transaction() as db:
            self.authorized(db, token, fresh=True)
            ident = secrets.token_hex(16)
            self.validate_deployment(data, alias or ident)
            payload = self._seal(
                self._cipher(),
                json.dumps(data, ensure_ascii=False).encode(),
                ("web:item:v1:" + ident).encode(),
            )
            db.execute(
                "INSERT INTO web_items(id,name,kind,created,payload,alias,tags) VALUES (?,?,?,?,?,?,?)",
                (ident, name, kind, int(time.time()), payload, alias, tags),
            )
            self._audit(db, "web.item.create", "ok", alias=ident)
            cid, skey = self._issue_key(db, self.item(db, ident), "기본 키", expires, network, operation)
            return ident, cid, skey

    def _issue_key(self, db, item, service, expires, network, operation, replace=None):
        if not service or len(service) > 96 or not re.fullmatch(r"[a-f0-9]{32}", operation):
            raise WebError("서비스 이름과 발급 요청을 확인하세요.")
        if network:
            try:
                network = str(ipaddress.ip_network(network, strict=False))
            except ValueError:
                raise WebError("허용 IP 또는 CIDR 형식을 확인하세요.") from None
        now = int(time.time())
        if expires is not None and not now < expires <= 253402300799:
            raise WebError("미래 만료 시각을 지정하세요.")
        ident = item["id"]
        if db.execute("SELECT 1 FROM service_keys WHERE operation=?", (operation,)).fetchone():
            raise WebError("이미 처리한 요청입니다. 보관함에서 항목을 확인하세요.", 409)
        if replace:
            self._revoke(db, ident, replace, now)
        cid, skey = secrets.token_hex(16), secrets.token_urlsafe(32)
        db.execute(
            """INSERT INTO service_keys(cid,verifier,service,item_id,profile,issued,expires,network,operation)
            VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                cid,
                digest(skey),
                service,
                ident if item["kind"] != "profile" else None,
                item["alias"] if item["kind"] == "profile" else None,
                now,
                expires,
                network or None,
                operation,
            ),
        )
        self._audit(db, "client.rotate" if replace else "client.issue", "ok", cid, ident)
        return cid, skey

    def _revoke(self, db, ident, cid, now):
        item = self.item(db, ident)
        profile = item["alias"] if item["kind"] == "profile" else None
        changed = db.execute(
            """UPDATE service_keys SET revoked=? WHERE cid=? AND revoked IS NULL
            AND (item_id=? OR profile=?)""",
            (now, cid, ident if not profile else None, profile),
        ).rowcount
        if not changed and profile:
            changed = db.execute(
                "UPDATE clients SET revoked=1 WHERE cid=? AND alias=? AND revoked=0",
                (cid, profile),
            ).rowcount
        if not changed:
            raise WebError("활성 키를 찾을 수 없습니다.", 404)
        self._audit(db, "client.revoke", "ok", cid, ident)

    def revoke_key(self, token, ident, cid):
        with self.transaction() as db:
            self.authorized(db, token, fresh=True)
            self._revoke(db, ident, cid, int(time.time()))

    def program_read(self, cid, skey, identifier, peer, share_id=None):
        with self.transaction() as db:
            key = db.execute("SELECT * FROM service_keys WHERE cid=? AND owner=1", (cid,)).fetchone()
            if key:
                now = int(time.time())
                if (
                    not hmac.compare_digest(key["verifier"], digest(skey))
                    or key["revoked"] is not None
                    or key["expires"] is not None
                    and key["expires"] <= now
                ):
                    self._audit(db, "secret.read", "unauthorized", cid)
                    return 401, None
                if key["network"] and (peer is None or peer not in ipaddress.ip_network(key["network"])):
                    self._audit(db, "secret.read", "denied", cid)
                    return 403, None
                ident = key["item_id"] or "profile-" + key["profile"]
                item = self.item(db, ident)
                if share_id is not None:
                    item = sharing.granted_item(self, db, share_id, key, item, identifier)
                    if not item:
                        self._audit(db, "share.read", "denied", cid)
                        return 404, None
                    ident = item["id"]
                alias = item["alias"] or ident
                if identifier is not None and identifier not in (ident, alias):
                    self._audit(db, "secret.read", "denied", cid)
                    return 404, None
                profile = item["kind"] == "profile"
                kind = "ssh" if profile else item["kind"]
                meta = {
                    "id": alias if profile else ident,
                    "alias": alias,
                    "name": item["name"],
                    "type": kind,
                }
                if identifier is None:
                    payload = {"items": [meta]}
                elif profile:
                    row = db.execute("SELECT target,payload FROM profiles WHERE alias=?", (alias,)).fetchone()
                    payload = dict(
                        meta,
                        data=json.loads(self._open(self._cipher(), row[1], self._aad(alias, row[0]))),
                    )
                else:
                    blob = db.execute("SELECT payload FROM web_items WHERE id=?", (ident,)).fetchone()[0]
                    payload = dict(
                        meta,
                        data=json.loads(self._open(self._cipher(), blob, ("web:item:v1:" + ident).encode())),
                    )
                db.execute("UPDATE service_keys SET used=? WHERE cid=?", (now, cid))
                self._audit(
                    db,
                    "share.read"
                    if share_id is not None
                    else "secret.list"
                    if identifier is None
                    else "secret.read",
                    "ok",
                    cid,
                    ident,
                )
                return 200, payload
        if share_id is not None:
            return 401, None
        return super().read(cid, skey, identifier)

    def change_password(self, token, password):
        with self.transaction() as db:
            self.authorized(db, token, fresh=True)
            encoded = hash_password(password)
            db.execute("UPDATE web_admin SET password=?", (encoded,))
            db.execute("DELETE FROM web_sessions")
            db.execute("DELETE FROM otp_change")
            self._audit(db, "web.password.change", "ok")
            return self.new_session(db, int(time.time()))

    def reset_password_at_host(self, password, otp):
        self.take_attempt("host-password-reset")
        with self.transaction() as db:
            row = db.execute("SELECT seed,last_step FROM web_admin").fetchone()
            if not row:
                raise WebError("관리자 계정이 없습니다.")
            step = otp_step(
                self._open(self._cipher(), row[0], b"web:admin:otp:v1"),
                otp,
                int(time.time()),
            )
            if step > row[1]:
                db.execute(
                    "UPDATE web_admin SET password=?,last_step=?",
                    (hash_password(password), step),
                )
                db.execute("DELETE FROM web_sessions")
                db.execute("DELETE FROM otp_change")
                self._audit(db, "web.password.recover", "ok")
                return
            self._audit(db, "web.password.recover", "denied")
        raise WebError("인증 앱의 새 코드를 확인하세요.", 403)

    @staticmethod
    def new_codes(db):
        codes = [secrets.token_hex(10) for _ in range(8)]
        db.execute("DELETE FROM recovery_codes")
        db.executemany("INSERT INTO recovery_codes VALUES (?)", [(digest(code),) for code in codes])
        return codes

    @staticmethod
    def recovery_state(db):
        verifiers = [row[0] for row in db.execute("SELECT verifier FROM recovery_codes ORDER BY verifier")]
        return len(verifiers), hashlib.sha256(b"".join(verifiers)).hexdigest()

    def recovery_codes(self, token, previous):
        with self.transaction() as db:
            self.authorized(db, token, fresh=True)
            if previous != self.recovery_state(db)[1]:
                raise WebError("복구 코드가 변경되었습니다. 계정 화면을 다시 여세요.", 409)
            self._audit(db, "web.recovery.issue", "ok")
            return self.new_codes(db)

    def begin_otp_change(self, *, session=None, username="", password="", code=""):
        if not session:
            self.take_attempt("recovery")
        with self.transaction() as db:
            if session:
                self.authorized(db, session, fresh=True)
            else:
                admin = db.execute("SELECT username,password FROM web_admin").fetchone()
                valid = admin and password_matches(admin[1], password) and admin[0] == username
                if (
                    not valid
                    or not db.execute(
                        "DELETE FROM recovery_codes WHERE verifier=?",
                        (digest(code.strip()),),
                    ).rowcount
                ):
                    self._audit(db, "web.recovery", "denied")
                    return None
            ticket = secrets.token_urlsafe(32)
            seed = self._seal(self._cipher(), os.urandom(20), b"web:admin:otp:v1")
            db.execute(
                "INSERT OR REPLACE INTO otp_change VALUES (1,?,?,?,?)",
                (
                    digest(ticket),
                    seed,
                    int(time.time()) + 600,
                    digest(session) if session else None,
                ),
            )
            self._audit(db, "web.otp.start", "ok")
            return ticket

    def pending_otp(self, db, ticket, session):
        row = db.execute(
            "SELECT * FROM otp_change WHERE token=? AND expires>?",
            (digest(ticket), int(time.time())),
        ).fetchone()
        if (
            not row
            or row["session"] is not None
            and (row["session"] != digest(session) or not self.active(db, session))
        ):
            raise WebError("OTP 등록 요청이 만료되었습니다.", 403)
        return row["seed"]

    def finish_otp(self, ticket, session, code):
        self.take_attempt("otp-change")
        with self.transaction() as db:
            blob = self.pending_otp(db, ticket, session)
            step = otp_step(
                self._open(self._cipher(), blob, b"web:admin:otp:v1"),
                code,
                int(time.time()),
            )
            if step < 0:
                raise WebError("새 인증 앱의 코드를 확인하세요.", 403)
            db.execute("UPDATE web_admin SET seed=?,last_step=?", (blob, step))
            db.execute("DELETE FROM otp_change")
            db.execute("DELETE FROM web_sessions")
            self._audit(db, "web.otp.replace", "ok")
            return self.new_session(db, int(time.time())), self.new_codes(db)
