"""Item references and time-limited grants bound to an existing service identity."""

import json
import re
import secrets
import time

from .web_store import WebError


def recipients(db):
    return db.execute(
        """SELECT k.cid,k.service,coalesce(i.name,k.profile) AS item_name FROM service_keys k
           LEFT JOIN web_items i ON i.id=k.item_id
           WHERE k.owner=1 AND k.revoked IS NULL AND (k.expires IS NULL OR k.expires>?)
           ORDER BY k.service,item_name,k.cid""",
        (int(time.time()),),
    ).fetchall()


def revision(vault, db, item):
    if item["kind"] == "profile":
        return vault.profile_version(db, item["id"])[1]
    return str(item["revision"])


def deployment_environment(vault, db, item):
    if item["kind"] == "profile":
        return db.execute("SELECT target FROM profiles WHERE alias=?", (item["alias"],)).fetchone()[0]
    if item["kind"] in ("server", "ssh", "linux", "windows"):
        blob = db.execute("SELECT payload FROM web_items WHERE id=?", (item["id"],)).fetchone()[0]
        data = json.loads(vault._open(vault._cipher(), blob, ("web:item:v1:" + item["id"]).encode()))
        return (data.get("deployment") or {}).get("target")
    return None


def export_items(vault, token, selected, cid, operation):
    if not selected or not re.fullmatch("[a-f0-9]{32}", operation):
        raise WebError("TXT에 담을 항목을 선택하세요.")
    now = int(time.time())
    entries = []
    seen = set()
    with vault.transaction() as db:
        vault.authorized(db, token, fresh=bool(cid))
        if cid:
            key = db.execute(
                """SELECT * FROM service_keys WHERE owner=1 AND cid=? AND revoked IS NULL
                   AND (expires IS NULL OR expires>?)""",
                (cid, now),
            ).fetchone()
            if not key:
                raise WebError("활성 상태인 수신 서비스 키를 선택하세요.", 409)
            if db.execute("SELECT 1 FROM item_shares WHERE operation=?", (operation,)).fetchone():
                raise WebError("이미 처리한 다운로드입니다. 목록을 새로 열어 주세요.", 409)
            source = vault.item(db, key["item_id"] or "profile-" + key["profile"])
            source_revision = revision(vault, db, source)
            source_env = deployment_environment(vault, db, source)
            expires = min(now + 86400, key["expires"] or now + 86400)
        for selection in selected:
            ident, sep, expected = selection.partition("|")
            if not sep or not expected or ident in seen:
                raise WebError("선택 목록을 다시 확인하세요.")
            seen.add(ident)
            item = vault.item(db, ident)
            if revision(vault, db, item) != expected:
                raise WebError("선택한 항목이 변경되었습니다. 목록을 새로 열어 주세요.", 409)
            profile = item["kind"] == "profile"
            entry = {
                "id": ident,
                "name": item["name"],
                "type": "ssh" if profile else item["kind"],
                "api_path": "/api/v1/secrets/" + (item["alias"] if profile else ident),
            }
            if cid:
                target_env = deployment_environment(vault, db, item)
                if target_env and target_env != source_env:
                    raise WebError(
                        "배포 서버를 공유하려면 같은 개발·운영 환경의 수신 서비스 키를 선택하세요.", 409
                    )
                share_id = secrets.token_hex(16)
                db.execute(
                    """INSERT INTO item_shares
                    (id,operation,recipient,item_id,profile,revision,source_revision,expires)
                    VALUES(?,?,?,?,?,?,?,?)""",
                    (
                        share_id,
                        operation,
                        cid,
                        None if profile else ident,
                        item["alias"] if profile else None,
                        expected,
                        source_revision,
                        expires,
                    ),
                )
                entry["headers"] = {"X-KeyVault-Share": share_id}
                vault._audit(db, "share.issue", "ok", cid, ident)
            entries.append(entry)
    manifest = {
        "format": "keyvault-items-v1",
        "method": "GET",
        "headers": {"Authorization": "Bearer <cid>.<skey>"},
        "items": entries,
    }
    if cid:
        manifest.update(recipient_cid=cid, expires=expires)
        manifest["usage"] = (
            "수신 서비스에 등록된 cid와 skey를 Authorization 헤더에 사용하세요. "
            "신뢰하는 보관함 주소에서 항목의 api_path로 GET 요청을 보내고 해당 항목의 headers를 함께 전달하세요."
        )
    else:
        manifest["usage"] = (
            "각 항목에 발급받은 cid와 skey로 신뢰하는 보관함의 api_path에 GET 요청을 보내세요."
        )
    return manifest


def granted_item(vault, db, share_id, key, source, identifier):
    if not identifier or not re.fullmatch("[a-f0-9]{32}", share_id):
        return None
    row = db.execute(
        """SELECT * FROM item_shares WHERE id=? AND recipient=? AND revoked IS NULL AND expires>?""",
        (share_id, key["cid"], int(time.time())),
    ).fetchone()
    if not row or row["source_revision"] != revision(vault, db, source):
        return None
    ident = row["item_id"] or "profile-" + row["profile"]
    if identifier != (row["profile"] or ident):
        return None
    item = vault.item(db, ident)
    return item if row["revision"] == revision(vault, db, item) else None


def shares_for(db, item):
    return db.execute(
        """SELECT s.id,k.service,k.cid,s.expires FROM item_shares s
        JOIN service_keys k ON s.recipient=k.cid WHERE (s.item_id=? OR s.profile=?)
        AND s.revoked IS NULL AND k.revoked IS NULL AND s.expires>? ORDER BY s.expires DESC""",
        (item["id"], item["alias"] if item["kind"] == "profile" else None, int(time.time())),
    ).fetchall()


def revoke(vault, token, ident, share_id):
    with vault.transaction() as db:
        vault.authorized(db, token, fresh=True)
        item = vault.item(db, ident)
        change = db.execute(
            """UPDATE item_shares SET revoked=? WHERE id=? AND revoked IS NULL
            AND (item_id=? OR profile=?)""",
            (int(time.time()), share_id, ident, item["alias"] if item["kind"] == "profile" else None),
        )
        if not change.rowcount:
            raise WebError("이 항목의 활성 공유를 찾을 수 없습니다.", 404)
        vault._audit(db, "share.revoke", "ok", alias=ident)
