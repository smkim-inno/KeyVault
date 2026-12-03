import base64
import io
import json
import re
import secrets
import sqlite3
import time
from datetime import UTC, datetime
from urllib.parse import urlencode

import segno
from flask import g, redirect, render_template, request, send_file, url_for

from .profile import ALIAS
from .web_store import TYPES, WebError

COOKIES = {"secure": True, "httponly": True, "samesite": "Strict", "path": "/"}
CHANGE = "__Host-kv-otp-change"


def item_form(edit=False):
    form = request.form
    name, kind = form.get("name", "").strip(), form.get("kind", "")
    alias, tags = form.get("alias", "").strip() or None, form.get("tags", "").strip()
    if not name or len(name) > 120 or kind not in TYPES or len(tags) > 240:
        raise WebError("이름·유형·태그를 확인하세요.")
    if alias and (
        not ALIAS.fullmatch(alias) or re.fullmatch("[0-9a-f]{32}", alias) or alias.startswith("profile-")
    ):
        raise WebError(
            "별칭에는 영문, 숫자, 밑줄, 하이픈을 사용하세요. 자동 ID와 profile- 접두사는 예약되어 있습니다."
        )
    data = {k: form.get(k, "") for k in ("account", "address", "notes", "secret")}
    if form.get("multiline"):
        if data["secret"]:
            raise WebError("비밀값은 한 곳에만 입력하세요.")
        data["secret"] = form["multiline"]
    if edit:
        data = {k: v for k, v in data.items() if v}
    for k, limit in [
        ("account", 2048),
        ("address", 2048),
        ("notes", 8192),
        ("secret", 131072),
    ]:
        if len(data.get(k, "")) > limit:
            raise WebError("입력 길이 한도를 초과했습니다.")
    extra = form.get("extra", "").strip()
    if extra:
        try:
            fields = json.loads(extra)
            if (
                not isinstance(fields, dict)
                or len(fields) > 64
                or not all(
                    isinstance(k, str) and 0 < len(k) <= 128 and isinstance(v, str) and len(v) <= 8192
                    for k, v in fields.items()
                )
            ):
                raise ValueError
        except ValueError:
            raise WebError("추가 필드는 이름과 문자열 값을 가진 JSON 객체로 입력하세요.") from None
        data["extra"] = fields
    f = request.files.get("file")
    if f and f.filename:
        filename = f.filename.replace("\\", "/").split("/")[-1]
        raw = f.read(131073)
        if (
            not 0 < len(raw) <= 131072
            or not 0 < len(filename) <= 255
            or filename in {".", ".."}
            or any(ord(c) < 32 or ord(c) == 127 for c in filename)
        ):
            raise WebError("파일 이름과 크기를 확인하세요 (최대 128 KiB).")
        data.update(filename=filename, attachment=base64.b64encode(raw).decode())
    if not edit and not any(data.get(k) for k in ("attachment", "secret", "extra")):
        raise WebError("비밀값, 추가 필드 또는 파일을 등록하세요.")
    return name, kind, alias, tags, data


def management_routes(app, vault, signed_in):
    def fresh():
        if not g.admin:
            raise WebError("다시 로그인하세요.", 401)
        if g.admin["unlock_until"] <= int(time.time()):
            password = request.form.get("auth_password")
            if not password:
                raise WebError(
                    "재인증이 필요합니다. 화면을 새로 고친 뒤 비밀번호를 입력하세요.",
                    428,
                )
            vault.unlock(g.token, password)

    @app.context_processor
    def protection():
        return {"now": int(time.time())}

    @app.template_filter("utc_time")
    def utc_time(stamp):
        return datetime.fromtimestamp(stamp, UTC).strftime("%Y-%m-%d %H:%M UTC") if stamp else "—"

    @app.template_filter("utc_input")
    def utc_input(stamp):
        return datetime.fromtimestamp(stamp, UTC).strftime("%Y-%m-%dT%H:%M")

    def key_expiry():
        if request.form.get("unlimited") == "on":
            return None
        value = request.form.get("expires")
        if value is None:
            return int(time.time()) + 30 * 86400
        try:
            return int(datetime.strptime(value, "%Y-%m-%dT%H:%M").replace(tzinfo=UTC).timestamp())
        except (ValueError, OSError, OverflowError):
            raise WebError("UTC 만료 일시를 입력하거나 무기한을 선택하세요.") from None

    @app.route("/items/new", methods=["GET", "POST"])
    def new_item():
        if request.method == "GET":
            return render_template("new.html", operation=secrets.token_hex(16))
        values = item_form()
        expires = key_expiry()
        fresh()
        try:
            ident, cid, skey = vault.add_with_key(
                g.token,
                values,
                expires,
                request.form.get("network", "").strip(),
                request.form.get("operation", ""),
            )
        except sqlite3.IntegrityError:
            raise WebError("이미 사용 중인 별칭입니다. 보관함에서 등록된 항목을 확인하세요.", 409) from None
        return render_template(
            "once.html",
            title="인증정보 등록 완료",
            item_name=values[0],
            values=[("cid", cid), ("skey", skey)],
            call_path="/api/v1/secrets/" + (values[2] or ident),
            expires=expires,
            back=url_for("index") + "#item-" + ident,
        )

    @app.route("/items/<ident>/edit", methods=["GET", "POST"])
    def edit_item(ident):
        with vault.transaction() as db:
            item = vault.item(db, ident)
            revision = vault.profile_version(db, ident)[1] if item["kind"] == "profile" else item["revision"]
        if item["kind"] == "profile":
            if request.method == "GET":
                return render_template("profile_edit.html", item=item, revision=revision)
            fresh()
            vault.change_profile(
                g.token,
                ident,
                request.form.get("revision", ""),
                request.form.get("password", ""),
            )
            return redirect(url_for("index"), 303)
        if request.method == "GET":
            return render_template("new.html", item=item)
        fresh()
        revision = request.form.get("revision", type=int)
        remove = set(request.form.getlist("remove"))
        if not remove <= {
            "account",
            "address",
            "notes",
            "secret",
            "attachment",
            "extra",
        }:
            raise WebError("삭제 필드를 확인하세요.")
        if "attachment" in remove:
            remove.add("filename")
        try:
            vault.change_item(g.token, ident, revision, values=item_form(edit=True), remove=remove)
        except sqlite3.IntegrityError:
            raise WebError("이미 사용 중인 별칭입니다.", 409) from None
        return redirect(url_for("index") + "#item-" + ident, 303)

    @app.post("/items/<ident>/delete")
    def delete_item(ident):
        fresh()
        if request.form.get("confirm") != "delete":
            raise WebError("항목 삭제를 확인하세요.")
        if ident.startswith("profile-"):
            if request.form.get("alias_confirm") != ident[8:]:
                raise WebError("삭제할 배포 프로필의 별칭을 정확히 입력하세요.")
            vault.change_profile(g.token, ident, request.form.get("revision", ""))
        else:
            vault.change_item(g.token, ident, request.form.get("revision", type=int))
        return redirect(url_for("index"), 303)

    @app.route("/items/<ident>/keys", methods=["GET", "POST"])
    def service_keys(ident):
        with vault.transaction() as db:
            item = vault.item(db, ident)
            keys = vault.keys_for(db, item)
        if request.method == "GET":
            return render_template("keys.html", item=item, keys=keys, operation=secrets.token_hex(16))
        fresh()
        if request.form.get("action") == "revoke":
            vault.revoke_key(g.token, ident, request.form.get("cid", ""))
            return redirect(url_for("service_keys", ident=ident), 303)
        expires = key_expiry()
        cid, skey = vault.issue_key(
            g.token,
            ident,
            request.form.get("service", "").strip(),
            expires,
            request.form.get("network", "").strip(),
            request.form.get("operation", ""),
            request.form.get("replace") or None,
        )
        return render_template(
            "once.html",
            title="서비스 키 발급 완료",
            values=[("cid", cid), ("skey", skey)],
            call_path="/api/v1/secrets/" + (item["alias"] or ident),
            expires=expires,
            item_name=item["name"],
            back=url_for("service_keys", ident=ident),
        )

    @app.get("/audit")
    def audit():
        before = request.args.get("before", type=int)
        with vault.transaction() as db:
            rows = db.execute(
                """SELECT rowid,at,action,result,cid,alias,peer FROM audit
                WHERE rowid<? ORDER BY rowid DESC LIMIT 51""",
                (min(max(before, 1), 2**63 - 1) if before is not None else 2**63 - 1,),
            ).fetchall()
        return render_template(
            "audit.html",
            events=rows[:50],
            next_page=rows[49]["rowid"] if len(rows) > 50 else None,
        )

    @app.route("/account", methods=["GET", "POST"])
    def account():
        if request.method == "GET":
            with vault.transaction() as db:
                count, previous = vault.recovery_state(db)
            return render_template("account.html", count=count, previous=previous)
        fresh()
        action = request.form.get("action")
        if action == "password":
            password = request.form.get("new_password", "")
            if password != request.form.get("confirm"):
                raise WebError("새 비밀번호가 일치하지 않습니다.")
            return signed_in(vault.change_password(g.token, password))
        if action == "codes":
            codes = vault.recovery_codes(g.token, request.form.get("previous", ""))
            return render_template(
                "once.html",
                title="일회용 복구 코드",
                values=[("복구 코드", x) for x in codes],
                back=url_for("account"),
            )
        if action == "otp":
            ticket = vault.begin_otp_change(session=g.token)
            return otp_cookie(ticket)
        raise WebError("요청을 확인하세요.")

    def otp_cookie(ticket):
        response = redirect(url_for("otp_replace"), 303)
        response.set_cookie(CHANGE, ticket, max_age=600, **COOKIES)
        return response

    @app.route("/recover", methods=["GET", "POST"])
    def recover():
        if request.method == "POST":
            ticket = vault.begin_otp_change(
                username=request.form.get("username", "").strip(),
                password=request.form.get("password", ""),
                code=request.form.get("code", ""),
            )
            if not ticket:
                raise WebError("계정 또는 복구 코드를 확인하세요.", 403)
            return otp_cookie(ticket)
        return render_template("recovery.html", reset=False)

    @app.get("/account/otp/qr")
    def otp_qr():
        with vault.transaction() as db:
            blob = vault.pending_otp(db, request.cookies.get(CHANGE, ""), g.token)
            key = base64.b32encode(vault._open(vault._cipher(), blob, b"web:admin:otp:v1")).decode()
        image = io.BytesIO()
        segno.make_qr(
            "otpauth://totp/KeyVault:Admin?" + urlencode({"secret": key, "issuer": "KeyVault"})
        ).save(image, kind="png", scale=5)
        image.seek(0)
        return send_file(image, mimetype="image/png", etag=False)

    @app.route("/account/otp", methods=["GET", "POST"])
    def otp_replace():
        ticket = request.cookies.get(CHANGE, "")
        if request.method == "GET":
            with vault.transaction() as db:
                blob = vault.pending_otp(db, ticket, g.token)
                seed = base64.b32encode(vault._open(vault._cipher(), blob, b"web:admin:otp:v1")).decode()
            return render_template("recovery.html", reset=True, seed=seed)
        token, codes = vault.finish_otp(ticket, g.token, request.form.get("otp", ""))
        response = signed_in(token)
        response.status_code = 200
        response.headers.pop("Location", None)
        response.set_data(
            render_template(
                "once.html",
                title="새 OTP 등록 완료",
                values=[("복구 코드", x) for x in codes],
                back=url_for("index"),
            )
        )
        response.delete_cookie(CHANGE, **COOKIES)
        return response
