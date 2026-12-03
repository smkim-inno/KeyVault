import base64
import io
import json
import re
import secrets
import sqlite3
import time
from datetime import UTC, datetime
from urllib.parse import urlencode, urlsplit

import segno
from flask import g, jsonify, redirect, render_template, request, send_file, url_for

from . import sharing
from .profile import ALIAS, valid_host
from .web_store import TYPES, WebError

COOKIES = {"secure": True, "httponly": True, "samesite": "Strict", "path": "/"}
CHANGE = "__Host-kv-otp-change"
SERVER_TYPES = {"server", "ssh", "linux", "windows"}
PROTOCOL_PORTS = {"SSH": 22, "RDP": 3389, "SFTP": 22, "HTTPS": 443, "HTTP": 80, "FTP": 21, "VNC": 5900}


def item_form(edit=False):
    form = request.form
    name, kind = form.get("name", "").strip(), form.get("kind", "")
    alias, tags = form.get("alias", "").strip() or None, form.get("tags", "").strip()
    if not name or len(name) > 120 or kind not in TYPES or kind == "server" or len(tags) > 240:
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
    data.update(uploaded_key())
    if not edit and not any(data.get(k) for k in ("attachment", "secret", "extra")):
        raise WebError("비밀값, 추가 필드 또는 파일을 등록하세요.")
    return name, kind, alias, tags, data


def uploaded_key():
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
        return {"filename": filename, "attachment": base64.b64encode(raw).decode()}
    return {}


def server_form(item=None, previous=None):
    form = request.form
    name = form.get("name", "").strip()
    address = form.get("address", "").strip()
    if address.startswith("[") and address.endswith("]") and ":" in address:
        address = address[1:-1]
    protocol = form.get("protocol", "").strip().upper()
    port = form.get("port", type=int)
    account = form.get("account", "").strip()
    if not name or len(name) > 120:
        raise WebError("서버명을 1~120자로 입력하세요.")
    if not valid_host(address):
        raise WebError("주소에는 IP 또는 호스트 이름을 입력하고 포트는 포트 칸에 입력하세요.")
    if not re.fullmatch(r"[A-Z][A-Z0-9+._-]{0,23}", protocol):
        raise WebError("프로토콜 이름을 입력하세요. 예: SSH, RDP")
    if port is None or not 1 <= port <= 65535:
        raise WebError("포트는 1~65535 사이의 정수로 입력하세요.")
    if not account or len(account) > 2048:
        raise WebError("접속 계정을 입력하세요.")
    kind = item["kind"] if item else "server"
    if kind != "server":
        # Older API clients read the port from the address.
        original = server_edit_fields(item, previous)
        if (address, port) == (original["address"], original["port"]):
            address = previous.get("address", "")
        else:
            address = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
    data = {"address": address, "port": port, "protocol": protocol, "account": account}
    if "deployment_form" in form or "use_deployment" in form:
        data["deployment"] = None
        if form.get("use_deployment") == "on":
            data["deployment"] = {
                "target": form.get("target", ""),
                "repository": form.get("repository", "").strip(),
                "branch": form.get("branch", "main").strip(),
                "health_url": form.get("health_url", "").strip(),
                "health_status": 200,
            }
            if pin := form.get("host_key_sha256", "").strip():
                data["deployment"]["host_key_sha256"] = pin
    password = form.get("secret", "")
    if len(password) > 131072:
        raise WebError("서버 비밀번호가 너무 깁니다.")
    if password:
        data["secret"] = password
    data.update(uploaded_key())
    return name, kind, item["alias"] if item else None, item["tags"] if item else "", data


def server_edit_fields(item, data):
    protocol = data.get("protocol") or ("RDP" if item["kind"] == "windows" else "SSH")
    address = data.get("address", "")
    port = data.get("port", PROTOCOL_PORTS.get(protocol, ""))
    if item["kind"] != "server" and address and not valid_host(address):
        try:
            parsed = urlsplit("//" + address)
            if parsed.hostname and not (parsed.path or parsed.username or parsed.query or parsed.fragment):
                port = parsed.port or port
                address = parsed.hostname
        except ValueError:
            pass  # Show the original value so the administrator can correct it.
    return {
        "address": address,
        "port": port,
        "protocol": protocol,
        "account": data.get("account", ""),
        "filename": data.get("filename"),
        "has_password": bool(data.get("secret")),
        "deployment": data.get("deployment") or {},
    }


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
            g.admin = vault.session(g.token)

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

    def key_receipt(ident, cid, skey, expires, name, alias, kind, data, title, back, revision):
        path = "/api/v1/secrets/" + (alias or ident)
        metadata = {"name": name, "expires": expires}
        if kind in SERVER_TYPES or kind == "profile":
            fields = server_edit_fields({"kind": kind}, data)
            metadata["server"] = {k: fields[k] for k in ("address", "port", "protocol", "account")}
        settings = data.get("deployment") or {}
        if settings:
            metadata["target"] = settings["target"]
        if request.accept_mimetypes.best == "application/json":
            return jsonify(
                **metadata, api_url="https://" + request.host + path, api_path=path, cid=cid, skey=skey
            ), 201
        return render_template(
            "once.html",
            title=title,
            item_name=name,
            values=[("cid", cid), ("skey", skey)],
            call_path=path,
            expires=expires,
            back=back,
            metadata=metadata,
            launch_item=ident if settings else None,
            launch_target=settings.get("target"),
            launch_revision=revision,
        )

    def save_new(values):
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
        return key_receipt(
            ident,
            cid,
            skey,
            expires,
            values[0],
            values[2],
            values[1],
            values[4],
            "서버 등록 완료" if values[1] == "server" else "인증정보 등록 완료",
            url_for("index") + "#item-" + ident,
            1,
        )

    @app.route("/servers/new", methods=["GET", "POST"])
    def new_server():
        if request.method == "GET":
            return render_template("server.html", operation=secrets.token_hex(16), protocols=PROTOCOL_PORTS)
        return save_new(server_form())

    @app.route("/items/new", methods=["GET", "POST"])
    def new_item():
        if request.method == "GET":
            return render_template("new.html", operation=secrets.token_hex(16))
        return save_new(item_form())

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
        if item["kind"] in SERVER_TYPES:
            if request.method == "GET" and item["kind"] != "server" and request.args.get("view") == "details":
                return render_template("new.html", item=item)
            if request.method == "POST" and request.form.get("action") == "unlock":
                fresh()
                return redirect(url_for("edit_item", ident=ident), 303)
            if request.method == "GET":
                if g.admin["unlock_until"] <= int(time.time()):
                    return render_template("server.html", item=item, locked=True)
                data, _ = vault.reveal(g.token, ident)
                return render_template(
                    "server.html", item=item, fields=server_edit_fields(item, data), protocols=PROTOCOL_PORTS
                )
            if item["kind"] == "server" or request.form.get("form") == "server":
                fresh()
                remove = set(request.form.getlist("remove"))
                if not remove <= {"secret", "attachment"}:
                    raise WebError("삭제할 서버 필드를 확인하세요.")
                if "attachment" in remove:
                    remove.add("filename")
                previous = vault.reveal(g.token, ident)[0] if item["kind"] != "server" else None
                values = server_form(item, previous)
                revision = request.form.get("revision", type=int)
                replacement = vault.change_item(
                    g.token,
                    ident,
                    revision,
                    values=values,
                    remove=remove,
                )
                settings = values[4].get("deployment")
                if settings and replacement:
                    cid, skey, expires = replacement
                    return key_receipt(
                        ident,
                        cid,
                        skey,
                        expires,
                        values[0],
                        values[2],
                        values[1],
                        values[4],
                        "배포 설정 저장 완료",
                        url_for("index") + "#item-" + ident,
                        revision + 1,
                    )
                if settings:
                    return render_template(
                        "deployment_saved.html",
                        launch_item=ident,
                        launch_revision=revision + 1,
                        launch_target=settings["target"],
                        name=values[0],
                    )
                return redirect(url_for("index") + "#item-" + ident, 303)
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

    @app.post("/items/<ident>/deploy/<target>")
    def launch_deploy(ident, target):
        fresh()
        code = vault.launch(g.token, ident, request.form.get("revision", type=int), target)
        return render_template("launch.html", target=target, launch_url=f"keyvault-deploy://{target}/{code}")

    @app.post("/items/share.txt")
    def share_txt():
        cid = request.form.get("recipient", "")
        if cid:
            fresh()
        manifest = sharing.export_items(
            vault, g.token, request.form.getlist("item"), cid, request.form.get("operation", "")
        )
        for entry in manifest["items"]:
            entry["api_url"] = "https://" + request.host + entry["api_path"]
        raw = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode()
        return send_file(
            io.BytesIO(raw),
            mimetype="text/plain",
            as_attachment=True,
            download_name="keyvault-items.txt",
            etag=False,
        )

    @app.route("/items/<ident>/keys", methods=["GET", "POST"])
    def service_keys(ident):
        with vault.transaction() as db:
            item = vault.item(db, ident)
            keys = vault.keys_for(db, item)
            grants = sharing.shares_for(db, item) if request.method == "GET" else []
        if request.method == "GET":
            return render_template(
                "keys.html", item=item, keys=keys, shares=grants, operation=secrets.token_hex(16)
            )
        fresh()
        if request.form.get("action") == "revoke_share":
            sharing.revoke(vault, g.token, ident, request.form.get("share_id", ""))
            return redirect(url_for("service_keys", ident=ident), 303)
        if request.form.get("action") == "revoke":
            vault.revoke_key(g.token, ident, request.form.get("cid", ""))
            return redirect(url_for("service_keys", ident=ident), 303)
        expires = key_expiry()
        data = vault.reveal(g.token, ident)[0] if item["kind"] in SERVER_TYPES | {"profile"} else {}
        cid, skey = vault.issue_key(
            g.token,
            ident,
            request.form.get("service", "").strip(),
            expires,
            request.form.get("network", "").strip(),
            request.form.get("operation", ""),
            request.form.get("replace") or None,
            revision=request.form.get("revision", item["revision"], type=int),
        )
        return key_receipt(
            ident,
            cid,
            skey,
            expires,
            item["name"],
            item["alias"],
            item["kind"],
            data,
            "서비스 키 발급 완료",
            url_for("service_keys", ident=ident),
            item["revision"],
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
