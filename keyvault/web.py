import base64
import hashlib
import hmac
import io
import secrets
import sqlite3
from datetime import datetime, timezone

import segno
from cryptography.exceptions import InvalidTag
from flask import Flask, abort, g, jsonify, redirect, render_template, request, send_file, url_for

from .web_store import TOKEN, TYPES, WebError, WebVault


SESSION = "__Host-kv-session"
GUARD = "__Host-kv-form"
ENROLL = "__Host-kv-enroll"
COOKIES = dict(secure=True, httponly=True, samesite="Strict", path="/")
BODY_LIMIT = 256 * 1024


def create_web(store):
    vault = WebVault(store.database, store.key_file)
    vault.migrate()
    app = Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=BODY_LIMIT, MAX_FORM_PARTS=16, MAX_FORM_MEMORY_SIZE=BODY_LIMIT)

    @app.before_request
    def guard_request():
        if request.endpoint == "static":
            return
        g.token = request.cookies.get(SESSION, "")
        g.admin = vault.session(g.token)
        guard = request.cookies.get(GUARD, "")
        g.guard = guard if TOKEN.fullmatch(guard) else secrets.token_urlsafe(32)
        g.csrf = hashlib.sha256(("web-form:"+g.token).encode()).hexdigest() if g.admin else g.guard
        public = {"login", "setup", "enrollment", "qr", "index"}
        if not g.admin and request.endpoint not in public and request.endpoint is not None:
            if request.method == "GET":
                return redirect(url_for("login"), 303)
            raise WebError("세션이 만료되었습니다. 다시 로그인하세요.", 401)
        if request.method == "POST":
            supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf", "")
            if not supplied.isascii() or not hmac.compare_digest(supplied, g.csrf):
                raise WebError("화면을 새로 고친 뒤 다시 시도하세요.", 403)

    @app.after_request
    def headers(response):
        if getattr(g, "guard", "") and g.guard != request.cookies.get(GUARD):
            response.set_cookie(GUARD, g.guard, **COOKIES)
        response.headers.update({
            "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                                       "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            "X-Frame-Options": "DENY",
        })
        return response

    @app.context_processor
    def common():
        return dict(types=TYPES, csrf=getattr(g, "csrf", ""), admin=getattr(g, "admin", None))

    @app.template_filter("registered_date")
    def registered_date(timestamp):
        return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y.%m.%d")

    @app.errorhandler(WebError)
    def problem(error):
        if request.headers.get("X-CSRF-Token"):
            return jsonify(error=str(error)), error.status
        return render_template("error.html", message=str(error)), error.status

    @app.errorhandler(sqlite3.Error)
    @app.errorhandler(InvalidTag)
    @app.errorhandler(OSError)
    def unavailable(error):
        return problem(WebError("저장소를 열 수 없습니다. 잠시 후 다시 시도하세요.", 503))

    def signed_in(token):
        result = redirect(url_for("index"), 303)
        result.set_cookie(SESSION, token, **COOKIES)
        result.delete_cookie(ENROLL, **COOKIES)
        return result

    @app.route("/setup", methods=["GET", "POST"])
    def setup():
        if vault.initialized():
            return redirect(url_for("login"), 303)
        if request.method == "POST":
            try:
                token = vault.begin_setup(request.form.get("code", "").strip())
            except WebError as exc:
                return render_template("auth.html", mode="setup", error=str(exc)), exc.status
            response = redirect(url_for("enrollment"), 303)
            response.set_cookie(ENROLL, token, max_age=900, **COOKIES)
            return response
        return render_template("auth.html", mode="setup")

    @app.route("/setup/account", methods=["GET", "POST"])
    def enrollment():
        if vault.initialized():
            return redirect(url_for("login"), 303)
        token = request.cookies.get(ENROLL, "")
        with vault.transaction() as db:
            seed = vault.enrollment_seed(db, token)
        error = None
        status = 200
        if request.method == "POST":
            try:
                password = request.form.get("password", "")
                if password != request.form.get("confirm"):
                    raise WebError("입력한 두 비밀번호가 다릅니다.")
                return signed_in(vault.enroll(token, request.form.get("username", "").strip(),
                                              password, request.form.get("otp", "")))
            except WebError as exc:
                error, status = str(exc), exc.status
        return render_template("auth.html", mode="enroll", seed=base64.b32encode(seed).decode(),
                               error=error), status

    @app.get("/setup/qr")
    def qr():
        with vault.transaction() as db:
            seed = vault.enrollment_seed(db, request.cookies.get(ENROLL, ""))
        key = base64.b32encode(seed).decode()
        uri = "otpauth://totp/KeyVault:Admin?secret="+key+"&issuer=KeyVault&digits=6&period=30"
        image = io.BytesIO()
        segno.make_qr(uri).save(image, kind="png", scale=5)
        image.seek(0)
        return send_file(image, mimetype="image/png", etag=False)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.admin:
            return redirect(url_for("index"), 303)
        if not vault.initialized():
            return redirect(url_for("setup"), 303)
        if request.method == "POST":
            try:
                return signed_in(vault.login(request.form.get("username", "").strip(),
                                             request.form.get("password", ""), request.form.get("otp", "")))
            except WebError as exc:
                return render_template("auth.html", mode="login", error=str(exc)), exc.status
        return render_template("auth.html", mode="login")

    @app.post("/logout")
    def logout():
        vault.logout(g.token)
        response = redirect(url_for("login"), 303)
        response.delete_cookie(SESSION, **COOKIES)
        return response

    @app.get("/")
    def index():
        if not g.admin:
            return redirect(url_for("login" if vault.initialized() else "setup"), 303)
        return render_template("items.html", items=vault.items())

    @app.route("/items/new", methods=["GET", "POST"])
    def new_item():
        if request.method == "POST":
            form = request.form
            name = form.get("name", "").strip()
            kind = form.get("kind")
            data = {field: form.get(field, "") for field in ("address", "account", "secret", "notes")}
            if form.get("multiline"):
                if data["secret"]:
                    raise WebError("비밀값과 여러 줄의 키 중 한 곳에 입력하세요.")
                data["secret"] = form["multiline"]
            file = request.files.get("file")
            if not name or len(name) > 120 or kind not in TYPES:
                raise WebError("이름과 유형을 확인하세요.")
            if any(len(data[field]) > 2048 for field in ("account", "address")) or len(data["notes"]) > 8192:
                raise WebError("주소·계정은 2,048자, 메모는 8,192자까지 등록할 수 있습니다.")
            if file and file.filename:
                raw = file.read(131073)
                if (not raw or len(raw) > 131072 or len(file.filename) > 255
                        or any(ord(char) < 32 or ord(char) == 127 for char in file.filename)):
                    raise WebError("파일 이름은 255자, 파일 크기는 1바이트~128 KiB 범위여야 합니다.")
                data.update(filename=file.filename.replace("\\", "/").split("/")[-1],
                            attachment=base64.b64encode(raw).decode())
            if not data.get("attachment") and not data["secret"]:
                raise WebError("비밀값을 입력하거나 파일을 선택하세요.")
            ident = vault.add(g.token, name, kind, data)
            return redirect(url_for("index")+"#item-"+ident, 303)
        return render_template("new.html")

    @app.post("/unlock")
    def unlock():
        vault.unlock(g.token, request.form.get("password", ""))
        return "", 204

    @app.post("/items/<ident>/reveal")
    def reveal(ident):
        data, seconds = vault.reveal(g.token, ident)
        data.pop("attachment", None)
        return jsonify(fields=data, seconds=seconds)

    @app.post("/items/<ident>/file")
    def download(ident):
        data, _ = vault.reveal(g.token, ident)
        if "attachment" not in data:
            abort(404)
        return send_file(io.BytesIO(base64.b64decode(data["attachment"])),
                         download_name=data["filename"], mimetype="application/octet-stream",
                         as_attachment=True, etag=False)

    return app
