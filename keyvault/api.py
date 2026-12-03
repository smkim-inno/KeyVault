import json
import os
import re
import sqlite3
from http import HTTPStatus

from cryptography.exceptions import InvalidTag
from waitress import serve

from .profile import ALIAS
from .store import configured_store
from .web import BODY_LIMIT, create_web


def application(store):
    web = create_web(store)
    def respond(environ, start_response):
        prefix = "/api/v1/secrets/"
        path = environ.get("PATH_INFO", "")
        if path != "/health" and not path.startswith("/api/"):
            return web(environ, start_response)
        payload = None
        if environ["REQUEST_METHOD"] != "GET":
            status = 405
        elif path == "/health":
            try:
                store.check()
                status, payload = 200, {"status": "ready"}
            except (sqlite3.Error, OSError, ValueError, InvalidTag):
                status, payload = 503, {"status": "unavailable"}
        elif not path.startswith(prefix) or not ALIAS.fullmatch(path[len(prefix):]):
            status = 404
        else:
            match = re.fullmatch(r"Bearer ([0-9a-f]{32})\.([A-Za-z0-9_-]{43})",
                                 environ.get("HTTP_AUTHORIZATION", ""))
            try:
                cid, skey = match.groups() if match else ("", "")
                status, payload = store.read(cid, skey, path[len(prefix):])
            except (sqlite3.Error, OSError, ValueError, InvalidTag):
                status = 503
        body = json.dumps(payload if payload is not None else {"status": status}, separators=(",", ":")).encode()
        start_response(f"{status} {HTTPStatus(status).phrase}", [
            ("Content-Type", "application/json"), ("Content-Length", str(len(body))),
            ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")])
        return [body]
    return respond


def main():
    store = configured_store()
    store.check()
    serve(application(store), host=os.environ.get("KEYVAULT_BIND", "127.0.0.1"),
          port=8080, threads=4, max_request_body_size=BODY_LIMIT, max_request_header_size=8192)


if __name__ == "__main__":
    main()
