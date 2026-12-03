import json
import os
import re
import sqlite3
from http import HTTPStatus

from cryptography.exceptions import InvalidTag
from waitress import serve

from .management import ManagedVault
from .network import ApiAccess
from .profile import ALIAS
from .store import audit_peer, configured_store
from .web import BODY_LIMIT, create_web


def application(store):
    vault = ManagedVault(store.database, store.key_file)
    web = create_web(vault)
    access = ApiAccess()
    def dispatch(environ, start_response, peer):
        prefix = "/api/v1/secrets/"
        path = environ.get("PATH_INFO", "")
        if path != "/health" and not path.startswith("/api/"):
            return web(environ, start_response)
        payload = None
        if path in ("/api/v1/deploy/launch/dev", "/api/v1/deploy/launch/prod"):
            match = re.fullmatch(r"Launch ([A-Za-z0-9_-]{43})", environ.get("HTTP_AUTHORIZATION", ""))
            if environ["REQUEST_METHOD"] != "POST":
                status = 405
            elif not access.allowed(peer):
                status = 429
            elif not match:
                status = 401
            else:
                try:
                    status, payload = vault.redeem_launch(match[1], path.rsplit("/",1)[1])
                except (sqlite3.Error, OSError, ValueError, InvalidTag):
                    status = 503
        elif environ["REQUEST_METHOD"] != "GET":
            status = 405
        elif path == "/health":
            try:
                store.check()
                status, payload = 200, {"status": "ready"}
            except (sqlite3.Error, OSError, ValueError, InvalidTag):
                status, payload = 503, {"status": "unavailable"}
        elif path != prefix[:-1] and (not path.startswith(prefix) or not ALIAS.fullmatch(path[len(prefix):])):
            status = 404
        else:
            match = re.fullmatch(r"Bearer ([0-9a-f]{32})\.([A-Za-z0-9_-]{43})",
                                 environ.get("HTTP_AUTHORIZATION", ""))
            try:
                cid, skey = match.groups() if match else ("", "")
                if access.allowed(peer):
                    status, payload = vault.program_read(cid, skey, path[len(prefix):] or None, peer,
                                                        environ.get("HTTP_X_KEYVAULT_SHARE"))
                else:
                    status = 429
            except (sqlite3.Error, OSError, ValueError, InvalidTag):
                status = 503
        body = json.dumps(payload if payload is not None else {"status": status}, separators=(",", ":")).encode()
        start_response(f"{status} {HTTPStatus(status).phrase}", [
            ("Content-Type", "application/json"), ("Content-Length", str(len(body))),
            ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")])
        return [body]
    def respond(environ, start_response):
        peer = access.peer(environ)
        mark = audit_peer.set(str(peer) if peer is not None else None)
        try:
            return dispatch(environ, start_response, peer)
        finally:
            audit_peer.reset(mark)
    return respond


def main():
    store = configured_store()
    store.check()
    serve(application(store), host=os.environ.get("KEYVAULT_BIND", "127.0.0.1"),
          port=8080, threads=4, max_request_body_size=BODY_LIMIT, max_request_header_size=8192)


if __name__ == "__main__":
    main()
