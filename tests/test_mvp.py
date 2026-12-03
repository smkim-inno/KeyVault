import base64
import io
import json
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import closing, nullcontext
from pathlib import Path
from unittest.mock import Mock, patch
from wsgiref.simple_server import make_server

import paramiko
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from test_deploy import QuietHandler, certificate
from werkzeug.test import Client
from werkzeug.wrappers import Response

from keyvault.api import application
from keyvault.maintenance import maintain
from keyvault.management import ManagedVault
from keyvault.network import ApiAccess
from keyvault.service_cli import login_ssh
from keyvault.store import Store
from keyvault.web import SESSION
from keyvault.web_management import CHANGE
from keyvault.web_store import WebError


class CompatibilityTests(unittest.TestCase):
    def test_old_encrypted_web_row_survives_upgrade(self):
        with tempfile.TemporaryDirectory() as folder:
            vault = ManagedVault(Path(folder) / "vault.db", Path(folder) / "master")
            vault.initialize()
            ident = "a" * 32
            blob = vault._seal(vault._cipher(), b'{"secret":"fixture-v1"}', ("web:item:v1:" + ident).encode())
            with closing(vault._connect()) as db, db:
                db.execute(
                    "CREATE TABLE web_items(id TEXT PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL,created INTEGER NOT NULL,payload BLOB NOT NULL)"
                )
                db.execute("INSERT INTO web_items VALUES (?,?,?,1,?)", (ident, "Old item", "web", blob))
            vault.migrate()
            vault.migrate()
            self.assertEqual(vault.items()[0]["name"], "Old item")
            with vault.transaction() as db:
                row = db.execute("SELECT * FROM web_items").fetchone()
                self.assertEqual(
                    (row["owner"], row["revision"], row["alias"], row["payload"]), (1, 1, None, blob)
                )

    def test_interactive_ssh_uses_password_or_in_memory_key(self):
        host_key = paramiko.ECDSAKey.generate()
        user_key = paramiko.ECDSAKey.generate()
        pem = io.StringIO()
        user_key.write_private_key(pem)

        class Terminal(paramiko.ServerInterface):
            def get_allowed_auths(self, username):
                return "publickey,password"

            def check_auth_password(self, username, password):
                return (
                    paramiko.AUTH_SUCCESSFUL
                    if (username, password) == ("fixture", "fixture-password")
                    else paramiko.AUTH_FAILED
                )

            def check_auth_publickey(self, username, key):
                return (
                    paramiko.AUTH_SUCCESSFUL
                    if username == "fixture" and key == user_key
                    else paramiko.AUTH_FAILED
                )

            def check_channel_request(self, kind, chanid):
                return (
                    paramiko.OPEN_SUCCEEDED
                    if kind == "session"
                    else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
                )

            def check_channel_pty_request(self, *args):
                return True

            def check_channel_shell_request(self, channel):
                ready.set()
                return True

        def respond():
            conn, _ = listener.accept()
            with paramiko.Transport(conn) as transport:
                transport.add_server_key(host_key)
                transport.start_server(server=Terminal())
                channel = transport.accept(5)
                if channel and ready.wait(5):
                    channel.sendall(b"fixture terminal")
                    channel.send_exit_status(0)
                    channel.close()

        for kind, auth in (
            ("ssh", {"secret": "fixture-password"}),
            ("server", {"secret": "fixture-password"}),
            ("server", {"attachment": base64.b64encode(pem.getvalue().encode()).decode()}),
        ):
            ready = threading.Event()
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                job = threading.Thread(target=respond, daemon=True)
                job.start()
                stdout = Mock(buffer=io.BytesIO())
                data = dict(
                    auth,
                    account="fixture",
                    address=f"127.0.0.1:{listener.getsockname()[1]}",
                    extra={"host_key_sha256": host_key.fingerprint},
                )
                if kind == "server":
                    data.update(protocol="SSH", address="127.0.0.1", port=listener.getsockname()[1])
                with (
                    patch.object(sys, "stdout", stdout),
                    patch.object(sys.stdin, "isatty", return_value=True),
                    patch("keyvault.service_cli.terminal_input", return_value=nullcontext(lambda: None)),
                ):
                    self.assertEqual(login_ssh({"type": kind, "data": data}), 0)
                job.join(5)
                self.assertEqual(stdout.buffer.getvalue(), b"fixture terminal")


class MvpFlows(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.vault = ManagedVault(self.root / "active.db", self.root / "master")
        self.vault.initialize()
        self.profile = {
            "target": "dev",
            "alias": "legacy",
            "host": "127.0.0.1",
            "port": 22,
            "username": "fixture",
            "repository": "/srv/example",
            "branch": "main",
            "health_url": "https://example.test/health",
            "health_status": 200,
            "host_key_sha256": "SHA256:" + "A" * 43,
        }
        self.vault.put_profile(self.profile, "fixture-profile")
        self.legacy = self.vault.issue("legacy", None)
        self.web = application(self.vault)
        self.client = Client(self.web, Response)
        self.password = "synthetic-password-only"
        self.post("/setup", {"code": self.vault.issue_setup()})
        setup = self.client.get("/setup/account").text
        self.seed = base64.b32decode(re.search(r"<code>([A-Z2-7]+)</code>", setup)[1])
        reply = self.post(
            "/setup/account",
            {
                "username": "admin",
                "password": self.password,
                "confirm": self.password,
                "otp": self.otp(self.seed),
            },
            page="/setup/account",
        )
        self.assertEqual(reply.status_code, 303)

    @staticmethod
    def otp(seed, now=None):
        return TOTP(seed, 6, hashes.SHA1(), 30).generate(now or int(time.time())).decode()

    def post(self, url, data, page="/"):
        response = self.client.get(page, follow_redirects=True)
        csrf = re.search(r'name="csrf-token" content="([^"]+)"', response.text)[1]
        return self.client.post(url, data=data, headers={"X-CSRF-Token": csrf})

    def add(self, alias="orders"):
        response = self.post(
            "/items/new",
            {
                "name": "Orders",
                "kind": "database",
                "auth_password": self.password,
                "operation": secrets.token_hex(16),
                "alias": alias,
                "tags": "finance",
                "account": "dbuser",
                "secret": "fixture-db-value",
                "extra": '{"DB_NAME":"shop"}',
                "file": (io.BytesIO(b"fixture-attachment"), "key.bin"),
            },
        )
        self.assertEqual(response.status_code, 200)
        return re.search(r'href="/#item-([a-f0-9]{32})"', response.text)[1]

    def issue(self, ident, **overrides):
        form = {
            "service": "reader",
            "unlimited": "on",
            "operation": secrets.token_hex(16),
        }
        form.update(overrides)
        response = self.post("/items/" + ident + "/keys", form)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        return tuple(
            re.search(r"<dt>" + field + r"</dt><dd>([A-Za-z0-9_-]+)</dd>", response.text)[1]
            for field in ("cid", "skey")
        )

    def api(self, pair, path="", **overrides):
        return self.client.get(
            "/api/v1/secrets" + path,
            headers={"Authorization": "Bearer " + ".".join(pair)},
            environ_overrides=overrides,
        )

    def unlock(self):
        self.assertEqual(self.post("/unlock", {"password": self.password}).status_code, 204)

    def test_multi_item_txt_and_recipient_bound_access(self):
        first, second, third = (self.add(alias) for alias in ("app", "cache", "unlisted"))
        pair = self.issue(first, network="127.0.0.1/32")
        other = self.issue(third)
        fields = {"item": [first + "|1", second + "|1"], "operation": secrets.token_hex(16)}

        def download(**overrides):
            return self.post("/items/share.txt", dict(fields, **overrides))

        def read(item, share, keys=pair, addr="127.0.0.1"):
            return self.api(keys, "/" + item, REMOTE_ADDR=addr, HTTP_X_KEYVAULT_SHARE=share)

        with self.vault.transaction() as db:
            db.execute("UPDATE web_sessions SET unlock_until=0")
        self.assertEqual(self.client.post("/items/share.txt", data=fields).status_code, 403)
        reference = download()
        self.assertEqual(reference.status_code, 200)
        self.assertIn("keyvault-items.txt", reference.headers["Content-Disposition"])
        self.assertEqual(reference.headers["Cache-Control"], "no-store")
        self.assertEqual([v["id"] for v in json.loads(reference.data)["items"]], [first, second])
        self.assertNotIn("X-KeyVault-Share", reference.text)
        self.assertEqual(download(recipient=pair[0]).status_code, 428)
        self.unlock()
        for entries in (
            [],
            [first + "|1", first + "|1"],
            [first + "|1", second + "|2"],
            [first + "|1", "missing|1"],
        ):
            self.assertGreaterEqual(download(item=entries, recipient=pair[0]).status_code, 400)
        with self.vault.transaction() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM item_shares").fetchone()[0], 0)
        result = download(recipient=pair[0])
        self.assertEqual(result.status_code, 200)
        info = json.loads(result.data)
        self.assertEqual(info["recipient_cid"], pair[0])
        self.assertLessEqual(info["expires"], int(time.time()) + 86400)
        self.assertNotIn(pair[1], result.text)
        self.assertNotIn("fixture-db-value", result.text)
        self.assertNotIn(third, result.text)
        self.assertEqual(download(recipient=pair[0]).status_code, 409)
        target = info["items"][1]
        share = target["headers"]["X-KeyVault-Share"]
        self.assertEqual(target["api_url"], "https://localhost/api/v1/secrets/" + second)
        self.assertEqual(self.api(pair, "/" + second, REMOTE_ADDR="127.0.0.1").status_code, 404)
        self.assertEqual(read(second, share).json["data"]["secret"], "fixture-db-value")
        self.assertEqual(read(second, share, addr="192.0.2.2").status_code, 403)
        self.assertEqual(read(second, share, keys=other).status_code, 404)
        self.assertEqual(read(third, share).status_code, 404)
        self.assertEqual(read(second, share, keys=(pair[0], "x" * 43)).status_code, 401)
        self.assertEqual(
            self.api(pair, REMOTE_ADDR="127.0.0.1", HTTP_X_KEYVAULT_SHARE=share).status_code, 404
        )
        self.assertIn("TXT로 공유한 서비스", self.client.get("/items/" + second + "/keys").text)
        self.assertEqual(
            self.post("/items/" + third + "/keys", {"action": "revoke_share", "share_id": share}).status_code,
            404,
        )
        self.assertEqual(
            self.post(
                "/items/" + second + "/keys", {"action": "revoke_share", "share_id": share}
            ).status_code,
            303,
        )
        self.assertEqual(read(second, share).status_code, 404)
        own = info["items"][0]["headers"]["X-KeyVault-Share"]
        self.assertEqual(read(first, own).status_code, 200)
        with self.vault.transaction() as db:
            db.execute("UPDATE item_shares SET expires=0 WHERE id=?", (own,))
        self.assertEqual(read(first, own).status_code, 404)
        again = download(recipient=pair[0], operation=secrets.token_hex(16))
        renewed = json.loads(again.data)["items"][1]["headers"]["X-KeyVault-Share"]
        self.assertEqual(read(second, renewed).status_code, 200)
        self.assertEqual(
            self.post("/items/" + first + "/keys", {"action": "revoke", "cid": pair[0]}).status_code, 303
        )
        self.assertEqual(read(second, renewed).status_code, 401)

    def test_share_profiles_keep_environment_and_revision_scope(self):
        app_id = self.add()
        dev = self.issue("profile-legacy")
        self.vault.put_profile(dict(self.profile, alias="live", target="prod"), "test-live")
        rows = {row["id"]: str(row["revision"]) for row in self.vault.items()}

        def share(*idents):
            return self.post(
                "/items/share.txt",
                {
                    "item": [i + "|" + rows[i] for i in idents],
                    "recipient": dev[0],
                    "operation": secrets.token_hex(16),
                },
            )

        self.assertEqual(share(app_id, "profile-live").status_code, 409)
        result = share(app_id, "profile-legacy")
        self.assertEqual(result.status_code, 200)
        entries = json.loads(result.data)["items"]

        def read(entry):
            return self.api(
                dev,
                "/" + entry["api_path"].split("/")[-1],
                HTTP_X_KEYVAULT_SHARE=entry["headers"]["X-KeyVault-Share"],
            )

        self.assertEqual(read(entries[0]).json["type"], "database")
        self.assertEqual(read(entries[1]).json["data"]["target"], "dev")
        with self.vault.transaction() as db:
            db.execute("UPDATE web_items SET revision=revision+1 WHERE id=?", (app_id,))
        self.assertEqual(read(entries[0]).status_code, 404)
        self.vault.put_profile(self.profile, "changed-fixture-password")
        self.assertEqual(read(entries[1]).status_code, 404)

    def test_scoped_full_lifecycle(self):
        ident = self.add()
        route = "/items/" + ident
        self.assertEqual(self.client.get(route + "/keys").status_code, 200)
        with self.vault.transaction() as db:
            db.execute("UPDATE web_sessions SET unlock_until=0")
        self.assertEqual(self.post(route + "/keys", {}).status_code, 428)
        self.unlock()
        pair = self.issue(ident, network="127.0.0.1/32")
        other = self.issue(ident)
        self.assertEqual(
            self.api(
                pair,
                "/orders",
                REMOTE_ADDR="192.0.2.1",
                HTTP_X_KEYVAULT_PEER="127.0.0.1",
            ).status_code,
            403,
        )

        def scoped(path=""):
            return self.api(pair, path, REMOTE_ADDR="127.0.0.1")

        self.assertEqual(scoped().json["items"][0]["id"], ident)
        self.assertNotIn("fixture-db-value", scoped().text)
        self.assertEqual(scoped("/orders").json["data"]["secret"], "fixture-db-value")
        self.assertEqual(scoped("/legacy").status_code, 404)
        self.assertEqual(self.api((pair[0], other[1]), "/orders").status_code, 401)
        self.assertEqual(self.api(self.legacy, "/legacy").json["data"]["password"], "fixture-profile")
        self.assertEqual(self.api(self.legacy, "/orders").status_code, 404)
        form = {
            "name": "Updated",
            "kind": "database",
            "revision": "1",
            "alias": "orders-v2",
            "tags": "db",
            "notes": "new memo",
        }
        self.assertEqual(self.post(route + "/edit", form).status_code, 303)
        self.assertEqual(self.post(route + "/edit", form).status_code, 409)
        data = scoped("/orders-v2").json["data"]
        self.assertEqual(data["secret"], "fixture-db-value")
        self.assertEqual(base64.b64decode(data["attachment"]), b"fixture-attachment")
        self.assertEqual(scoped("/orders").status_code, 404)
        rotated = self.issue(ident, replace=other[0])
        self.assertEqual(self.api(other, "/" + ident).status_code, 401)
        self.assertEqual(self.api(rotated, "/" + ident).status_code, 200)
        with self.vault.transaction() as db:
            db.execute(
                "UPDATE service_keys SET expires=? WHERE cid=?",
                (int(time.time()), rotated[0]),
            )
        self.assertEqual(self.api(rotated, "/" + ident).status_code, 401)
        self.assertEqual(
            self.post(route + "/keys", {"action": "revoke", "cid": pair[0]}).status_code,
            303,
        )
        self.assertEqual(scoped("/" + ident).status_code, 401)
        last = self.issue(ident)
        self.assertEqual(
            self.post(route + "/delete", {"revision": "2", "confirm": "delete"}).status_code,
            303,
        )
        self.assertEqual(self.api(last, "/" + ident).status_code, 401)
        log = self.client.get("/audit")
        self.assertIn("web.item.delete", log.text)
        self.assertNotIn("fixture-db-value", log.text)
        self.assertNotIn(pair[1], log.text)
        self.assertNotIn(pair[1].encode(), self.vault.database.read_bytes())
        self.assertEqual(self.client.post("/api/v1/secrets/legacy").status_code, 405)

    def test_save_issues_one_scoped_key_atomically(self):
        page = self.client.get("/items/new").text
        operation = re.search(r'name="operation" value="([a-f0-9]{32})"', page)[1]
        form = {"name": "Billing", "kind": "api_key", "secret": "fixture-token", "operation": operation}
        self.assertEqual(self.post("/items/new", form).status_code, 428)
        form["auth_password"] = self.password
        self.assertEqual(self.post("/items/new", dict(form, network="wrong")).status_code, 400)
        with self.vault.transaction() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM web_items").fetchone()[0], 0)
        issued = self.post("/items/new", form)
        self.assertEqual(issued.status_code, 200)
        self.assertEqual(issued.headers["Cache-Control"], "no-store")
        ident = re.search(r'href="/#item-([a-f0-9]{32})"', issued.text)[1]
        pair = tuple(
            re.search(r"<dt>" + k + r"</dt><dd>([A-Za-z0-9_-]+)</dd>", issued.text)[1]
            for k in ("cid", "skey")
        )
        self.assertEqual(self.api(pair, "/" + ident).json["data"]["secret"], "fixture-token")
        self.assertEqual(self.api(pair, "/legacy").status_code, 404)
        self.assertEqual(self.post("/items/new", form).status_code, 409)
        with self.vault.transaction() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM web_items").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT count(*) FROM service_keys").fetchone()[0], 1)
            issued_at, expires = db.execute("SELECT issued,expires FROM service_keys").fetchone()
            self.assertAlmostEqual(expires - issued_at, 30 * 86400, delta=2)
        self.assertNotIn(pair[1], self.client.get("/items/" + ident + "/keys").text)
        self.assertNotIn(pair[1].encode(), self.vault.database.read_bytes())

    def test_deployment_settings_receipt_and_single_use_handoff(self):
        path = "/servers/new"
        form = {
            "name": "Web deploy fixture",
            "protocol": "SSH",
            "address": "fixture.example",
            "port": "2222",
            "account": "operator",
            "secret": "test-server-password",
            "deployment_form": "1",
            "use_deployment": "on",
            "target": "dev",
            "repository": "/srv/example",
            "branch": "main",
            "health_url": "https://example.test/health",
            "operation": secrets.token_hex(16),
            "auth_password": self.password,
        }
        page = self.client.get(path).text
        csrf = re.search(r'name="csrf-token" content="([^"]+)"', page)[1]
        headers = {"X-CSRF-Token": csrf, "Accept": "application/json"}
        peer = {"REMOTE_ADDR": "127.0.0.1"}

        def save(url, data):
            return self.client.post(url, data=data, headers=headers, environ_overrides=peer)

        for invalid in (
            {"target": "other"},
            {"protocol": "RDP"},
            {"repository": "../checkout"},
            {"secret": ""},
            {"host_key_sha256": "unknown"},
        ):
            self.assertEqual(save(path, dict(form, **invalid)).status_code, 400)
        receipt = save(path, form)
        self.assertEqual(receipt.status_code, 201)
        self.assertEqual(receipt.headers["Cache-Control"], "no-store")
        info = receipt.json
        self.assertEqual(
            info["server"],
            {"protocol": "SSH", "address": "fixture.example", "port": 2222, "account": "operator"},
        )
        self.assertNotIn(form["secret"], receipt.text)
        pair = info["cid"], info["skey"]
        ident = info["api_path"].split("/")[-1]
        route = "/items/" + ident
        data = self.api(pair, "/" + ident).json["data"]
        self.assertEqual(data["secret"], form["secret"])
        self.assertNotIn("account", data["deployment"])
        self.assertIn("개발 서버에 배포", self.client.get(route + "/edit").text)

        def launch(target="dev", rev=1):
            return save(route + "/deploy/" + target, {"revision": str(rev)})

        def code():
            response = launch()
            self.assertEqual(response.status_code, 200)
            return re.search(r"keyvault-deploy://dev/([A-Za-z0-9_-]{43})", response.text)[1]

        def redeem(ticket, target="dev", address="127.0.0.1"):
            return self.client.post(
                "/api/v1/deploy/launch/" + target,
                headers={"Authorization": "Launch " + ticket},
                environ_overrides={"REMOTE_ADDR": address},
            )

        self.assertEqual(launch("prod").status_code, 409)
        self.assertEqual(launch(rev=2).status_code, 409)
        ticket = code()
        self.assertEqual(redeem(ticket, "prod").status_code, 401)
        self.assertEqual(redeem(ticket, address="192.0.2.40").status_code, 401)
        self.assertEqual(redeem(ticket).json["data"]["address"], form["address"])
        self.assertEqual(redeem(ticket).status_code, 401)
        expired = code()
        with self.vault.transaction() as db:
            db.execute("UPDATE deploy_launches SET expires=0")
        self.assertEqual(redeem(expired).status_code, 401)
        stale = code()
        edit = dict(form, target="prod", revision="1", secret="")
        rotated = save(route + "/edit", edit)
        self.assertEqual(rotated.status_code, 201)
        self.assertEqual(rotated.json["target"], "prod")
        self.assertNotEqual(rotated.json["cid"], info["cid"])
        self.assertEqual(redeem(stale).status_code, 401)
        self.assertEqual(self.api(pair, "/" + ident).status_code, 401)
        service_form = {"service": "fixture-service", "revision": "1", "operation": secrets.token_hex(16)}
        self.assertEqual(save(route + "/keys", service_form).status_code, 409)
        issued = save(route + "/keys", dict(service_form, revision="2"))
        self.assertEqual(issued.status_code, 201)
        self.assertEqual(issued.json["server"]["port"], 2222)
        self.assertEqual(issued.json["target"], "prod")
        self.assertNotIn(form["secret"], issued.text)
        current = rotated.json["cid"], rotated.json["skey"]
        self.assertEqual(self.api(current, "/" + ident).json["data"]["secret"], form["secret"])
        self.assertEqual(save(route + "/edit", dict(edit, revision="2", use_deployment="")).status_code, 303)
        self.assertEqual(launch("prod", 3).status_code, 409)

    def test_server_registration_and_attached_key_lifecycle(self):
        page = self.client.get("/servers/new")
        operation = re.search(r'name="operation" value="([^"]+)"', page.text)[1]
        form = {
            "name": "Fixture server",
            "address": "2001:db8::11",
            "protocol": "SSH",
            "port": "3322",
            "account": "operator",
            "secret": "fixture-server-password",
            "operation": operation,
        }
        self.assertEqual(self.post("/servers/new", dict(form, port="65536")).status_code, 400)
        self.assertEqual(self.post("/servers/new", dict(form, address="box.test:3322")).status_code, 400)
        self.assertEqual(self.post("/servers/new", form).status_code, 428)
        issued = self.post("/servers/new", dict(form, auth_password=self.password))
        self.assertEqual(issued.status_code, 200)
        ident = re.search(r'href="/#item-([a-f0-9]{32})"', issued.text)[1]
        pair = tuple(
            re.search(r"<dt>" + k + r"</dt><dd>([A-Za-z0-9_-]+)</dd>", issued.text)[1]
            for k in ("cid", "skey")
        )
        route = "/items/" + ident
        edit = self.client.get(route + "/edit")
        self.assertIn('value="2001:db8::11"', edit.text)
        self.assertNotIn(form["secret"], edit.text)
        with self.vault.transaction() as db:
            db.execute("UPDATE web_sessions SET unlock_until=0")
        self.assertNotIn(form["address"], self.client.get(route + "/edit").text)
        self.assertEqual(
            self.post(route + "/edit", {"action": "unlock", "auth_password": self.password}).status_code, 303
        )
        update = dict(form, revision="1", secret="", file=(io.BytesIO(b"fixture-first-key"), "server.pem"))
        self.assertEqual(self.post(route + "/edit", update).status_code, 303)
        result = self.api(pair, "/" + ident).json
        self.assertEqual(result["type"], "server")
        data = result["data"]
        self.assertEqual(
            (data["address"], data["port"], data["protocol"], data["account"], data["secret"]),
            ("2001:db8::11", 3322, "SSH", "operator", form["secret"]),
        )
        self.assertEqual(self.post(route + "/file", {}).data, b"fixture-first-key")
        self.assertEqual(self.api(self.legacy, "/" + ident).status_code, 404)
        update.update(revision="2", file=(io.BytesIO(b"fixture-second-key"), "new.pem"))
        self.assertEqual(self.post(route + "/edit", update).status_code, 303)
        self.assertEqual(self.post(route + "/file", {}).data, b"fixture-second-key")
        update.pop("file")
        update.update(revision="3", remove=["secret", "attachment"])
        self.assertEqual(self.post(route + "/edit", update).status_code, 303)
        for field in ("secret", "filename", "attachment"):
            self.assertNotIn(field, self.api(pair, "/" + ident).json["data"])
        self.assertEqual(self.post(route + "/file", {}).status_code, 404)
        self.assertNotIn(b"fixture-second-key", self.vault.database.read_bytes())

    def test_legacy_server_edit_preserves_service_fields(self):
        created = self.post(
            "/items/new",
            {
                "name": "Old",
                "kind": "linux",
                "address": "box.test:2222",
                "account": "old",
                "secret": "saved",
                "extra": '{"CUSTOM":"kept"}',
                "alias": "old",
                "tags": "saved-tag",
                "operation": secrets.token_hex(16),
                "auth_password": self.password,
            },
        )
        ident = re.search(r'href="/#item-([a-f0-9]{32})"', created.text)[1]
        route = "/items/" + ident + "/edit"
        page = self.client.get(route).text
        self.assertIn('value="2222"', page)
        self.assertIn('value="box.test"', page)
        self.assertEqual(
            self.post(
                route,
                {
                    "form": "server",
                    "revision": "1",
                    "name": "Updated",
                    "address": "box.test",
                    "protocol": "SSH",
                    "port": "2222",
                    "account": "old",
                    "file": (io.BytesIO(b"fixture"), "old.pem"),
                },
            ).status_code,
            303,
        )
        data = self.vault.reveal(self.client.get_cookie(SESSION).value, ident)[0]
        self.assertEqual(
            (data["address"], data["secret"], data["extra"]), ("box.test:2222", "saved", {"CUSTOM": "kept"})
        )
        self.assertEqual(self.client.get(route + "?view=details").status_code, 200)

    def test_recovery_password_and_sessions(self):
        self.unlock()
        old_session = self.client.get_cookie(SESSION).value
        previous = re.search(r'name="previous" value="([^"]+)"', self.client.get("/account").text)[1]
        form = {"action": "codes", "previous": previous}
        response = self.post("/account", form)
        self.assertEqual(self.post("/account", form).status_code, 409)
        codes = re.findall(r"<dd>([0-9a-f]{20})</dd>", response.text)
        self.assertEqual(len(codes), 8)
        self.assertNotIn(codes[0].encode(), self.vault.database.read_bytes())
        self.post("/logout", {})
        recovery = {"username": "admin", "password": self.password, "code": codes[0]}
        self.assertEqual(self.post("/recover", recovery).status_code, 303)
        self.assertEqual(self.post("/recover", recovery).status_code, 403)
        self.assertEqual(self.client.get("/items/new").status_code, 303)
        response = self.client.get("/account/otp")
        seed = base64.b32decode(re.search(r"<code>([A-Z2-7]+)</code>", response.text)[1])
        self.assertNotEqual(seed, self.seed)
        self.assertEqual(self.client.get("/account/otp/qr").mimetype, "image/png")
        saved = self.post("/account/otp", {"otp": self.otp(seed)}, page="/account/otp")
        self.assertEqual(saved.status_code, 200)
        self.assertEqual(len(re.findall(r"<dd>([0-9a-f]{20})</dd>", saved.text)), 8)
        self.assertIsNone(self.client.get_cookie(CHANGE))
        self.assertIsNone(self.vault.session(old_session))
        self.unlock()
        after = self.client.get_cookie(SESSION).value
        new_pw = "eight888"
        self.assertEqual(
            self.post(
                "/account", {"action": "password", "new_password": new_pw[:7], "confirm": new_pw[:7]}
            ).status_code,
            400,
        )
        self.assertEqual(
            self.post(
                "/account",
                {"action": "password", "new_password": new_pw, "confirm": new_pw},
            ).status_code,
            303,
        )
        self.assertIsNone(self.vault.session(after))
        self.post("/logout", {})
        now = int(time.time()) + 90
        with patch("keyvault.web_store.time.time", return_value=now):
            login = {
                "username": "admin",
                "password": new_pw,
                "otp": self.otp(seed, now),
            }
            self.assertEqual(
                self.post("/login", dict(login, password=self.password)).status_code,
                403,
            )
            self.assertEqual(self.post("/login", login).status_code, 303)

    def test_host_password_reset_and_profile_management(self):
        self.unlock()
        session = self.client.get_cookie(SESSION).value
        route = "/items/profile-legacy"

        def revision():
            return re.search(
                r'name="revision" value="([^"]+)"',
                self.client.get(route + "/edit").text,
            )[1]

        previous = revision()
        status = self.post(route + "/edit", {"revision": previous, "password": "new-fixture"}).status_code
        self.assertEqual(status, 303)
        self.assertNotEqual(previous, revision())
        self.assertEqual(self.api(self.legacy, "/legacy").json["data"]["password"], "new-fixture")
        pair = self.issue("profile-legacy")
        data = {"revision": revision(), "confirm": "delete", "alias_confirm": "wrong"}
        self.assertEqual(self.post(route + "/delete", data).status_code, 400)
        self.assertEqual(
            self.post(route + "/delete", dict(data, alias_confirm="legacy")).status_code,
            303,
        )
        for expired in (pair, self.legacy):
            self.assertEqual(self.api(expired, "/legacy").status_code, 401)
        now = int(time.time()) + 90
        new_password = "host8888"
        with patch("keyvault.management.time.time", return_value=now):
            with self.assertRaises(WebError):
                self.vault.reset_password_at_host(new_password, "x")
            self.assertIsNotNone(self.vault.session(session))
            self.vault.reset_password_at_host(new_password, self.otp(self.seed, now))
            self.assertIsNone(self.vault.session(session))
            with self.assertRaises(WebError):
                self.vault.reset_password_at_host(new_password, self.otp(self.seed, now))
        with patch("keyvault.web_store.time.time", return_value=now + 60):
            self.assertTrue(self.vault.login("admin", new_password, self.otp(self.seed, now + 60)))

    def test_backup_restore_and_rotate_synthetic_snapshot(self):
        ident = self.add()
        self.unlock()
        pair = self.issue(ident)

        def paths(name):
            directory = self.root / name
            (directory / "db").mkdir(parents=True)
            (directory / "key").mkdir()
            return directory / "db" / "vault.db", directory / "key" / "master.key"

        backup = paths("backup")
        report = maintain("backup", self.vault, *backup)
        self.assertEqual(report["key_generation"], 1)
        with self.assertRaises(ValueError):
            maintain("backup", self.vault, *backup)
        restored = paths("restored")
        maintain("restore", Store(*backup), *restored)
        restored_vault = ManagedVault(*restored)
        self.assertIsNone(restored_vault.session(self.client.get_cookie(SESSION).value))
        self.assertEqual(restored_vault.program_read(*pair, ident, None)[0], 401)
        self.assertEqual(restored_vault.read(*self.legacy, "legacy")[0], 401)
        login_time = int(time.time()) + 60
        with patch("keyvault.web_store.time.time", return_value=login_time):
            restored_session = restored_vault.login("admin", self.password, self.otp(self.seed, login_time))
            restored_vault.unlock(restored_session, self.password)
            self.assertEqual(
                restored_vault.reveal(restored_session, ident)[0]["secret"],
                "fixture-db-value",
            )
        rotated = paths("rotated")
        self.assertEqual(maintain("rotate-key", self.vault, *rotated)["key_generation"], 2)
        self.assertNotEqual(rotated[1].read_bytes(), self.vault.key_file.read_bytes())
        self.assertEqual(
            ManagedVault(*rotated).program_read(*pair, ident, None)[1]["data"]["secret"],
            "fixture-db-value",
        )
        self.assertEqual(self.vault.program_read(*pair, ident, None)[0], 200)
        with closing(sqlite3.connect(backup[0])) as db, db:
            db.execute("UPDATE web_items SET name='tampered'")
        bad = paths("bad")
        with self.assertRaises(ValueError):
            maintain("restore", Store(*backup), *bad)
        self.assertFalse(any(path.exists() for path in bad))

    def test_cli_reads_real_https_and_limits_child_env(self):
        ident = self.add()
        self.unlock()
        cid, skey = self.issue(ident)
        ca, ctx = certificate(self.root)
        server = make_server("127.0.0.1", 0, self.web, handler_class=QuietHandler)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        env = dict(
            os.environ,
            KEYVAULT_URL=f"https://127.0.0.1:{server.server_port}",
            KEYVAULT_CID=cid,
            KEYVAULT_SKEY=skey,
            KEYVAULT_CA_FILE=str(ca),
            KEYVAULT_SERVICE_CONFIG=str(self.root / "unused"),
        )

        def cli(*args):
            return subprocess.run(
                [sys.executable, "-m", "keyvault.deploy", *args],
                env=env,
                capture_output=True,
                check=False,
                text=True,
                timeout=15,
            )

        self.assertEqual(json.loads(cli("list").stdout)["items"][0]["alias"], "orders")
        self.assertNotIn("fixture-db-value", cli("get", "orders").stdout)
        self.assertEqual(
            json.loads(cli("get", ident, "--reveal").stdout)["data"]["account"],
            "dbuser",
        )
        result = cli(
            "run",
            "--env",
            "DB_NAME=extra.DB_NAME",
            ident,
            "--",
            sys.executable,
            "-c",
            "import os,sys;sys.exit(0 if os.environ['DB_NAME']=='shop' and 'KEYVAULT_SKEY' not in os.environ else 3)",
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(cli("get", "legacy", "--reveal").returncode, 1)

    def test_proxy_trust_and_rate_window(self):
        with patch.dict(os.environ, KEYVAULT_PROXY_HOST="proxy"):
            rules = ApiAccess()
        with patch(
            "keyvault.network.socket.getaddrinfo",
            return_value=[(0, 0, 0, "", ("10.0.0.2", 0))],
        ):
            self.assertEqual(
                str(rules.peer({"REMOTE_ADDR": "10.0.0.2", "HTTP_X_KEYVAULT_PEER": "192.0.2.1"})),
                "192.0.2.1",
            )
            self.assertEqual(
                str(rules.peer({"REMOTE_ADDR": "10.0.0.3", "HTTP_X_KEYVAULT_PEER": "192.0.2.1"})),
                "10.0.0.3",
            )
        with patch("keyvault.network.time.monotonic", return_value=100):
            self.assertTrue(all(rules.allowed("peer") for _ in range(120)))
            self.assertFalse(rules.allowed("peer"))
        with patch("keyvault.network.time.monotonic", return_value=160):
            self.assertTrue(rules.allowed("peer"))
