import io
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.twofactor.totp import TOTP

from keyvault.web import SESSION, create_web
from keyvault.web_store import WebError, WebVault


class WebFlows(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = WebVault(root / "api.db", root / "key")
        self.store.initialize()
        self.app = create_web(self.store)
        self.client = self.app.test_client()
        self.password = "test8888"
        self.username = "test-admin"

    def csrf(self, path="/", client=None):
        response = (client or self.client).get(path, follow_redirects=True)
        match = re.search(rb'name="csrf-token" content="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match[1].decode()

    def post(self, path, data=None, page="/", client=None):
        client = client or self.client
        return client.post(path, data=data, headers={"X-CSRF-Token": self.csrf(page, client)})

    def otp(self, when=None):
        return TOTP(self.seed, 6, hashes.SHA1(), 30).generate(when or int(time.time())).decode()

    def enroll(self):
        activation = self.store.issue_setup()
        self.assertEqual(self.post("/setup", {"code":activation}).status_code, 303)
        self.assertEqual(self.client.get("/setup/qr").mimetype, "image/png")
        token = self.client.get_cookie("__Host-kv-enroll").value
        with self.store.transaction() as db:
            self.seed = self.store.enrollment_seed(db, token)
        form = dict(username=self.username, password=self.password, confirm=self.password, otp=self.otp())
        self.assertIn(b'minlength="8"', self.client.get("/setup/account").data)
        self.assertEqual(self.post("/setup/account", dict(form, password="short77", confirm="short77"),
                                   page="/setup/account").status_code, 400)
        self.assertEqual(self.post("/setup/account", form, page="/setup/account").status_code, 303)
        return form

    def test_bootstrap_single_use_and_session_policies(self):
        self.assertEqual(self.client.get("/setup/qr").status_code, 403)
        code = self.store.issue_setup()
        second = self.store.issue_setup()
        self.assertEqual(self.post("/setup", {"code":code}).status_code, 403)
        self.assertEqual(self.post("/setup", {"code":second}).status_code, 303)
        self.assertEqual(self.post("/setup", {"code":second}).status_code, 403)
        self.enroll()
        with self.assertRaises(WebError):
            self.store.issue_setup()
        cookie = self.client.get_cookie(SESSION)
        self.assertTrue(cookie.secure and cookie.http_only and cookie.same_site == "Strict")
        self.assertEqual(self.client.get("/setup/qr").status_code, 403)
        self.assertEqual(self.client.post("/logout").status_code, 403)
        self.assertEqual(self.post("/logout").status_code, 303)
        with self.store.transaction() as db:
            self.assertIsNone(self.store.active(db, cookie.value))
        self.assertEqual(self.client.get("/items/new").status_code, 303)
        self.assertEqual(self.post("/login", dict(username=self.username,password=self.password,otp=self.otp())).status_code, 403)
        now = int(time.time()) + 60
        with patch("keyvault.web_store.time.time", return_value=now):
            form = dict(username=self.username,password=self.password,otp=self.otp(now))
            self.assertEqual(self.post("/login", dict(form, password="wrong")).status_code, 403)
            self.assertEqual(self.post("/login", form).status_code, 303)
        with patch("keyvault.web_store.time.time", return_value=now+1800):
            self.assertEqual(self.client.get("/items/new").status_code, 303)

    def test_item_file_reauth_and_existing_profile(self):
        profile = dict(target="dev",alias="fixture-dev",host="127.0.0.1",port=22,username="fixture",
                       repository="/srv/fixture",branch="main",health_url="https://example.test/health",
                       health_status=200,host_key_sha256="SHA256:"+"A"*43)
        self.store.put_profile(profile, "synthetic-profile-password")
        pair = self.store.issue(profile["alias"], None)
        self.enroll()
        data = dict(kind="file",name="<test>",address="local.test",account="fixture", auth_password=self.password,
                    operation="a"*32,
                    secret="synthetic-item-password",file=(io.BytesIO(b"fixture-file-only"),"key.pem"))
        saved = self.post("/items/new", data)
        self.assertEqual(saved.status_code, 200)
        ident = re.search(r'href="/#item-([a-f0-9]{32})"', saved.get_data(as_text=True))[1]
        listing = self.client.get("/")
        self.assertIn(b"&lt;test&gt;", listing.data)
        self.assertNotIn(b"synthetic-item-password", listing.data)
        self.assertNotIn(b"synthetic-profile-password", listing.data)
        path = f"/items/{ident}"
        with self.store.transaction() as db:
            db.execute("UPDATE web_sessions SET unlock_until=0")
        self.assertEqual(self.post(path+"/reveal").status_code, 428)
        self.assertEqual(self.post(path+"/file").status_code, 428)
        self.assertEqual(self.post("/unlock", {"password":"wrong"}).status_code, 403)
        now = int(time.time())
        with patch("keyvault.web_store.time.time", return_value=now):
            self.assertEqual(self.post("/unlock", {"password":self.password}).status_code, 204)
        with patch("keyvault.web_store.time.time", return_value=now+299):
            revealed = self.post(path+"/reveal")
            self.assertEqual(revealed.json["fields"]["secret"], data["secret"])
            self.assertEqual(revealed.json["seconds"], 1)
            self.assertEqual(revealed.headers["Cache-Control"], "no-store")
            self.assertEqual(self.post(path+"/file").data,b"fixture-file-only")
            self.assertEqual(self.post("/items/profile-fixture-dev/reveal").json["fields"]["secret"], "synthetic-profile-password")
            other = self.app.test_client()
            self.assertEqual(other.post(path+"/reveal").status_code, 401)
        with patch("keyvault.web_store.time.time", return_value=now+300):
            self.assertEqual(self.post(path+"/reveal").status_code, 428)
        for value in [data["secret"].encode(), b"fixture-file-only", self.password.encode(), self.seed]:
            self.assertNotIn(value, self.store.database.read_bytes())
        create_web(self.store)
        self.assertEqual(self.store.read(*pair, profile["alias"])[0], 200)
