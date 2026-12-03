import contextlib
import datetime
import hashlib
import io
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from wsgiref.simple_server import make_server, WSGIRequestHandler

import paramiko
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.twofactor.totp import TOTP
from cryptography.x509.oid import NameOID
from werkzeug.test import Client
from werkzeug.wrappers import Response

from keyvault import browser_launch, deploy
from keyvault.api import application
from keyvault.management import ManagedVault
from keyvault.store import Store
from keyvault.web import SESSION


def shell_path(path):
    path = Path(path).resolve()
    if path.drive and os.name == "nt":
        return "/" + path.drive[0].lower() + path.as_posix()[2:]
    return path.as_posix()


def git(directory, *args):
    result = subprocess.run(["git", "-C", str(directory), *args], text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr)
    return result.stdout.strip()


class SshSession(paramiko.ServerInterface):
    def __init__(self, fixture):
        self.fixture = fixture
        self.ready = threading.Event()

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        self.fixture.auth_attempts += 1
        if (username, password) == ("deploy", self.fixture.password):
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        self.command = command.decode()
        self.ready.set()
        return True


class SshFixture:
    def __init__(self, shell, env, password):
        self.shell, self.env, self.password = shell, env, password
        self.auth_attempts = 0
        self.key = paramiko.ECDSAKey.generate()
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen()
        self.sock.settimeout(.2)
        self.port = self.sock.getsockname()[1]
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stopped.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with paramiko.Transport(conn) as transport:
                transport.set_log_channel("keyvault.test.ssh")
                transport.add_server_key(self.key)
                session = SshSession(self)
                try:
                    transport.start_server(server=session)
                    channel = transport.accept(3)
                    if channel is None or not session.ready.wait(3):
                        continue
                    # Only the package's fixed command is accepted by the fixture.
                    if not session.command.startswith("timeout -k 10s 30m sh -c "):
                        channel.send_exit_status(1)
                        continue
                    with subprocess.Popen([self.shell, "-c", 'export PATH="$FIXTURE_BIN:/usr/bin:$PATH"; ' + session.command], stdin=subprocess.PIPE,
                                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=self.env) as child:
                        try:
                            for line in child.stdout:
                                channel.sendall(line)
                                if line.strip() == b"verify":
                                    child.stdin.write(channel.recv(128))
                                    child.stdin.flush()
                                    child.stdin.close()
                            channel.send_exit_status(child.wait(timeout=10))
                            channel.shutdown_write()
                            closed_by = time.monotonic() + 3
                            while not channel.closed and time.monotonic() < closed_by:
                                time.sleep(.01)
                        finally:
                            if not child.stdin.closed:
                                child.stdin.close()
                except (EOFError, OSError, paramiko.SSHException):
                    pass

    def close(self):
        self.stopped.set()
        self.sock.close()
        self.thread.join(5)


def certificate(directory):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "KeyVault test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    pem = directory / "ca.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private = directory / "tls.key"
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem, private)
    return pem, context


class QuietHandler(WSGIRequestHandler):
    def log_message(self, *args):
        pass


class PairingInputTests(unittest.TestCase):
    def test_only_accepts_one_key_from_a_pipe(self):
        for payload, valid in [(b"A" * 43 + b"\r\n", True), (b"B" * 44, False)]:
            read_fd, write_fd = os.pipe()
            with os.fdopen(write_fd, "wb") as writer:
                writer.write(payload)
            with os.fdopen(read_fd, "r") as reader, patch.object(deploy.sys, "stdin", reader):
                if valid:
                    self.assertEqual(deploy.pairing_secret(True), "A" * 43)
                else:
                    with self.assertRaises(deploy.DeploymentError):
                        deploy.pairing_secret(True)
        with tempfile.TemporaryFile("w+") as file, patch.object(deploy.sys, "stdin", file):
            with self.assertRaises(deploy.DeploymentError):
                deploy.pairing_secret(True)


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        logger = logging.getLogger("keyvault.test.ssh")
        if not logger.handlers:
            logger.addHandler(logging.NullHandler())
        logger.propagate = False
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = Store(self.root / "test.db", self.root / "master.key")
        self.store.initialize()
        self.ssh_key = paramiko.ECDSAKey.generate()
        self.password = "test-only-password"
        self.alias = "myapp-dev"
        self.profile = dict(target="dev", alias=self.alias, host="127.0.0.1", port=22,
                            username="deploy", host_key_sha256=self.ssh_key.fingerprint,
                            repository="/srv/myapp", branch="main", health_url="https://example.test/health",
                            health_status=200, health_contains="ready")
        self.store.put_profile(self.profile, self.password)
        self.dev_pair = self.store.issue(self.alias, None)
        self.prod = dict(self.profile, target="prod", alias="myapp-prod")
        self.store.put_profile(self.prod, "prod-test-only")
        self.prod_pair = self.store.issue(self.prod["alias"], None)

    def test_scopes_storage_expiry_and_revocation(self):
        for pair, own, other in [(self.dev_pair, self.profile, self.prod), (self.prod_pair, self.prod, self.profile)]:
            self.assertEqual(self.store.read(*pair, own["alias"])[0], 200)
            self.assertEqual(self.store.read(*pair, other["alias"])[0], 404)
        self.assertEqual(self.store.read(self.dev_pair[0], self.prod_pair[1], self.alias)[0], 401)
        with patch("keyvault.store.time.time", return_value=10):
            expiring = self.store.issue(self.alias, 11)
        self.assertEqual(self.store.read(*expiring, self.alias)[0], 401)
        self.store.revoke(self.dev_pair[0])
        self.assertEqual(self.store.read(*self.dev_pair, self.alias)[0], 401)
        self.assertEqual(self.store.read(*self.prod_pair, self.prod["alias"])[0], 200)
        data = self.store.database.read_bytes()
        self.assertNotIn(self.password.encode(), data)
        self.assertNotIn(self.prod_pair[1].encode(), data)
        self.assertIn(hashlib.sha256(self.prod_pair[1].encode()).digest(), data)
        with self.assertRaises(ValueError):
            self.store.put_profile(dict(self.profile, target="prod"), self.password)

    def test_missing_target_does_not_read_credentials(self):
        with patch.object(deploy, "load_profile") as lookup, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                deploy.main(["deploy"])
            lookup.assert_not_called()

    def test_api_health_checks_key_and_database(self):
        app = application(self.store)
        env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/health"}
        for valid in (True, False):
            if not valid:
                self.store.key_file.write_bytes(os.urandom(32))
            headers = []
            result = b"".join(app(env, lambda status, values: headers.append((status, dict(values)))))
            self.assertEqual(headers[0][0].split()[0], "200" if valid else "503")
            self.assertEqual(headers[0][1]["Cache-Control"], "no-store")
            self.assertEqual(json.loads(result), {"status": "ready" if valid else "unavailable"})

    def start_https(self):
        api = application(self.store)
        self.requests = []
        self.health_status, self.health_body = 200, b'{"status":"ready"}'
        def handler(env, start):
            self.requests.append((env["PATH_INFO"], bool(env.get("HTTP_AUTHORIZATION"))))
            if env["PATH_INFO"] == "/health":
                start(f"{self.health_status} Test", [("Content-Type", "application/json")])
                return [self.health_body]
            return api(env, start)
        pem, tls = certificate(self.root)
        server = make_server("127.0.0.1", 0, handler, handler_class=QuietHandler)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"https://127.0.0.1:{server.server_port}"
        self.config = self.root / "runner.toml"
        self.config.write_text(f'vault_url="{base}"\nca_file={json.dumps(str(pem))}\n[dev]\n'
                               f'alias="{self.alias}"\ncid="{self.dev_pair[0]}"\n[prod]\n'
                               f'alias="{self.prod["alias"]}"\ncid="{self.prod_pair[0]}"\n', encoding="utf-8")
        self.profile["health_url"] = base + "/health"
        for name, value in {"KEYVAULT_DEV_SKEY": self.dev_pair[1], "KEYVAULT_PROD_SKEY": self.prod_pair[1],
                            "KEYVAULT_RUNNER_CONFIG": str(self.config)}.items():
            old = os.environ.get(name)
            if old is None:
                self.addCleanup(os.environ.pop, name, None)
            else:
                self.addCleanup(os.environ.__setitem__, name, old)
            os.environ[name] = value
        return ssl.create_default_context(cafile=str(pem))

    def prepare_remote(self, real_docker=False):
        shell = shutil.which("sh")
        if os.name == "nt":
            shell = str(Path(os.environ["ProgramFiles"]) / "Git" / "bin" / "bash.exe")
        if not shell or not Path(shell).is_file():
            self.skipTest("POSIX shell required (Git Bash on Windows)")
        source, checkout = self.root / "source", self.root / "checkout"
        source.mkdir()
        compose_env = {}
        if real_docker:
            with socket.socket() as available:
                available.bind(("127.0.0.1", 0))
                port = available.getsockname()[1]
            self.profile["health_url"] = f"https://127.0.0.1:{port}/"
            self.profile["health_contains"] = "ready-v2"
            (source / "Dockerfile").write_text("FROM python:3.12-alpine\nWORKDIR /app\nCOPY app.py app.txt ./\n"
                                               "RUN python -m py_compile app.py\nCMD [\"python\",\"app.py\"]\n")
            (source / "app.py").write_text(
                "import ssl\nfrom pathlib import Path\nfrom http.server import BaseHTTPRequestHandler, HTTPServer\n"
                "release = b'ready-' + Path('/app/app.txt').read_bytes()\n"
                "class Health(BaseHTTPRequestHandler):\n"
                "    def do_GET(self):\n"
                "        self.send_response(200)\n        self.end_headers()\n        self.wfile.write(release)\n"
                "server = HTTPServer(('0.0.0.0', 8443), Health)\n"
                "tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
                "tls.load_cert_chain('/cert.pem', '/tls.key')\n"
                "server.socket = tls.wrap_socket(server.socket, server_side=True)\nserver.serve_forever()\n")
            project = "kvtest" + os.urandom(6).hex()
            self.compose_project = project
            compose_env = {"COMPOSE_PROJECT_NAME": project, "COMPOSE_FILE": str(checkout / "compose.yaml")}
            self.compose = ["docker", "compose", "-p", project, "-f", str(checkout / "compose.yaml")]
            compose = {"name": project, "services": {"web": {"build": ".",
                       "ports": [f"127.0.0.1:{port}:8443"],
                       "volumes": [f"{self.root}/ca.pem:/cert.pem:ro", f"{self.root}/tls.key:/tls.key:ro"]}}}
            (source / "compose.yaml").write_text(json.dumps(compose))
            self.addCleanup(subprocess.run, ["docker", "compose", "-p", project, "-f", str(source / "compose.yaml"),
                                             "down", "--rmi", "local"], check=True, capture_output=True)
        git(source, "init", "-b", "main")
        git(source, "config", "user.email", "fixture@example.invalid")
        git(source, "config", "user.name", "Fixture")
        (source / "app.txt").write_text("v1")
        git(source, "add", ".")
        git(source, "commit", "-m", "v1")
        git(self.root, "clone", str(source), str(checkout))
        (source / "app.txt").write_text("v2")
        git(source, "commit", "-am", "v2")
        self.commit = git(source, "rev-parse", "HEAD")
        self.checkout = checkout
        self.calls = self.root / "compose.calls"
        if not real_docker:
            fake = self.root / "docker"
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$CALLS"\n'
                            'if test -e "$FAIL" && test "$(cat "$FAIL")" = "$2"; then\n'
                            '  echo "FAIL: test_fixture" >&2\n'
                            '  echo "AssertionError: synthetic-private-build-output" >&2\n'
                            '  exit 1\nfi\n',
                            encoding="ascii", newline="\n")
            fake.chmod(0o755)
        shellbin = str(Path(shell).parent)
        self.ssh = SshFixture(shell, {**os.environ, **compose_env, "PATH": os.pathsep.join((str(self.root), shellbin, os.environ["PATH"])),
                                     "FIXTURE_BIN": shell_path(self.root), "CALLS": shell_path(self.calls),
                                     "FAIL": shell_path(self.root / "fail")}, self.password)
        self.addCleanup(self.ssh.close)
        self.profile.update(port=self.ssh.port, repository=shell_path(checkout), host_key_sha256=self.ssh.key.fingerprint)
        self.store.put_profile(self.profile, self.password)

    def test_cli_real_tls_ssh_and_git(self):
        self.start_https()
        self.prepare_remote()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(deploy.main(["deploy", "dev"]), 0, output.getvalue())
        report = json.loads(output.getvalue())
        self.assertEqual((report["commit"], report["http_status"]), (self.commit, 200))
        self.assertEqual(git(self.checkout, "rev-parse", "HEAD"), self.commit)
        self.assertEqual(self.calls.read_text().splitlines(), ["compose build", "compose up -d --no-build --force-recreate"])
        self.assertEqual(self.requests, [("/api/v1/secrets/myapp-dev", True), ("/health", False)])
        self.assertNotIn(self.password, output.getvalue())
        self.assertFalse((self.checkout / ".git" / "keyvault-deploy.lock").exists())

    def test_saved_server_runs_from_browser_and_downloaded_connection(self):
        self.start_https()
        self.prepare_remote()
        vault = ManagedVault(self.store.database, self.store.key_file)
        enrollment = vault.begin_setup(vault.issue_setup())
        with vault.transaction() as db:
            seed = vault.enrollment_seed(db, enrollment)
        otp = TOTP(seed, 6, hashes.SHA1(), 30).generate(int(time.time())).decode()
        session = vault.enroll(enrollment, "fixture-admin", self.password, otp)
        vault.unlock(session, self.password)
        client = Client(application(self.store), Response)
        client.set_cookie(SESSION, session, domain="127.0.0.1")
        origin = deploy.runner_origin(self.config)[0]
        headers = {
            "X-CSRF-Token": hashlib.sha256(("web-form:" + session).encode()).hexdigest(),
            "Accept": "application/json",
            "Host": origin.split("//")[1],
        }
        profile = self.profile
        form = {k: profile[k] for k in ("target", "repository", "branch", "health_url", "host_key_sha256")}
        form.update(
            name="Browser fixture",
            address=profile["host"],
            port=str(profile["port"]),
            protocol="SSH",
            account=profile["username"],
            secret=self.password,
            use_deployment="on",
            operation="a" * 32,
        )
        reply = client.post("/servers/new", data=form, headers=headers)
        self.assertEqual(reply.status_code, 201, reply.text if reply.status_code != 201 else "")
        info = reply.json
        ident = info["api_path"].rsplit("/", 1)[1]

        def launch_uri():
            response = client.post(
                "/items/" + ident + "/deploy/dev",
                data={"revision": "1"},
                headers=headers,
                environ_overrides={"REMOTE_ADDR": "127.0.0.1"},
            )
            self.assertEqual(response.status_code, 200)
            return re.search(r"keyvault-deploy://dev/[A-Za-z0-9_-]{43}", response.text)[0]

        self.assertIsNone(browser_launch.run(launch_uri(), self.config, lambda _: False))
        self.assertFalse(self.calls.exists())
        uri = launch_uri()

        def confirm(chosen):
            self.assertEqual((chosen["port"], chosen["repository"]), (profile["port"], profile["repository"]))
            return True

        result = browser_launch.run(uri, self.config, confirm)
        self.assertEqual(
            (result["target"], result["commit"], result["http_status"]), ("dev", self.commit, 200)
        )
        with self.assertRaises(deploy.DeploymentError):
            browser_launch.run(uri, self.config, confirm)
        connection = self.root / "connection.txt"
        connection.write_text(json.dumps(info), "utf8")
        with self.assertRaises(deploy.DeploymentError):
            deploy.deploy("prod", self.config, connection)
        self.assertEqual(deploy.deploy("dev", self.config, connection)["commit"], self.commit)
        self.assertEqual(
            self.calls.read_text().splitlines(),
            ["compose build", "compose up -d --no-build --force-recreate"] * 2,
        )
        with patch("keyvault.deploy.desktop_key") as keys, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(deploy.main(["pair", "dev", "--connection", str(connection)]), 0)
            self.assertEqual(keys.call_args.kwargs["value"], info["skey"])
        self.assertEqual(deploy.read_config("dev", self.config)[1:3], (info["cid"], ident))
        self.assertEqual(deploy.read_config("prod", self.config)[1], self.prod_pair[0])
        self.assertNotIn(info["skey"], deploy.binding_file(self.config, "dev").read_text())

    def test_failures_stop_in_the_selected_environment(self):
        self.start_https()
        self.prepare_remote()
        lock = self.checkout / ".git" / "keyvault-deploy.lock"
        lock.mkdir()
        with self.assertRaisesRegex(deploy.DeploymentError, "잠금"):
            deploy.deploy("dev", self.config)
        lock.rmdir()
        self.store.put_profile(dict(self.profile, branch="wrong"), self.password)
        with self.assertRaisesRegex(deploy.DeploymentError, "브랜치"):
            deploy.deploy("dev", self.config)
        self.assertFalse(self.calls.exists())
        self.store.put_profile(self.profile, self.password)
        for failure, wanted in [("build", "build"), ("up", "restart")]:
            (self.root / "fail").write_text(failure)
            with self.assertRaises(deploy.DeploymentError) as error:
                deploy.deploy("dev", self.config)
            self.assertEqual(error.exception.stage, wanted)
            if wanted == "build":
                self.assertIn("test_fixture", error.exception.reason)
                self.assertIn("AssertionError", error.exception.reason)
                self.assertNotIn("synthetic-private-build-output", error.exception.reason)
        self.assertNotIn(("/health", False), self.requests)
        self.assertEqual(self.calls.read_text().splitlines(), ["compose build", "compose build", "compose up -d --no-build --force-recreate"])

    def test_failed_health_never_reports_success(self):
        self.start_https()
        self.prepare_remote()
        original = deploy.verify_service
        self.health_body = b"starting"
        with patch.object(deploy, "verify_service", side_effect=lambda p,c,rev: original(p,c,rev,deadline_seconds=.3,interval=.02)):
            with self.assertRaises(deploy.DeploymentError) as caught:
                deploy.deploy("dev", self.config)
        self.assertEqual((caught.exception.stage, caught.exception.commit), ("verify", self.commit))
        self.assertIn(("/health", False), self.requests)

    def test_host_key_checked_before_ssh_password(self):
        self.start_https()
        self.prepare_remote()
        self.store.put_profile(dict(self.profile, host_key_sha256=self.ssh_key.fingerprint), self.password)
        with self.assertRaisesRegex(deploy.DeploymentError, "지문"):
            deploy.deploy("dev", self.config)
        self.assertEqual(self.ssh.auth_attempts, 0)

    def test_prod_uses_only_prod_key_and_checks_commit_body(self):
        self.start_https()
        self.profile = dict(self.prod, health_url=self.profile["health_url"], health_contains="{commit}")
        self.password = "prod-test-only"
        self.prepare_remote()
        self.health_body = self.commit.encode()
        os.environ.pop("KEYVAULT_PROD_SKEY")
        with patch.object(deploy, "desktop_key", return_value=self.prod_pair[1]) as keys:
            result = deploy.deploy("prod", self.config)
        self.assertEqual(keys.call_args.args[0::2], ("prod", self.prod_pair[0]))
        self.assertEqual((result["target"], result["commit"]), ("prod", self.commit))
        self.assertEqual(self.requests, [("/api/v1/secrets/myapp-prod", True), ("/health", False)])

    def test_health_rejects_redirect_and_tls_errors(self):
        context = self.start_https()
        self.health_status = 302
        with self.assertRaisesRegex(deploy.DeploymentError, "302"):
            deploy.verify_service(self.profile, context, "a"*40, deadline_seconds=.2, interval=.01)
        with self.assertRaisesRegex(deploy.DeploymentError, "인증서"):
            deploy.verify_service(self.profile, ssl.create_default_context(), "a"*40)

    @unittest.skipUnless(os.name == "posix" and os.environ.get("KEYVAULT_TEST_DOCKER") == "1",
                         "requires an explicitly selected local Linux Docker Engine")
    def test_real_compose_build_restart_and_https(self):
        host = os.environ.get("DOCKER_HOST") or subprocess.check_output(
            ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], text=True).strip()
        if not host.startswith("unix:///") or os.environ.get("DOCKER_CONTEXT"):
            self.skipTest("select a local Unix socket before running the Docker integration test")
        context = self.start_https()
        self.prepare_remote(real_docker=True)
        subprocess.run([*self.compose, "up", "--build", "-d"], check=True)
        first_commit = git(self.checkout, "rev-parse", "HEAD")
        self.assertNotEqual(first_commit, self.commit)
        deploy.verify_service(dict(self.profile, health_contains="ready-v1"), context, first_commit)
        before_status, before_body = deploy.fetch(self.profile["health_url"], context, 5)
        self.assertEqual((before_status, before_body), (200, b"ready-v1"))
        before = subprocess.check_output([*self.compose, "ps", "-q", "web"], text=True).strip()
        self.assertTrue(before, "v1 container must be running before deployment")
        result = deploy.deploy("dev", self.config)
        self.assertEqual((result["commit"], result["http_status"]), (self.commit, 200))
        after = subprocess.check_output([*self.compose, "ps", "-q", "web"], text=True).strip()
        self.assertTrue(after, "v2 container must be running after deployment")
        self.assertNotEqual(before, after, "the deployment must replace the original container")
        after_status, after_body = deploy.fetch(self.profile["health_url"], context, 5)
        self.assertEqual((after_status, after_body), (200, b"ready-v2"))
        print(json.dumps({"test": "real_compose", "project": self.compose_project,
                          "before": {"container": before, "commit": first_commit,
                                     "http": before_status, "body": before_body.decode("ascii")},
                          "after": {"container": after, "commit": result["commit"],
                                    "http": after_status, "body": after_body.decode("ascii")}}), flush=True)


if __name__ == "__main__":
    unittest.main()
