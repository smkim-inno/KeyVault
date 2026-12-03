"""Read only the item granted to this client. Configuration never stores its skey."""

import argparse
import base64
import http.client
import io
import json
import os
import re
import select
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from importlib.metadata import version
from pathlib import Path
from urllib.parse import quote, urlsplit

import paramiko

from .profile import ALIAS, https_url


def add_commands(commands):
    cfg = commands.add_parser("configure", help="서비스용 인증키를 OS 저장소에 등록")
    cfg.add_argument("--url", required=True)
    cfg.add_argument("--cid", required=True)
    cfg.add_argument("--ca-file", type=Path)
    cfg.add_argument("--skey-stdin", action="store_true")
    commands.add_parser("version")
    commands.add_parser("list", help="허용된 항목의 메타데이터")
    get = commands.add_parser("get")
    get.add_argument("item")
    get.add_argument("--reveal", action="store_true")
    run = commands.add_parser("run")
    run.add_argument("--env", action="append", default=[], metavar="NAME=FIELD")
    run.add_argument("item")
    run.add_argument("command", nargs=argparse.REMAINDER)
    commands.add_parser("ssh").add_argument("item")


def connection(url, cid, ca):
    parts = https_url(url)
    if parts.path not in ("", "/") or parts.query or not re.fullmatch("[0-9a-f]{32}", cid):
        raise ValueError
    return url.rstrip("/"), ssl.create_default_context(cafile=ca or None)


def write_config(path, config):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf8", dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            json.dump(config, stream)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def api_request(url, ctx, cid, skey, ident=None):
    from .deploy import DeploymentError, fetch

    if ident is not None and not ALIAS.fullmatch(ident):
        raise DeploymentError("config", "유효한 항목 ID 또는 별칭을 지정하세요.")
    path = "/api/v1/secrets" + ("/" + quote(ident, safe="") if ident else "")
    status, body = fetch(
        url + path,
        ctx,
        12,
        headers={"Authorization": f"Bearer {cid}.{skey}"},
        limit=2**20,
    )
    if status != 200 or len(body) > 2**20:
        raise DeploymentError("api", f"서비스 API 요청 실패 (HTTP {status}).")
    return json.loads(body)


def run_child(args, data):
    from .deploy import DeploymentError

    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        raise DeploymentError("command", "실행할 프로그램을 지정하세요.")
    environment = {
        k: v
        for k, v in os.environ.items()
        if not (k.upper().startswith("KEYVAULT_") and k.upper().endswith("SKEY"))
    }
    for entry in args.env or ["KEYVAULT_VALUE=secret"]:
        name, sep, field = entry.partition("=")
        if not sep or not re.fullmatch("[a-zA-Z_][a-zA-Z_0-9]*", name):
            raise DeploymentError("config", "--env NAME=FIELD 형식을 확인하세요.")
        value = data.get("extra", {}).get(field[6:]) if field.startswith("extra.") else data.get(field)
        if not isinstance(value, str) or "\0" in value:
            raise DeploymentError("config", "지정한 필드에 사용할 문자열 값이 없습니다.")
        environment[name] = value
    return subprocess.run(command, env=environment, shell=False, check=False).returncode


@contextmanager
def terminal_input():
    if os.name == "nt":
        import msvcrt

        arrows = {"H": b"\x1b[A", "P": b"\x1b[B", "M": b"\x1b[C", "K": b"\x1b[D"}

        def read():
            if not msvcrt.kbhit():
                return None
            ch = msvcrt.getwch()
            if ch in ("\x00", "\xe0"):
                return arrows.get(msvcrt.getwch(), None)
            return ch.encode("utf8", errors="replace")

        yield read
    else:
        import termios
        import tty

        fd = sys.stdin.fileno()
        previous = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            yield (lambda: os.read(fd, 4096) if select.select([fd], [], [], 0)[0] else None)
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, previous)


def ssh_credentials(data):
    from .deploy import DeploymentError

    password = data.get("password", data.get("secret"))
    material = None
    if data.get("attachment"):
        material = base64.b64decode(data["attachment"], validate=True).decode("utf8")
    elif password and password.lstrip().startswith("-----BEGIN "):
        material, password = password, None
    if material:
        for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
            try:
                key = cls.from_private_key(io.StringIO(material), password=data.get("extra", {}).get("passphrase"))
                return password, key
            except (paramiko.SSHException, ValueError):
                continue
        raise DeploymentError("ssh", "개인키 형식 또는 암호를 확인하세요.")
    return password, None


def login_ssh(item):
    from .deploy import DeploymentError, PinnedHost

    data = item["data"]
    if (
        not (sys.stdin.isatty() and sys.stdout.isatty())
        or item["type"] not in {"ssh", "linux", "server", "windows"}
        or data.get("protocol", "RDP" if item["type"] == "windows" else "SSH") != "SSH"
    ):
        raise DeploymentError("ssh", "대화형 터미널에서 SSH 프로토콜의 서버를 선택하세요.")
    extra = data.get("extra", {})
    if "host" in data:
        host, port, user = data["host"], data["port"], data["username"]
    elif item["type"] == "server":
        host, port, user = data["address"], data["port"], data["account"]
    else:
        parts = urlsplit("//" + data.get("address", ""))
        if parts.path or parts.query or parts.username or parts.fragment:
            raise ValueError
        host, port, user = parts.hostname, parts.port or 22, data.get("account", "")
    if not host or not user:
        raise ValueError
    fingerprint = data.get("host_key_sha256") or extra.get("host_key_sha256")
    password, pkey = ssh_credentials(data)
    with paramiko.SSHClient() as client:
        if fingerprint:
            if not re.fullmatch("SHA256:[A-Za-z0-9+/]{43}", fingerprint):
                raise ValueError
            client.set_missing_host_key_policy(PinnedHost(fingerprint))
        else:
            client.load_system_host_keys()
        client.connect(
            host,
            port=port,
            username=user,
            password=password,
            pkey=pkey,
            look_for_keys=False,
            allow_agent=False,
            timeout=10,
            auth_timeout=15,
            banner_timeout=15,
        )
        size = shutil.get_terminal_size()
        with (
            client.invoke_shell(term="xterm", width=size.columns, height=size.lines) as channel,
            terminal_input() as read,
        ):
            while True:
                while channel.recv_ready():
                    block = channel.recv(32768)
                    if not block:
                        return 0
                    sys.stdout.buffer.write(block)
                    sys.stdout.buffer.flush()
                if channel.closed or channel.exit_status_ready():
                    break
                block = read()
                if block == b"":
                    channel.shutdown_write()
                    break
                if block:
                    channel.sendall(block)
                time.sleep(0.015)
            status = channel.recv_exit_status()
            return 1 if status < 0 else status


def execute(args):
    from .deploy import DeploymentError, desktop_key

    path = Path(os.environ.get("KEYVAULT_SERVICE_CONFIG", str(Path.home() / ".keyvault" / "service.json")))
    try:
        if args.action == "version":
            print(version("knp-keyvault"))
            return 0
        if args.action == "configure":
            ca = str(args.ca_file.expanduser().resolve()) if args.ca_file else None
            url, _ = connection(args.url, args.cid, ca)
            desktop_key("service", url, args.cid, save=True, from_pipe=args.skey_stdin)
            write_config(path, {"url": url, "cid": args.cid, "ca_file": ca})
            print('{"result":"configured"}')
            return 0
        config = json.loads(path.read_text("utf8")) if path.is_file() else {}
        cid = os.environ.get("KEYVAULT_CID", config.get("cid", ""))
        url, ctx = connection(
            os.environ.get("KEYVAULT_URL", config.get("url", "")),
            cid,
            os.environ.get("KEYVAULT_CA_FILE", config.get("ca_file")),
        )
        skey = os.environ.get("KEYVAULT_SKEY") or desktop_key("service", url, cid)
        if not skey or not re.fullmatch(r"[a-zA-Z0-9_-]{43}", skey):
            raise DeploymentError("credentials", "이 서비스의 skey를 등록하세요.")
        if args.action == "list" or args.action == "get" and not args.reveal:
            data = api_request(url, ctx, cid, skey)
            if args.action == "get":
                data = next(
                    (x for x in data["items"] if args.item in (x["id"], x["alias"])),
                    None,
                )
                if data is None:
                    raise DeploymentError("api", "허용된 항목을 찾을 수 없습니다.")
        else:
            data = api_request(url, ctx, cid, skey, args.item)
            if args.action == "run":
                return run_child(args, data["data"])
            if args.action == "ssh":
                return login_ssh(data)
        print(json.dumps(data, ensure_ascii=False))
        return 0
    except (
        ValueError,
        KeyError,
        TypeError,
        OSError,
        http.client.HTTPException,
        paramiko.SSHException,
    ):
        raise DeploymentError(
            "client", "서비스 설정, HTTPS 연결, 항목 필드 또는 SSH 인증을 확인하세요."
        ) from None
