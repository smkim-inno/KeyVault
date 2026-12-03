import argparse
import getpass
import hmac
import http.client
import json
import logging
import os
import re
import shlex
import ssl
import stat
import sys
import time
import tomllib
from pathlib import Path
from urllib.parse import quote

import paramiko

from .profile import ALIAS, TARGETS, https_url, server_profile, validate_profile


class DeploymentError(Exception):
    def __init__(self, stage, reason):
        super().__init__(reason)
        self.stage = stage
        self.reason = reason
        self.commit = None


# Only fixed deployment operations run on the registered Linux server. The lock
# remains held until the runner has checked the service from its own network.
REMOTE = r"""
set -eu
export GIT_TERMINAL_PROMPT=0
cd "$1" || exit 20
root=$(git rev-parse --show-toplevel) || exit 20
test "$(cd "$root" && pwd -P)" = "$(pwd -P)" || exit 20
gitdir=$(git rev-parse --absolute-git-dir) || exit 20
lock="$gitdir/keyvault-deploy.lock"
mkdir "$lock" 2>/dev/null || exit 21
trap 'rmdir "$lock"' EXIT
trap 'exit 29' HUP INT TERM
printf 'git\n'
git check-ref-format --branch "$2" >/dev/null || exit 22
test "$(git symbolic-ref --quiet --short HEAD)" = "$2" || exit 22
changes=$(git status --porcelain) || exit 23
test -z "$changes" || exit 23
git -c rebase.autoStash=false pull --ff-only --no-rebase origin "refs/heads/$2" </dev/null >/dev/null 2>&1 || exit 24
commit=$(git rev-parse --verify HEAD) || exit 24
test "$commit" = "$(git rev-parse --verify FETCH_HEAD)" || exit 24
printf 'commit %s\nbuild\n' "$commit"
report=$(
  { BUILDKIT_PROGRESS=plain docker compose build </dev/null 2>&1 && rc=0 || rc=$?
    printf '\nKV_BUILD_STATUS %s\n' "$rc"
  } | awk '
    BEGIN { rc=1; phase="build"; testcase="-"; location="-"; error="-" }
    /RUN pip install/ {phase="dependencies"}
    /RUN python -m unittest/ {phase="tests"}
    /(ERROR|FAIL): test_[a-z0-9_]+/ {
      match($0,/test_[a-z0-9_]+/); testcase=substr($0,RSTART,RLENGTH)
    }
    /File "\/opt\/keyvault\/(keyvault|tests)\/[a-z0-9_]+\.py", line [0-9]+/ {
      match($0,/[a-z0-9_]+\.py", line [0-9]+/); location=substr($0,RSTART,RLENGTH)
      sub(/", line /,":",location)
    }
    /(AssertionError|PermissionError|ConnectionResetError|ModuleNotFoundError|FileNotFoundError|AttributeError|OperationalError|TypeError|ValueError|SSHException|RuntimeError|EOFError|TimeoutError):/ {
      match($0,/(AssertionError|PermissionError|ConnectionResetError|ModuleNotFoundError|FileNotFoundError|AttributeError|OperationalError|TypeError|ValueError|SSHException|RuntimeError|EOFError|TimeoutError):/)
      error=substr($0,RSTART,RLENGTH-1)
    }
    /No matching distribution found/ {phase="package-unavailable"}
    /failed to (compute cache key|calculate checksum)|not found in build context/ {phase="build-context"}
    /failed to (resolve source metadata|fetch anonymous token)/ {phase="base-image"}
    /^KV_BUILD_STATUS [0-9]+$/ {rc=$2}
    END {if (rc==0) print "ok"; else print phase,testcase,location,error}
  '
)
if test "$report" != ok; then printf 'build_error %s\n' "$report"; exit 25; fi
printf 'restart\n'
docker compose up -d --no-build --force-recreate </dev/null >/dev/null 2>&1 || exit 26
printf 'verify\n'
IFS= read -r result && test "$result" = "verified" || exit 27
"""

REMOTE_ERRORS = {
    20: "저장소 루트와 경로를 확인하세요.",
    21: "같은 저장소의 배포 잠금을 얻지 못했습니다.",
    22: "서버에서 체크아웃한 브랜치가 설정과 다르거나 유효하지 않습니다.",
    23: "서버 작업 트리가 깨끗하지 않거나 상태를 읽을 수 없습니다.",
    24: "origin의 지정 브랜치와 일치하는 커밋을 반영하지 못했습니다.",
    25: "Docker Compose 빌드가 실패했습니다.",
    26: "Docker Compose 재시작이 실패했습니다.",
    124: "서버 배포 제한 시간(30분)을 초과했습니다.",
}


def fetch(url, context, timeout, *, headers=None, limit=65536, method="GET"):
    parts = https_url(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=timeout, context=context)
    try:
        connection.request(method, path, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.read(limit + 1)
    finally:
        connection.close()


def runner_origin(config_path):
    try:
        with config_path.open("rb") as stream:
            config = tomllib.load(stream)
        vault = https_url(config["vault_url"])
        if vault.path not in ("", "/") or vault.query:
            raise ValueError
        context = ssl.create_default_context(cafile=config.get("ca_file"))
        return config["vault_url"].rstrip("/"), context, config
    except (ValueError, TypeError, KeyError, OSError):
        raise DeploymentError("config", "실행기의 보관함 HTTPS 주소와 CA를 확인하세요.") from None


def binding_file(config_path, target):
    return config_path.with_name(config_path.name + "." + target + ".json")


def read_config(target, config_path):
    url, context, config = runner_origin(config_path)
    try:
        binding = binding_file(config_path, target)
        if binding.exists():
            selected = json.loads(binding.read_text("utf8"))
            if selected["vault_url"] != url:
                raise ValueError
        else:
            selected = config[target]
        cid, alias = selected["cid"], selected["alias"]
        if not re.fullmatch(r"[0-9a-f]{32}", cid) or not ALIAS.fullmatch(alias):
            raise ValueError
    except (ValueError, TypeError, KeyError, OSError):
        raise DeploymentError("config", "선택한 환경의 설정, cid, CA를 확인하세요.") from None
    return url, cid, alias, context


def pairing_secret(from_pipe):
    if from_pipe:
        if not stat.S_ISFIFO(os.fstat(sys.stdin.fileno()).st_mode):
            raise DeploymentError("pair", "--skey-stdin에는 파이프로 발급받은 키를 전달하세요.")
        value = sys.stdin.buffer.read(46).removesuffix(b"\n").removesuffix(b"\r")
        if not re.fullmatch(rb"[A-Za-z0-9_-]{43}", value):
            raise DeploymentError("pair", "발급받은 skey 형식을 확인하세요.")
        return value.decode("ascii")
    if not sys.stdin.isatty():
        raise DeploymentError("pair", "비밀키 등록에는 대화형 터미널이 필요합니다.")
    value = getpass.getpass("KeyVault skey: ")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        raise DeploymentError("pair", "발급받은 skey 형식을 확인하세요.")
    return value


def desktop_key(target, vault_url, cid, *, save=False, from_pipe=False, value=None):
    # Select an OS-protected backend explicitly; do not discover third-party stores.
    try:
        if os.name == "nt":
            from keyring.backends.Windows import WinVaultKeyring as Backend
        else:
            from keyring.backends.SecretService import Keyring as Backend
        backend = Backend()
        service = f"KeyVault deploy {vault_url} {target} {cid}"
        if save:
            backend.set_password(service, cid, value if value is not None else pairing_secret(from_pipe))
            return None
        return backend.get_password(service, cid)
    except DeploymentError:
        raise
    except Exception:
        raise DeploymentError("credentials", "OS 자격 증명 저장소를 사용할 수 없습니다. desktop 설치 및 실행 계정을 확인하세요.") from None


def connection_file(path, vault_url):
    try:
        with path.open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            raise ValueError
        entry = json.loads(raw.decode("utf-8-sig"))
        url = entry["api_url"]
        prefix = vault_url + "/api/v1/secrets/"
        if not url.startswith(prefix) or not ALIAS.fullmatch(url[len(prefix) :]):
            raise ValueError
        if not re.fullmatch(r"[0-9a-f]{32}", entry["cid"]) or not re.fullmatch(
            r"[A-Za-z0-9_-]{43}", entry["skey"]
        ):
            raise ValueError
        return entry["cid"], url[len(prefix) :], entry["skey"]
    except (OSError, AttributeError, KeyError, TypeError, ValueError):
        raise DeploymentError("config", "이 실행기의 보관함에서 발급한 접속 정보 TXT를 선택하세요.") from None


def load_profile(target, config_path, connection=None):
    if connection:
        vault_url, context, _ = runner_origin(config_path)
        cid, alias, skey = connection_file(connection, vault_url)
    else:
        vault_url, cid, alias, context = read_config(target, config_path)
        skey = os.environ.get(f"KEYVAULT_{target.upper()}_SKEY")
        if skey is None:
            skey = desktop_key(target, vault_url, cid)
    if not isinstance(skey, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", skey):
        raise DeploymentError("credentials", "선택한 환경의 skey 등록 상태를 확인하세요.")
    url = vault_url + "/api/v1/secrets/" + quote(alias, safe="")
    try:
        status, body = fetch(url, context, 10, headers={"Authorization": f"Bearer {cid}.{skey}"}, limit=2**20)
    except (OSError, http.client.HTTPException):
        raise DeploymentError("vault", "KeyVault HTTPS 연결 또는 인증서 검증에 실패했습니다.") from None
    if status != 200:
        raise DeploymentError("vault", f"KeyVault 조회 실패 (HTTP {status}).")
    return decode_profile(target, body, alias), context


def decode_profile(target, body, alias=None):
    from .service_cli import ssh_credentials

    try:
        if len(body) > 2**20:
            raise ValueError
        item = json.loads(body)
        if alias is not None and alias not in (item["alias"], item.get("id")):
            raise ValueError
        data = item["data"]
        if "deployment" in data and item["type"] in ("server", "ssh", "linux", "windows"):
            profile = server_profile(data, item["alias"])
            if profile["target"] != target:
                raise ValueError
            password, key = ssh_credentials(data)
        else:
            profile = dict(data)
            password, key = profile.pop("password"), None
            validate_profile(profile)
            if (
                item["type"] != "ssh"
                or item["alias"] != profile["alias"]
                or profile["target"] != target
                or not isinstance(password, str)
                or not password
            ):
                raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise DeploymentError("vault", "응답의 환경, 항목 또는 SSH 설정이 일치하지 않습니다.") from None
    return profile, password, key


class PinnedHost(paramiko.MissingHostKeyPolicy):
    def __init__(self, fingerprint):
        self.fingerprint = fingerprint

    def missing_host_key(self, client, hostname, key):
        if not hmac.compare_digest(self.fingerprint, key.fingerprint):
            raise DeploymentError("ssh", "등록된 SSH 호스트 키 지문과 다릅니다.")


def verify_service(profile, context, commit, *, deadline_seconds=60, interval=2):
    deadline = time.monotonic() + deadline_seconds
    expected = profile.get("health_contains", "").replace("{commit}", commit).encode()
    reason = "응답을 받지 못했습니다."
    while time.monotonic() < deadline:
        try:
            status, body = fetch(profile["health_url"], context, max(.05, min(5, deadline - time.monotonic())),
                                 headers={"Cache-Control": "no-cache"})
            if status == profile["health_status"] and expected in body[:65536]:
                return status
            reason = f"HTTP {status}, 예상 상태 또는 본문 불일치."
        except ssl.SSLCertVerificationError:
            raise DeploymentError("verify", "서비스 HTTPS 인증서 검증에 실패했습니다.") from None
        except (OSError, http.client.HTTPException):
            reason = "서비스에 연결하거나 응답을 읽을 수 없습니다."
        time.sleep(max(0, min(interval, deadline - time.monotonic())))
    raise DeploymentError("verify", reason)


def execute(client, profile, context):
    command = "timeout -k 10s 30m sh -c " + shlex.join(
        [REMOTE, "keyvault-deploy", profile["repository"], profile["branch"]])
    stage, commit, status = "prepare", None, None
    expected_steps = iter(("git", "commit", "build", "restart", "verify"))
    try:
        with client.get_transport().open_session(timeout=15) as channel:
            channel.settimeout(1830)
            channel.exec_command(command)
            with channel.makefile("rb") as lines:
                for raw in iter(lambda: lines.readline(160), b""):
                    line = raw.decode("ascii", errors="replace").rstrip("\r\n")
                    step, _, value = line.partition(" ")
                    if step == "build_error" and stage == "build":
                        if re.fullmatch(r"[a-z-]{1,24} (?:test_[a-z0-9_]{1,90}|-) (?:[a-z0-9_]{1,40}\.py:[0-9]{1,6}|-) (?:[A-Za-z]{1,28}|-)", value):
                            details = ", ".join(part for part in value.split() if part != "-")
                            raise DeploymentError(stage, f"Docker Compose 빌드 실패 ({details}).")
                        raise DeploymentError(stage, REMOTE_ERRORS[25])
                    if step != next(expected_steps, None):
                        raise DeploymentError(stage, "서버 배포 응답 순서가 잘못되었습니다.")
                    if step == "commit":
                        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", value):
                            raise DeploymentError("git", "배포 커밋을 확인할 수 없습니다.")
                        commit = value
                    elif step == "verify":
                        stage = step
                        status = verify_service(profile, context, commit)
                        channel.sendall(b"verified\n")
                        channel.shutdown_write()
                    else:
                        stage = step
            code = channel.recv_exit_status()
            if code or status is None:
                raise DeploymentError(stage, REMOTE_ERRORS.get(code, f"서버 배포가 완료되지 않았습니다 (종료 코드 {code})."))
    except (OSError, EOFError, paramiko.SSHException):
        error = DeploymentError(stage, "SSH 통신이 끊겼거나 제한 시간을 초과했습니다. 서버 상태를 확인하세요.")
        error.commit = commit
        raise error from None
    except DeploymentError as error:
        error.commit = commit
        raise
    return {"target": profile["target"], "result": "success", "stage": "verified",
            "commit": commit, "http_status": status}


def deploy(target, config_path, connection=None):
    if target not in TARGETS:
        raise DeploymentError("config", "배포할 환경(dev 또는 prod)을 지정하세요.")
    credentials, context = load_profile(target, config_path, connection)
    return deploy_profile(*credentials, context)


def deploy_profile(profile, password, key, context):
    with paramiko.SSHClient() as client:
        logger = logging.getLogger("keyvault.ssh")
        if not logger.handlers:
            logger.addHandler(logging.NullHandler())
        logger.propagate = False
        client.set_log_channel(logger.name)
        if profile.get("host_key_sha256"):
            client.set_missing_host_key_policy(PinnedHost(profile["host_key_sha256"]))
        else:
            client.load_system_host_keys()
        try:
            client.connect(profile["host"], port=profile["port"], username=profile["username"],
                           password=password, pkey=key, allow_agent=False, look_for_keys=False,
                           timeout=10, auth_timeout=15, banner_timeout=10, channel_timeout=15)
        except paramiko.AuthenticationException:
            raise DeploymentError("ssh", "서버가 SSH 인증을 거부했습니다.") from None
        except (OSError, EOFError, paramiko.SSHException):
            raise DeploymentError("ssh", "등록된 SSH 서버에 연결하지 못했습니다.") from None
        return execute(client, profile, context)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="keyvault")
    commands = parser.add_subparsers(dest="action", required=True)
    run = commands.add_parser("deploy", help="지정 환경에 배포")
    run.add_argument("target", choices=TARGETS)
    run.add_argument("--connection", type=Path, help="발급된 TXT로 이번 배포 실행")
    commands.add_parser("enable-browser", help="Windows에서 보관함의 배포 버튼 연결")
    pair = commands.add_parser("pair", help="실행기 OS 저장소에 skey 등록")
    pair.add_argument("target", choices=TARGETS)
    source = pair.add_mutually_exclusive_group()
    source.add_argument("--skey-stdin", action="store_true", help="비밀키 한 개를 파이프에서 읽기")
    source.add_argument("--connection", type=Path, help="접속 정보 TXT를 이 환경의 기본 대상으로 연결")
    from . import service_cli

    service_cli.add_commands(commands)
    args = parser.parse_args(argv)
    path = Path(os.environ.get("KEYVAULT_RUNNER_CONFIG", str(Path.home() / ".keyvault" / "runner.toml")))
    try:
        if args.action == "enable-browser":
            from .browser_launch import register

            register()
            print('{"result":"registered"}')
            return 0
        if args.action not in ("pair", "deploy"):
            return service_cli.execute(args)
        if args.action == "pair":
            if args.connection:
                vault, context, _ = runner_origin(path)
                cid, alias, skey = connection_file(args.connection, vault)
                # Verify this exact set of credentials before replacing the local binding.
                status, body = fetch(
                    vault + "/api/v1/secrets/" + quote(alias, safe=""),
                    context,
                    10,
                    headers={"Authorization": f"Bearer {cid}.{skey}"},
                    limit=2**20,
                )
                if status != 200:
                    raise DeploymentError("pair", f"보관함이 연결을 거부했습니다 (HTTP {status}).")
                decode_profile(args.target, body, alias)
                desktop_key(args.target, vault, cid, save=True, value=skey)
                service_cli.write_config(
                    binding_file(path, args.target), {"vault_url": vault, "alias": alias, "cid": cid}
                )
                print(json.dumps({"target": args.target, "result": "paired"}))
                return 0
            vault, cid, _, _ = read_config(args.target, path)
            desktop_key(args.target, vault, cid, save=True, from_pipe=args.skey_stdin)
            print(json.dumps({"target": args.target, "result": "paired"}))
            return 0
        result = deploy(args.target, path, args.connection)
    except (OSError, http.client.HTTPException):
        print(
            json.dumps(
                {
                    "result": "failed",
                    "stage": "connection",
                    "reason": "설정 파일 또는 보관함 연결을 확인하세요.",
                    "commit": None,
                },
                ensure_ascii=False,
            )
        )
        return 1
    except DeploymentError as error:
        print(
            json.dumps(
                {
                    "target": getattr(args, "target", args.action),
                    "result": "failed",
                    "stage": error.stage,
                    "reason": error.reason,
                    "commit": error.commit,
                },
                ensure_ascii=False,
            )
        )
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
