import ipaddress
import posixpath
import re
from urllib.parse import urlsplit


TARGETS = ("dev", "prod")
ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}")


def valid_host(host):
    if not host or any(c.isspace() or ord(c) < 32 or c in "/\\?#@[]" for c in host):
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(host) and len(host) <= 253 and all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
            for label in host.split(".")
        )


def https_url(value):
    if not isinstance(value, str) or not value.isascii() or any(
        ord(char) <= 32 or ord(char) == 127 or char == "\\" for char in value
    ):
        raise ValueError("HTTPS URL 형식이 잘못되었습니다.")
    parts = urlsplit(value)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None
            or parts.password is not None or parts.fragment or parts.port == 0):
        raise ValueError("인증정보·fragment가 없는 HTTPS URL이 필요합니다.")
    return parts


def validate_profile(profile, *, allow_known_hosts=False):
    fields = {"target", "alias", "host", "port", "username", "host_key_sha256",
              "repository", "branch", "health_url", "health_status", "health_contains"}
    required = fields - {"health_contains"}
    if allow_known_hosts:
        required -= {"host_key_sha256"}
    if not isinstance(profile, dict) or not (required <= profile.keys() <= fields):
        raise ValueError("프로필 필드가 누락되었거나 알 수 없는 필드가 있습니다.")
    if any(not isinstance(value, str) or not value or len(value) > 2048
           or any(ord(c) < 32 or ord(c) == 127 for c in value)
           for key, value in profile.items() if key not in {"port", "health_status"}):
        raise ValueError("프로필 문자열 값이 잘못되었습니다.")
    if profile["target"] not in TARGETS or not ALIAS.fullmatch(profile["alias"]):
        raise ValueError("대상 또는 별칭이 잘못되었습니다.")
    if not valid_host(profile["host"]):
        raise ValueError("SSH 호스트가 잘못되었습니다.")
    if type(profile["port"]) is not int or not 1 <= profile["port"] <= 65535:
        raise ValueError("SSH 포트가 잘못되었습니다.")
    if ("host_key_sha256" in profile or not allow_known_hosts) and not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", profile.get("host_key_sha256","")):
        raise ValueError("OpenSSH SHA256 호스트 키 지문이 필요합니다.")
    directory = profile["repository"]
    if not directory.startswith("/") or directory.startswith("//") or directory == "/" or posixpath.normpath(directory) != directory:
        raise ValueError("서버 저장소의 정규 절대 경로가 필요합니다.")
    branch = profile["branch"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./-]*", branch) or ".." in branch:
        raise ValueError("브랜치 이름이 잘못되었습니다.")
    https_url(profile["health_url"])
    if type(profile["health_status"]) is not int or not 200 <= profile["health_status"] < 300:
        raise ValueError("정상 HTTP 상태는 2xx 범위여야 합니다.")


def server_profile(data, alias):
    """Build the runner view from the saved server, without copying its credentials."""
    settings = data.get("deployment")
    if not settings or data.get("protocol") != "SSH":
        raise ValueError("SSH 서버의 배포 설정을 확인하세요.")
    host = data["address"]
    if not valid_host(host):
        host = urlsplit("//" + host).hostname
    profile = {**settings, "alias": alias, "host": host, "port": data["port"], "username": data["account"]}
    validate_profile(profile, allow_known_hosts=True)
    if not data.get("secret") and not data.get("attachment"):
        raise ValueError("배포하려면 SSH 비밀번호 또는 개인키를 등록하세요.")
    return profile
