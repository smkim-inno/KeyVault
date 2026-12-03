"""Windows handoff for a single deployment selected in the authenticated vault."""

import http.client
import os
import re
import sys
from pathlib import Path

from .deploy import DeploymentError, decode_profile, deploy_profile, fetch, runner_origin


def register():
    if sys.platform != "win32":
        raise DeploymentError("config", "브라우저 연결은 Windows에서 등록하세요.")
    import winreg

    executable = Path(sys.executable).with_name("pythonw.exe")
    if not executable.is_file():
        raise DeploymentError("config", "설치된 Windows 실행기의 pythonw.exe를 확인하세요.")
    root = r"Software\Classes\keyvault-deploy"
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, root) as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, "URL:KeyVault deployment")
        winreg.SetValueEx(key, "URL Protocol", 0, winreg.REG_SZ, "")
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, root + r"\shell\open\command") as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, f'"{executable}" -I -m keyvault.browser_launch "%1"')


def run(uri, config_path, confirm):
    match = re.fullmatch(r"keyvault-deploy://(dev|prod)/([A-Za-z0-9_-]{43})", uri)
    if not match:
        raise DeploymentError("config", "유효한 보관함 배포 링크를 선택하세요.")
    target, code = match.groups()
    origin, context, _ = runner_origin(config_path)
    status, body = fetch(
        origin + "/api/v1/deploy/launch/" + target,
        context,
        10,
        method="POST",
        headers={"Authorization": "Launch " + code},
        limit=2**20,
    )
    if status != 200:
        raise DeploymentError("vault", f"배포 연결을 다시 발급하세요 (HTTP {status}).")
    profile, password, key = decode_profile(target, body)
    if not confirm(profile):
        return None
    return deploy_profile(profile, password, key, context)


def main():
    import ctypes

    def message(text, flags):
        return ctypes.windll.user32.MessageBoxW(None, text, "KeyVault 배포", flags)

    def confirm(profile):
        environment = "개발" if profile["target"] == "dev" else "운영"
        return (
            message(
                f"{environment} 서버에 배포할까요?\n\n{profile['host']}:{profile['port']}\n"
                f"{profile['repository']}  ({profile['branch']})",
                0x124,
            )
            == 6
        )

    try:
        if len(sys.argv) != 2:
            raise DeploymentError("config", "보관함의 배포 버튼으로 시작하세요.")
        path = Path(os.environ.get("KEYVAULT_RUNNER_CONFIG", str(Path.home() / ".keyvault" / "runner.toml")))
        result = run(sys.argv[1], path, confirm)
        if result:
            message(f"{result['target']} 배포 완료\n{result['commit']}\nHTTPS {result['http_status']}", 0x40)
    except DeploymentError as exc:
        message(f"{exc.stage} 단계 실패\n{exc.reason}\n확인된 커밋: {exc.commit or '없음'}", 0x10)
        return 1
    except (OSError, http.client.HTTPException):
        message("보관함의 HTTPS 연결 및 실행기 설정을 확인하세요.", 0x10)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
