import argparse
import getpass
import json
import sqlite3
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag

from .store import configured_store


def main():
    parser = argparse.ArgumentParser(description="KeyVault 호스트 로컬 관리")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("init")
    commands.add_parser("web-setup", help="최초 관리자 등록용 일회성 코드 발급")
    commands.add_parser("profile").add_argument("file", type=Path)
    issue = commands.add_parser("issue")
    issue.add_argument("alias")
    expiration = issue.add_mutually_exclusive_group(required=True)
    expiration.add_argument("--days", type=int)
    expiration.add_argument("--no-expiry", action="store_true")
    commands.add_parser("revoke").add_argument("cid")
    args = parser.parse_args()
    try:
        store = configured_store()
        if args.action == "init":
            store.initialize()
        elif args.action == "web-setup":
            from .web_store import WebError, WebVault
            if not sys.stdout.isatty():
                parser.error("초기 설정 코드는 관리자 터미널에서 확인하세요.")
            try:
                code = WebVault(store.database, store.key_file).issue_setup()
            except WebError as exc:
                parser.exit(1, str(exc) + "\n")
            print("브라우저의 관리자 설정 화면에 입력하세요 (15분 유효).")
            print(code)
        elif args.action == "profile":
            if not sys.stdin.isatty():
                parser.error("서버 비밀번호 등록에는 대화형 터미널이 필요합니다.")
            profile = json.loads(args.file.read_text(encoding="utf-8-sig"))
            store.put_profile(profile, getpass.getpass("SSH password: "))
        elif args.action == "issue":
            if not sys.stdout.isatty():
                parser.error("키는 대화형 터미널에만 표시합니다.")
            expires = None if args.no_expiry else int(time.time()) + args.days * 86400
            cid, skey = store.issue(args.alias, expires)
            print(f"cid={cid}\nskey={skey}")
        else:
            store.revoke(args.cid)
    except (ValueError, OSError, KeyError, sqlite3.Error, InvalidTag, OverflowError):
        parser.exit(1, "관리 작업 실패. DB·키 파일, 프로필, 별칭, 만료 설정을 확인하세요.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
