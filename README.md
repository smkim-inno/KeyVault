# KeyVault 배포 실행기

AI가 배포 요청에서 개발 또는 운영을 선택하면 실행기가 해당 환경의 인증정보로 SSH에 접속한다. 대상 서버에서 Git 변경을 가져오고 Docker Compose로 빌드·재시작한 뒤 실행기에서 서비스의 HTTPS 주소를 직접 확인한다. 성공 결과에는 환경, 실제 반영한 커밋, HTTP 상태가 담긴다.

| 사용자 요청 | 실행기 명령 |
| --- | --- |
| 개발 서버에 배포해 | `keyvault deploy dev` |
| 운영 서버에 배포해 | `keyvault deploy prod` |
| 배포해 | 대상을 되묻는다. 대상 없이 CLI를 호출하면 네트워크 요청 전에 종료한다. |

Git push는 기존 개발 흐름에서 수행한다. push만으로 배포를 시작하는 훅은 없다.

## 브라우저에서 인증정보 관리

KeyVault의 HTTPS 기본 주소(`/`)에서 관리 화면을 연다. 상태 점검 주소는 `/health`다. 내부 CA를 사용하는 환경에서는 관리자가 확인한 CA 공개 인증서를 브라우저에서 신뢰하도록 설정한다.

1. 최초 한 번, 서버에 SSH로 접속하고 설치 디렉터리에서 `docker compose run --rm --no-deps admin web-setup`을 실행한다. 개인 터미널에 표시된 일회용 코드를 관리 화면에 입력한다. 코드는 15분간 유효하며 새로 발급하면 이전 설정은 종료된다.
2. 관리자 아이디와 12자 이상의 비밀번호를 정한다. 인증 앱에서 QR을 스캔하거나 수동 키를 입력한 뒤 6자리 코드로 계정을 활성화한다. 이후에는 아이디·비밀번호·인증 앱 코드로 로그인한다.
3. **인증정보 등록**에서 이름, 유형과 비밀값 또는 파일을 저장한다. 키 파일은 최대 128 KiB다. 주소·계정·메모·비밀값·파일은 암호화하며 목록에는 이름·유형·등록일만 표시한다.
4. 항목의 **열람**을 누르고 로그인 비밀번호를 다시 입력한다. 같은 세션에서 5분간 원문 열람·복사와 파일 다운로드가 가능하다. 기존 서버 배포 프로필도 열람할 수 있다. 새 웹 항목은 개인 보관함에 저장되며 배포용 API 키의 조회 권한은 해당 키에 등록한 배포 프로필에 한정된다.

이 버전은 서버마다 웹 관리자 한 명을 지원한다. 로그인 세션은 30분 미사용 또는 발급 후 12시간에 만료된다. 관리자 계정을 등록한 뒤에는 초기 설정 코드를 다시 발급할 수 없다. 인증 앱의 백업을 별도로 보관한다.

브라우저의 CA 신뢰 설정을 유지하려면 서버 API의 루프백 포트로 SSH 터널을 연결할 수도 있다. 예를 들어 Windows에서 `ssh -L 127.0.0.1:18444:127.0.0.1:18080 user@dev-host`로 접속하고 같은 터미널에서 최초 설정 코드를 발급한다. SSH 호스트 키를 확인하고 터미널을 열어 둔 채 Chrome 또는 Edge에서 `http://keyvault.localhost:18444/`를 연다. 이 주소는 PC의 루프백에 연결되며 PC와 서버 사이의 통신은 SSH로 암호화된다. 이후에는 `ssh -N -L 127.0.0.1:18444:127.0.0.1:18080 user@dev-host`로 터널만 열어 사용할 수 있다.

## 1. 대상 서버 준비

각 Linux 대상에는 배포 계정, Git, Docker Compose v2, GNU `timeout`이 필요하다. 해당 계정이 접근할 수 있는 경로에 저장소를 미리 clone하고 배포할 브랜치를 체크아웃한다. 비공개 Git 저장소라면 대상 서버의 `origin` 읽기 권한도 준비한다. Git 인증과 대상 서버에 접속하는 SSH 인증은 별개다.

[프로필 예시](examples/profile.json)를 개발·운영용으로 각각 작성한다. 실제 파일은 운영자가 관리하는 디렉터리에 둔다.

| 필드 | 입력할 값 |
| --- | --- |
| `target`, `alias` | 환경은 `dev` 또는 `prod`. 두 환경의 별칭도 각각 지정한다. |
| `host`, `port`, `username` | 대상 SSH 서버와 배포 계정 |
| `host_key_sha256` | 신뢰하는 서버 콘솔에서 확인한 SSH 호스트 공개키 지문. 예를 들어 Ed25519 호스트 키는 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256`의 `SHA256:…` 값이다. |
| `repository`, `branch` | 서버에 체크아웃한 저장소의 절대 경로와 브랜치. Compose는 그 루트에서 실행된다. |
| `health_url`, `health_status` | 실행기에서 접속할 실제 서비스 HTTPS 주소와 기대하는 2xx 코드 |
| `health_contains` | 선택 항목. 응답 첫 64 KiB에 포함되어야 하는 문자열. 서비스가 버전을 노출한다면 `{commit}`을 사용해 실제 배포한 전체 Git 커밋으로 확인할 수 있다. |

## 2. KeyVault 호스트 초기화

### 도메인 없이 개발 서버에 먼저 설치

`compose.bootstrap.yaml`은 API를 호스트의 `127.0.0.1:18080`에만 연결한다. 개발 서버 설치 디렉터리의 `.env` 예시는 다음과 같다. `KEYVAULT_RUNTIME_USER`에는 서버에서 `id -u`와 `id -g`로 확인한 설치 계정의 숫자를 넣는다.

```dotenv
COMPOSE_FILE=compose.bootstrap.yaml
COMPOSE_PROJECT_NAME=knp-keyvault-dev
KEYVAULT_IMAGE=knp-keyvault-dev:local
KEYVAULT_RUNTIME_USER=1000:1000
KEYVAULT_LOCAL_PORT=18080
KEYVAULT_STATE_DIR=/srv/keyvault-dev/data
KEYVAULT_KEY_DIR=/srv/keyvault-dev/keys
```

새 설치 시 DB와 마스터키 디렉터리를 위 계정 소유의 `0700` 권한으로 각각 준비한 뒤 다음을 실행한다. `admin init`은 최초 한 번만 수행한다.

```sh
docker compose build api
docker compose run --rm --no-deps admin init
docker compose up -d --wait api
curl --fail --silent http://127.0.0.1:18080/health
```

`GET /health`는 DB와 마스터키의 검증값이 일치하면 HTTP 200과 `{"status":"ready"}`를 반환한다. 도메인을 연결할 때는 기존 데이터·키 경로와 실행 UID/GID를 유지하고, `.env`의 `COMPOSE_FILE`을 `compose.yaml`로 바꾼 뒤 `VAULT_DOMAIN`을 설정한다. 기본 HTTPS 구성은 프록시를 통해 API에 연결한다.

### 내부 IP로 HTTPS 연결

Linux 서버의 기존 `.env`에서 다음 세 값을 설정한다. `192.0.2.10`은 문서용 예시이며 실제 개발 서버 IP를 넣는다.

```dotenv
COMPOSE_FILE=compose.bootstrap.yaml:compose.lan.yaml
KEYVAULT_LAN_IP=192.0.2.10
KEYVAULT_HTTPS_PORT=18443
```

`docker compose up -d lan-proxy`로 내부 CA를 사용하는 HTTPS 프록시를 시작한다. Caddy 데이터 볼륨이 인증서 재발급과 컨테이너 재생성 사이에 CA를 유지한다. 서버의 신뢰된 관리 연결을 통해 `docker compose exec -T lan-proxy cat /data/caddy/pki/authorities/local/root.crt`로 **공개 루트 인증서**를 가져온다. Windows 실행기의 `runner.toml`에서 `ca_file`은 이 PEM 파일의 절대 경로로, `vault_url`은 `https://192.0.2.10:18443` 형식으로 설정한다. 개발 프로필의 `health_url`은 같은 주소의 `/health`다.

### 도메인과 HTTPS 프록시를 함께 설치

Linux 호스트의 Docker Compose 프로젝트 디렉터리에서 실행한다. 아래 도메인은 예시다. Caddy가 인증서를 받을 수 있도록 실제 DNS와 80/443 연결을 준비하거나 기존 HTTPS 프록시를 사용한다.

```sh
export VAULT_DOMAIN=vault.example.com
export KEYVAULT_STATE_DIR=/srv/keyvault/data
export KEYVAULT_KEY_DIR=/srv/keyvault/keys
sudo install -d -m 0700 -o 10001 -g 10001 "$KEYVAULT_STATE_DIR" "$KEYVAULT_KEY_DIR"
docker compose build api
docker compose run --rm admin init
```

`init`은 새 DB와 마스터키를 만들며 기존 DB가 있으면 중단한다. API 컨테이너에는 키 디렉터리를 읽기 전용으로 마운트한다. DB와 마스터키 백업은 별도 저장소에 보관한다.

환경별 프로필을 등록한다. 명령은 SSH 비밀번호를 터미널에서 숨김 입력으로 받는다. 예시의 파일 경로를 준비한 실제 경로로 바꾼다.

```sh
docker compose run --rm -v /srv/keyvault/setup/dev.json:/setup/profile.json:ro admin profile /setup/profile.json
docker compose run --rm -v /srv/keyvault/setup/prod.json:/setup/profile.json:ro admin profile /setup/profile.json
docker compose run --rm admin issue myapp-dev --days 30
docker compose run --rm admin issue myapp-prod --days 30
docker compose up -d api proxy
```

각 `issue`는 해당 별칭 하나에만 유효한 `cid`/`skey`를 발급한다. `skey`는 이때 한 번만 표시한다. 만료 기간은 `--days N` 또는 `--no-expiry`로 지정한다. 폐기는 `docker compose run --rm admin revoke <cid>`로 수행한다. 폐기된 키는 이후 요청부터 거부된다.

## 3. Windows 또는 Linux 실행기 연결

Python 3.12 이상인 실행기에서 이 프로젝트를 가상환경에 설치한다. OS 자격 증명 저장소를 쓸 때는 다음 명령을 사용한다.

```sh
python -m pip install ".[desktop]"
```

[실행기 설정 예시](examples/runner.toml)를 실행기 계정의 `~/.keyvault/runner.toml`에 복사하고 KeyVault 주소, 환경별 별칭과 발급된 `cid`를 입력한다. Windows에서도 사용자 홈 아래 같은 경로를 사용한다. 사설 CA는 TOML 최상위 `ca_file`에 신뢰할 CA 번들의 절대 경로를 지정한다. 관리자가 설정 위치를 바꿀 때는 `KEYVAULT_RUNNER_CONFIG`를 사용한다.

다음 명령을 각각 한 번 실행하고 해당 환경의 `skey`를 숨김 입력한다. Windows는 자격 증명 관리자, Linux 데스크톱은 Secret Service를 사용한다. 이후 배포에는 다시 입력할 필요가 없다. 헤드리스 실행기는 `python -m pip install ".[runner]"`와 런타임 비밀 주입을 사용할 수 있다. 이때 선택한 작업에 `KEYVAULT_DEV_SKEY` 또는 `KEYVAULT_PROD_SKEY`를 전달한다.

```sh
keyvault pair dev
keyvault pair prod
```

로컬 등록 도구가 발급받은 비밀키를 프로세스 간 파이프로 전달할 때는 `keyvault pair dev --skey-stdin`을 사용한다. 이 옵션은 키 하나를 읽어 같은 OS 자격 증명 저장소에 등록한다.

AI에는 설치된 실행기의 환경 지정 배포 명령을 연결한다. AI의 일반 셸에서 비밀키 접근도 차단하려면 실행기 전용 OS 계정과 운영자가 관리하는 설정을 사용하고, AI에는 그 계정에서 두 배포 명령만 호출할 권한을 준다. 동일 계정에서 임의 명령을 실행할 수 있으면 그 계정의 자격 증명에도 접근할 수 있다.

## 4. 배포 결과와 실패 처리

```sh
keyvault deploy dev
```

실행기는 SSH 인증 전에 호스트 키 지문을 확인한다. 서버에서 브랜치와 작업 트리를 검사하고 `git pull --ff-only`로 `origin`의 지정 브랜치를 반영한 뒤 HEAD와 가져온 커밋이 같은지 확인한다. 이후 `docker compose build`, `docker compose up -d --no-build --force-recreate` 순서로 진행한다. 구성된 Compose 프로젝트 전체가 재생성 대상이다.

실행기의 HTTPS 검증은 리디렉션을 따라가지 않고 인증서·상태 코드·설정된 본문을 확인한다. 재시작 직후 일시적인 연결 실패는 기본 60초 동안 재시도한다. JSON의 `result=success`와 종료 코드 0은 정상 응답까지 확인했음을 뜻한다. 오류는 종료 코드 1과 실패한 단계·원인으로 반환한다. 원격 프로세스의 원시 출력에는 인증정보가 섞일 수 있어 AI에는 구조화된 결과를 전달한다.

동일 저장소의 겹치는 배포는 Git 디렉터리의 `keyvault-deploy.lock` 잠금으로 차단한다. 빌드 실패 시 재시작은 실행하지 않는다. 통신이 끊겼거나 재시작 뒤 접속 확인이 실패하면 실제 서버 상태와 응답을 확인한다. 호스트 강제 종료로 잠금 디렉터리가 남은 경우에는 대상 서버에서 진행 중인 배포가 없는 것을 확인한 뒤 빈 잠금 디렉터리만 해제한다. 자동 롤백은 제공하지 않는다.

## 검증

```sh
python -m pip install ".[server,runner]"
python -m unittest discover -s tests -v
```

기본 테스트는 임시 SQLite, 로컬 TLS 인증서, 비밀번호 인증 SSH 서버, Git 저장소 두 개를 사용한다. Compose 명령은 테스트용 프로그램으로 대체해 빌드·재시작 순서와 실패 전파를 확인한다. Windows에서는 이 테스트에 Git for Windows의 Bash가 필요하다.

Linux 개발 서버에서 실제 Docker Engine과 Compose v2를 사용해 검증하려면 테스트를 실행할 계정으로 로컬 Docker 소켓과 Git, GNU `timeout`, Python 3.12 이상을 사용할 수 있어야 한다. 첫 빌드에는 `python:3.12-alpine` 이미지가 필요하다. 위의 테스트 의존성을 설치한 뒤 프로젝트 루트에서 아래 명령을 실행한다.

테스트는 임시 서비스 v1을 먼저 띄워 HTTPS 응답 `ready-v1`과 컨테이너 ID를 확인한다. 이어서 배포 CLI의 실행 경로로 v2를 빌드·재생성한다. 배포 커밋, HTTPS 200과 `ready-v2`, 컨테이너 ID 변경을 모두 확인한다. 개발 서버 내부의 루프백 포트와 임시 Git 저장소·인증정보를 사용하며 종료 시 테스트 컨테이너와 프로젝트 이미지를 정리한다. Windows 실행기에서 개발 서비스의 실제 도메인까지 연결하는 경로는 1~4절의 환경 등록 후 별도로 검증한다.

```sh
KEYVAULT_TEST_DOCKER=1 python -m unittest discover -s tests -k test_real_compose_build_restart_and_https -v
```
