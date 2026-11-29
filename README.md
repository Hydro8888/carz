# Carz.kr Ubuntu 서버 설치

실차주 직거래 서비스 Carz의 Linux x86-64 설치 파일을 배포합니다. 설치 대상은 `/home/ubuntu/carz`입니다.

## v0.1.0 설치

Python 3, Docker Engine, Docker Compose v2 이상이 있는 Ubuntu 서버에서 Docker를 사용할 수 있는 계정으로 실행하세요. 아래 주소는 공개 릴리스이며 GitHub 로그인 없이 내려받을 수 있습니다.

```bash
cd /home/ubuntu &&
curl -fL --retry 3 -o install-carz.sh 'https://github.com/Hydro8888/carz/releases/download/v0.1.0/install-carz.sh' &&
printf '%s  %s\n' 'd3486e4b3af43363c692a99a657e401813459b4ac36e571ff98f1c3f21a1bc34' install-carz.sh | sha256sum -c - &&
bash ./install-carz.sh
```

스크립트는 Rust 실행 파일과 웹 화면을 포함합니다. 최초 실행 시 전용 DB 비밀번호와 데이터 키를 `.env`에 생성합니다. 이 파일은 DB와 함께 백업하세요. 이미 설치한 경우에는 기존 파일과 배포본을 대조하고 DB 볼륨을 재사용합니다.

## 설치 확인

```bash
curl -fsS http://127.0.0.1:7360/healthz
```

기본 포트에서 `{"status":"ok"}`가 반환되면 API와 DB가 준비된 상태입니다. 도메인 연결과 운영 인증 설정은 설치된 `/home/ubuntu/carz/README.md`에 설명돼 있습니다.

[릴리스 파일과 SHA256SUMS](https://github.com/Hydro8888/carz/releases/tag/v0.1.0)
