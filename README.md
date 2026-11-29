# Carz.kr Ubuntu 서버 설치

## Ubuntu 설치

Linux x86-64 Ubuntu에서 Python 3와 Docker Compose v2를 갖춘 뒤 실행합니다.

```bash
cd /home/ubuntu &&
curl -fL --retry 3 -o install-carz-v0.1.1.sh https://github.com/Hydro8888/carz/releases/download/v0.1.1/install-carz.sh &&
printf '%s  %s\n' '0a823b723ba6956d7c3d77a4b48bef4acb3c7b07d4607755e4016055a9987462' install-carz-v0.1.1.sh | sha256sum -c - &&
bash ./install-carz-v0.1.1.sh
```

설치 경로는 `/home/ubuntu/carz`입니다. v0.1.0에서 업데이트할 때 기존 `.env`와 DB 볼륨을 사용합니다. 직접 수정한 설치 파일이 있으면 해당 경로를 표시하고 멈춥니다.

## IP의 /carz/ 경로 열기

1. Ubuntu에서 `curl -fsS http://127.0.0.1:7360/healthz`를 실행합니다. `{"status":"ok"}`가 반환되면 API와 DB가 준비된 상태입니다.
2. `sudo install -m 0644 /home/ubuntu/carz/deploy/carz-path.nginx.inc /etc/nginx/snippets/carz-path.nginx.inc`로 경로 설정을 복사합니다.
3. 요청을 받는 기존 Nginx 80번 포트의 `server { ... }` 설정을 백업합니다. 해당 블록에 `include /etc/nginx/snippets/carz-path.nginx.inc;`를 추가하거나 기존 Carz 경로 설정을 이 줄로 교체합니다.
4. `sudo nginx -t && sudo systemctl reload nginx`를 실행합니다. `curl -fsS -H 'Host: <공인_IP>' http://127.0.0.1/carz/healthz`로 경로 연결을 확인합니다.

IP의 HTTP 경로는 매물 조회용입니다. 본인인증과 등록은 HTTPS 도메인으로 연결합니다. 세부 설정은 서버의 `/home/ubuntu/carz/README.md`에 있습니다.

[릴리스 파일과 SHA256SUMS](https://github.com/Hydro8888/carz/releases/tag/v0.1.1)
