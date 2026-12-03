# 라우팅·관리 접속 시험

저장소 루트에서 `deploy/lab/access/run.sh`를 실행한다. 로컬 Docker 기본 컨텍스트,
Go, OpenSSL이 필요하다. 시험은 `cn-r5b-` 접두어와 실행별 라벨을 사용하고 종료 시
자원 정리를 확인한다.

- 공개 에지는 loopback에 게시한다. 시험 CA를 신뢰하는 HTTPS 요청으로 앱 응답을 확인한다.
- Cloudflare 커넥터 원본과 tailnet 관리 진입을 각각 내부 브리지로 모사한다. 공개
  브리지에서 두 리스너로 TCP 접근이 실패하고, 앱 진입점의 관리 호스트 요청은 404다.
- 데이터 경로에서 실패한 후보를 적용한 뒤 기존 응답과 개정 헤더가 복구되는지 확인한다.

관리 접속 경계에는 로컬 시험 CA를 사용한다. ACME 시험은 고정된 Pebble과
DNS 픽스처를 전용 브리지에서 실행한다. DNS가 모의 터널을 가리키는 동안
챌린지 경로만 에지로 전달해 Traefik이 HTTP-01로 인증서를 발급한다. 그 뒤
DNS 응답을 SERVFAIL로 바꿔 갱신 실패를 재현한다. 장애 중 HTTPS 응답과 기존
인증서가 유지되는지 확인하고, DNS 복구 뒤 새 일련번호와 연장된 만료를 검증한다.
처음 열린 WSS 연결에서도 장애 중과 갱신 뒤에 pong을 확인한다.

ACME 셀만 실행하려면 `deploy/lab/access/run.sh -run '^TestPebbleHTTP01Renewal$'`을
사용한다. 실계정 Cloudflare·Tailscale 연결은 별도 환경에서 검증한다.
