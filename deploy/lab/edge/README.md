# 에지와 Docker 실기 시험

`deploy/lab/edge/run.sh`는 Traefik File provider에서 CT-HC-01을 실행한다. 기본 HTTP 준비 판정은 200–499이고, 명시 HTTP 경로는 200–399를 요구한다. 에지 에이전트는 리다이렉트를 따라가지 않고 승인된 백엔드만 활성 설정에 넣는다. `CODENAME_IT_RUN_ID`로 시험 자원 접두사를 지정할 수 있다.

`CODENAME_TEST_DIND=1 TESTCONTAINERS_RYUK_DISABLED=true go test -race -tags=integration ./test/integration/docker`는 서로 다른 두 DinD 실행기에서 만든 워크로드에 Traefik으로 요청을 보낸다. 시험은 실행기에서 구성한 사설 업링크와 피어 허용 목록을 사용한다. 정적 에이전트 실행 파일의 절대 경로를 `CN_TEST_UPLINK_AGENT`로 지정해야 한다.

에지 에이전트의 `edge.traefikApi`는 Traefik File provider 상태를 읽는 루프백 주소다. 기본값은 `127.0.0.1:8080`이다. 에이전트가 접근하는 로컬 네임스페이스에서 Traefik API 진입점을 루프백에 바인딩한다. 에이전트는 이 API로 라우트 반영을 확인하고, 별도의 HTTPS Host/SNI 탐침으로 외부 도달성을 확인한다.

터널 렌더러를 구성할 때는 `edge.tunnel.traefikApi`에 터널의 File provider 상태를 제공하는 별도 루프백 주소를 지정한다.
