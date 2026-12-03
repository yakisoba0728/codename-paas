# IR-0 서비스 골격

`codename-server@.service`는 `api`, `gateway`, `worker`, `signer` 인스턴스마다 별도 비root 사용자로 실행한다. 바이너리 경로는 `/usr/local/bin`으로 가정한다. `codename-agent.service`는 `/etc/codename/agent.env`의 `CODENAME_GATEWAY`에 HTTPS 원본 주소를 받는다.

이 서비스는 구성 검증과 종료 신호 처리를 확인하는 용도다. DB 자격, 키 마운트, 리스너와 에이전트의 mTLS는 역할 배선 회차에서 연결한다.


### 등록 토큰과 연결 검증

- 등록 토큰을 발급하는 API에 `CODENAME_ENROLLMENT_URL`(HTTPS 7444), `CODENAME_ENROLLMENT_CA_FILE`(PEM), `CODENAME_ENROLLMENT_TOKEN_KEY_FILE`(32바이트 MAC 키)을 지정합니다. 등록 커넥터는 발급자와 같은 MAC 키를 사용하며 작업 서명 키는 별도로 관리합니다.
- 라우트의 TXT 확인에는 설치에서 승인한 두 공개 DNS 서버를 `CODENAME_ROUTE_AUTHORITY_IP`와 `CODENAME_ROUTE_RECURSOR_IP`로 지정합니다.
- 클러스터 검증은 서버 바이너리 옆의 `codename-agent`를 사용합니다. API의 `CODENAME_CLUSTER_VERIFIERS_FILE`에 등록된 조직·클러스터·대상·커넥터와 제한된 서비스 계정, 라우팅 설정 및 검증 증거를 지정합니다.
- 공급자 범위 검증과 Tailnet 자격 수령은 `CODENAME_EDGE_CHECK_SOCKET`을 통해 워커에서 실행합니다. API의 `CODENAME_EDGE_CHECK_WORKER_UID`와 워커의 `CODENAME_EDGE_CHECK_API_UID`는 서로의 UID를 지정합니다. 워커에 `CODENAME_SECRET_MASTER_KEY_FILE`과 목적별 age 래핑 키 JSON인 `CODENAME_EDGE_CHECK_KEYS_FILE`을 제공합니다. `tailnet-join` 키를 열 수 있는 워커가 준비되면 API 상태에 수령 가능 여부가 표시됩니다.
