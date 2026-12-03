# IR-0 서비스 골격

`codename-server@.service`는 `api`, `gateway`, `worker`, `signer` 인스턴스마다 별도 비root 사용자로 실행한다. 바이너리 경로는 `/usr/local/bin`으로 가정한다. `codename-agent.service`는 `/etc/codename/agent.env`의 `CODENAME_GATEWAY`에 HTTPS 원본 주소를 받는다.

이 서비스는 구성 검증과 종료 신호 처리를 확인하는 용도다. DB 자격, 키 마운트, 리스너와 에이전트의 mTLS는 역할 배선 회차에서 연결한다.

## 공급자 worker

`CODENAME_PROVIDER_WORKER_KEYS_FILE`을 지정하면 기본 `worker`가 공급자용 River 큐를 함께 처리한다. worker에는 `CODENAME_WORKER_PRINCIPAL_ID`, `CODENAME_SECRET_MASTER_KEY_FILE`, `CODENAME_PROVIDER_MATERIAL_SOCKET`, `CODENAME_PROVIDER_MATERIAL_API_UID`를 지정한다. API에는 같은 소켓 경로와 `CODENAME_PROVIDER_MATERIAL_WORKER_UID`를 지정한다. 커넥터 토큰이나 tailnet 가입 키 발급을 사용하는 API에는 `CODENAME_PROVIDER_MATERIAL_RECIPIENTS_FILE`로 발급 목적별 공개 수신 키를 제공한다.

키 파일은 `active`(목적별 공개 수신 키)와 `wrapped`(목적별 봉인된 저장 키 배열)를 담은 JSON이다. 지원 목적은 `provider-cloudflare`, `provider-tailscale`, `connector`, `tailnet-join`이다. worker가 가입 키 수령 요청도 맡으면 `CODENAME_TAILNET_CLAIM_SOCKET`과 `CODENAME_TAILNET_CLAIM_API_UID`를 추가한다.

터널 커넥터는 Docker 에지 에이전트의 서명 작업과 버전별 토큰 파일 전달이 필요하다. 해당 실행기가 연결될 때까지 기본 worker의 터널 작업은 `ExecutorUnavailable` 상태로 재시도한다.
