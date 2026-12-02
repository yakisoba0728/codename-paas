# IR-0 서비스 골격

`codename-server@.service`는 `api`, `gateway`, `worker`, `signer` 인스턴스마다 별도 비root 사용자로 실행한다. 바이너리 경로는 `/usr/local/bin`으로 가정한다. `codename-agent.service`는 `/etc/codename/agent.env`의 `CODENAME_GATEWAY`에 HTTPS 원본 주소를 받는다.

이 서비스는 구성 검증과 종료 신호 처리를 확인하는 용도다. DB 자격, 키 마운트, 리스너와 에이전트의 mTLS는 역할 배선 회차에서 연결한다.
