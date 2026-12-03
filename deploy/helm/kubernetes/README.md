# IR-3 B Kubernetes 픽스처

`connector/`는 환경 네임스페이스에 제한 ServiceAccount와 프로필별 RBAC을 설치한다. 운영자가 만든 Gateway는 `ClusterPlan`의 `gatewayName`·`gatewayNamespace`로 지정한다. Gateway 네임스페이스의 Role은 지정한 Gateway 하나의 `get`과 이름 필터를 건 `watch`를 허용한다. Gateway와 TLS Secret은 운영자 네임스페이스에 둔다. Gateway가 환경 네임스페이스에 있으면 커넥터는 조회만 허용한다. Ingress 프로필의 TLS Secret은 환경 네임스페이스에 둔다.

커넥터의 Deployment는 환경별 워크로드 ServiceAccount를 쓰며 토큰 자동 마운트를 끈다. 환경에 바인딩한 ValidatingAdmissionPolicy는 커넥터가 제출한 Deployment에 이 설정을 요구하고, 볼륨과 외부 환경 변수 참조를 거부한다.

리비전별 Deployment를 준비한 뒤 안정 Service의 selector와 포트 목록을 한 번 갱신한다. 검증에 실패하면 이전 selector와 포트 목록을 복원한다. 승인된 별도 발급자가 리비전 전용 Secret에 Deployment UID를 소유자로 지정하면, 롤백이나 은퇴로 Deployment를 지울 때 Kubernetes가 그 Secret도 회수한다.

저장소 루트에서 다음 명령으로 라이브 시험을 실행한다.

```sh
./test/integration/kubernetes/run.sh host
./test/integration/kubernetes/run.sh isolated
```

`make test-k3s`는 호스트 네임스페이스 경계 시험과 다른 네임스페이스의 Gateway 연결 및 제한 RBAC 시험을 실행한다. 호스트 시험은 `/etc/rancher/k3s/k3s.yaml`과 기존 Gateway API v1.6.3를 사용한다. 호스트의 시크릿 암호화 증거는 이 시험에서 모의 입력으로 전달한다. 일회용 k3s v1.37.2+k3s1은 시크릿 암호화를 켜고, Gateway API CRD 없는 Ingress를 검증한 뒤 Standard v1.7.0을 설치해 Gateway를 검증한다.

두 경로 모두 임시 CA와 cert-manager v1.21.3로 발급한 인증서의 체인 및 호스트 이름을 검증한다. Traefik v3.8.0(Helm 43.0.0)의 포트는 loopback에 전달한다. 백엔드 시험 이미지는 `docker.io/traefik/whoami` v1.11.0의 OCI 인덱스 digest로 고정한다. 시험 이름은 `cdn-it-<runid>-<case>` 형식이며 `CODENAME_INTEGRATION_RUN_ID`로 실행 ID를 지정할 수 있다. 실행이 끝나면 시험 네임스페이스, Helm 릴리스 및 일회용 Docker 자원을 회수한다.
