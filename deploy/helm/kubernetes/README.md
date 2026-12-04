# IR-3 B Kubernetes 픽스처

`connector/`는 환경 네임스페이스에 제한 ServiceAccount와 프로필별 RBAC을 설치한다. 운영자가 만든 Gateway와 HTTPS listener는 `ClusterPlan`의 `gatewayName`·`gatewayNamespace`·`gatewayListener`로 지정한다. 커넥터의 listener 설정은 이 계획과 일치해야 한다. Gateway 네임스페이스의 Role은 지정한 Gateway 하나의 `get`과 이름 필터를 건 `watch`를 허용한다. Gateway와 TLS Secret은 운영자 네임스페이스에 둔다. Gateway가 환경 네임스페이스에 있으면 커넥터는 조회만 허용한다. Ingress 프로필의 TLS Secret은 환경 네임스페이스에 둔다.

커넥터는 네임스페이스를 `list`·`watch`하고 각 네임스페이스에서 자기 ServiceAccount의 SelfSubjectRulesReview를 요청한다. 전역 읽기, 환경의 승인 작업과 지정 Gateway 읽기를 객체 이름까지 차트와 대조한다. 금지 권한은 `rbac_permissions`, 목록·watch·권한 검토 실패는 `rbac_incomplete`, 증거 만료는 `evidence_expiry`로 표시하고 배포를 막는다. 네임스페이스 추가·삭제·재생성은 현재 증거를 무효화한다. RoleBinding 변경은 Namespace watch에 나타나지 않아 다음 전수 검사까지 탐지가 지연될 수 있다. 전수 검사는 회차 시작부터 10분마다 하고 증거는 15분에 만료된다.

Kubernetes 지원 하한은 1.30이다. 운영자는 커넥터 차트와 함께 환경에 바인딩한 Deployment 및 Service ValidatingAdmissionPolicy를 설치한다. Deployment는 전용 워크로드 ServiceAccount와 토큰 자동 마운트 비활성화를 요구한다. 볼륨, 외부 환경 변수 참조, 노드 직접 배치, toleration, 이미지 풀 Secret을 거부한다. Service는 `ClusterIP`만 허용하며 `externalIPs`를 거부한다.

커넥터는 능력 확인에서 실제 인증 신원과 정책·바인딩의 적용 범위, 변경 권한 부재, 해당 정책의 서버 dry-run 거부를 확인한다. 하나라도 실패하면 배포를 `E-RUN-002`로 거부하고 조회를 제공한다. D-027 K 시크릿 전달을 구현할 때 계획기와 Deployment 정책에 동일한 리비전의 버전 Secret 한 개만 참조하도록 허용 범위를 추가한다.

리비전별 Deployment를 준비한 뒤 안정 Service의 selector와 포트 목록을 한 번 갱신한다. 검증에 실패하면 이전 selector와 포트 목록을 복원한다. 승인된 별도 발급자가 리비전 전용 Secret에 Deployment UID를 소유자로 지정하면, 롤백이나 은퇴로 Deployment를 지울 때 Kubernetes가 그 Secret도 회수한다.

저장소 루트에서 다음 명령으로 라이브 시험을 실행한다.

```sh
CI_PROFILE=protected ./test/integration/kubernetes/run.sh host
./test/integration/kubernetes/run.sh isolated ingress
./test/integration/kubernetes/run.sh isolated gateway
```

`make test-k3s`는 서로 독립된 일회용 Ingress와 Gateway 시험을 실행한다. `CI_PROFILE=protected make test-k3s-host`는 호스트 네임스페이스 경계와 다른 네임스페이스의 Gateway 연결 및 제한 RBAC을 시험한다. 호스트 시험은 `/etc/rancher/k3s/k3s.yaml`과 `tools/versions.lock`에 고정된 Gateway API v1.6.3를 사용한다. k3s가 제공하는 번들의 버전과 준비 상태를 확인한다. 랩이 직접 설치한 번들과 공유 cert-manager 릴리스 `codename-lab-cert-manager`는 호스트에 유지된다. 호스트의 시크릿 암호화 증거는 이 시험에서 모의 입력으로 전달한다. 일회용 k3s v1.37.2+k3s1은 시크릿 암호화를 켜고, Ingress 클러스터에서는 Gateway API CRD 부재를 검증하고, Gateway 클러스터에는 Standard v1.7.0을 설치한다.

두 경로 모두 임시 CA와 cert-manager v1.21.3로 발급한 인증서의 체인 및 호스트 이름을 검증한다. Traefik v3.8.0(Helm 43.0.0)의 포트는 loopback에 전달한다. 백엔드 시험 이미지는 `docker.io/traefik/whoami` v1.11.0의 OCI 인덱스 digest로 고정한다. 시험 이름은 `cdn-it-<runid>-<case>` 형식이며 `CODENAME_INTEGRATION_RUN_ID`로 실행 ID를 지정할 수 있다. 실행이 끝나면 UID와 실행 라벨을 확인해 해당 실행의 시험 네임스페이스, Helm 릴리스 및 일회용 Docker 자원을 회수한다. Gateway는 시험에서 리스너를 변경하므로 고유한 운영자 네임스페이스에 만들고, GatewayClass·IngressClass·ClusterRole·ClusterRoleBinding·커넥터의 정책과 바인딩에는 실행 ID를 넣는다. 정책의 검증식을 제거하고 복원하는 시험은 전용 Docker 컨테이너의 일회용 k3s API에서 실행한다.
