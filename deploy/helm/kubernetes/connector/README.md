# k3s 커넥터 등록

1. 조직 관리자 세션에서 `planClusterConnect`를 만들고 적용한다. 승인한 환경 네임스페이스, Gateway 네임스페이스·이름과 HTTPS listener를 사용한다.
2. 같은 조직의 `createToken`을 동작별 step-up으로 실행한다. 본문은 `{"kind":"enrollment","targetRef":{"kind":"Cluster","uid":"<Cluster UID>"},"roles":["cluster-connector"]}`다. 토큰은 한 번 반환된다. 런타임 설정에는 `listTarget`에서 이 Cluster를 가리키는 Target의 UID를 사용한다.
3. 환경 네임스페이스에 제어면 등록 CA의 공개 PEM을 담은 ConfigMap(`ca.pem` 키), 커넥터 전용 PVC 및 `token` 키에 일회용 토큰을 담은 Secret을 준비한다. 토큰은 보호된 입력 파일에서 Secret으로 넣는다. Helm 값에는 Secret 이름만 넣는다.
4. 기존 Gateway 프로필의 전제와 차트 값을 갖춘 뒤 아래 값을 추가해 관리자로 차트를 설치한다. 초기화 컨테이너가 토큰을 표준 입력으로 읽고 PVC에 신원과 봉인 키를 만든다.
5. 초기화 컨테이너의 `enrollment fingerprint`를 별도 경로로 확인해 등록 조회의 `csrFingerprint`와 대조한다. 해당 등록·CSR에 묶인 step-up으로 `approveEnrollment`를 호출한다. 인증서를 받으면 같은 PVC를 쓰는 커넥터 컨테이너가 운영 게이트웨이에 접속한다. 등록이 끝난 후 차트의 `agent.enrollmentSecret` 설정을 비우고 해당 Secret을 삭제한다.

```yaml
profile: gateway
className: <gateway-class>
gatewayName: <operator-gateway>
gatewayNamespace: <operator-namespace>
workloadServiceAccount: codename-workload

agent:
  enabled: true
  image: <registry>/<image>@sha256:<digest>
  gateway: https://control.example.test:7443
  enrollmentAddress: https://control.example.test:7444
  installation: <installation-uid>
  organization: <organization-uid>
  target: <target-uid>
  trustGeneration: 1
  signingKeyID: <active-work-key-id>
  signingPublicKey: <raw-ed25519-public-key-hex>
  caFingerprint: sha256:<node-ca-fingerprint>
  caConfigMap: codename-node-ca
  stateClaim: codename-connector-state
  enrollmentSecret: codename-enrollment
  controller: traefik.io/gateway-controller
  gatewayListener: websecure
  tlsSecret: <operator-gateway-tls-secret>
```

이미지는 검증한 출시 바이너리를 `/codename-agent`에 담고 `/bin/sh`와 필요한 신뢰 CA를 제공한다. 커넥터와 초기화 컨테이너는 UID 10001로 실행한다. PVC는 해당 Pod가 쓸 수 있어야 하고 재시작·업그레이드 간에 보존한다. 차트는 승인된 환경 네임스페이스로 런타임 쓰기를 한정한다. 클러스터 운영자는 PSA·VAP·NetworkPolicy, 저장 암호화와 Gateway 인증서 전제를 갖춘다. 준비 근거가 없으면 커넥터가 접속해도 배포는 보류된다.

커넥터는 접속 전과 그 뒤 10분마다 클러스터 근거를 자기 ServiceAccount로 증명한다. NetworkPolicy 집행은 탐침으로 증명한다. 차트가 탐침 전용 NetworkPolicy(`<릴리스>-network-probe`)를 설치하고, 커넥터는 환경 네임스페이스에 탐침 Deployment 둘(`codename-network-probe-server`, `codename-network-probe-client`)을 잠시 만들었다 지운다. 탐침 이미지는 `networkProbeImage`(digest 고정, 기본값은 busybox)이며 클러스터가 받을 수 있어야 한다. 운영자 정책이 탐침 서버의 8081 포트를 열거나 환경 네임스페이스의 egress를 막으면 증명하지 못하므로 배포가 보류된다.

근거의 주기와 조회 전용:
- 근거는 증명 회차가 시작된 때부터 15분 동안 유효하다. 다음 회차는 앞 회차가 시작되고 10분 뒤에 돈다. 회차는 탐침 정리까지 마쳐도 앞 근거가 만료되기 전에 끝난다.
- 증명하지 못한 항목이 있으면 1분 뒤에 다시 증명한다. 계속 실패하면 간격을 두 배씩 늘리고, 최대 10분이다.
- 근거가 만료됐거나 증명하지 못한 항목이 있으면 커넥터는 조회 전용이다. 이때 배포는 `E-RUN-002`로 보류된다.
- cert-manager는 API가 설치됐는지만 증명한다. 인증서를 실제로 서빙하는지는 승인된 Gateway listener의 `Accepted`·`Programmed`·`ResolvedRefs` 상태로 따로 확인한다. 인증서 갱신 준비는 증명하지 않는다.
- Ingress 프로필은 컨트롤러 준비를 증명하지 않는다. 그래서 지원이 정해질 때까지 조회 전용이다.

저장 암호화는 운영자가 증명한다.
- 운영자는 k3s 서버에서 `k3s secrets-encrypt status`로 다음을 확인한다: `Encryption Status: Enabled`이고 모든 서버의 해시가 같다.
- 확인한 뒤 환경 네임스페이스에 주석 `codename.example/secrets-encryption`을 단다. 값은 다음 JSON이다.
  - `target`: 차트 값 `agent.target`
  - `observedAt`: 확인 시각(RFC 3339)
  - `encryptionConfig`: 서버 노드 주석 `k3s.io/encryption-config-hash`의 값
  - `result`: `encrypted`
- 커넥터는 이 주석을 읽기만 한다.

증명이 인정되는 조건:
- 확인 시각부터 30일 동안, 증거 만료 시각까지 유효해야 한다.
- 모든 control-plane 노드의 `k3s.io/encryption-config-hash`가 `encryptionConfig`와 같아야 한다.

키를 회전(`k3s secrets-encrypt rotate-keys`)하면 해시가 바뀌므로 다시 증명해야 한다. 이 해시를 게시하지 않는 배포판은 증명할 수 없다.

한계: `k3s secrets-encrypt disable`은 서버를 재시작해도 해시를 바꾸지 않는다. 그래서 암호화를 끈 뒤에도 증명 만료(최대 30일)까지 커넥터가 알아채지 못한다. 암호화를 끄면 운영자가 주석을 지운다.
