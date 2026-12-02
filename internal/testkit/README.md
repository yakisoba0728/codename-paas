# 통합 하네스

Go 빌드 태그 `integration`을 추가하고 시험별 환경 변수의 값을 `1`로 설정한다.
Docker 시험은 로컬 Unix 소켓을 사용한다. Testcontainers의 공용 정리기를 끄면 시험별 라벨과 이름을 대조하는 하네스 정리 루틴이 자원을 회수한다.
호스트 k3s는 지정 경로의 관리 kubeconfig로 네임스페이스를 준비하고, 시험에는 짧은 수명의 ServiceAccount 자격만 전달한다.

```sh
TESTCONTAINERS_RYUK_DISABLED=true CODENAME_TEST_POSTGRES=1 CODENAME_TEST_DIND=1 \
  go test -tags=integration -count=1 -v ./internal/testkit
KUBECONFIG=/etc/rancher/k3s/k3s.yaml CODENAME_TEST_K3S=1 \
  go test -tags=integration -count=1 -v ./internal/testkit
```

시험 리소스는 `cn-r0b2-` 접두어와 실행 라벨을 쓴다. SIGINT·SIGTERM을 받으면 시험 컨텍스트를 취소하고 별도 정리 시간 안에 자원을 회수한다.
