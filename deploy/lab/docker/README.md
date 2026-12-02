# Docker 3노드 실증

backend 루트에서 `deploy/lab/docker/run.sh`를 실행한다. 로컬 Docker 29 소켓 접근 권한, Go 1.27.4, Bash가 필요하다.

공통 `internal/testkit` 하네스가 `cn-r3a-` 접두어를 붙인 DinD 3개를 시작한다. 각 데몬은 별도 네트워크와 데이터 볼륨, 전용 Unix 소켓을 사용한다. 시험은 하네스가 고정한 BusyBox로 HTTP 픽스처를 만들고 같은 OCI archive를 세 데몬에 로드한다.

시험은 Docker Engine API 협상, 실제 HTTP 응답, 환경 간 격리, 재배포, 중단·재시작, 고정 볼륨 데이터와 소유 외 자원 상태를 확인한다. 완료·실패·중단 시 하네스가 실행별 라벨과 이름을 대조해 자원을 정리한다. 참조 DinD 이미지는 개발용 특권 컨테이너로 실행된다.
