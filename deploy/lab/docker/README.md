# Docker 3노드 실증

backend 루트에서 `deploy/lab/docker/run.sh`를 실행한다. 로컬 Docker 29 소켓 접근 권한과 Go 1.27.4, Bash, Python 3, tar가 필요하다.

호스트에 고정 이미지가 없으면 digest로 가져온다. HTTP 응답용 OCI 픽스처는 고정 BusyBox 이미지에서 만들고, 세 데몬에 같은 OCI archive를 로드한다. 각 데몬은 별도 Docker 네트워크와 데이터 볼륨, 전용 Unix 소켓을 사용한다. 테스트는 Docker Engine API 협상, HTTP 응답, 환경 간 격리, 재배포, 중단·재시작, 고정 볼륨 데이터와 소유 외 자원 상태를 확인한다.

스크립트는 완료, 실패 및 INT·TERM·HUP에 실행별 라벨로 컨테이너·네트워크·볼륨을 회수한다. 참조 DinD 이미지는 개발용 특권 컨테이너로 시작한다.
