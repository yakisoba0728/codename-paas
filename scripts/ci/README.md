# IR-0 빌드·부팅 게이트

Go 1.27.4, Bash, Python 3, Git, GCC(race 시험), flock이 필요하다. `make ci-round IR=0`은 빌드, vet, 린트, 직접 및 전이 import, 린터 부정 픽스처, race·핵심 패키지 커버리지, 실제 바이너리 부팅, 취약점 및 바이너리별 SBOM을 검사한다. 각 실행은 `dist/ci/run.*`에 증거를 남긴다.

`make build boot-smoke`는 플랫폼 역할 네 개와 에이전트의 부팅 및 종료를 검사한다. CP 역할을 실제 기동하는 경로는 비root 사용자가 필요하다. 구성 단위 시험에서 별도로 실제 UID 또는 유효 UID가 0인 경우의 기동 거부를 검사한다.

`CI_BASE=<병합 기준 커밋> make ci-round IR=0`은 변경된 Go 파일의 주석·TODO와 시험 변경 후보를 해당 기준부터 평가한다. PR 본문에서 `Test change reason: 사유`로 단언 수정·삭제, 시험 건너뛰기·조기 종료, 코퍼스 삭제, 골든과 게이트 정의 변경을 설명한다. 로컬 재현에는 `CI_TEST_CHANGE_REASON`을 쓸 수 있다.

계약 게이트는 `npm ci --ignore-scripts`로 무결성이 고정된 Redocly를 임시 디렉터리에 설치한다. 동결 커밋과 `CI_BASE`의 REST·protobuf를 비교하려면 전체 Git 이력이 필요하다. A.9.1·A.9.3, PRD, §5.3 나머지 계약의 발췌본은 `test/contract/testdata/`에 보관하며 체크섬은 원본과 대조 후 갱신한다.

실환경 게이트는 Linux cgroup v2, 로컬 Docker 소켓, `kubectl`, `/usr/bin/time`, 핀 버전의 호스트 k3s와 `/etc/rancher/k3s/k3s.yaml`을 읽을 수 있는 러너에서 실행한다. DinD는 권한 있는 컨테이너를 사용하므로 승인된 코드를 격리된 인프라 러너에서 실행한다. `deploy/install/preflight.sh`로 참조 환경을 미리 점검할 수 있다.

`*.lab.json`은 실행 시간, 핀 이미지, 필수 시험 결과 및 실행 라벨로 조회한 잔여 개수를 기록한다. Docker에서는 cgroup 익명 RSS, CPU 사용 시간·표본 간 최대 사용률, 쓰기 계층·볼륨 크기 표본의 최댓값을 보존한다. 공용 k3s에서는 시험 프로세스 자원과 임시 디스크 피크를 잰다. 세 랩의 Go 시험 이벤트와 프로세스 계측 원본도 같은 디렉터리에 남긴다. 시험 skip, 환경·계측 실패, 잔여 자원은 모두 회차 실패다.

CI는 Runquill 일회용 러너에서 돈다. 러너 이미지에 없는 시스템 도구는 `scripts/ci/runner-prereqs`가 작업 시작 때 채운다. 각 워크플로는 실행마다 고유한 `runquill-{run_id}-{attempt}-gates` 라벨을 쓰고, 공통 단계는 `.github/actions/ci-round`에 둔다.

PostgreSQL 원천 비교는 기본으로 체크아웃 옆의 `../final/blueprint`와 같은 프로젝트의 `review/qa-scripts/`를 읽는다. Runquill에서 다른 위치에 설계 프로젝트를 제공하면 저장소 변수 `BLUEPRINT_DIR`에 러너의 `final/blueprint` 절대 경로를 지정한다. 원천 파일이 없거나 이관본과 다르면 게이트가 실패한다.
