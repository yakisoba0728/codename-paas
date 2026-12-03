# IR-0 빌드·부팅 게이트

Go 1.27.4, Bash, Python 3, Git, GCC(race 시험), flock이 필요하다. `make ci-round IR=0`은 빌드, vet, 린트, 직접 및 전이 import, 린터 부정 픽스처, race·핵심 패키지 커버리지, 실제 바이너리 부팅, 취약점 및 바이너리별 SBOM을 검사한다. 각 실행은 `dist/ci/run.*`에 증거를 남긴다.

PR 공통 게이트는 `make test-parity`와 `make test-security`도 실행한다. `test-parity`는 실제 API 프로세스와 PostgreSQL에서 `TestSurfaceParity`의 하위 시험 9개(REST·CLI·MCP 결과별 패리티, 이벤트와 작업 스트림, 승인된 계획 적용, AI 쓰기 차단, 출력 정제, 로컬·공개 관리 상태)를 race 모드로 실행한다. 필수 시험 하나라도 통과 이벤트가 없거나 건너뛰면 실패하고, 판정과 커밋 SHA는 `parity.json`, Go 이벤트는 `parity.test.jsonl`에 남는다. `test-security`는 `test/security/run`의 SEC-REQ 부정 시험과 변이 하네스를 실행하고 변이별 판정, 실패한 단언, 커밋 SHA를 `mutation.json`에 남긴다. 변이의 빌드 실패·시간 초과·시험 미실행은 검출이 아니라 하네스 오류다.

`make build boot-smoke`는 플랫폼 역할 네 개와 에이전트의 부팅 및 종료를 검사한다. CP 역할을 실제 기동하는 경로는 비root 사용자가 필요하다. 구성 단위 시험에서 별도로 실제 UID 또는 유효 UID가 0인 경우의 기동 거부를 검사한다.

`CI_BASE=<병합 기준 커밋> make ci-round IR=0`은 변경된 Go 파일의 주석·TODO와 시험 변경 후보를 해당 기준부터 평가한다. PR 본문에서 `Test change reason: 사유`로 단언 수정·삭제, 시험 건너뛰기·조기 종료, 코퍼스 삭제, 골든과 게이트 정의 변경을 설명한다. RC 권고 원장(`test/security/rc/`)과 후보 출시 버전 파일(`RELEASE`)도 게이트 정의로 보호한다. 원장의 `partial` 표시 삭제와 셀 배정 축소는 약화로 따로 표시한다. 로컬 회차에서 `CI_BASE`를 생략하면 `origin/main`과의 병합 기준을 쓴다. 원격 추적 브랜치가 없으면 로컬 `main`을 기준으로 삼는다. 로컬 재현에는 `CI_TEST_CHANGE_REASON`을 쓸 수 있다.

Push는 이벤트의 이전 커밋부터 push된 커밋까지 검사한다. 새 브랜치의 첫 push는 `main`과의 병합 기준을 쓴다. 보호 대상 변경에는 범위 안의 일반 커밋이나 병합 커밋 메시지 끝에 빈 줄을 두고 `Test-Change-Reason: 사유` 트레일러를 넣는다.

린트는 전체 Go 시험 파일에서 `TestMain`이 마지막 문장에서 `os.Exit(m.Run())`으로 시험 상태를 전달하는지 검사한다. 단위 시험 커버리지 게이트는 `unit.test.jsonl`에 기록된 최상위 시험 통과 수를 `tools/quality/test-counts.json`과 대조한다. 시험 이동이나 삭제로 최소값을 낮출 때는 변경 사유와 함께 기준 파일을 검토한다.

계약 게이트는 `npm ci --ignore-scripts`로 무결성이 고정된 Redocly를 임시 디렉터리에 설치한다. 동결 커밋과 `CI_BASE`의 REST·protobuf를 비교하려면 전체 Git 이력이 필요하다. A.9.1·A.9.3, PRD, §5.3 나머지 계약의 발췌본은 `test/contract/testdata/`에 보관하며 체크섬은 원본과 대조 후 갱신한다.

실환경 게이트는 Linux cgroup v2, 로컬 Docker 소켓, `kubectl`, `/usr/bin/time`, 핀 버전의 호스트 k3s와 `/etc/rancher/k3s/k3s.yaml`을 읽을 수 있는 러너에서 실행한다. DinD는 권한 있는 컨테이너를 사용하므로 승인된 코드를 격리된 인프라 러너에서 실행한다. `deploy/install/preflight.sh`로 참조 환경을 미리 점검할 수 있다.

`*.lab.json`은 실행 시간, 핀 이미지, 필수 시험 결과 및 실행 라벨로 조회한 잔여 개수를 기록한다. Docker에서는 cgroup 익명 RSS, CPU 사용 시간·표본 간 최대 사용률, 쓰기 계층·볼륨 크기 표본의 최댓값을 보존한다. 공용 k3s에서는 시험 프로세스 자원과 임시 디스크 피크를 잰다. 세 랩의 Go 시험 이벤트와 프로세스 계측 원본도 같은 디렉터리에 남긴다. 시험 skip, 환경·계측 실패, 잔여 자원은 모두 회차 실패다.

CI는 Runquill 일회용 러너에서 돈다. 러너 이미지에 없는 시스템 도구는 `scripts/ci/runner-prereqs`가 작업 시작 때 채운다. 각 워크플로는 실행마다 고유한 `runquill-{run_id}-{attempt}-gates` 라벨을 쓰고, 공통 단계는 `.github/actions/ci-round`에 둔다.

PostgreSQL 원천 비교는 기본으로 체크아웃 옆의 `../final/blueprint`와 같은 프로젝트의 `review/qa-scripts/`를 읽는다. Runquill에서 다른 위치에 설계 프로젝트를 제공하면 저장소 변수 `BLUEPRINT_DIR`에 러너의 `final/blueprint` 절대 경로를 지정한다. 원천 파일이 없거나 이관본과 다르면 게이트가 실패한다.

## 회차별 통합 시험

`make ci-round IR=N`은 IR-0 공통 게이트에 IR-1부터 지정 회차까지의 통합 시험을 추가한다. `round-suites.json`은 청사진 시험 ID, 소유 경로, 필요한 실환경을 연결한다. 등록된 경로에 시험 파일이 없으면 `미구현`으로 보고하고 해당 회차를 실패시킨다. `required`의 시험과 하위 시험은 통과 이벤트가 있어야 하며, PostgreSQL 배정은 마이그레이션 외에 IR6-B-01 패리티, DB 시각 기준 승인 만료, 계획 생성자의 자기 승인 거부를 요구한다. 새 `test/integration` 패키지가 배정 없이 추가되어도 실패한다. PR은 IR-0을 유지하고 야간·RC는 빠진 시험 경로가 없는 가장 높은 연속 회차를 선택한다.

`dist/ci/run.*/round-suites.json`에서 배정별 상태와 소요 시간을 확인한다. 각 시험의 출력, Go 이벤트, 프로세스·임시 디스크 계측은 같은 디렉터리에 둔다. PostgreSQL과 DinD는 testkit의 실행 라벨로 컨테이너 계측과 잔여 자원도 확인한다. 호스트와 일회용 k3s, Traefik은 각 픽스처의 정리 검사를 사용한다. k3s 프로필 실행에는 Helm, jq, ripgrep, curl, OpenSSL도 필요하다.

큐의 `TestCrashedConsumerChild`는 `TestDispatcherConformance`가 직접 띄우고 종료를 관측하는 자식 프로세스 진입점이다. 독립 실행 목록에서 이 진입점 하나를 제외하며, 상위 시험과 하위 단언의 skip은 모두 실패로 처리한다.

IR-3은 DinD의 실제 IR3-D-01·CT-VOL-01과 단절·패킷 손실·응답 지연·프로세스 종료, 에지의 CT-HC-01, 보호 후보의 호스트 Gateway와 일회용 Ingress·Gateway, Swarm 미지원 계약을 검사한다. `make test-docker`와 `make test-k3s`는 같은 배정 파일에서 해당 실험을 선택한다. `ci-round IR=3`부터는 race 증거에 Docker·Kubernetes·Traefik 어댑터와 inventory의 개별 80% 커버리지가 있는지 별도로 판정한다.

호스트 k3s 랩은 `${CODENAME_LAB_LOCK_DIR:-/tmp}/codename-k3s-host.lock`에서 Linux `flock`을 사용한다. 호스트의 모든 사용자와 체크아웃이 같은 경로를 사용해야 한다. 파일을 권한 `0666`으로 원자적으로 생성하고, 실행이 끝나도 같은 inode를 사용하도록 유지한다. 경로를 바꿀 경우 모든 랩 사용자가 접근할 수 있는 로컬 디렉터리를 지정한다. `CODENAME_LAB_LOCK_TIMEOUT`의 기본값은 600초이며, 시간 초과 시 옆 파일에서 활성 보유자의 PID와 실행 ID를 확인한다. 외부 `flock`이 잡은 잠금은 커널에서 확인할 수 있는 PID를 보고한다. 이 경로에 대한 잠금은 각 게이트가 직접 관리한다.

호스트 프로필은 공유 잠금 아래에서 준비 상태를 확인하고 시험과 정리까지 잠금을 유지한다. 공유 사전 요건이 빠졌을 때에는 공유 잠금을 먼저 놓고 단독 잠금 아래에서 다시 확인한 뒤 설치한다. 공유 cert-manager와 Gateway API 번들은 개별 실행이 제거하지 않는다. 기존 k3s Helm이 관리하는 Gateway API 번들의 버전은 호스트 관리자가 맞춘다. 이 잠금 도입 전 체크아웃은 고정 이름의 cert-manager CRD를 자체 설치하므로, 해당 호스트의 랩 체크아웃을 먼저 갱신한 뒤 최초 공유 설치를 실행한다.

일반 PR의 `make test-k3s-gateway`와 `make test-k3s-ingress`는 각각 `test/integration/kubernetes/run.sh isolated gateway`, `test/integration/kubernetes/run.sh isolated ingress`를 실행한다. `make test-k3s`는 두 일회용 프로필을 실행한다. 각 잡은 실행 ID가 포함된 Docker 컨테이너와 네트워크, 자동 할당된 loopback API 포트와 새 kubeconfig를 사용한다. Node Ready, CoreDNS 배포 가용성, 실제 DNS 조회를 확인하고 Gateway 프로필에서는 GatewayClass Accepted와 Gateway Programmed를 기다린다. 기동과 정리를 합쳐 300초 예산을 적용한다.

`CODENAME_INTEGRATION_RUN_ID`는 생략 시 무작위로 생성되며, 명시할 때는 소문자 영문·숫자 6~16자다. `CI_EVIDENCE_ROOT`는 Make 타깃의 증거 상위 경로다. 직접 실행하는 단일 프로필은 `R3B_COVERPROFILE`에 atomic 커버리지를 기록할 수 있다. 준비된 러너의 `CODENAME_K3S_IMAGE_ARCHIVE_DIR`를 지정하면 검증된 OCI 이미지 tar를 새 클러스터의 런타임에 적재한다. 여기에는 CoreDNS와 Pod sandbox 이미지도 포함할 수 있다. `CODENAME_K3S_SNAPSHOTTER`로 `overlayfs` 또는 `native`를 지정할 수 있다. 생략하면 러너의 `K3S_SNAPSHOTTER`를 따르고, 둘 다 없으면 `overlayfs`를 사용한다.

`CI_PROFILE=protected make test-k3s-host`는 참조 호스트의 제한 자격과 Gateway 증거를 생성한다. 참조 kubeconfig는 `CODENAME_HOST_KUBECONFIG`로 지정할 수 있으며 기본값은 `/etc/rancher/k3s/k3s.yaml`이다. `make ci-pr`과 `CI_PROFILE=pr make ci-round IR=N`은 공유 호스트를 사용하지 않는 공통 PR 게이트를 실행한다. 보호 후보의 기본 `make ci-round IR=N`은 호스트 증거와 지정 회차까지의 통합 게이트를 요구한다.
