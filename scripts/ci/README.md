# CI 게이트

`go.mod`의 `toolchain`이 지정한 Go, Bash, Python 3, Git, GCC(race 시험), flock이 필요하다. `make ci-round IR=0`은 빌드, vet, 린트, 직접 및 전이 import, 린터 부정 픽스처, race·핵심 패키지 커버리지, 실제 바이너리 부팅, 취약점 및 바이너리별 SBOM을 검사한다. 병렬 실행의 증거는 `dist/ci/parallel.*/`에 남는다.

`make test-regression`은 게이트·경계 픽스처와 `make test-security`의 SEC-REQ 제품 보안 회귀를 함께 실행한다. `contracts-boundaries` 잡은 같은 커밋에서 생성한 `mutation.json`을 필수 산출물로 보존한다. `test-parity`는 실제 API 프로세스와 PostgreSQL에서 `TestSurfaceParity`와 그 하위 시험 전부(REST·CLI·MCP 결과별 패리티, 이벤트와 작업 스트림, 승인된 계획 적용, AI 쓰기 차단과 속도·동시 작업 상한, 출력 정제, 로컬·공개 관리 상태)를 race 모드로 실행한다. 필수 시험 하나라도 통과 이벤트가 없거나 건너뛰면 실패한다. 무시 파일로 숨은 Go·SQL·YAML 원본이 있거나 실행 중에 추적 파일이 다시 쓰여도 실패하고, 판정과 커밋 SHA는 `parity.json`, Go 이벤트는 `parity.test.jsonl`에 남는다. `test-security`는 `test/security/run`의 SEC-REQ 부정 시험과 변이 하네스를 실행하고 변이별 판정, 실패한 단언, 커밋 SHA를 `mutation.json`에 남긴다. 변이의 빌드 실패·시간 초과·시험 미실행은 검출이 아니라 하네스 오류다.

`make build boot-smoke`는 바이너리의 설정 거부와 신호 처리를 검사한다. worker·gateway·signer와 에이전트의 신호 시험은 `CODENAME_BOOT_SMOKE=1`을 써서 제품 조립을 우회한다. 실제 역할 조립과 의존성 기동은 제품 통합 시험에서 검증한다.

`CI_BASE=<병합 기준 커밋> make ci-round IR=0`은 변경된 Go 파일의 주석·TODO와 시험 변경 후보를 해당 기준부터 평가한다. PR 본문에서 `Test change reason: 사유`로 단언 수정·삭제, 시험 건너뛰기·조기 종료, 코퍼스 삭제, 골든과 게이트 정의 변경을 설명한다. RC 권고 원장(`test/security/rc/`)과 후보 출시 버전 파일(`RELEASE`)도 게이트 정의로 보호한다. 원장의 `partial` 표시 삭제와 셀 배정 축소는 약화로 따로 표시한다. 보호 경로와 그 상위 디렉터리가 기준이나 후보에서 심링크이거나, 변경으로 심링크가 되거나 심링크에서 바뀌면 사유가 있어도 실패한다. 로컬 회차에서 `CI_BASE`를 생략하면 `origin/main`과의 병합 기준을 쓴다. 원격 추적 브랜치가 없으면 로컬 `main`을 기준으로 삼는다. 로컬 재현에는 `CI_TEST_CHANGE_REASON`을 쓸 수 있다.

Push는 이벤트의 이전 커밋부터 push된 커밋까지 검사한다. 새 브랜치의 첫 push는 `main`과의 병합 기준을 쓴다. 보호 대상 변경에는 범위 안의 일반 커밋이나 병합 커밋 메시지 끝에 빈 줄을 두고 `Test-Change-Reason: 사유` 트레일러를 넣는다.

## 원격 CI 실행 계층

| 실행 | 트리거 | 판정 |
| --- | --- | --- |
| Presubmit CI | 모든 push·PR, 수동 실행 | `presubmit-required`가 변경 검토와 두 Go 샤드 및 경로로 선택한 생성·계약·PG 스모크의 성공을 확인 |
| Full CI gates, `batch` | 묶음 후보를 `ci/wave2-ready` 또는 `ci/main-ready`에 push, 수동 실행 | `ci-required`가 모든 IR-0 실환경·제품 시험, 전체 분석·빌드와 SHA 결속 커버리지를 확인 |
| Full CI gates, `nightly` / `rc` | main의 03:42 KST 예약 또는 수동 프로필 선택 | IR-0 전체, vuln·SBOM, 지정 회차까지 누적 통합 검증 |
| Serial CI comparison | 수동 실행 | 기존 회차 직렬 비교 |

통합 담당은 여러 변경을 후보 브랜치의 한 SHA로 고정하고, 그 SHA의 `ci-required`가 통과한 후보를 main에 반영한다. 빠른 presubmit 체크와 후보 승격 판정은 별개다. 릴리스 최종 검증은 후보 커밋에 대한 `rc` 프로필을 실행한다.

Presubmit의 Go 잡은 변경된 파일을 현재 Go 패키지에 대응시켜 빌드·vet·race 시험을 실행한다. go.mod/go.sum이 바뀌면 비태그 패키지 전체를 대상으로 한다. 기본 스모크 두 패키지는 항상 실행한다. 역의존·태그 검사, 정적 린터 전수 분석 및 출시 바이너리 빌드는 통합 배치에 있다. 생성물·계약·PG 스모크의 경로 목록은 `scripts/ci/presubmit.py`에 있고 각 실행이 선택을 기록한다. PG 스모크는 실제 시험 통과·리소스 정리·핀을 확인한다.

린트는 전체 Go 시험 파일에서 `TestMain`이 마지막 문장에서 `os.Exit(m.Run())`으로 시험 상태를 전달하는지 검사한다. 단위 시험 커버리지 게이트는 `unit.test.jsonl`에 기록된 최상위 시험 통과 수를 `tools/quality/test-counts.json`과 대조한다. 시험 이동이나 삭제로 최소값을 낮출 때는 변경 사유와 함께 기준 파일을 검토한다.

계약 게이트는 `npm ci --ignore-scripts`로 무결성이 고정된 Redocly를 임시 디렉터리에 설치한다. 동결 커밋과 `CI_BASE`의 REST·protobuf를 비교하려면 전체 Git 이력이 필요하다. A.9.1·A.9.3, PRD, §5.3 나머지 계약의 발췌본은 `test/contract/testdata/`에 보관하며 체크섬은 원본과 대조 후 갱신한다.

실환경 게이트는 Linux cgroup v2, 로컬 Docker 소켓, `kubectl`, `/usr/bin/time`, 핀 버전의 호스트 k3s와 `/etc/rancher/k3s/k3s.yaml`을 읽을 수 있는 러너에서 실행한다. DinD는 권한 있는 컨테이너를 사용하므로 승인된 코드를 격리된 인프라 러너에서 실행한다. `deploy/install/preflight.sh`로 참조 환경을 미리 점검할 수 있다.

`*.lab.json`은 실행 시간, 핀 이미지, 필수 시험 결과 및 실행 라벨로 조회한 잔여 개수를 기록한다. Docker에서는 cgroup 익명 RSS, CPU 사용 시간·표본 간 최대 사용률, 쓰기 계층·볼륨 크기 표본의 최댓값을 보존한다. 공용 k3s에서는 시험 프로세스 자원과 임시 디스크 피크를 잰다. 세 랩의 Go 시험 이벤트와 프로세스 계측 원본도 같은 디렉터리에 남긴다. 시험 skip, 환경·계측 실패, 잔여 자원은 모두 회차 실패다.

원격 CI는 잡마다 새 GitHub-hosted Ubuntu 24.04 VM을 사용한다. `ir6-agentupgrade`도 고정 cosign과 로컬 파일만 쓰므로 같은 러너에서 실행한다. 러너 이미지에 없는 시스템 도구는 `scripts/ci/runner-prereqs`가 작업 시작 때 채운다. `scripts/ci/runner-labs`는 필요한 경우 작업 전용 소켓으로 참조 Docker를 띄우고, 호스트 kubeconfig가 없으면 러너 안에 참조 k3s를 띄운다. 직렬 비교 게이트도 IR-0에서 Helm과 호스트 Gateway API 번들을 핀으로 검증해 준비한다. CI는 읽기 전용 토큰으로 체크아웃하고 자격 증명을 파일에 남기지 않는다.

도구 버전은 `tools/versions.lock`에서 선택한다. Goose, Syft, oasdiff, cosign의 Linux 릴리스는 `tools/runner-tool-releases.lock`의 SHA-256과 Go 빌드 정보를 검증한 뒤 설치한다. gosec는 잠근 소스 모듈을 Go 체크섬 DB로 확인하고 `tools/quality/gosec-package-loading.patch`를 적용해 고정 Go 버전으로 빌드한다. 바이너리의 자체 버전 표시는 `dev`이며, `sec` 로그에는 패치의 SHA-256을 남긴다.

`sec`는 전체 규칙의 진단과 억제를 `gosec-full.json`에 보존한다. CI는 이 파일을 `sec` 잡의 필수 산출물로 업로드한다. 전체 보고에서 스캐너 오류를 검사하며, 차단 기준은 전체 규칙의 고위험 진단과 G107·G204·G304·G402의 모든 심각도다.

PostgreSQL과 API 계약 검사는 이관본을 각각 `db/migrations/blueprint.sha256`와 `api/blueprint.sha256`에 대조한다. `check-contracts-only`에서도 API 핀을 검사한다. PostgreSQL은 기본값 `BLUEPRINT_SOURCE=auto`에서 체크아웃 옆의 `../final/blueprint`가 있거나 `BLUEPRINT_DIR`를 지정한 경우 원천과 같은 프로젝트의 `review/qa-scripts/`도 대조한다. API 원천까지 비교하려면 `test/contract/check.sh /경로/final/blueprint`를 실행한다. 원천이 이관 시점 핀과 다르면 검사 스크립트가 재이관 필요 메시지와 종료 코드 3을 반환한다. 이관본만 핀과 다르면 종료 코드 1을 반환한다.

CI는 `BLUEPRINT_SOURCE=pinned`로 실행한다. 설계 편집 중인 로컬에서도 `BLUEPRINT_SOURCE=pinned make ci-round IR=0`으로 같은 검사를 실행할 수 있다. 원천이 없는 체크아웃은 자동 모드에서도 핀을 검증한다. `make sync-postgres`와 `api/sync.sh`는 원천에서 이관본과 핀을 갱신한다.

각 회차의 `phase-timings.jsonl`에는 단계 이름, 단조 시계 기준 경과 밀리초, 종료 코드가 기록된다. 독립 `make lint vet`의 계측 파일은 `CI_TIMINGS_FILE`로 지정할 수 있다. 린터 설치와 각각의 분석 시간을 따로 기록한다.

## 병렬 실행과 증거

`make -j4 ci-pr`은 `scripts/ci/jobs.json`의 IR-0 공통 잡을 실행한다. 통합 배치에서는 govulncheck와 SBOM을 야간·RC에 실행한다. `make -j4 ci-round IR=N`은 누적 통합 잡을 추가한다. 각 로컬 실행은 일반 잡을 최대 3개, 실환경 잡을 최대 1개 동시 실행한다. `make ci-serial IR=N`과 GitHub의 Serial CI comparison 워크플로에서 직렬 결과를 비교할 수 있다.

계획 잡은 Go 빌드 캐시를 복원하지 않는다. 계약 잡은 공통 집계에서 요구하는 생성물 잡과 재생성 검사를 나누어 실행한다. 계획은 기준 SHA, Go 버전, 도구 핀, 잡 목록과 단위 race 샤드를 기록한다. 네 샤드는 이전 통과 실행의 패키지별 p75 소요 시간으로 배정하고 각 패키지를 한 번씩 실행한다. 시험 수·atomic 커버리지와 PostgreSQL 및 k3s 증거는 `ci-required`에서 합친다. 실패·취소·미실행·증거 누락과 다른 시도의 증거를 허용하지 않는다. GitHub에서 재시도할 때는 모든 잡을 다시 실행한다.

같은 Actions 실행의 계획·잡·빌드 산출물은 실행 ID로 이름을 고정한다. 실패 잡만 재실행하면 그 잡의 증거를 교체하고, 집계기는 이전에 통과한 잡의 증거를 같은 계획 해시와 커밋에 대조한다. `ci-aggregate-<시도>` 아티팩트의 `results.json`에 개별 게이트 실행 시간이 들어 있다. 체크아웃·러너 준비·캐시·증거 업로드를 포함한 벽시계는 Actions 잡 타임라인에 있다. 각 잡의 `phase-timings.jsonl`과 랩 프로세스 증거에서 내부 병목을 구분할 수 있다.

PostgreSQL 실환경 프로필은 `postgres`(스키마·출시 API·체크포인트 서명 CLI), `postgres-backup`(백업 및 체크포인트 리허설·복원), `postgres-routing`, `postgres-queue`와 R2 세 묶음(`postgres-r2-enrollment`, `postgres-r2-product`, `postgres-r2-route`: 역할·출시 프로세스·Docker 전환)에서 따로 보존한다. R2 묶음은 `test/integration/docker/r2-coverage`의 독립 단계를 `CN_R2_PART`로 나눠 실행하고, `ci-required`가 세 묶음의 에이전트 프로세스 프로필을 합쳐 계측 패키지마다 실행 기록을 요구한다. `CN_R2_PART` 없이 실행하면 모든 단계를 한 러너에서 돈다. RunBuild, CP, k3s 전환 제품 검사도 PostgreSQL 프로필을 제공한다. 라우팅 시험은 에지 전용 gateway·signer 경로도 계측한다. `ci-required`는 모든 등록 PostgreSQL atomic 프로필을 합쳐 80% 기준을 적용하고 PostgreSQL 어댑터·gateway·signer의 증거를 확인한다. `make test-migrations`는 k3s 없이 실행할 수 있는 PostgreSQL 실환경 시험을 직렬로 같은 기준에 대조한다. R2 제품 에이전트·전송 프로필은 전체 핵심 패키지 집계와 `make cover`에 포함한다.

고정된 초기 DDL과 후보 SHA의 전체 Goose 이관 결과는 필수 `postgres-equivalence` 잡에서 대조한다. PostgreSQL 18.7의 독립 DB 두 개에 설치 원본과 전체 이관을 각각 적용하고, 이관 버전·스키마·권한·트리거·큐 정책을 비교한다. 차이 또는 증거 누락은 `ci-required`를 실패시킨다. 로컬에서는 `make test-migrations-equivalence`를 실행하면 된다. 후보에 0152 채택 또는 0153 갱신 이관이 아직 없으면 비교용 초기 DDL에서 해당 절만 제외한다. 후보 커밋의 모든 이관은 적용한다.

### 제품 종단 시험

제품 잡은 통합 배치·야간·RC의 참조 시험이다. 잡마다 일회용 VM과 실험 환경을 사용하며, `ci-required`는 잡마다 실제 통과 이벤트와 증거 파일을 요구한다. 잡별 시간 한도는 `jobs.json`에 둔다.

| 잡 | 시험 | 잡 시간 한도 |
|---|---|---:|
| `product-enrollment` | REST 승인부터 에이전트 인증서 발급까지 | 20분 |
| `product-docker` | 실제 DinD의 배포 수명 주기·재시작·첫 배포와 worker 영수증 | 25분 |
| `product-k3s` | 일회용 Gateway에서 롤아웃 수명 주기 | 25분 |
| `product-k3s-transition` | 일회용 Gateway에서 승인된 전환 채택·사용과 제품 PostgreSQL 커버리지 | 25분 |
| `product-k3s-enrollment` | 별도 일회용 Gateway에서 커넥터 등록과 출시 에이전트의 첫 배포 | 25분 |
| `product-runbuild` | 전용 DinD 안의 rootless BuildKit·Distribution과 서명 영수증 | 20분 |
| `product-runtime-e2e` | 출시 스택·노드·빌더 등록과 하네스 단언 (build-boot 바이너리 사용) | 20분 |
| `product-runtime-advisories` | RC 원장의 런타임 셀(`TestRuntimeAdvisories`) | 25분 |
| `product-runtime-e2e-deploy` | RC 원장의 배포 셀(`TestDeployAdvisories`, build-boot 바이너리 사용) | 20분 |
| `product-cp-e2e` | RC 원장의 control-plane 셀과 PostgreSQL 프로필 | 25분 |

k3s 잡은 실행별 kubeconfig를 쓰고 Secrets 저장 시 암호화 활성화를 확인한다. 등록한 커넥터는 출시 `codename-agent`로 클러스터 증거를 스스로 증명하고 첫 배포까지 마치며, 이 하위 시험(`CODENAME_TEST_CONNECTOR_FIRST_RELEASE=1`)도 필수다. 저장 암호화 증명 주석은 운영자 몫이라 시험이 일회용 k3s 서버의 암호화 설정 해시로 단다. RunBuild 잡은 고정 digest 이미지를 네트워크 연결이 없는 DinD에 적재한 뒤 실행한다. E2E 잡은 핀된 Goose로 출시 설치 명령을 실행하고, 런타임 셀은 `integration`, CP 셀은 `e2e,integration` 태그로 따로 실행하고 양쪽 모두 RC 원장에 연결된 하위 시험의 통과를 확인한다. `product-runtime-e2e`와 `product-runtime-e2e-deploy`는 스택마다 바이너리를 다시 빌드하지 않고, build-boot 결과가 같은 계획에서 통과했고 바이너리가 build-boot의 `binaries.sha256`과 일치할 때만 `CN_TEST_VM_BINARY_DIR`로 받는다. 하네스는 바이너리를 복사할 때 `CN_TEST_VM_BINARY_SHA256`의 digest와 다시 대조한다. 전체 회차와 실제 VM 시험은 기존 보호 게이트에서 실행한다.

### 러너와 캐시

Go 모듈과 빌드 객체는 별개 캐시다. 객체 키는 OS·아키텍처·Go·러너 이미지·컴파일러·도구 핀·잡 구성을 포함한다. Go가 자체 객체 키로 race·빌드 태그를 구분한다. golangci-lint와 Staticcheck 분석 캐시는 도구 핀과 린터 설정을 키에 포함한다. PR은 캐시를 복원한다. 기본 브랜치만 공유 Go 캐시를 갱신한다. 패키지 시간 이력은 PR이 아닌 Full CI 실행(배치 분기 포함)이 통과하면 그 분기 범위에 저장해 다음 실행의 race 샤드 배정에 쓴다. 모듈·컴파일 객체 시드는 기본 브랜치 예약 실행에서 올린다. Full CI gates의 `cache_only=true` 수동 실행으로 기본 브랜치의 캐시를 준비할 수 있다. 이전 러너의 캐시와 GitHub-hosted 캐시는 키를 분리한다. Linux 린터는 고정 릴리스와 SHA-256을 대조해 설치한다.

GitHub-hosted 런타임은 공개 저장소 표준 x64 Linux VM을 사용하며 현재 GitHub 문서상 4 vCPU·16 GB RAM이다. 비공개 저장소의 표준 러너는 같은 라벨에 다른 자원·과금 정책이 적용된다. 일반·실환경 잡은 GitHub의 동시 실행 한도 내에서 각자 실행된다. Docker가 핀 버전과 다르면 러너 VM에서 별도의 socket·storage를 가진 핀 데몬을 띄우고 종료 후 정리한다. 호스트 k3s 검증에 필요한 핀 k3s도 일회용 VM에서 준비한다. [GitHub-hosted 러너 사양](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)

Gateway와 Ingress 워크플로 잡은 `make ci-k3s-profile`을 거쳐 `make test-k3s-gateway`와 `make test-k3s-ingress`를 실행한다. 두 잡은 독립 클러스터를 만들며 Gateway에 제한 자격 스모크가 포함된다. CI는 `overlayfs`를 사용한다. 외부 러너 파일시스템도 overlay인 경우에는 일회용 k3s 컨테이너의 `/var/lib/rancher/k3s`에 한도가 있는 tmpfs를 직접 붙인다. `scripts/ci/prepare-runner k3s-images <경로>`는 핀 이미지와 CoreDNS·Pause를 플랫폼별 OCI 아카이브로 만든다. Full CI는 `k3s-images` 잡이 실행마다 한 번 아카이브를 만들거나 캐시(키는 해당 이미지 핀만의 해시)에서 복원해 아티팩트로 넘기고, 일회용 k3s 잡은 이를 내려받는다. 아카이브는 쓰기 전마다 tar를 끝까지 읽고 모든 blob의 digest, 핀 manifest의 이름, config·레이어 존재를 확인한다. 준비는 이미지마다 콘텐츠를 다시 받는 지수 백오프 재시도를 하고, 그래도 실패하면 새 containerd로 준비 전체를 한 번 더 한다. 시험 실패는 재시도하지 않는다. 별도로 준비한 자료는 `CODENAME_K3S_IMAGE_ARCHIVE_DIR`로 전달한다.

일회용 프로필은 클러스터를 띄우기 전에 Go 시험 실행 파일을 만들고 그대로 실행한다. `k3s.prepare-go`는 빌드 시간을 기록한다. 전체 Gateway·Ingress 검증은 VM에서 최대 480초를 배정하며 제품 잡과 성능 프로필은 기존 한도를 적용한다. CI가 띄운 일회용 클러스터는 Traefik의 기존 Service를 유지하고 검증 요청만 별도 NodePort 서비스를 거쳐 VM loopback으로 연결한다.

IR-3 이상 보호 후보의 참조 호스트는 `CI_PROFILE=protected make test-k3s-host`가 `CODENAME_HOST_KUBECONFIG`의 클러스터를 확인한다. 호스트 잠금은 이 호출과 해당 참조 환경을 쓰는 야간 잡 안에서만 사용한다.

## 회차별 통합 시험

`make ci-round IR=N`은 IR-0 공통 게이트에 IR-1부터 지정 회차까지의 통합 시험을 추가한다. `round-suites.json`은 청사진 시험 ID, 소유 경로, 필요한 실환경을 연결한다. 등록된 경로에 시험 파일이 없으면 `미구현`으로 보고하고 해당 회차를 실패시킨다. `required`에 지정한 시험과 하위 시험은 통과 이벤트를 남겨야 한다. PostgreSQL 배정에는 IR6-B-01 패리티와 승인 만료·자기 승인 거부 검사가 포함된다. 새 `test/integration` 패키지가 배정 없이 추가되어도 실패한다. 통합 배치는 IR-0을 유지하고 야간 예약 실행은 매일 03:42 KST에 IR-6까지의 선언된 시험을 검사한다. 수동 야간 실행은 회차를 직접 선택하거나 `auto`로 시험 경로가 모두 있는 최고 연속 회차를 진단한다. RC는 필요한 회차를 직접 지정한다. RC에서 지정한 회차의 미구현 셀도 실패한다.

병렬 증거의 `jobs/<잡 ID>/round-suites.json`에서 배정별 상태와 소요 시간을 확인한다. 각 시험의 출력, Go 이벤트, 프로세스·임시 디스크 계측은 같은 디렉터리에 둔다. PostgreSQL과 DinD는 testkit의 실행 라벨로 컨테이너 계측과 잔여 자원도 확인한다. 호스트와 일회용 k3s, Traefik은 각 픽스처의 정리 검사를 사용한다. k3s 프로필 실행에는 Helm, jq, curl, OpenSSL도 필요하다.

통합 배치는 IR-0 잡과 함께 `round-suites.json`에서 `batch`로 지정한 회차 잡을 실행한다. `ir6-agentupgrade`는 고정 cosign과 시험 임시 키로 출시 빌드의 서명된 소스 증거를 검증한다. 서명과 검증은 로컬 파일만 사용하며, 필수 시험 또는 하위 시험을 건너뛰면 잡이 실패한다.

`ir6-e2e`는 공유 k3s OCI 아카이브를 검증하고 러너의 시험용 Docker 엔진에 고정 BuildKit·DinD 이미지를 적재한다. 호스트 k3s는 네임스페이스 스모크에 쓰며, Gateway 원장 셀은 일회용 프로필에서 실행한다. 원장은 현재 SHA의 출시 번들을 일회용 Cosign 키로 서명하고, 별도로 `41a8e62a` 에이전트를 출시 빌드 플래그로 만들어 업그레이드 대상으로 쓴다. CI 잡의 90분 한도는 기존 원격 RC 56분 28초에 세 Gateway 그룹의 로컬 실행 약 13분과 빌더 셀·후보 번들 준비 시간을 더한 여유다. 셀 기한과 판정은 원장이 정한다.

RC v0.1 원장 완료는 `ci-job-ir6-e2e-<run id>` 아티팩트의 `ir6-e2e.log`에 있는 `RC 원장 ready=True, 셀 343/343, 권고 96/96`과 `ir6-e2e-evidence/run.*/rc-security.json`에서 확인한다. 이 JSON에서 `security_gate.exit_code`와 `k_gateway_lab.exit_code`는 0이며 `private_artifact.status`는 `passed`여야 한다. E2E 시나리오 판정은 같은 디렉터리의 `e2e-results.json`에 있다.

큐의 `TestCrashedConsumerChild`는 `TestDispatcherConformance`가 직접 띄우고 종료를 관측하는 자식 프로세스 진입점이다. 독립 실행 목록에서 이 진입점 하나를 제외하며, 상위 시험과 하위 단언의 skip은 모두 실패로 처리한다.

IR-3은 DinD의 실제 IR3-D-01·CT-VOL-01과 단절·패킷 손실·응답 지연·프로세스 종료, 에지의 CT-HC-01, 보호 후보의 호스트 Gateway와 일회용 Ingress·Gateway, Swarm 미지원 계약을 검사한다. `make test-docker`와 `make test-k3s`는 같은 배정 파일에서 해당 실험을 선택한다. `ci-round IR=3`부터는 race 증거에 Docker·Kubernetes·Traefik 어댑터와 inventory의 개별 80% 커버리지가 있는지 별도로 판정한다.

호스트 k3s 랩은 `${CODENAME_LAB_LOCK_DIR:-/tmp}/codename-k3s-host.lock`에서 Linux `flock`을 사용한다. 호스트의 모든 사용자와 체크아웃이 같은 경로를 사용해야 한다. 파일을 권한 `0666`으로 원자적으로 생성하고, 실행이 끝나도 같은 inode를 사용하도록 유지한다. 경로를 바꿀 경우 모든 랩 사용자가 접근할 수 있는 로컬 디렉터리를 지정한다. `CODENAME_LAB_LOCK_TIMEOUT`의 기본값은 600초이며, 시간 초과 시 옆 파일에서 활성 보유자의 PID와 실행 ID를 확인한다. 외부 `flock`이 잡은 잠금은 커널에서 확인할 수 있는 PID를 보고한다. 이 경로에 대한 잠금은 각 게이트가 직접 관리한다.

호스트 프로필은 공유 잠금 아래에서 준비 상태를 확인하고 시험과 정리까지 잠금을 유지한다. 공유 사전 요건이 빠졌을 때에는 공유 잠금을 먼저 놓고 단독 잠금 아래에서 다시 확인한 뒤 설치한다. 공유 cert-manager와 Gateway API 번들은 개별 실행이 제거하지 않는다. 기존 k3s Helm이 관리하는 Gateway API 번들의 버전은 호스트 관리자가 맞춘다. 이 잠금 도입 전 체크아웃은 고정 이름의 cert-manager CRD를 자체 설치하므로, 해당 호스트의 랩 체크아웃을 먼저 갱신한 뒤 최초 공유 설치를 실행한다.

통합 배치의 `make test-k3s-gateway`와 `make test-k3s-ingress`는 각각 `test/integration/kubernetes/run.sh isolated gateway`, `test/integration/kubernetes/run.sh isolated ingress`를 실행한다. `make test-k3s`는 두 일회용 프로필을 실행한다. 각 잡은 실행 ID가 포함된 Docker 컨테이너와 네트워크, 자동 할당된 loopback API 포트와 새 kubeconfig를 사용한다. Node Ready, CoreDNS 배포 가용성, 실제 DNS 조회를 확인하고 Gateway 프로필에서는 GatewayClass Accepted와 Gateway Programmed를 기다린다. 기동과 정리를 합쳐 300초 예산을 적용한다.

`CODENAME_INTEGRATION_RUN_ID`는 생략 시 무작위로 생성되며, 명시할 때는 소문자 영문·숫자 6~16자다. `CI_EVIDENCE_ROOT`는 Make 타깃의 증거 상위 경로다. 직접 실행하는 단일 프로필은 `R3B_COVERPROFILE`에 atomic 커버리지를 기록할 수 있다. 준비된 러너의 `CODENAME_K3S_IMAGE_ARCHIVE_DIR`를 지정하면 검증된 OCI 이미지 tar를 새 클러스터의 런타임에 적재한다. 여기에는 CoreDNS와 Pod sandbox 이미지도 포함할 수 있다. `CODENAME_K3S_SNAPSHOTTER`로 `overlayfs` 또는 `native`를 지정할 수 있다. 생략하면 러너의 `K3S_SNAPSHOTTER`를 따르고, 둘 다 없으면 `overlayfs`를 사용한다.

`CI_PROFILE=protected make test-k3s-host`는 참조 호스트의 제한 자격과 Gateway 증거를 생성한다. 참조 kubeconfig는 `CODENAME_HOST_KUBECONFIG`로 지정할 수 있으며 기본값은 `/etc/rancher/k3s/k3s.yaml`이다. `make ci-pr`과 `CI_PROFILE=pr make ci-round IR=N`은 공유 호스트를 사용하지 않는 공통 PR 게이트를 실행한다. 보호 후보의 기본 `make ci-round IR=N`은 호스트 증거와 지정 회차까지의 통합 게이트를 요구한다.
