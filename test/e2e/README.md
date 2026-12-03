# 종단 간 하네스

`make test-e2e`는 Linux 비루트 러너에서 CP 네 역할, CLI, 에이전트, stdio MCP를 빌드하고 실행한다. PostgreSQL, DinD, 호스트 k3s는 기존 통합 하네스를 사용한다. `e2e,integration` 태그가 붙은 Go 조립기는 제품의 REST와 Traefik 구현을 독립 프로세스에서 구동한다. Docker는 로컬 소켓, 관리 리스너는 loopback, k3s 관측은 단기 ServiceAccount를 사용한다.

API 프로세스 시험은 기존 PostgreSQL 게이트를 재사용해 로컬 일회 승인, MFA, 작업 조회 권한과 감사 트랜잭션을 관측한다. 조립형 REST 경계는 인증 입력에 시험용 판단을 주입해 CLI 상태 응답과 미개방 조직 목록의 REST·CLI·MCP 오류 및 요청 ID를 비교한다. 실환경 부속 시험의 통과와 전체 여정의 통과는 별도 필드로 기록한다.

## E2E-25 여정

`e2e-25` 점검(`parity.py`)은 출시 `codename-server --role api`, `codename` CLI, `codename mcp serve`를 실제 프로세스로 띄운다. `TestServeControlPlane` 픽스처는 격리 PostgreSQL에 역할·마이그레이션·설치 행·일회 설정 토큰을 준비하고 API 입력 파일을 쓴다. 아직 REST로 열리지 않은 프로젝트·환경·앱·리비전·배치는 픽스처가 한 트랜잭션으로 시드한다.

여정은 다음 순서로 진행한다.

1. 유닉스 소켓 초기 승인, 로그인 MFA, 동작별 step-up으로 사람 세션과 AI 토큰 두 개를 발급한다.
2. 같은 입력으로 REST·CLI·MCP를 호출해 다음을 비교한다.
   - 응답 본문. MCP는 비신뢰 블록의 출처 레이블만 다를 수 있다.
   - 문제 코드와 상태, 서로 다른 요청 ID
   - 작업 수
   - 표면별 감사 행. 허용은 `audit_events`, 계획 서비스의 거부는 `installation_audit`에 남는다.
3. 다음 단계를 차례로 확인한다.
   - 조회와 범위 밖 거부
   - 보호 환경 배포 계획과 멱등 재생
   - 승인 없는 적용과 오래된 `If-Match`. CLI는 서버 호출 전에 로컬에서 거부한다.
   - 사람 승인·거부와 AI 자격의 승인 거부
   - 승인된 적용과 재생, 거부된 계획
   - 비보호 환경 되돌리기와 AI 동시 작업 상한
   - 조직 AI 쓰기 중지
   - 토큰 폐기

AI 쓰기 중지(`disableAI`·`enableAI`)는 REST가 열리기 전이라 픽스처가 조직 행을 바꾼다. 중지 중에는 쓰기 계획을 조회해도 원래 쓰기 동작으로 다시 인가되므로 `E-AI-001`이 된다. 중지는 동시 작업 상한보다 먼저 판정된다.

준비 조건은 기다림으로만 맞춘다. 고정 sleep이나 재시도로 실패를 덮지 않는다. TOTP는 서버가 받아들이는 다음 시간 창이 열릴 때까지 기다린다. 실행 시간은 약 140초이고 대부분 TOTP 대기다. 설정 토큰, 비밀번호, TOTP 비밀, 세션, 증명, AI 토큰, 복구 코드는 모든 응답, CLI 출력, API 로그, 감사 행에서 카나리로 검사한다.

`python3 -E -B test/e2e/run.py <증거 디렉터리> e2e-25`처럼 두 번째 인수에 쉼표로 구분한 점검 이름을 주면 그 점검과 정리 점검만 실행한다. k3s 점검을 고르지 않으면 정리 점검은 k3s 네임스페이스를 조회하지 않는다.

## RC 권고 바인딩

`TestCriticalAdvisories`(`advisory_*_test.go`)는 RC 보안 원장(`test/security/rc`)이 E2E·CH 시나리오에 건 Critical 권고의 v0.1 CP 셀을 하위 시험 하나씩으로 재현한다. 하위 시험 경로 `TestCriticalAdvisories/<시나리오>/<권고>/v0.1_CP`가 `cases.json`의 `test` 값이다.

- 한 설치에 두 조직을 시드한다. 공격 조직의 관리자 MFA 세션, 프로젝트 범위 AI 토큰, 조회 PAT로 피해 조직의 자원과 범위 밖 자원을 겨냥한다.
- 하위 시험은 같은 요청 형태의 정상 대조를 먼저 통과시킨 뒤, 공격 형태마다 정확한 상태와 문제 코드를 단언한다. 다른 조직의 자원을 가리킨 요청은 없는 자원을 가리킨 쌍 요청과 같은 응답이어야 한다.
- 공격 전후로 다음이 그대로인지 확인한다.
  - 피해 조직의 조직 표 행
  - 공격 조직의 행 수
  - 설치 소유자·사용자·멤버십
- 심은 비밀과 자격이 응답과 API 로그에 없는지도 확인한다.
- API 역할은 `codename-server`와 같은 진입점으로 시험 프로세스 안에서 돈다. PostgreSQL은 기존 통합 게이트를 쓴다(`CODENAME_TEST_POSTGRES=1`, `TESTCONTAINERS_RYUK_DISABLED=true`).
- 런타임 셀(워커·게이트웨이·서명기·에이전트 실행)은 이 시험에 바인딩하지 않는다.

`CN_RC_OBSERVATIONS=<파일>`을 주면 하위 시험별 요청·응답 관측을 JSON Lines로 남긴다.

## 시나리오 원장

`scenarios.py`는 06 §6.1의 E2E-01~29와 §6.3의 CH-01~26을 담는다. 각 항목에는 다음이 있다.

- 첫 RC
- 부분 점검
- 여정 점검
- 미노출 REST 작업 ID
- REST 외 차단 단위
- 남은 단언
- 옵트인

`run.py`는 `internal/cp/rest/exposure.yaml`과 대조해 아직 열리지 않은 작업만 `blocked_by.rest`에 남긴다. 새로 열린 작업은 `exposed_rest`에 기록해 활성화 후보로 표시한다. 상태는 다음과 같다.

| 상태 | 뜻 |
|---|---|
| `passed` | 여정 점검이 통과했고 차단 항목이 없다 |
| `partial` | 여정 점검은 통과했지만 남은 단언이 차단 항목을 기다린다. CH는 부분 시험 근거만 있다 |
| `skipped` | 부분 점검만 있거나 여정 점검에 옵트인이 필요하다 |
| `missing` | CH 주입과 합격 기준을 덮는 시험이 없다 |
| `deferred` | 첫 RC가 현재 범위(`v0.1`) 뒤다 |
| `failed` | 연결된 점검이 실패했다 |

부분 시험의 통과는 여정 통과로 올리지 않는다. 결과는 `e2e-results.json`의 `scenarios`와 `chaos`에 남는다.

| 실행 입력 | 적용 |
|---|---|
| `CODENAME_E2E_K3S_ROUTES=1` | 별도 k3s의 Ingress·Gateway 및 TLS 런타임 시험 |
| PostgreSQL 18의 `pg_dump`와 `pg_restore` | 격리 PostgreSQL 백업·복원 및 이력 역행 관측 |
| `CODENAME_E2E_VM=1`, `CODENAME_E2E_VM_INSTALL_DRIVER` | 참조 VM 설치 측정 |
| `CODENAME_E2E_CLOUDFLARE=1`, `CODENAME_E2E_TAILSCALE=1`, `CODENAME_E2E_VM=1` | E2E-24의 필수 옵트인. 현재는 공급자 계약과 로컬 Traefik 경계까지 관측 가능 |

VM 설치 드라이버는 격리 인프라 러너 관리자가 제공하는 실행 파일의 절대 경로다. 고정 argv는 `<실행 ID> <standard|evaluation> <prepare|install-and-verify|cleanup>`이다. `prepare`는 실행 ID 전용 새 VM을 준비한 뒤 `{"fresh_vm":true}`를 반환한다. `install-and-verify`는 설치 명령을 실행하고 실제 첫 관리자 세션과 공개 관리 포트를 확인한 뒤 관리 세션과 외부 경로 관측에 필요한 접속 정보를 반환한다. `cleanup`은 부분 준비 실패 뒤에도 그 실행 ID의 리소스를 정리하고 `{"removed":true}`를 반환한다. 준비·정리 시간을 제외하고 프로필별 10건의 nearest-rank p90을 잰다. 시험 실행 ID와 요약 증거만 아카이브한다.

`dist/ci/run.*/`에는 시나리오 상태·커밋·정리 결과, Go 시험 이벤트, 라우트의 세대와 응답 리비전, 20 RPS 원시 요청, 장애 주입과 연속 20개 정상 응답, 설치 사전 검사와 선택 VM 설치 측정치를 남긴다. 로컬 Traefik 측정은 외부 HTTPS 출시 SLO의 일부인 라우트 적용과 관측을 다룬다. CP 작업과 Docker 배치의 준비·드레인은 기존 DinD 롤아웃 시험으로 실행한다. RC 권고 원장의 상태는 권고별 필수 지원 셀의 후보 증거가 있어야 합격으로 판정할 수 있다.

### 성능 타깃

| 타깃 | 관측 및 합격선 |
|---|---|
| `make test-perf-edge` | Traefik HTTPS에서 20 RPS·전환 10회·오류 0. 라우트 게시부터 이전 응답이 끝날 때까지와 드레인 종료 시각을 기록한다. 명시적 라우트 복귀 10회 p95 ≤ 60초, 실제 Traefik 백엔드 제외 ≤ 15초, 정상 응답 ≤ 30초 |
| `make test-perf-dind` | 독립 DinD 두 노드에서 배치·전환·드레인 10회, 20 RPS 오류 0, 이전 정상 digest 복귀 ≤ 60초 |
| `make test-perf-cp` | 비계측 바이너리의 관리 리스너·소켓과 DB 연결 준비를 확인한다. 냉기동 2초 유휴와 마지막 로그인 뒤 60·120·180·210초의 역할별 VmRSS·Pss 및 호스트 부하를 기록한다. 운영 역할 네 개가 모두 조립된 빌드에서만 RSS 합계 최고값 ≤ 200 MiB를 판정한다. 운영 경로 미조립 빌드는 API·worker 진단을 남긴다. 같은 절차의 부분 합이 200 MiB를 넘으면 하한 초과로 실패한다. GC는 로그인 완료의 트레이스 위치부터 확인한다. 냉기동과 로그인 후 RSS 최고값을 각각 보존하며 유휴 기준 확정은 IR-2 D에서 맡는다 |
| `make test-perf-queue` | 디스패처 구성요소 적합성. QR-02의 접수 ID·실제 리소스 대조는 별도로 수행한다 |
| `make test-perf-revocation` | 작업·스트림 폐기 회귀 및 열린 스트림 60초 이내 차단 (QR-14 일부) |
| `make test-perf-k3s-gateway` / `make test-perf-k3s-ingress` | 기존 일회용 클러스터에 핀 이미지 적재. HTTPS 응답의 인스턴스를 Service 소유 EndpointSlice와 Deployment가 소유한 준비 Pod의 실제 digest로 검증 |
| `make test-perf-mixed` | DinD+k3s 및 인메모리 상태 전이 진단. QR-12의 참조 VM·합성 제어면 스트레스는 미측정 |
| `make nightly-perf-onboarding` | 새 참조 VM에서 프로필별 10회, 설치 p90 ≤ 300초, 첫 외부 HTTPS 배포 p90 ≤ 900초 |
| `make nightly-perf-outage` | CP 업무·관리 중단 상태에서 외부 HTTPS 30분, 기존 앱 가용성 ≥ 99.9% |

빌드 ID별 OCI manifest digest는 `tools/versions.lock`의 `fixture-image`에 고정한다.
`python3 -B test/e2e/revision_image.py <기존 출력 디렉터리>`로 빌드하면 고정 도구 체인과 정규 OCI 아카이브를 사용하고 digest 불일치 시 중단한다.
앱은 빌드 ID, `FIXTURE_MARKER`, 호스트 이름을 응답 헤더로 돌려준다. 배포 기록의 리비전 ID와 이미지는 하네스가 비교한다.
QR-07 에지 장애 주입은 현재 실행당 1회다. 연속 정상 응답 조건은 50ms 간격의 정상 HTTPS 응답 20개다. 시간을 처음 정상 응답과 확정 시점으로 나누어 남긴다.

야간 VM 드라이버의 `prepare`에는 `os_image_digest`, `vcpus`, `memory_mib`, `network`, `image_cache`, `dns_preparation` 필드가 필요하다. 표준 및 평가 프로필을 각각 준비한다.
`guide-and-deploy`는 가이드 준비부터 레지스트리·DNS·GitHub App 연결 및 배포까지 실행한다. `prepare-outage`는 기존 공개 앱을 준비한다.
두 명령은 독립 관측용 `url`, 선택 `ca_file`, `revision_id`, `fixture`를 반환한다.
참조 앱은 `build`, `marker`, `digest`, `runtime`과 함께 Docker의 실행 라벨 `run_id` 및 `container_ids`, 또는 Kubernetes의 `kubeconfig`, `namespace`, `service`, `deployment`, `deployment_uid`를 반환한다.
표지가 없는 평가자 앱은 `fixture: false`와 `active_revision`을 반환한다. `active_revision`은 제품에서 확인한 뒤 기록한다.
게이트 JSON과 원시 이벤트는 `CI_EVIDENCE_ROOT`의 실행별 디렉터리에 보존한다.

에지 성능 프로필은 새 Docker 컨테이너의 readiness, Traefik 전환, 이전 컨테이너의 정상 종료를 차례로 관측한다. 제품 REST 작업 접수 및 디스패치가 필요한 출시 QR-04·05는 별도로 판정한다. `route_restore_p95_s`는 Traefik 구성요소 복귀 시간이다. k3s 성능 프로필은 일회용 클러스터 준비 시간과 Service 선택자 변경부터 연속 정상 응답 및 이전 Pod 삭제까지를 따로 기록한다.

VM 관리 상태 관측에는 신뢰 가능한 `url`, 선택적 `ca_file`, 실험용 `token`을 받는다. 설치 드라이버는 `session_probe`와 외부 관측기의 `public_management_probes`를 반환한다. 장애 준비에는 `management_probe`와 시험 전용 쓰기 요청의 `write_probe`가 필요하며, 후자는 `body`를 추가로 제공한다. `restore-cp` 이후 관리 세션과 앱 HTTPS를 다시 검사한다. 고정 OS와 일회용 인스턴스의 시초 상태는 실험 제공자의 별도 증거가 필요하다.

성능 게이트는 실행 시작과 종료의 후보 SHA와 작업 트리를 대조하며 샘플링 중 1분 부하가 48을 넘은 결과를 거부한다. 공유 Docker 데몬에는 잠금 파일과 일치하는 픽스처 이미지를 캐시한다.

성능 결과는 `component`(랩 구성요소 통과), `lab`(진단 기준 충족), `vm-candidate`(후보 VM 관측), `failed`(적격 실행에서 단언 실패), `unmeasured`(미측정)를 구분한다. 준비 실패는 실행 상태와 원인에 별도로 기록한다. 출시 판정은 동일 SHA 서명 아티팩트 digest와 VM 증거를 대조하는 RC 단계에서 수행한다. QR-04의 k3s 전환 1회는 달성 19.8 RPS를 검사하고 전환 지표를 남긴다. QR-04 판정은 미측정이다. 이전 후보의 QR-08 결과는 가짜 설치 호스트 구성요소 시험이었다. E2E-18은 업그레이드 조립과 참조 VM이 제공될 때까지 `skipped`다.

DinD 최초 단언 실패와 조사 실행은 분리한다. 동일 후보 SHA와 증거 루트의 최초 실패를 `first-failure/`에 고정하고, 통과한 재실행은 조사 결과에 기록한다. 과거 최초 실패와 7일 격리의 소유자·만료일·대체 관측은 `dind-quarantine.json`에 기록한다. 격리 기간의 `make nightly-perf-dind`는 상주 릴레이 측정을 계속 수행한다. `CODENAME_DIND_COMPARE_EXEC=1`은 기존 요청별 Docker exec 경로를 조사할 때만 사용한다.
