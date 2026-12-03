# 종단 간 하네스

`make test-e2e`는 Linux 비루트 러너에서 CP 네 역할, CLI, 에이전트, stdio MCP를 빌드하고 실행한다. PostgreSQL, DinD, 호스트 k3s는 기존 통합 하네스를 사용한다. `e2e,integration` 태그가 붙은 Go 조립기는 제품의 REST와 Traefik 구현을 독립 프로세스에서 구동한다. Docker는 로컬 소켓, 관리 리스너는 loopback, k3s 관측은 단기 ServiceAccount를 사용한다.

API 프로세스 시험은 기존 PostgreSQL 게이트를 재사용해 로컬 일회 승인, MFA, 작업 조회 권한과 감사 트랜잭션을 관측한다. 조립형 REST 경계는 인증 입력에 시험용 판단을 주입해 CLI 상태 응답과 미개방 조직 목록의 REST·CLI·MCP 오류 및 요청 ID를 비교한다. 각 여정은 시나리오 원장에 누락된 진입점과 의존 회차를 기록한다. 실환경 부속 시험의 통과와 전체 여정의 통과는 별도 필드로 기록한다.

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
| `make test-perf-cp` | A는 역할 준비 후 2초, B·C는 사용 묶음의 마지막 응답 후 10초·200초에 시작한다. 각 구간에서 같은 300ms 칸의 역할별 프로세스 VmRSS를 합한 표본 5개 중 최고를 판정한다. PostgreSQL의 모든 postgres PID도 같은 칸에서 별도 합산한다. CP ≤ 200 MiB, PostgreSQL ≤ 256 MiB, B−A API 증가 ≤ 16 MiB를 검사한다. 부분 합 한도 초과도 실패다. |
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

`make ci-performance PERF_PROFILE=<profile>`은 Runquill에서 성능 프로필 한 건을 실행한다. `make ci-performance-nightly`는 DinD 전용이며 격리 기간에도 실행한다. 두 대상은 Python 종료 코드 0을 통과로, 1을 실패·무효·격리·건너뜀으로 전달한다. Make는 실패를 2로 반환한다. `test-perf-*`와 `nightly-perf-*`의 직접 실행은 로컬 진단이다.

Runquill은 후보 SHA와 프로필을 키로 실행을 직렬화하고 이전 증거를 보존한다. 최초 실행만 `CN_PERF_ATTEMPT=1`과 `CN_PERF_PREVIOUS_SHA256=first`로 시작한다. 이후에는 키별 연속 실행 번호 `CN_PERF_ATTEMPT`, 이전 `performance-receipt.json`의 경로 `CN_PERF_PREVIOUS_RECEIPT`, 같은 파일의 SHA-256 `CN_PERF_PREVIOUS_SHA256`을 전달한다. digest와 실행 번호는 CI가 보존한 메타데이터에서 가져온다. 원장이 없거나 바뀌면 측정을 시작하지 않고 실패한다. 성공·실패와 관계없이 `CI_EVIDENCE_ROOT/perf-*/`를 산출물로 올리고, 승인된 원장 digest와 함께 보존한다. 원장은 후보 SHA·프로필·실행 번호·`performance.json`의 digest·최초 단언 실패를 담는다.

DinD 과거 최초 실패와 7일 격리의 소유자·만료일·대체 관측은 `dind-quarantine.json`에 기록한다. 최초 실패와 같은 SHA의 판정은 격리 종료 뒤에도 유지된다. 야간 예약이 누락되면 미실행으로 기록한다. `CODENAME_DIND_COMPARE_EXEC=1`은 기존 요청별 Docker exec 경로를 조사할 때만 사용한다.

QR-11의 냉기동 창은 역할 준비부터 A 종료까지이고, 사용 뒤 창은 마지막 응답부터 C 종료까지다. 관리자 PostgreSQL 연결은 첫 창 전에 닫고, RSS·Pss는 두 창에서 호스트 procfs로 읽는다. 하네스의 HTTP·DB 요청과 접속, 프로파일 요청, 하네스의 런타임 추적에 나타난 강제 GC·OS 메모리 반환, 기록 경계를 통과하는 시험 훅, 표본 일정과 역할 GC 환경의 위반은 무효로 판정한다. 역할은 운영 Go 런타임 기본값으로 기동한다. 제품 기본 주기 작업과 gctrace는 계속 두며, 제품 로그에 나타난 주기 작업 횟수만 센다. 노드 세션·Git 폴링·레지스트리 GC·백업·알림·업그레이드 일정은 측정을 위해 활성화하지 않는다. 운영 빌드의 최종 판정은 IR-2 D가 맡는다.
