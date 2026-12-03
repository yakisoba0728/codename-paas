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

VM 설치 드라이버는 격리 인프라 러너 관리자가 제공하는 실행 파일의 절대 경로다. 고정 argv는 `<실행 ID> <standard|evaluation> <prepare|install-and-verify|cleanup>`이다.

- `prepare`: 실행 ID 전용 새 VM을 준비한 뒤 `{"fresh_vm":true}`를 반환한다.
- `install-and-verify`: 설치 명령을 실행하고 실제 첫 관리자 세션과 공개 관리 포트를 확인한 뒤 `{"first_admin_session":true,"public_management_ports":0}`을 반환한다.
- `cleanup`: 부분 준비 실패 뒤에도 그 실행 ID의 리소스를 정리하고 `{"removed":true}`를 반환한다.

준비·정리 시간을 제외하고 프로필별 10건의 nearest-rank p90을 잰다. 시험 실행 ID와 요약 증거만 아카이브한다.

`dist/ci/run.*/`에는 다음이 남는다.

- 시나리오 상태, 커밋, 정리 결과
- Go 시험 이벤트
- 라우트의 세대와 응답 리비전
- 20 RPS 원시 요청
- 장애 주입과 연속 20개 정상 응답
- 설치 사전 검사와 선택 VM 설치 측정치
- E2E-25의 픽스처·API 로그

로컬 Traefik 측정은 외부 HTTPS 출시 SLO 가운데 라우트 적용과 관측 부분을 다룬다. CP 작업과 Docker 배치의 준비·드레인은 기존 DinD 롤아웃 시험으로 실행한다. RC 권고 원장의 상태는 권고별 필수 지원 셀의 후보 증거가 있어야 합격으로 판정할 수 있다.
