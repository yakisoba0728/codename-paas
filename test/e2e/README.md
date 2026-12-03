# 종단 간 하네스

`make test-e2e`는 Linux 비루트 러너에서 CP 네 역할, CLI, 에이전트, stdio MCP를 빌드하고 실행한다. PostgreSQL, DinD, 호스트 k3s는 기존 통합 하네스를 사용한다. `e2e,integration` 태그가 붙은 Go 조립기는 제품의 REST와 Traefik 구현을 독립 프로세스에서 구동한다. Docker는 로컬 소켓, 관리 리스너는 loopback, k3s 관측은 단기 ServiceAccount를 사용한다.

API 프로세스 시험은 기존 PostgreSQL 게이트를 재사용해 로컬 일회 승인, MFA, 작업 조회 권한과 감사 트랜잭션을 관측한다. 조립형 REST 경계는 인증 입력에 시험용 판단을 주입해 CLI 상태 응답과 미개방 조직 목록의 REST·CLI·MCP 오류 및 요청 ID를 비교한다. 각 여정은 시나리오 원장에 누락된 진입점과 의존 회차를 기록한다. 실환경 부속 시험의 통과와 전체 여정의 통과는 별도 필드로 기록한다.

| 실행 입력 | 적용 |
|---|---|
| `CODENAME_E2E_K3S_ROUTES=1` | 별도 k3s의 Ingress·Gateway 및 TLS 런타임 시험 |
| PostgreSQL 18의 `pg_dump`와 `pg_restore` | 격리 PostgreSQL 백업·복원 및 이력 역행 관측 |
| `CODENAME_E2E_VM=1`, `CODENAME_E2E_VM_INSTALL_DRIVER` | 참조 VM 설치 측정 |
| `CODENAME_E2E_CLOUDFLARE=1`, `CODENAME_E2E_TAILSCALE=1`, `CODENAME_E2E_VM=1` | E2E-24의 필수 옵트인. 현재는 공급자 계약과 로컬 Traefik 경계까지 관측 가능 |

VM 설치 드라이버는 격리 인프라 러너 관리자가 제공하는 실행 파일의 절대 경로다. 고정 argv는 `<실행 ID> <standard|evaluation> <prepare|install-and-verify|cleanup>`이다. `prepare`는 실행 ID 전용 새 VM을 준비한 뒤 `{"fresh_vm":true}`를 반환한다. `install-and-verify`는 설치 명령을 실행하고 실제 첫 관리자 세션과 공개 관리 포트를 확인한 뒤 `{"first_admin_session":true,"public_management_ports":0}`을 반환한다. `cleanup`은 부분 준비 실패 뒤에도 그 실행 ID의 리소스를 정리하고 `{"removed":true}`를 반환한다. 준비·정리 시간을 제외하고 프로필별 10건의 nearest-rank p90을 잰다. 시험 실행 ID와 요약 증거만 아카이브한다.

`dist/ci/run.*/`에는 시나리오 상태·커밋·정리 결과, Go 시험 이벤트, 라우트의 세대와 응답 리비전, 20 RPS 원시 요청, 장애 주입과 연속 20개 정상 응답, 설치 사전 검사와 선택 VM 설치 측정치를 남긴다. 로컬 Traefik 측정은 외부 HTTPS 출시 SLO의 일부인 라우트 적용과 관측을 다룬다. CP 작업과 Docker 배치의 준비·드레인은 기존 DinD 롤아웃 시험으로 실행한다. RC 권고 원장의 상태는 권고별 필수 지원 셀의 후보 증거가 있어야 합격으로 판정할 수 있다.
