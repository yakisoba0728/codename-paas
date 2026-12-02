# 공개 타깃을 최초 IR-0에서 복사한다. scripts/ci의 대응 점검은 같은 입력과 증거 형식을 사용한다.
.DEFAULT_GOAL := ci-pr

IR ?=
PROVIDER_MODE ?= mock
CI_CHECK := ./scripts/ci/check
BLUEPRINT_DIR ?= $(abspath ../final/blueprint)
PG_TARGETS := sync-postgres check-postgres-source gen-sql check-sql-generated test-migrations ci-pr ci-round cover test-race
CI_TARGETS := ci-preflight lint vet arch-lint test boot-smoke vuln sec build gen generate check-boundaries check-contracts check-generated \
	scan-security test-docker test-k3s test-providers test-regression test-e2e \
	test-upgrade-restore ci-nightly ci-rc ci-clean

export IR PROVIDER_MODE

.PHONY: $(CI_TARGETS) $(PG_TARGETS)

ci-preflight: ## 도구·이미지 버전, 포트, 격리 자원, 자격 모드 사전 검사
lint: ## gofmt·Staticcheck·golangci-lint, 보안 억제 주석·TODO 검사
vet: ## go vet
arch-lint: ## 직접 및 전이 의존 방향 검사
test: ## 전체 단위 시험
boot-smoke: ## 빌드된 세 바이너리의 구성 및 신호 처리 시험
cover: ## 핵심 패키지별 atomic statement 커버리지
vuln: ## govulncheck
sec: ## gosec 전체 high 및 지정 규칙
gen: ## generate 별칭
build: ## go mod verify 이후 모든 패키지와 세 진입점 빌드
generate: ## 고정 생성기로 OpenAPI·protobuf·sqlc·카탈로그를 갱신
check-boundaries: ## go-arch-lint와 배포 바이너리 전이 경계
check-contracts: ## OpenAPI·protobuf 호환성, 예제·표면 패리티, 등록한 DB 표·RLS·권한·뷰 검사
check-generated: ## OpenAPI·protobuf·sqlc·카탈로그 재생성 및 전체 diff
test-race: ## 전체 경합 시험 및 핵심 패키지별 statement 커버리지
scan-security: ## govulncheck·gosec와 배포 SBOM 허용 라이선스
test-docker: ## Docker 단일 셀과 독립 DinD 3개, 라우트 원자 교체
test-k3s: ## 호스트 Gateway와 일회용 k3s의 Ingress·Gateway 참조 조합
test-providers: ## PROVIDER_MODE=mock이 기본. live는 보호된 야간/RC 시험 전용
test-regression: ## SEC-REQ·주입 코퍼스·합성 카나리·경쟁 회귀
test-e2e: ## 현재 회차의 API·CLI·MCP 종단 간 흐름
test-upgrade-restore: ## 이전 아티팩트 업그레이드와 새 CP 복원·재신뢰
ci-pr: ## PR 공통 게이트, 참조 환경 스모크와 후보 증거
ci-round: ## IR=0 빌드·부팅 단위 게이트 (환경 시험은 하네스 합류 시 연결)
ci-nightly: ## 보호된 VM·실계정 공급자·장애 순환과 증거
ci-rc: ## 서명된 후보와 실제 VM 합격 증거의 일치 검사
ci-clean: ## RUN_ID에 결속한 시험 자원 정리와 잔여 자원 보고

$(CI_TARGETS):
	@$(CI_CHECK) "$@"

sync-postgres:
	@./db/migrations/sync-blueprint sync "$(BLUEPRINT_DIR)"
	@./test/integration/postgres/sqlc generate

check-postgres-source:
	@./db/migrations/sync-blueprint check "$(BLUEPRINT_DIR)"

gen-sql:
	@./test/integration/postgres/sqlc generate

check-sql-generated:
	@./test/integration/postgres/sqlc check

test-migrations: check-sql-generated
	@python3 -I ./test/integration/postgres/run.py

ci-pr cover test-race: check-sql-generated
	@python3 -I ./test/integration/postgres/run.py "$@"

ifeq ($(IR),0)
ci-round: check-sql-generated
	@python3 -I ./test/integration/postgres/run.py "$@"
else
ci-round:
	@$(CI_CHECK) "$@"
endif
