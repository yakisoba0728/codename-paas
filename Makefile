# 공개 타깃을 최초 IR-0에서 복사한다. scripts/ci의 대응 점검은 같은 입력과 증거 형식을 사용한다.
.DEFAULT_GOAL := ci-pr

IR ?=
PROVIDER_MODE ?= mock
CI_CHECK := ./scripts/ci/check
BLUEPRINT_DIR ?= $(abspath ../final/blueprint)
CI_TARGETS := ci-preflight lint vet arch-lint test boot-smoke cover vuln sec build gen generate check-boundaries check-contracts check-generated \
	test-race scan-security sync-postgres check-postgres-source gen-sql check-sql-generated test-migrations test-migrations-equivalence test-parity test-security \
	test-docker test-k3s test-k3s-gateway test-k3s-ingress test-k3s-host test-providers test-regression test-e2e test-upgrade-restore ci-nightly ci-rc ci-clean

export IR PROVIDER_MODE BLUEPRINT_DIR

.PHONY: $(CI_TARGETS) test-parity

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
test-parity: check-contracts ## OpenAPI·CLI·MCP 계약 대조
check-generated: ## OpenAPI·protobuf·sqlc·카탈로그 재생성 및 전체 diff
test-race: ## 전체 경합 시험 및 핵심 패키지별 statement 커버리지
scan-security: ## govulncheck·gosec와 배포 SBOM 허용 라이선스
test-migrations: ## 실제 PostgreSQL 빈 설치, 직전 데이터 승격, 왕복, 중단과 재개
test-migrations-equivalence: ## 고정 초기 DDL과 선택된 출시 커밋의 전체 이관 결과 비교
test-parity: ## 실제 API·PostgreSQL의 REST·CLI·MCP 패리티(IR6-B-01)와 공개 프로필, 필수 하위 시험 통과를 커밋에 결속
test-security: ## SEC-REQ 부정 시험과 변이 하네스, 변이별 판정을 커밋에 결속
test-docker: ## PostgreSQL·DinD 스모크, Docker 적합성과 에지 랩
test-k3s: ## 일회용 Gateway·Ingress 적합성
test-k3s-gateway: ## 독립 일회용 k3s의 제한 자격·Gateway 적합성
test-k3s-ingress: ## 독립 일회용 k3s의 Ingress 적합성
test-k3s-host: ## 보호 후보의 실제 호스트 제한 자격·Gateway 적합성
test-providers: ## PROVIDER_MODE=mock이 기본. live는 보호된 야간/RC 시험 전용
test-regression: ## SEC-REQ·주입 코퍼스·합성 카나리·경쟁 회귀
test-e2e: ## API·CLI·MCP 실제 프로세스, 지원 경계 및 부하 증거
test-upgrade-restore: ## 업그레이드 서명·실패 잠금·호환 복귀와 UP-INV-06 DinD 리허설
ci-serial: ## 비교용으로 회차 게이트를 직렬 실행
ci-pr: ## PR 잡 정의를 GNU Make 병렬 실행
ci-round: ## 공통 잡과 지정 회차의 통합 잡을 GNU Make 병렬 실행

ci-nightly: ## 보호된 VM·실계정 공급자·장애 순환과 증거
ci-rc: ## 서명된 후보와 실제 VM 합격 증거의 일치 검사
ci-clean: ## RUN_ID에 결속한 시험 자원 정리와 잔여 자원 보고

$(CI_TARGETS):
	@$(CI_CHECK) "$@"

ci-serial:
	@$(CI_CHECK) ci-round

.PHONY: ci-serial ci-pr ci-round ci-parallel-plan ci-parallel-result ci-k3s-profile
ci-k3s-profile:
	@case "$${CI_K3S_PROFILE:?}" in \
		gateway|ingress) exec $(MAKE) --no-print-directory "test-k3s-$$CI_K3S_PROFILE" ;; \
		host) CI_PROFILE=protected exec $(MAKE) --no-print-directory test-k3s-host ;; \
		*) exit 2 ;; \
	esac

ifneq ($(filter ci-pr ci-round,$(or $(MAKECMDGOALS),ci-pr)),)
CI_PARALLEL := python3 -I scripts/ci/parallel.py
CI_PARALLEL_ROOT := $(shell umask 022 && mkdir -p dist/ci && mktemp -d dist/ci/parallel.XXXXXXXX)
ifeq ($(strip $(CI_PARALLEL_ROOT)),)
$(error 병렬 게이트 증거 디렉터리를 만들 수 없습니다)
endif
CI_PARALLEL_IR := $(or $(IR),0)
CI_PARALLEL_PROFILE := $(or $(CI_PROFILE),$(if $(filter ci-round,$(MAKECMDGOALS)),round,pr))
CI_PARALLEL_JOBS := $(shell $(CI_PARALLEL) list --profile "$(CI_PARALLEL_PROFILE)" --ir "$(CI_PARALLEL_IR)")
ifeq ($(strip $(CI_PARALLEL_JOBS)),)
$(error 실행할 CI 잡을 읽을 수 없습니다)
endif
CI_PARALLEL_TARGETS := $(addprefix ci-job-,$(CI_PARALLEL_JOBS))
.PHONY: $(CI_PARALLEL_TARGETS)

ci-pr ci-round: ci-parallel-result

ci-parallel-plan:
	@$(CI_PARALLEL) plan --root "$(CI_PARALLEL_ROOT)" --profile "$(CI_PARALLEL_PROFILE)" --ir "$(CI_PARALLEL_IR)" --base "$${CI_BASE:-}"

$(CI_PARALLEL_TARGETS): ci-parallel-plan
	@$(CI_PARALLEL) job --root "$(CI_PARALLEL_ROOT)" --local "$(@:ci-job-%=%)"

ci-job-sbom: ci-job-build-boot
ci-parallel-result: $(CI_PARALLEL_TARGETS)
	@$(CI_PARALLEL) aggregate --root "$(CI_PARALLEL_ROOT)"
endif

PERF_TARGETS := test-perf-edge test-perf-dind test-perf-cp test-perf-queue test-perf-revocation test-perf-k3s-gateway test-perf-k3s-ingress test-perf-mixed nightly-perf-dind nightly-perf-onboarding nightly-perf-outage
.PHONY: $(PERF_TARGETS) ci-performance ci-performance-nightly test-rc-ledger
$(PERF_TARGETS):
	@umask 022 && python3 -E -B test/e2e/run_performance.py $(patsubst test-perf-%,%,$(patsubst nightly-perf-%,%,$@))

ci-performance: ## CI에서 PERF_PROFILE 한 건을 이전 실행 원장과 함께 판정
	@umask 022 && python3 -E -B test/e2e/run_performance.py --ci "$(PERF_PROFILE)"

ci-performance-nightly: ## 격리 기간에도 DinD 야간 실행과 증거 보존
	@umask 022 && python3 -E -B test/e2e/run_performance.py --ci dind

test-rc-ledger:
	@umask 022 && python3 -I test/security/rc/evidence.py "$(if $(RC_EVIDENCE_DIR),$(RC_EVIDENCE_DIR),dist/ci/rc-ledger)" $(if $(RC_STRICT),--strict) $(if $(RC_RELEASE),--release $(RC_RELEASE))

.PHONY: release-local-candidate
export CANDIDATE_SHA
release-local-candidate: ## 고정 SHA에서 로컬 서명 후보를 빌드한 뒤 루프백 OCI 저장소에 게시
	@./scripts/release/local-candidate.sh "$${CANDIDATE_SHA:?CANDIDATE_SHA에 40자리 커밋 SHA를 지정하세요.}"
