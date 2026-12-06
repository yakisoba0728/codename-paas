"""06 §6.1 E2E-01~29 and §6.3 CH-01~26 against the shipped checks.

A journey passes only through its own journey check. Component passes are never promoted to a journey pass:
- passed: the journey check passed and nothing in the journey is blocked.
- partial: the journey check passed, but listed sub-assertions still wait on blockers.
- skipped: only component checks exist, or the journey check needs an opt-in.
- deferred: the first release candidate that requires the journey is after CURRENT (06 §6.1, 09 §6.10).
- failed: any mapped check failed.
"""

from collections import namedtuple

CURRENT = "v0.1"
RELEASES = ("v0.1", "v0.2", "v0.3", "v0.4", "v0.5", "v0.6", "v0.7", "v0.8", "1.0")

# Units that are not REST operations. REST operation IDs are listed separately and compared with exposure.yaml.
ROLES = "이 여정에 worker·gateway·signer 운영 역할 미연결"
WORKER_GITHUB = ("worker GitHub 공급 루프 하네스 미구성(운영 worker가 configureGitHubSupply internal/cp/bootstrap/supply_worker.go:31을 "
                 "호출하지만 e2e는 worker를 띄우지 않고, 접수 서명 검증과 head 수용 IPC만 시험 피어가 맡음): "
                 "실시간 head 조회·처리 표시·7일 보존 정리")
PROCESS_CLOCK = ("프로세스 시계 주입 훅 없음(internal/platform/clock는 Real만): 계획 만료 시각은 검토 다이제스트에 결속되어"
                 "(internal/domain/plans/service.go:247) DB에서 옮기면 변조(E-PLATFORM-001)로 거부되므로, FakeClock은 토큰처럼"
                 " 결속되지 않은 저장 시각만 옮김")
BACKUP_JOB = ("백업 작업 경로 하네스 미구성: 부분 업로드·복원 후보 제외 단언에는 worker 백업 큐(CODENAME_BACKUP_EXECUTOR_SOCKET,"
              " internal/cp/bootstrap/backup_job_worker.go:238)와 루트 실행기(codename-server backup run, euid 0,"
              " internal/cp/bootstrap/backup_archive.go:113)를 함께 띄워야 함")
AGENT = "이 여정에 제품 에이전트 세션 미연결"
VM = "참조 VM 하네스"
MCP_WRITE_JOURNEY = "P-9 MCP 쓰기 계획·승인 적용"

AI_EFFECT_CONTROL = "중지 전 같은 AI 경로의 실제 서명·공급자 쓰기 양성 대조와 중지 60초 뒤 0건"
HELD_MCP = "보류 해소 계획의 비신뢰 출력과 MCP 조회 경계"
FIRST_OWNER_MFA = "같은 새 설치에서 첫 관리자의 시크릿·백업 목적지 step-up"

ROLE_GATE = {
    "required": ["E2E-02", "E2E-03", "E2E-05", "E2E-06", "E2E-09", "E2E-10", "E2E-11", "E2E-14", "E2E-23"],
    "evidence_only": {
        "E2E-04": "제품 여정의 Docker ACME·Kubernetes cert-manager 실제 발급 미연결",
        "E2E-15": "실제 앱 로그 스풀·상한과 중단된 작업 임대 회수 단언 미연결",
        "E2E-29": "실제 1 GiB 참조 VM과 독립 외부 관측기 미연결",
    },
}

Scenario = namedtuple("Scenario", "name first checks journey rest units remaining toggles")


def scenario(name, first="v0.1", checks=(), journey=None, rest=(), units=(), remaining="", toggles=()):
    if isinstance(units, str):
        units = (units,)
    return Scenario(name, first, tuple(checks), journey, tuple(rest), tuple(units), remaining, tuple(toggles))


def role_scenario(journey, name, *, checks=(), rest=(), units=(), remaining="", toggles=()):
    return scenario(name, checks=(*checks, journey), journey=journey, rest=rest, units=units,
                    remaining=remaining, toggles=toggles)


SCENARIOS = {
    "E2E-01": scenario("새 VM 설치·로컬 승인", checks=("boot", "install-preflight", "postgres", "identity", "api-process", "e2e-25",
                                                    "vm-install"),
                       units=("IR-6 D 새 VM 설치 명령과 비소유 자원 대조", VM),
                       remaining="새 VM 설치 시간, 고유 키, 두 번 실행해도 비소유 자원 변화 0", toggles=("CODENAME_E2E_VM",)),
    "E2E-02": role_scenario("e2e-02", "노드 등록·mTLS", checks=("enrollment", "agent-wire", "runtime-probe"),
                       rest=("planServerAdd", "listEnrollment", "getEnrollment", "approveEnrollment"),
                       remaining="토큰 1회 소비부터 지문 승인·mTLS 등록까지 실제 gateway·에이전트 여정"),
    "E2E-03": role_scenario("e2e-03", "Git·CI 배포", checks=("supply", "plans"),
                       rest=("planSourceConnect", "receiveGitHubWebhook", "planArtifactSubmit", "listArtifact"),
                       remaining="서명·저장소·SHA 일치, 중복 이벤트의 승인 작업 1건"),
    "E2E-04": role_scenario("e2e-04", "OCI·HTTPS·WebSocket", checks=("docker", "k3s-namespace", "k3s-routes", "routing"),
                       rest=("planArtifactSubmit", "planRouteSet", "getRoute"), units=(ROLE_GATE["evidence_only"]["E2E-04"],),
                       remaining="라우트 세대·실제 인증서·HTTPS·WebSocket 응답"),
    "E2E-05": role_scenario("e2e-05", "Docker 백엔드 장애·복구", checks=("docker", "edge-load"),
                       rest=("planServerAdd", "approveEnrollment", "planPlacementGroupSet", "planAppScale"),
                       remaining="D-034 15초·30초, 결손 표시와 수동 재배치"),
    "E2E-06": role_scenario("e2e-06", "빌더·레지스트리·별도 노드", checks=("supply",),
                       rest=("planBuildPoolSet", "planRegistrySet", "planSourceConnect", "planArtifactSubmit"),
                       remaining="승인 digest, 빌더 특권 분리, 활성·직전·진행 중 digest의 GC 보호"),
    "E2E-07": scenario("PR 프리뷰", first="v0.4"),
    "E2E-08": scenario("Docker PostgreSQL 복원", checks=("docker-postgres-restore",), journey="docker-postgres-restore"),
    "E2E-09": role_scenario("e2e-09", "반복 롤아웃·실패·롤백", checks=("rollout", "edge-load"), rest=("planArtifactSubmit",),
                       remaining="정상 요청을 보내며 실제 준비·drain, QR-04·05와 §1.3 원시 기록"),
    "E2E-10": role_scenario("e2e-10", "시크릿 변경·삭제", checks=("secrets", "observability"),
                       rest=("planSecretSet", "planSecretRevoke", "planSecretBind", "listSecrets", "getSecret", "planAppRestart"),
                       remaining="재시작·에이전트 업그레이드 뒤 삭제 상태 유지, 공개 표면·관측 경로 카나리 0"),
    "E2E-11": role_scenario("e2e-11", "D/K 혼합 배포", checks=("docker", "k3s-namespace", "k3s-routes"),
                       rest=("planClusterConnect", "verifyCluster", "planPlacementGroupSet"),
                       remaining="동일 digest·서로 다른 그룹, 단절 런타임 외 작업 진전", toggles=("CODENAME_E2E_K3S_ROUTES",)),
    "E2E-12": scenario("무상태 이전·복귀", first="v0.8"),
    "E2E-13": scenario("CP 백업·새 VM 복원", checks=("backup-postgres", "backup-recovery"),
                       rest=("planBackupDestination", "verifyBackupDestination", "planBackupPolicySet", "planBackupCreate",
                             "planBackupVerify", "listBackup", "getBackup"),
                       units=("IR-5 E 새 VM 복구·재신뢰 조립", VM), remaining="RPO·RTO, 현재 세대 서명과 운영자 재승인",
                       toggles=("CODENAME_E2E_VM",)),
    "E2E-14": role_scenario("e2e-14", "서버 해체·폐기", checks=("enrollment", "agent-wire"), rest=("planAgentRevoke", "planServerRemove", "listServer", "getServer"),
                       remaining="온라인 60초 drain·격리, 승인 범위·시크릿 목록·소유 자원 관측"),
    "E2E-15": role_scenario("e2e-15", "동시 배포·재연결·로그", checks=("queue", "agent-wire", "observability"),
                       rest=("listOperations", "streamOperation", "planOperationCancel", "getAppLogs", "listEvents"),
                       units=(ROLE_GATE["evidence_only"]["E2E-15"],),
                       remaining="취소·재개·회수의 진전, 타 조직 처리 유지"),
    "E2E-16": scenario("제거 시 비소유 자원 보존", checks=("docker",), units=("IR-6 D 호스트 제거·재설치 명령",),
                       remaining="제거 범위와 재설치 증거"),
    "E2E-17": scenario("로컬 진단", checks=("boot", "management"), units=("IR-6 A·D 진단 명령과 정제된 운영 번들",),
                       remaining="오류 코드·복구 안내·정제 번들의 일치"),
    "E2E-18": scenario("공개판 업그레이드·복귀", checks=("upgrade-rehearsal", "upgrade-frozen-journey", "upgrade-queue-dind"), units=("IR-6 D 서명된 이전 공개판·후보와 업그레이드 도구", VM),
                       remaining="QR-08, §7 불변식과 에이전트 버전 조합", toggles=("CODENAME_E2E_VM",)),
    "E2E-19": scenario("오래된 백업으로 DR", checks=("backup-postgres", "backup-recovery"),
                       rest=("planBackupCreate", "planBackupVerify", "listBackup", "listTokens"),
                       units=("IR-5 E 런타임 재신뢰·폐기 보존 조립", VM), remaining="옛 CP·토큰·시크릿·터널 키의 권한 부활 0",
                       toggles=("CODENAME_E2E_VM",)),
    "E2E-20": scenario("사용 중인 Docker·k3s 공존", checks=("docker", "k3s-namespace"),
                       rest=("planServerAdd", "approveEnrollment", "planClusterConnect", "verifyCluster"),
                       units=("IR-6 D 적격 설치와 기존 호스트 인벤토리 대조", VM),
                       remaining="기존 workload·네트워크·멤버십 보전, 충돌 사전 차단", toggles=("CODENAME_E2E_VM",)),
    "E2E-21": scenario("eject 독립 실행", first="v0.8"),
    "E2E-22": scenario("export·import", rest=("exportSpec", "planImportBundle", "validateSpec", "diffSpec", "planSpecApply"),
                       units=("IR-5 E 자체 export/import 조립",), remaining="대상 정책·스키마 검증, 자기 범위 내용과 오류 대조"),
    "E2E-23": role_scenario("e2e-23", "만료 인증서 노드 복귀", checks=("enrollment", "agent-wire"),
                       rest=("listEnrollment", "getEnrollment", "approveEnrollment"),
                       remaining="운영자 승인 뒤 기존 ID 복귀, 폐기·격리·세대 변경 대상 거부"),
    "E2E-24": scenario("NAT·폴링·실계정 터널", checks=("supply", "routing", "providers-contract"),
                       rest=("planSourceConnect", "planProviderAccountConnect", "planTunnelConnect", "planTunnelRotate",
                             "planTunnelDelete", "issueTailnetJoin", "planRouteSet"),
                       units=(ROLES, AGENT, VM), remaining="DNS·인증서·외부 HTTPS, 공인 관리 포트 0, §8.4~8.5",
                       toggles=("CODENAME_E2E_VM", "CODENAME_E2E_CLOUDFLARE", "CODENAME_E2E_TAILSCALE")),
    "E2E-25": scenario("REST·CLI·MCP 패리티", checks=("management", "identity", "api-process", "plans", "mcp-contract", "e2e-25"),
                       journey="e2e-25", rest=("disableAI", "enableAI", "listAudit", "listTokens", "listOperations"),
                       units=(MCP_WRITE_JOURNEY, AI_EFFECT_CONTROL, HELD_MCP, FIRST_OWNER_MFA),
                       remaining="같은 AI 경로의 양성 대조와 P-9 쓰기 여정"),
    "E2E-26": scenario("named volume 정지 백업·복원", first="v0.2"),
    "E2E-27": scenario("릴리스 명령 실행 ID", first="v0.3"),
    "E2E-28": scenario("로컬 이미지 digest 배포", first="v0.2"),
    "E2E-29": role_scenario("e2e-29", "evaluation 1 GiB 배포", rest=("planArtifactSubmit", "planRouteSet", "planBuildPoolSet"),
                       units=(ROLE_GATE["evidence_only"]["E2E-29"],),
                       remaining="사전 준비 이미지 배포·외부 HTTPS, 처리 전 빌드 거부와 2 GiB 표기", toggles=("CODENAME_E2E_VM",)),
}

ROLE_CHECKS = tuple(SCENARIOS[key].journey for key in sorted((*ROLE_GATE["required"], *ROLE_GATE["evidence_only"])))

Chaos = namedtuple("Chaos", "name layer first checks evidence rest units injection harness")


def chaos(name, layer, checks=(), evidence=(), rest=(), units=(), first="v0.1", injection=(), harness=()):
    return Chaos(name, layer, first, tuple(checks), tuple(evidence), tuple(rest), tuple(units), tuple(injection), tuple(harness))


# Harness tools in test/e2e/faults.py; a CH lists the ones its remaining parts need so the role wiring can switch them on.
PROXY = "FaultProxy(refuse·blackhole·cut, PostgreSQL 커밋·응답 보류, TLS 레코드 절단·정지)"
TLS = "TlsTerminator(TLS 1.3)"
WORKER = "BackupWorker(worker UID 컨테이너, inotify 소켓 대기)"
KILL = "ApiProcess(SIGKILL·재시작)"
PG = "PostgresContainer(stop·kill·재기동 준비 로그)"
NETEM = "Netem(delay·loss)"
NETWORK = "DisposableNetwork"
CLOCK = "FakeClock(DB 저장 시각)"

# evidence lists component tests for parts of each rule. injection names the process-level fault checks that run the
# shipped processes; a CH passes only through them, and stays partial while units or unexposed REST remain.
CHAOS = {
    "CH-01": chaos("작업 커밋·ACK 전후 CP 중단", "PR 핵심 지점, 야간·RC 확장", ("queue", "agent-wire"),
                   ("test/integration/queue/conformance_test.go:26 TestDispatcherConformance",
                    "test/integration/agent/session_test.go:206 TestAckLostBeforeAndAfterCommit",
                    "internal/agent/journal/sqlite_test.go:32 TestJournalRecoversUnknownEffect"),
                   units=(ROLES, AGENT), injection=("chaos-postgres",), harness=(KILL, PROXY),
                   # The API slice runs: SIGKILL while the operation COMMIT is held, and after PostgreSQL answered it.
                   # ACK-before and after-runtime-call points need the worker dispatch and the agent loop.
                   ),
    # Only the expired-certificate return policy is tested; no check stops the control plane.
    "CH-02": chaos("CP 30분 정지·인증서 만료 단절", "RC, 야간 순환", units=(ROLES, AGENT, "에지 Traefik·외부 프로브·장시간 VM"),
                   harness=(KILL, CLOCK)),
    "CH-03": chaos("CP↔에이전트 분할·중복·역순", "개발·야간·RC", ("agent-wire",),
                   ("test/integration/agent/session_test.go:158 TestBothDirectionsAndOrderReversal",
                    "test/integration/pki/work_test.go:115 TestSignerRecomputesApprovalAndTarget"),
                   units=(ROLES, AGENT), harness=(PROXY, NETEM, NETWORK)),
    "CH-04": chaos("사설 데이터 경로 지연·손실·MTU", "개발·야간", (),
                   ("test/integration/docker/disruptions_test.go:14 TestDinDDisruptions",
                    "internal/adapters/network/probe_test.go:13 TestManagementAndDataEvidenceAreIndependent"),
                   units=(ROLES, AGENT, "MTU 불일치 주입·다중 노드 사설망"), harness=(NETEM, NETWORK)),
    "CH-05": chaos("워커·에이전트·에지 적용 중단", "PR·야간", (),
                   ("internal/adapters/traefik/renderer_test.go:370 TestStartRestoresConfirmedRoutesAfterInterruptedApply",
                    "test/integration/agent/session_test.go:297 TestRestoredJournalHasNoNewEffects"),
                   units=(ROLES, AGENT), harness=(KILL, PROXY)),
    "CH-06": chaos("사설망 내부 분할", "야간·RC", ("docker",),
                   ("test/integration/docker/zz_r3v_disconnect_test.go:18 TestR3VDisconnect",
                    "internal/domain/placement/placement_test.go:50 TestResolvePinsSingleWriterAndNeverRehomesIt"),
                   units=(ROLES, AGENT, VM), harness=(NETWORK, NETEM)),
    "CH-07": chaos("실행 노드 정지·복귀", "RC 필수, 야간 일부", ("docker", "edge-load"),
                   ("test/integration/docker/edge_test.go:40 testEdgeBackends", "test/e2e/performance.py:170 health_failure"),
                   units=(ROLES, AGENT, "VM 노드 정지·다중 노드 k3s")),
    "CH-08": chaos("PostgreSQL 중단·고갈·경합", "PR·야간", ("api-process",),
                   ("test/integration/postgres/api_limits_test.go:20 checkAuditLockTimeout",
                    "internal/adapters/postgres/live_test.go:181 TestTenantTx_UnknownRollbackDiscardsConnection"),
                   units=(ROLES,), injection=("chaos-postgres",), harness=(PG, PROXY, KILL, NETEM),
                   # Acceptance resumes after every fault once each pooled connection the fault closed has failed one
                   # request (pgxpool pings only connections idle over a second); the worker that carries accepted
                   # operations forward is not running.
                   ),
    "CH-09": chaos("디스크·inode 부족", "야간·RC", units=("IR-6 D 설치·업그레이드 도구", ROLES, "용량 제한 디스크 VM")),
    "CH-10": chaos("시계 흔들림", "PR 가짜 시계, 야간 VM", ("enrollment", "plans"),
                   ("internal/agent/session/session_test.go:239 TestClockSkewAndEarlierDeadline",
                    "test/integration/pki/registry_test.go:265 TestTokenScopeExpiryAndAtomicConsumption"),
                   units=("VM 시계 제어", PROCESS_CLOCK, ROLES, AGENT), injection=("chaos-postgres",), harness=(CLOCK,)),
    "CH-11": chaos("OCI 지연·삭제·digest 불일치", "PR·야간", ("supply",),
                   ("test/integration/supply/http_test.go:248 TestOCIRegistryPinsManifest",),
                   units=(ROLES, AGENT), harness=(PROXY,)),
    "CH-12": chaos("Git 웹훅 유실·중복·역순·폴링 경합", "PR·야간", ("supply", "api-process"),
                   ("internal/domain/supply/webhook_test.go:97 TestGitHubPushReplay",
                    "test/integration/postgres/api_webhooks_test.go:32 checkWebhookProcess"),
                   rest=("receiveGitHubWebhook", "planSourceConnect"), units=(WORKER_GITHUB,), injection=("chaos-github",),
                   harness=(KILL, "IntakePeer(worker UID IPC)", "VerifyPeer(worker UID 서명 검증)")),
    "CH-13": chaos("ACME 발급·갱신·DNS 검증 오류", "PR·야간", rest=("planRouteSet",), units=(AGENT, "ACME 스텁 또는 DNS 계정")),
    "CH-14": chaos("업그레이드 중단·헬스 실패", "야간·RC", units=("업그레이드 도구(test-upgrade-restore unavailable)", ROLES, VM)),
    "CH-15": chaos("빌더 메모리·저장소 부족", "야간·RC", (),
                   ("internal/adapters/buildkit/buildkit_test.go:232 TestBuildCleansUpAfterErrors",),
                   rest=("planBuildPoolSet",), units=(ROLES, "자원 제한 빌더 VM")),
    "CH-16": chaos("단일 진입점 중단", "RC", units=(VM, "운영자 복구·한계 문서")),
    "CH-17": chaos("공급자 API 오류·레이트 제한·터널 단절", "PR 목·야간 실계정·RC", ("providers-contract",),
                   ("internal/adapters/cloudflare/cloudflare_test.go:164 TestCloudflareScopeAndRateLimit",
                    "internal/adapters/tailscale/tailscale_test.go:144 TestTailscalePermissionRateLimitAndUnknownWrite"),
                   rest=("planTunnelConnect", "planTunnelDelete"), units=(ROLES, AGENT, "실계정 opt-in"), harness=(PROXY,)),
    "CH-18": chaos("Swarm 매니저 과반수 손실", "S 도입 뒤 야간·해당 ga RC", first="v0.6"),
    "CH-19": chaos("k3s API·정족수 손실", "야간·K ga RC", (),
                   ("internal/adapters/kubernetes/executor_test.go:96 TestGuardedApply",),
                   units=("다중 서버 k3s", ROLES, AGENT)),
    "CH-20": chaos("S3 단절·부분 업로드", "PR·야간", ("backup-recovery", "backup-postgres"),
                   ("internal/adapters/backup/archive_test.go:124 TestArchiveAbortsBeforePublishingManifest",
                    "internal/adapters/backup/storage_test.go:23 TestS3ResponseErrorsAndVerification"),
                   rest=("verifyBackupDestination", "planBackupCreate"), units=(BACKUP_JOB,), injection=("chaos-backup",),
                   harness=(PROXY, TLS, WORKER, NETWORK)),
    "CH-21": chaos("VM 전원 종료·내구 PostgreSQL 재접속", "RC", ("queue",),
                   ("test/integration/queue/conformance_test.go:26 TestDispatcherConformance",
                    "test/e2e/chaos.py PostgresFaults.restart_database(kill=True)"),
                   units=("VM 전원 제어", ROLES), harness=(PG, KILL)),
    "CH-22": chaos("단계별 ACK 유실·CP 재시작·분할 겹침", "IR-2·4·5 지원 단계·알파 RC", ("queue", "agent-wire"),
                   ("internal/domain/releases/releases_test.go:111 TestUnknownWaitsForFreshBoundEvidence",
                    "test/integration/pki/work_test.go:198 TestSignerRetriesOnlyWithVerifiedNodeReceipt"),
                   units=(ROLES, AGENT, PROCESS_CLOCK), harness=(CLOCK, KILL, PROXY)),
    "CH-23": chaos("접수 전후 만료·철회·킬 스위치·위험 상향", "IR-2·4·5 지원 단계·알파 RC", ("plans", "e2e-25"),
                   ("test/integration/plans/held_test.go:15 TestIR4C01EscalationHoldsUntilFreshHumanMFA",
                    "test/integration/plans/deploy_test.go:167 TestIR4C01ConfirmationRejectsExpiryAndRollsBackConsumption",
                    "test/integration/postgres/api_surface_ai_test.go:126 aiKillSwitchRace",
                    "test/e2e/parity.py kill_switch"),
                   rest=("disableAI", "enableAI"), units=(ROLES, AGENT, "공급자 목"), injection=("e2e-25", "chaos-postgres"),
                   harness=(CLOCK,)),
    "CH-24": chaos("D 전환 뒤 K 실패 혼합 릴리스", "IR-4·지원 혼합 RC", ("rollout", "api-process"),
                   ("test/integration/mixed/mixed_test.go:60 TestRealMixedRelease",
                    "test/integration/postgres/api_releases_test.go:116 checkMixedProjection"),
                   units=(ROLES, AGENT)),
    "CH-25": chaos("릴리스 명령 ACK 유실", "v0.3 RC", first="v0.3"),
    "CH-26": chaos("CP 기록 역행 감지·발급 잠금", "06 명시 없음(CI는 IR5)", ("backup-postgres", "backup-recovery", "queue"),
                   ("internal/domain/recovery/replication_test.go:25 TestCheckpointReplicaRejectsTamperAndMissingSuffix",
                    "internal/adapters/postgres/recovery_live_test.go:107 TestRecoveryHistoryHoldPersistsAndAudits"),
                   units=(ROLES, AGENT, "HistoryRegression.previous_envelope 부재(internal/gen/agent/v1/agent.pb.go)"),
                   harness=(PG, PROXY)),
}
