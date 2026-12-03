"""E2E-01 through E2E-25 and the shipped checks that cover parts of each journey."""

# The third column names the dependency of the full journey. Component passes
# are never promoted to a journey pass.
SCENARIOS = {
    "E2E-01": ("새 VM 설치·로컬 승인", ("boot", "install-preflight", "postgres", "identity", "api-process", "vm-install"), "IR-6 D 새 VM 설치·로컬 승인 명령 및 비소유 자원 대조", ("CODENAME_E2E_VM",)),
    "E2E-02": ("노드 등록·mTLS", ("enrollment", "agent-wire", "runtime-probe"), "IR-2 C·D 실제 에이전트/게이트웨이 진입점 배선", ()),
    "E2E-03": ("Git·CI 배포", ("supply", "plans"), "IR-4 A·C 공개 계획/승인 및 Git 이벤트 작업 연결", ()),
    "E2E-04": ("OCI·HTTPS·WebSocket", ("docker", "k3s-namespace", "k3s-routes", "routing"), "IR-3 B·IR-5 B 공개 배포부터 실제 발급과 WebSocket 확인까지", ()),
    "E2E-05": ("Docker 백엔드 장애·복구", ("docker", "edge-load"), "IR-4 B·IR-5 B CP 배치·결손 상태 및 수동 재배치 배선", ()),
    "E2E-06": ("빌더·레지스트리·별도 노드", ("supply",), "IR-4 C 승인 빌드, 배포·GC 보호 연결", ()),
    "E2E-07": ("PR 프리뷰", (), "IR-4 C·IR-5 B 및 v0.4 프리뷰 링크·세션", ()),
    "E2E-08": ("Docker PostgreSQL 복원", ("docker-postgres-restore",), "", ()),
    "E2E-09": ("반복 롤아웃·실패·롤백", ("rollout", "edge-load"), "IR-4 B·IR-5 B 공개 작업·실제 에지 드레인 공동 관측 배선", ()),
    "E2E-10": ("시크릿 변경·삭제", ("secrets", "observability"), "IR-5 A·D·IR-6 D 공개 CRUD와 업그레이드 관통 연결", ()),
    "E2E-11": ("D/K 혼합 배포", ("docker", "k3s-namespace", "k3s-routes"), "IR-3·4 D/K 혼합 CP 스케줄러 및 진전 관측", ()),
    "E2E-12": ("무상태 이전·복귀", (), "IR-4 B 및 v0.8 런타임 간 이전", ()),
    "E2E-13": ("CP 백업·새 VM 복원", ("backup-postgres", "backup-recovery"), "IR-5 E 새 VM 복구·재신뢰 조립", ("CODENAME_E2E_VM",)),
    "E2E-14": ("서버 해체·폐기", ("enrollment", "agent-wire"), "IR-2 C·IR-5 E 폐기 접수와 소유 자원 철거 배선", ()),
    "E2E-15": ("동시 배포·재연결·로그", ("queue", "agent-wire", "observability"), "IR-4 B·IR-5 D 실제 CP 배포·취소·재연결·로그 연결", ()),
    "E2E-16": ("제거 시 비소유 자원 보존", ("docker",), "IR-6 D 호스트 제거 및 재설치 명령", ()),
    "E2E-17": ("로컬 진단", ("boot", "management"), "IR-6 A·D 진단 명령과 정제된 운영 번들 조립", ()),
    "E2E-18": ("공개판 업그레이드·복귀", ("upgrade-rehearsal", "upgrade-frozen-journey", "upgrade-queue-dind"), "동결 픽스처 여정은 IR-6 회차에 결속, 실제 VM의 공개판 설치·호환 복귀·재개는 RC 게이트", ("CODENAME_E2E_VM",)),
    "E2E-19": ("오래된 백업으로 DR", ("backup-postgres", "backup-recovery"), "IR-5 E 런타임 재신뢰·폐기 보존 조립", ("CODENAME_E2E_VM",)),
    "E2E-20": ("사용 중인 Docker·k3s 공존", ("docker", "k3s-namespace"), "IR-6 D 적격 설치와 기존 호스트 인벤토리 관통 비교", ("CODENAME_E2E_VM",)),
    "E2E-21": ("eject 독립 실행", (), "IR-4 B 및 v0.8 eject 산출물 생성", ()),
    "E2E-22": ("export·import", (), "IR-5 E 자체 export/import 조립", ()),
    "E2E-23": ("만료 인증서 노드 복귀", ("enrollment", "agent-wire"), "IR-2 A·C·D 운영자 승인부터 실제 에이전트 복귀까지 배선", ()),
    "E2E-24": ("NAT·폴링·실계정 터널", ("supply", "routing", "providers-contract"), "IR-4 C·IR-5 C 터널·DNS 회전/철거 및 NAT VM 사용자 여정", ("CODENAME_E2E_VM", "CODENAME_E2E_CLOUDFLARE", "CODENAME_E2E_TAILSCALE")),
    "E2E-25": ("REST·CLI·MCP 패리티", ("management", "identity", "api-process", "plans", "mcp-contract"), "IR-4 A·B·IR-5 D 공개 계획·적용·승인·롤백의 세 표면 연결", ()),
}
