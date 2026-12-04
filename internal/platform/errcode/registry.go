package errcode

const (
	REQ001      Code = "E-REQ-001"
	REQ002      Code = "E-REQ-002"
	REQ003      Code = "E-REQ-003"
	REQ004      Code = "E-REQ-004"
	REQ005      Code = "E-REQ-005"
	REQ006      Code = "E-REQ-006"
	AUTH001     Code = "E-AUTH-001"
	AUTH002     Code = "E-AUTH-002"
	AUTH003     Code = "E-AUTH-003"
	AUTH004     Code = "E-AUTH-004"
	AUTH005     Code = "E-AUTH-005"
	RES001      Code = "E-RES-001"
	RES002      Code = "E-RES-002"
	PLAN001     Code = "E-PLAN-001"
	PLAN002     Code = "E-PLAN-002"
	PLAN003     Code = "E-PLAN-003"
	PLAN004     Code = "E-PLAN-004"
	PLAN005     Code = "E-PLAN-005"
	PLAN006     Code = "E-PLAN-006"
	PLAN007     Code = "E-PLAN-007"
	APPROVAL001 Code = "E-APPROVAL-001"
	APPROVAL002 Code = "E-APPROVAL-002"
	APPROVAL003 Code = "E-APPROVAL-003"
	AI001       Code = "E-AI-001"
	AI002       Code = "E-AI-002"
	AI003       Code = "E-AI-003"
	MCP001      Code = "E-MCP-001"
	MCP002      Code = "E-MCP-002"
	WORK001     Code = "E-WORK-001"
	WORK002     Code = "E-WORK-002"
	WORK003     Code = "E-WORK-003"
	AGENT001    Code = "E-AGENT-001"
	AGENT002    Code = "E-AGENT-002"
	AGENT003    Code = "E-AGENT-003"
	RUN001      Code = "E-RUN-001"
	RUN002      Code = "E-RUN-002"
	BUILD001    Code = "E-BUILD-001"
	BUILD002    Code = "E-BUILD-002"
	ROUTE001    Code = "E-ROUTE-001"
	ROUTE002    Code = "E-ROUTE-002"
	DNS001      Code = "E-DNS-001"
	DNS002      Code = "E-DNS-002"
	TUN001      Code = "E-TUN-001"
	PROVIDER001 Code = "E-PROVIDER-001"
	PROVIDER002 Code = "E-PROVIDER-002"
	SECRET001   Code = "E-SECRET-001"
	BACKUP001   Code = "E-BACKUP-001"
	BACKUP002   Code = "E-BACKUP-002"
	RECOVERY001 Code = "E-RECOVERY-001"
	RECOVERY002 Code = "E-RECOVERY-002"
	STREAM001   Code = "E-STREAM-001"
	STREAM002   Code = "E-STREAM-002"
	PLATFORM001 Code = "E-PLATFORM-001"
	PLATFORM002 Code = "E-PLATFORM-002"
	CLI001      Code = "E-CLI-001"
	CLI002      Code = "E-CLI-002"
)

var registry = map[Code]Entry{
	REQ001:      {Title: "잘못된 구문·헤더·필수 인자", HTTPStatus: 400, CLIExit: 2, Retryable: false},
	REQ002:      {Title: "범위·정렬·주체 또는 만료가 맞지 않는 페이지 토큰", HTTPStatus: 400, CLIExit: 2, Retryable: false},
	REQ003:      {Title: "요청 크기 초과", HTTPStatus: 413, CLIExit: 2, Retryable: false},
	REQ004:      {Title: "허용하지 않는 Content-Type", HTTPStatus: 415, CLIExit: 2, Retryable: false},
	REQ005:      {Title: "허용하지 않는 Accept", HTTPStatus: 406, CLIExit: 2, Retryable: false},
	REQ006:      {Title: "타입 검증·허용 필드·실행 전제 실패", HTTPStatus: 422, CLIExit: 1, Retryable: false},
	AUTH001:     {Title: "없거나 만료·무효·회수된 자격", HTTPStatus: 401, CLIExit: 3, Retryable: false},
	AUTH002:     {Title: "현재 대상·목적·범위에서 거부", HTTPStatus: 403, CLIExit: 3, Retryable: false},
	AUTH003:     {Title: "동작별 MFA가 필요하거나 증거가 사용·만료됨", HTTPStatus: 403, CLIExit: 3, Retryable: false},
	AUTH004:     {Title: "속도·동시성 제한, Retry-After", HTTPStatus: 429, CLIExit: 1, Retryable: true},
	AUTH005:     {Title: "발급 접수는 됐으나 1회 자격 재출력 없음", HTTPStatus: 409, CLIExit: 5, Retryable: false},
	RES001:      {Title: "존재하지 않거나 숨겨진 자원", HTTPStatus: 404, CLIExit: 4, Retryable: false},
	RES002:      {Title: "리소스 세대·이름·동시 수정의 충돌", HTTPStatus: 409, CLIExit: 5, Retryable: false},
	PLAN001:     {Title: "강한 If-Match digest가 검토한 계획과 다름", HTTPStatus: 412, CLIExit: 5, Retryable: false},
	PLAN002:     {Title: "계획·승인 단계 만료", HTTPStatus: 410, CLIExit: 5, Retryable: false},
	PLAN003:     {Title: "승인에 결속한 대상 또는 정책 세대 변경", HTTPStatus: 409, CLIExit: 5, Retryable: false},
	PLAN004:     {Title: "같은 키로 서로 다른 인수가 들어옴", HTTPStatus: 409, CLIExit: 5, Retryable: false},
	PLAN005:     {Title: "다른 키로 이미 적용한 계획 요청", HTTPStatus: 409, CLIExit: 5, Retryable: false},
	PLAN006:     {Title: "적용에 If-Match 누락", HTTPStatus: 428, CLIExit: 5, Retryable: false},
	PLAN007:     {Title: "이 계획의 적용이 이미 거부됨", HTTPStatus: 403, CLIExit: 3, Retryable: false},
	APPROVAL001: {Title: "유효한 사람 승인이 없음", HTTPStatus: 403, CLIExit: 7, Retryable: false},
	APPROVAL002: {Title: "확인 토큰이 다른 범위·digest 또는 최대 건수에 묶임", HTTPStatus: 403, CLIExit: 3, Retryable: false},
	APPROVAL003: {Title: "일회 확인 증거 소비됨", HTTPStatus: 409, CLIExit: 5, Retryable: false},
	AI001:       {Title: "조직 AI 쓰기 중지", HTTPStatus: 403, CLIExit: 3, Retryable: false},
	AI002:       {Title: "위험·toolset·명시 범위 불충족", HTTPStatus: 403, CLIExit: 3, Retryable: false},
	AI003:       {Title: "읽기·계획·적용·활성 작업 상한", HTTPStatus: 429, CLIExit: 1, Retryable: true},
	MCP001:      {Title: "로컬 도구 인자 불량 또는 제외", HTTPStatus: 0, CLIExit: 2, Retryable: false},
	MCP002:      {Title: "보호된 MCP 전송 또는 CP 연결 실패", HTTPStatus: 0, CLIExit: 9, Retryable: false},
	WORK001:     {Title: "작업 단계 digest·멱등 업무 키 충돌", HTTPStatus: 409, CLIExit: 5, Retryable: false},
	WORK002:     {Title: "결과 불명으로 관측·재조정 대기", HTTPStatus: 0, CLIExit: 8, Retryable: false},
	WORK003:     {Title: "작업 취소 또는 새 실행 경계에서 권한 철회", HTTPStatus: 0, CLIExit: 8, Retryable: false},
	AGENT001:    {Title: "등록·인증서·폐기·지문 증거 불일치", HTTPStatus: 403, CLIExit: 3, Retryable: false},
	AGENT002:    {Title: "협상 버전·능력·시계 오차 불충족", HTTPStatus: 422, CLIExit: 1, Retryable: false},
	AGENT003:    {Title: "서명·세대·TTL·펜스 거부 또는 로컬 체크포인트 후퇴", HTTPStatus: 409, CLIExit: 5, Retryable: false},
	RUN001:      {Title: "런타임 능력 또는 지원 조합 없음", HTTPStatus: 422, CLIExit: 1, Retryable: false},
	RUN002:      {Title: "실행 상태의 준비·격리·정책 검증 실패", HTTPStatus: 422, CLIExit: 1, Retryable: false},
	BUILD001:    {Title: "빌드 실패. 빌드 단계 실패·결과 검증 실패", CLIExit: 1},
	BUILD002:    {Title: "빌드 하나의 상한 초과(시간·출력·메모리)", CLIExit: 1},
	ROUTE001:    {Title: "관리 출처·호스트 전역 소유 충돌", HTTPStatus: 409, CLIExit: 5, Retryable: false},
	ROUTE002:    {Title: "적용·공개 프로브 또는 인증서 미검증", HTTPStatus: 422, CLIExit: 1, Retryable: false},
	DNS001:      {Title: "DNS 소유 표식·값 불일치", HTTPStatus: 409, CLIExit: 5, Retryable: false},
	DNS002:      {Title: "권위·공용 관측 또는 정리가 제한 시간 안에 수렴하지 않음", HTTPStatus: 502, CLIExit: 1, Retryable: false},
	TUN001:      {Title: "커넥터 연결·회전·공개 프로브 실패", HTTPStatus: 502, CLIExit: 1, Retryable: false},
	PROVIDER001: {Title: "계정·존·태그의 필요 권한을 증명하지 못함", HTTPStatus: 403, CLIExit: 3, Retryable: false},
	PROVIDER002: {Title: "시간 초과·공급자 가용성·API 실패", HTTPStatus: 502, CLIExit: 1, Retryable: false},
	SECRET001:   {Title: "값·버전·목적·대상 또는 단계 인증 불충족", HTTPStatus: 422, CLIExit: 1, Retryable: false},
	BACKUP001:   {Title: "백업 출처·데이터셋·digest 무결성 불충족", HTTPStatus: 422, CLIExit: 1, Retryable: false},
	BACKUP002:   {Title: "검증한 별도 체크포인트 위치 필요", HTTPStatus: 422, CLIExit: 1, Retryable: false},
	RECOVERY001: {Title: "최신 증거·기존 CP 펜싱 미완료", HTTPStatus: 0, CLIExit: 1, Retryable: false},
	RECOVERY002: {Title: "체크포인트와 DB 백업 자격 일치", HTTPStatus: 0, CLIExit: 1, Retryable: false},
	STREAM001:   {Title: "커서가 보존 범위 밖", HTTPStatus: 410, CLIExit: 5, Retryable: false},
	STREAM002:   {Title: "열린 스트림의 권한 철회", HTTPStatus: 0, CLIExit: 3, Retryable: false},
	PLATFORM001: {Title: "일반 내부 실패", HTTPStatus: 500, CLIExit: 9, Retryable: false},
	PLATFORM002: {Title: "일시적 가용성, 접수 여부 재확인", HTTPStatus: 503, CLIExit: 9, Retryable: true},
	CLI001:      {Title: "잘못된 플래그·충돌 컨텍스트·필수 확인 누락", HTTPStatus: 0, CLIExit: 2, Retryable: false},
	CLI002:      {Title: "대기 시간 초과 또는 대기 중단", HTTPStatus: 0, CLIExit: 6, Retryable: false},
}
