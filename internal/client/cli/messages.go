package cli

import "strings"

type translation struct{ en, ko string }

var messages = map[string]translation{
	"review.origin":         {"Management origin", "관리 출처"},
	"review.org":            {"Organization", "조직"},
	"review.project":        {"Project", "프로젝트"},
	"review.environment":    {"Environment", "환경"},
	"review.name":           {"Name", "이름"},
	"ssh.remote-port":       {"Remote management loopback port (defaults to HTTPS origin port)", "원격 관리 루프백 포트 (기본값은 HTTPS 출처 포트)"},
	"ssh.host-key-changed":  {"SSH host key changed. Independently verify the rotation before removing the named pin from the Codename configuration directory", "SSH 호스트 키가 바뀌었습니다. 별도 신뢰 경로로 교체를 확인한 뒤 Codename 설정 디렉터리에서 표시된 지문 파일을 삭제하세요"},
	"join.no-wait":          {"Use --join-operation to receive the key after registration", "등록 완료 후 --join-operation으로 키를 수령하세요"},
	"join.unavailable":      {"This installation does not provide Tailnet join keys", "이 설치에서는 Tailnet 가입 키를 수령할 수 없습니다"},
	"problem.cause":         {"Cause", "원인"},
	"problem.impact":        {"Impact", "영향"},
	"problem.impact-value":  {"The command could not complete", "명령이 완료되지 않았습니다"},
	"problem.remedy":        {"Remedy", "해결"},
	"problem.remedy-value":  {"Check the recovery steps for this code before retrying", "다시 시도하기 전에 이 코드의 복구 절차를 확인하세요"},
	"problem.details":       {"Details", "자세히"},
	"problem.no-code":       {"no code", "코드 없음"},
	"problem.remote-failed": {"The operation ended in failure", "작업이 실패로 끝났다"},
	"problem.last-step":     {"Last step", "마지막 단계"},
	"problem.failure-class": {"Failure class", "실패 분류"},
	"problem.remote-remedy": {"Check the reason with", "사유를 확인하라:"},

	"join.key-file":              {"Write the one-time Tailnet key to a new private file", "일회 Tailnet 가입 키를 새 보호 파일에 기록"},
	"join.totp-file":             {"Read a fresh TOTP from a private file after registration succeeds", "등록 완료 후 보호 파일에서 새 TOTP 읽기"},
	"join.operation":             {"Resume Tailnet key delivery for a completed registration operation", "완료된 등록 작업의 Tailnet 가입 키 수령 재개"},
	"join.mfa-prompt":            {"Enter a fresh TOTP for Tailnet key delivery", "Tailnet 가입 키 수령에 사용할 새 TOTP를 입력하세요"},
	"auth.mfa-prompt":            {"Enter the TOTP code for this action.", "이 동작의 TOTP 코드를 입력하세요."},
	"auth.keyring-delete-failed": {"Could not remove the local session from the keyring.", "키링에서 로컬 세션을 지우지 못했습니다."},
	"join.server":                {"Server ID of the completed registration", "등록을 완료한 서버 ID"},
	"join.pending":               {"Server registration has not finished", "서버 등록이 아직 완료되지 않았습니다"},

	"ssh.endpoint":    {"Operator SSH endpoint (user@host[:port])", "운영자 SSH 주소 (user@host[:port])"},
	"ssh.identity":    {"Private SSH key file (default: SSH agent)", "SSH 개인 키 파일 (기본값: SSH 에이전트)"},
	"ssh.fingerprint": {"Verified SHA256 fingerprint of the SSH host key", "검증한 SSH 호스트 키의 SHA256 지문"},
	"ssh.host-key":    {"SSH host key verification failed. Check the saved host key or provide a verified --ssh-fingerprint.", "SSH 호스트 키 검증에 실패했습니다. 저장된 호스트 키를 확인하거나 검증한 --ssh-fingerprint를 지정하세요."},
	"ssh.options":     {"Check the SSH address, fingerprint, and identity or SSH agent settings.", "SSH 주소와 지문, 개인 키 또는 SSH 에이전트 설정을 확인하세요."},
	"ssh.confirm":     {"Compare the SSH host fingerprint with a trusted source and enter the exact fingerprint", "신뢰할 수 있는 출처와 SSH 호스트 지문을 대조하고 지문 전체를 입력하세요"},

	"ui.network-provider": {"Network provider (byo or tailscale)", "네트워크 공급자 (byo 또는 tailscale)"},

	"ui.enrollment-target-kind": {"Enrollment target kind (Server or Cluster)", "등록 대상 종류(Server 또는 Cluster)"},
	"ui.enrollment-target-id":   {"Enrollment target ID", "등록 대상 ID"},
	"ui.enrollment-roles":       {"Comma-separated enrollment roles", "쉼표로 구분한 등록 역할"},
	"ui.enrollment-ttl":         {"Enrollment token lifetime", "등록 토큰 유효 기간"},
	"ui.token-kind":             {"Kind of token to issue", "발급할 토큰 종류"},
	"ui.write-credential-file":  {"Write issued credential once to a new private file", "발급 자격을 새 보호 파일에 한 번 기록"},
	"ui.write-proof-file":       {"Request an action-specific proof and write it to a new private file", "동작별 MFA 증거를 요청해 새 보호 파일에 기록"},
	"credential-output":         {"Could not write the one-time value to its private file", "일회 값을 보호 파일에 기록할 수 없습니다"},

	"session-context": {"Select a saved context with a keyring reference", "키링 참조가 있는 저장 컨텍스트를 선택하세요"},
	"ui.read-a-one-time-step-up-proof-from-a-private-file": {"Read a one-time MFA proof from a private file", "보호된 파일에서 일회 MFA 증거 읽기"},
	"ui.first-available-cursor":                            {"First available cursor", "최초 가용 커서"},
	"ui.review-plan":                                       {"Review change plan", "변경 계획 검토"},
	"ui.plan-target":                                       {"Target", "대상"},
	"help.root-usage":                                      {"usage: codename [flags] [command]", "사용법: codename [flags] [command]"},
	"help.short-usage":                                     {"usage: codename --help", "사용법: codename --help"},
	"help.version-usage":                                   {"usage: codename version [-o json]", "사용법: codename version [-o json]"},
	"help.mcp-usage":                                       {"usage: codename mcp serve", "사용법: codename mcp serve"},
	"help.credential-usage":                                {"usage: codename context credential set", "사용법: codename context credential set"},
	"help.follows":                                         {"Follow-up API operations", "후속 API 작업"},
	"help.confirm-prompt":                                  {"Apply this change? [y/N]", "이 변경을 적용할까요? [y/N]"},

	"arguments":                    {"Invalid command or arguments. Use --help.", "명령 또는 인수가 잘못되었습니다. --help를 확인하세요."},
	"required":                     {"Required input is missing", "필수 입력이 누락되었습니다"},
	"invalid":                      {"Invalid input", "입력값이 잘못되었습니다"},
	"body":                         {"Expected a complete and valid request on stdin", "표준 입력에 완전하고 유효한 요청이 필요합니다"},
	"context":                      {"The saved context could not be selected", "저장 컨텍스트를 선택할 수 없습니다"},
	"server":                       {"A management HTTPS origin is required (--server or CODENAME_SERVER)", "관리 HTTPS 출처가 필요합니다 (--server 또는 CODENAME_SERVER)"},
	"conflict":                     {"The server or organization conflicts with the selected credential context", "서버 또는 조직이 선택한 자격 컨텍스트와 충돌합니다"},
	"credential":                   {"The context credential is unavailable", "컨텍스트 자격을 사용할 수 없습니다"},
	"connection":                   {"The management server could not be reached", "관리 서버에 연결할 수 없습니다"},
	"response":                     {"The management server returned an invalid or unsafe response", "관리 서버가 유효하지 않거나 안전하지 않은 응답을 반환했습니다"},
	"stream":                       {"The stream was interrupted", "스트림이 중단되었습니다"},
	"wait":                         {"Waiting timed out or was interrupted", "대기 시간이 초과되었거나 대기가 중단되었습니다"},
	"unavailable":                  {"This workflow is unavailable in this build", "이 빌드에서는 이 작업 흐름을 사용할 수 없습니다"},
	"confirmation":                 {"The reviewed target must match --confirm", "--confirm 값은 검토한 대상과 일치해야 합니다"},
	"mfa":                          {"Continue in a human session with fresh MFA verification", "사람 세션에서 새 MFA 검증을 거쳐 계속하세요"},
	"bootstrap.ca":                 {"The management server CA is unavailable", "관리 서버 CA를 사용할 수 없습니다"},
	"bootstrap.context":            {"The saved context could not be selected", "저장 컨텍스트를 선택할 수 없습니다"},
	"bootstrap.keyring":            {"Could not save the credential in the keyring", "키링에 자격을 저장할 수 없습니다"},
	"bootstrap.mcp-args":           {"Invalid mcp arguments", "mcp 인수가 올바르지 않습니다"},
	"bootstrap.mcp-credential":     {"MCP credentials are unavailable", "MCP 자격을 사용할 수 없습니다"},
	"bootstrap.mcp-origin":         {"Invalid MCP management HTTPS origin", "MCP 관리 HTTPS 출처가 올바르지 않습니다"},
	"bootstrap.mcp-spec":           {"Could not read the embedded OpenAPI specification", "임베드된 OpenAPI 명세를 읽을 수 없습니다"},
	"bootstrap.mcp-start":          {"Could not start MCP", "MCP를 시작할 수 없습니다"},
	"bootstrap.version-args":       {"Invalid version arguments", "version 인수가 올바르지 않습니다"},
	"bootstrap.version-format":     {"Invalid version output format", "version 출력 형식이 올바르지 않습니다"},
	"bootstrap.version-output":     {"Could not write the version", "버전을 출력할 수 없습니다"},
	"help.context":                 {"Manage saved contexts", "저장 컨텍스트 관리"},
	"help.default":                 {"Default", "기본값"},
	"help.example":                 {"Examples", "예제"},
	"help.help":                    {"Show command help", "명령 도움말 표시"},
	"help.operation":               {"API operation", "API 작업"},
	"help.options":                 {"Options", "옵션"},
	"ui.approved-request-id":       {"Approved request ID", "승인 요청 ID"},
	"ui.codename-management-cli":   {"Codename management CLI", "Codename 관리 CLI"},
	"ui.commands":                  {"Commands", "명령"},
	"ui.confirm-a-reviewed-change": {"Confirm a reviewed change", "검토한 변경 확인"},
	"ui.disable-prompts":           {"Disable prompts", "프롬프트 사용 안 함"},
	"ui.environment-id":            {"Environment ID", "환경 ID"},
	"ui.exact-name-of-the-reviewed-destructive-target":       {"Exact name of the reviewed destructive target, required in all modes", "모든 실행 모드에서 필요한 파괴 대상의 정확한 이름"},
	"ui.exit-10-when-there-are-changes":                      {"Exit 10 when there are changes", "변경이 있으면 종료 코드 10 반환"},
	"ui.expected-resource-generation":                        {"Expected resource generation", "기대 리소스 세대"},
	"ui.field-tvalue":                                        {"FIELD\tVALUE", "필드\t값"},
	"ui.filter":                                              {"Filter", "필터"},
	"ui.generate-a-plan":                                     {"Generate a plan", "계획 생성"},
	"ui.management-https-origin":                             {"Management HTTPS origin", "관리 HTTPS 출처"},
	"ui.maximum-wait-duration":                               {"Maximum wait duration", "최대 대기 시간"},
	"ui.message-language-en-ko":                              {"Message language: en, ko", "메시지 언어: en, ko"},
	"ui.name-tid-tstatus":                                    {"NAME\tID\tSTATUS", "이름\tID\t상태"},
	"ui.operation":                                           {"Operation", "작업"},
	"ui.organization-id":                                     {"Organization ID", "조직 ID"},
	"ui.output-format-table-json-yaml-ndjson":                {"Output format: table, json, yaml, ndjson", "출력 형식: table, json, yaml, ndjson"},
	"ui.project-id":                                          {"Project ID", "프로젝트 ID"},
	"ui.read-a-one-time-step-up-proof-from-stdin":            {"Read a one-time step-up proof from stdin", "표준 입력에서 일회 MFA 증거 읽기"},
	"ui.read-request-input-from-stdin":                       {"Read request input from stdin", "표준 입력에서 요청 읽기"},
	"ui.read-request-input-from-file":                        {"Read JSON request from a file", "JSON 요청을 파일에서 읽기"},
	"ui.read-totp-code-from-stdin":                           {"Read TOTP code from stdin", "TOTP 코드를 표준 입력에서 읽기"},
	"ui.registered-secret-purpose":                           {"Registered secret purpose", "등록된 시크릿 용도"},
	"ui.request":                                             {"Request", "요청"},
	"ui.required-plan-id":                                    {"Required plan ID", "필수 계획 ID"},
	"ui.required-resource-id":                                {"Required resource ID", "필수 리소스 ID"},
	"ui.return-after-acceptance":                             {"Return after acceptance", "접수 후 종료"},
	"ui.reuse-a-request-key":                                 {"Reuse a request key", "기존 요청 키 재사용"},
	"ui.saved-context":                                       {"Saved context", "저장 컨텍스트"},
	"ui.strong-digest-of-the-reviewed-plan":                  {"Strong digest of the reviewed plan", "검토한 계획의 강한 digest"},
	"ui.usage":                                               {"Usage", "사용법"},
	"ui.wait-for-the-operation":                              {"Wait for the operation", "작업 완료 대기"},
	"ui.warning-the-management-endpoint-is-publicly-exposed": {"Warning: the management endpoint is publicly exposed.", "경고: 관리 엔드포인트가 공개되어 있습니다."},
}

// Language returns the message language before Cobra constructs help and flag text.
func Language(args []string, getenv func(string) string) string {
	locale := first(getenv("LC_ALL"), getenv("LC_MESSAGES"), getenv("LANG"))
	lang := "en"
	language := strings.ToLower(locale)
	if language == "ko" || strings.HasPrefix(language, "ko_") || strings.HasPrefix(language, "ko-") ||
		strings.HasPrefix(language, "ko.") || strings.HasPrefix(language, "ko@") {
		lang = "ko"
	}
	if explicit := strings.TrimSpace(getenv("CODENAME_LANG")); explicit != "" {
		normalized, _, _ := strings.Cut(strings.NewReplacer("_", "-", ".", "-", "@", "-").Replace(strings.ToLower(explicit)), "-")
		lang = explicit
		if normalized == "ko" || normalized == "en" {
			lang = normalized
		}
	}
	for i, arg := range args {
		if arg == "--" {
			break
		}
		if text, ok := strings.CutPrefix(arg, "--lang="); ok {
			lang = text
		} else if arg == "--lang" && i+1 < len(args) {
			lang = args[i+1]
		}
	}
	return lang
}

func Text(language, key string) string {
	value, ok := messages[key]
	if !ok {
		return key
	}
	if language == "ko" {
		return value.ko
	}
	return value.en
}

func (s *session) t(key string) string { return Text(s.language, key) }

func (s *session) message(en, ko string) string {
	if s.language == "en" {
		return en
	}
	return ko
}
