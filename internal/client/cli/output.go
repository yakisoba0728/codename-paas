package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"regexp"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"
)

type failure struct {
	code                             errcode.Code
	text, flag, requestID, operation string
	status                           int
}

func (f *failure) Error() string { return string(f.code) }

type exitStatus int

func (exitStatus) Error() string { return "nonzero result" }

func issue(code errcode.Code, text, flag string) *failure {
	return &failure{code: code, text: text, flag: flag}
}

var messages = map[string][2]string{
	"arguments":    {"Invalid command or arguments. Use --help.", "명령 또는 인수가 잘못되었습니다. --help를 확인하세요."},
	"required":     {"Required input is missing", "필수 입력이 누락되었습니다"},
	"invalid":      {"Invalid input", "입력값이 잘못되었습니다"},
	"body":         {"Expected a complete and valid request on stdin", "표준 입력에 완전하고 유효한 요청이 필요합니다"},
	"context":      {"The saved context could not be selected", "저장 컨텍스트를 선택할 수 없습니다"},
	"server":       {"A management HTTPS origin is required (--server or CODENAME_SERVER)", "관리 HTTPS 출처가 필요합니다 (--server 또는 CODENAME_SERVER)"},
	"conflict":     {"The server or organization conflicts with the selected credential context", "서버 또는 조직이 선택한 자격 컨텍스트와 충돌합니다"},
	"credential":   {"The context credential is unavailable", "컨텍스트 자격을 사용할 수 없습니다"},
	"connection":   {"The management server could not be reached", "관리 서버에 연결할 수 없습니다"},
	"response":     {"The management server returned an invalid or unsafe response", "관리 서버가 유효하지 않거나 안전하지 않은 응답을 반환했습니다"},
	"stream":       {"The stream was interrupted", "스트림이 중단되었습니다"},
	"wait":         {"Waiting timed out or was interrupted", "대기 시간이 초과되었거나 대기가 중단되었습니다"},
	"unavailable":  {"This workflow is unavailable in this build", "이 빌드에서는 이 작업 흐름을 사용할 수 없습니다"},
	"confirmation": {"The reviewed target must match --confirm", "--confirm 값은 검토한 대상과 일치해야 합니다"},
	"mfa":          {"Continue in a human session with fresh MFA verification", "사람 세션에서 새 MFA 검증을 거쳐 계속하세요"},
}

var exitLabels = map[int]string{
	1: "Request failed",
	2: "Invalid command or request",
	3: "Authentication or authorization failed",
	4: "Resource not found",
	5: "Conflict or failed precondition",
	6: "Wait timed out or was interrupted",
	7: "Human approval is required",
	8: "Remote operation failed",
	9: "Server or connection failed",
}

func (s *session) message(en, ko string) string {
	if s.language == "ko" {
		return ko
	}
	return en
}

func (s *session) setOutput(saved string) error {
	if s.language != "ko" && s.language != "en" {
		return issue(errcode.CLI001, "invalid", "--lang")
	}
	s.output = first(s.output, s.Getenv("CODENAME_OUTPUT"), saved, "table")
	switch s.output {
	case "json", "yaml", "table", "ndjson":
		return nil
	default:
		return issue(errcode.CLI001, "invalid", "--output")
	}
}

func (s *session) setHelp(root *cobra.Command) {
	root.SetHelpFunc(func(cmd *cobra.Command, _ []string) {
		out := cmd.OutOrStdout()
		flags := cmd.Flags()
		flags.SetOutput(out)
		_, _ = fmt.Fprintln(out, s.message("Usage", "사용법"), cmd.CommandPath()+" [flags]")
		if cmd.HasAvailableSubCommands() {
			_, _ = fmt.Fprintln(out, s.message("Commands", "명령"))
			for _, child := range cmd.Commands() {
				if child.IsAvailableCommand() {
					_, _ = fmt.Fprintln(out, "  "+child.Name())
				}
			}
		}
		flags.PrintDefaults()
	})
}

func (s *session) report(err error) int {
	var problem *failure
	if !errors.As(err, &problem) {
		code := errcode.Of(err)
		if code == errcode.PLATFORM001 {
			problem = issue(errcode.CLI001, "arguments", "")
		} else {
			problem = issue(code, "", "")
		}
	}
	entry, _ := errcode.Lookup(problem.code)
	label := s.message(exitLabels[entry.CLIExit], entry.Title)
	detail := label
	if translation, ok := messages[problem.text]; ok {
		detail = s.message(translation[0], translation[1])
	}
	if problem.flag != "" {
		detail += " (" + problem.flag + ")"
	}
	link := "https://docs.codename.example/problems/" + string(problem.code)
	format := first(s.output, s.Getenv("CODENAME_OUTPUT"))
	s.output = format
	if !s.streamStarted && (format == "json" || format == "yaml") {
		_ = s.writeValue(problemFields(problem, entry, link, label, detail), nil)
	} else {
		s.printProblem(problem, detail, link)
	}
	return entry.CLIExit
}

func problemFields(problem *failure, entry errcode.Entry, link, label, detail string) map[string]any {
	fields := map[string]any{
		"type": link, "title": label, "detail": detail,
		"code": problem.code, "retryable": entry.Retryable,
	}
	if status := problem.status; status != 0 {
		fields["status"] = status
	} else if entry.HTTPStatus != 0 {
		fields["status"] = entry.HTTPStatus
	}
	if problem.requestID != "" {
		fields["requestId"] = problem.requestID
		fields["instance"] = "urn:uuid:" + problem.requestID
	}
	if problem.operation != "" {
		fields["operationRef"] = problem.operation
	}
	return fields
}

func (s *session) printProblem(problem *failure, detail, link string) {
	_, _ = fmt.Fprintf(s.Stderr, "%s  %s  %s\n", problem.code, detail, link)
	if problem.requestID != "" {
		_, _ = fmt.Fprintln(s.Stderr, s.message("Request", "요청"), problem.requestID)
	}
	if problem.operation != "" {
		_, _ = fmt.Fprintln(s.Stderr, s.message("Operation", "작업"), problem.operation)
	}
}

func readJSON(response reply, guard protector) ([]byte, error) {
	defer func() { _ = response.body.Close() }()
	if response.status < 200 || response.status >= 300 {
		return nil, readProblem(response, guard)
	}
	if response.status == 204 {
		return []byte("null"), nil
	}
	const maxResponse = 16 << 20
	data, err := io.ReadAll(io.LimitReader(response.body, maxResponse+1))
	if media(response.mime) != jsonType || err != nil || len(data) > maxResponse || !guard.safe(data) {
		return nil, issue(errcode.PLATFORM001, "response", "")
	}
	return data, nil
}

type wireProblem struct {
	Code         errcode.Code
	Status       int
	RequestID    string
	OperationRef string
}

func readProblem(response reply, guard protector) error {
	const maxProblem = 64 << 10
	data, err := io.ReadAll(io.LimitReader(response.body, maxProblem+1))
	var problem wireProblem
	if media(response.mime) == "application/problem+json" && err == nil && len(data) <= maxProblem &&
		json.Unmarshal(data, &problem) == nil && problem.Status == response.status {
		if entry, ok := errcode.Lookup(problem.Code); ok && entry.HTTPStatus == response.status {
			return problemFailure(problem, guard)
		}
	}
	code := map[int]errcode.Code{
		400: errcode.REQ001, 401: errcode.AUTH001, 403: errcode.AUTH002, 404: errcode.RES001,
		406: errcode.REQ005, 409: errcode.RES002, 410: errcode.PLAN002, 412: errcode.PLAN001,
		413: errcode.REQ003, 415: errcode.REQ004, 422: errcode.REQ006, 428: errcode.PLAN006,
		429: errcode.AUTH004, 503: errcode.PLATFORM002,
	}[response.status]
	if code == "" {
		code = errcode.PLATFORM001
	}
	return &failure{code: code, status: response.status}
}

func problemFailure(problem wireProblem, guard protector) *failure {
	result := &failure{code: problem.Code, status: problem.Status}
	if problem.Code == errcode.AUTH003 {
		result.text = "mfa"
	}
	if validate.UUID(problem.RequestID) == nil && guard.safeText(problem.RequestID) {
		result.requestID = problem.RequestID
	}
	if validate.UUID(problem.OperationRef) == nil && guard.safeText(problem.OperationRef) {
		result.operation = problem.OperationRef
	}
	return result
}

func media(value string) string {
	kind, _, _ := mime.ParseMediaType(value)
	return kind
}

type protector []string

var credentialText = regexp.MustCompile(`(?i)\b(?:cdn_(?:ai|cf|ci|en|et|pat|st|ses)_|tskey-|ghp_|github_pat_)[a-z0-9_-]+`)
var credentialFields = map[string]bool{
	"token": true, "accesstoken": true, "refreshtoken": true, "sessiontoken": true,
	"challengetoken": true, "password": true, "recoverycodes": true, "proof": true,
	"authorization": true, "cookie": true, "apikey": true, "clientsecret": true,
	"joinmaterial": true, "privatekey": true,
}

func (guard protector) safe(data []byte) bool {
	var value any
	return json.Unmarshal(data, &value) == nil && guard.safeValue(value)
}

func (guard protector) safeText(text string) bool {
	return !credentialText.MatchString(text) && !slices.ContainsFunc(guard, func(secret string) bool {
		trimmed := strings.TrimSpace(secret)
		return secret != "" && strings.Contains(text, secret) || trimmed != "" && strings.Contains(text, trimmed)
	})
}

func (guard protector) safeValue(value any) bool {
	switch value := value.(type) {
	case string:
		return guard.safeText(value)
	case []any:
		return !slices.ContainsFunc(value, func(item any) bool { return !guard.safeValue(item) })
	case map[string]any:
		for key, child := range value {
			normalized := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(key))
			if credentialFields[normalized] || !guard.safeText(key) || !guard.safeValue(child) {
				return false
			}
		}
	}
	return true
}

const (
	publicExposureWarningEN = `Warning: the management endpoint is publicly exposed.
- The account-wide guessing limit is the throughput of one reserved Argon2id slot. Administrator TOTP is required for public exposure and backs up this limit.
- During a sustained attack, the owner may be unable to sign in through the public endpoint. In testing, 0 of 12 owner sign-ins succeeded during the attack.
- Users sharing a /64 share the same limit. An attacker with a /53 or larger block can rotate source keys between attempts.
- Response timing differences remain. Users behind a proxy may appear as one source and share the same limit.`
	publicExposureWarningKO = `경고: 관리 엔드포인트가 공개되어 있습니다.
- 계정 전체 추측 상한은 예약한 Argon2id 1칸의 처리량이다. 관리자 TOTP 필수(공개 노출의 전제)가 이 상한을 받친다.
- 공격 중 소유자의 로그인 성공은 12번 중 0번으로 측정됐다. 몰아치기가 이어지는 동안 소유자가 공개 경로로 들어오지 못할 수 있다.
- /64를 함께 쓰는 망의 사용자는 같은 한도를 나눈다. /53 이상을 가진 공격자는 출처 키를 바꿔 가며 시도할 수 있다.
- 기존 응답 시간 차는 남는다. 프록시 뒤에서는 여러 사용자가 한 출처로 보여 한도를 나눈다.`
)

func (s *session) show(data []byte, guard protector) error {
	var value any
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&value); err != nil {
		return issue(errcode.PLATFORM001, "response", "")
	}
	if obj, ok := value.(map[string]any); ok && obj["publicExposure"] == true {
		_, _ = fmt.Fprintln(s.Stderr, s.message(publicExposureWarningEN, publicExposureWarningKO))
	}
	return s.writeValue(value, guard)
}

func (s *session) writeValue(value any, guard protector) error {
	data, err := json.Marshal(value)
	if err != nil || !guard.safe(data) {
		return issue(errcode.PLATFORM001, "response", "")
	}
	switch s.output {
	case "json":
		_, err = s.Stdout.Write(append(data, '\n'))
	case "yaml":
		var document yaml.Node
		if err = yaml.Unmarshal(data, &document); err == nil {
			encoder := yaml.NewEncoder(s.Stdout)
			err = errors.Join(encoder.Encode(&document), encoder.Close())
		}
	default:
		err = s.table(data)
	}
	if err != nil {
		return issue(errcode.PLATFORM001, "response", "")
	}
	return nil
}

func (s *session) table(data []byte) error {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(s.Stdout, 0, 0, 2, ' ', 0)
	var err error
	switch object := value.(type) {
	case map[string]any:
		if items, ok := object["items"].([]any); ok {
			err = s.rows(tw, items)
			delete(object, "items")
		}
		if err == nil {
			err = s.fields(tw, object)
		}
	case []any:
		err = s.rows(tw, object)
	default:
		_, err = fmt.Fprintln(tw, cell(value))
	}
	return errors.Join(err, tw.Flush())
}

func (s *session) fields(w io.Writer, fields map[string]any) error {
	if len(fields) == 0 {
		return nil
	}
	if _, err := fmt.Fprintln(w, s.message("FIELD\tVALUE", "필드\t값")); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if _, err := fmt.Fprintln(w, cell(name)+"\t"+cell(fields[name])); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) rows(w io.Writer, items []any) error {
	if _, err := fmt.Fprintln(w, s.message("NAME\tID\tSTATUS", "이름\tID\t상태")); err != nil {
		return err
	}
	for _, item := range items {
		object, _ := item.(map[string]any)
		metadata, _ := object["metadata"].(map[string]any)
		status, _ := object["status"].(map[string]any)
		name := first(textField(metadata, "name"), textField(object, "name"), cell(item))
		if _, err := fmt.Fprintln(w, cell(name)+"\t"+cell(metadata["uid"])+"\t"+cell(status["phase"])); err != nil {
			return err
		}
	}
	return nil
}

func textField(fields map[string]any, name string) string {
	value, _ := fields[name].(string)
	return value
}

func cell(value any) string {
	switch value := value.(type) {
	case nil:
		return ""
	case string:
		return (redact.Redactor{}).Text(value, 4096)
	default:
		data, _ := json.Marshal(value)
		return (redact.Redactor{}).Text(string(data), 4096)
	}
}
