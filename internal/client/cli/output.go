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
	"github.com/spf13/pflag"
	"go.yaml.in/yaml/v3"
)

type failure struct {
	code                             errcode.Code
	text, flag, requestID, operation string
	firstAvailableCursor             string
	status                           int
}

func (f *failure) Error() string { return string(f.code) }

type exitStatus int

func (exitStatus) Error() string { return "nonzero result" }

func issue(code errcode.Code, text, flag string) *failure {
	return &failure{code: code, text: text, flag: flag}
}

func (s *session) setOutput(saved string) error {
	if s.language != "ko" && s.language != "en" {
		flag := "CODENAME_LANG"
		if s.explicitLanguage {
			flag = "--lang"
		}
		return issue(errcode.CLI001, "invalid", flag)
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
		s.printHelp(cmd.OutOrStdout(), root, cmd)
	})
}

// printHelp writes the usage line, description, subcommands, example and
// visible flags of cmd in the session language.
func (s *session) printHelp(out io.Writer, root, cmd *cobra.Command) {
	if cmd == root {
		_, _ = fmt.Fprintln(out, s.t("help.root-usage"))
	} else {
		_, _ = fmt.Fprintln(out, s.t("ui.usage"), cmd.CommandPath()+" [flags]")
	}
	if cmd.Long != "" {
		_, _ = fmt.Fprintln(out, cmd.Long)
	} else if cmd.Short != "" {
		_, _ = fmt.Fprintln(out, cmd.Short)
	}
	if cmd.HasAvailableSubCommands() {
		s.helpCommands(out, cmd)
	}
	if cmd.Example != "" {
		_, _ = fmt.Fprintln(out, s.t("help.example"))
		_, _ = fmt.Fprintln(out, cmd.Example)
	}
	_, _ = fmt.Fprintln(out, s.t("help.options"))
	cmd.Flags().VisitAll(func(flag *pflag.Flag) {
		if !flag.Hidden {
			s.helpFlag(out, flag)
		}
	})
}

func (s *session) helpCommands(out io.Writer, cmd *cobra.Command) {
	_, _ = fmt.Fprintln(out, s.t("ui.commands"))
	for _, child := range cmd.Commands() {
		if child.IsAvailableCommand() {
			_, _ = fmt.Fprintln(out, "  "+child.Name())
		}
	}
}

func (s *session) helpFlag(out io.Writer, flag *pflag.Flag) {
	name := "--" + flag.Name
	if flag.Shorthand != "" {
		name = "-" + flag.Shorthand + ", " + name
	}
	if flag.NoOptDefVal == "" {
		name += " <" + flag.Value.Type() + ">"
	}
	details := flag.Usage
	if flag.DefValue != "" && flag.DefValue != "false" && flag.DefValue != "0" {
		details += fmt.Sprintf(" (%s %s)", s.t("help.default"), flag.DefValue)
	}
	_, _ = fmt.Fprintf(out, "  %-30s %s\n", name, details)
}

// remoteFailure is an operation that ended Failed without a registered
// problem code: either no problem body (a failure confirmed without a stable
// code, 12 §5.2) or a code this CLI does not know. It has no code of its own.
type remoteFailure struct {
	operation, code string
	document        []byte
	step            *int
	failureClass    *string
}

func (f *remoteFailure) Error() string { return "remote operation failed" }

// reportRemote prints the received Operation for -o json/yaml and a card with
// "no code" (or the server's unknown code) otherwise. The exit is 8.
func (s *session) reportRemote(remote *remoteFailure) int {
	const exit = 8
	format := first(s.output, s.Getenv("CODENAME_OUTPUT"))
	s.output = format
	if !s.streamStarted && (format == "json" || format == "yaml") {
		_ = s.writeValue(json.RawMessage(remote.document), nil)
		return exit
	}
	code := remote.code
	if code == "" {
		code = s.t("problem.no-code")
	}
	_, _ = fmt.Fprintln(s.Stderr, code, s.t("problem.remote-failed"))
	_, _ = fmt.Fprintln(s.Stderr, s.t("ui.operation"), remote.operation)
	if remote.step != nil {
		_, _ = fmt.Fprintln(s.Stderr, s.t("problem.last-step"), *remote.step)
	}
	if remote.failureClass != nil {
		_, _ = fmt.Fprintln(s.Stderr, s.t("problem.failure-class"), *remote.failureClass)
	}
	_, _ = fmt.Fprintln(s.Stderr, s.t("problem.remedy"), s.t("problem.remote-remedy"), "codename operation get "+remote.operation)
	return exit
}

func (s *session) report(err error) int {
	var remote *remoteFailure
	if errors.As(err, &remote) {
		return s.reportRemote(remote)
	}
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
	label := entry.Title
	if s.language != "ko" {
		label = englishProblems[problem.code]
	}
	detail := label
	if problem.text != "" {
		detail = s.t(problem.text)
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
		s.printProblem(problem, label, detail, link)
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
	if problem.firstAvailableCursor != "" {
		fields["firstAvailableCursor"] = problem.firstAvailableCursor
	}
	return fields
}

func (s *session) printProblem(problem *failure, label, detail, link string) {
	if s.output == "" || s.output == "table" {
		_, _ = fmt.Fprintln(s.Stderr, problem.code, label)
		_, _ = fmt.Fprintln(s.Stderr, s.t("problem.cause"), detail)
		_, _ = fmt.Fprintln(s.Stderr, s.t("problem.impact"), s.t("problem.impact-value"))
		_, _ = fmt.Fprintln(s.Stderr, s.t("problem.remedy"), s.t("problem.remedy-value"))
		_, _ = fmt.Fprintln(s.Stderr, s.t("problem.details"), link)
	} else {
		_, _ = fmt.Fprintln(s.Stderr, problem.code, detail, link)
	}
	if problem.requestID != "" {
		_, _ = fmt.Fprintln(s.Stderr, s.t("ui.request"), problem.requestID)
	}
	if problem.operation != "" {
		_, _ = fmt.Fprintln(s.Stderr, s.t("ui.operation"), problem.operation)
	}
	if problem.firstAvailableCursor != "" {
		_, _ = fmt.Fprintln(s.Stderr, s.t("ui.first-available-cursor"), problem.firstAvailableCursor)
	}
}

func readJSON(response reply, guard protector) ([]byte, error) {
	data, err := readJSONBody(response, guard)
	if err == nil && !guard.safe(data) {
		return nil, issue(errcode.PLATFORM001, "response", "")
	}
	return data, err
}

func readJSONBody(response reply, guard protector) ([]byte, error) {
	defer func() { _ = response.body.Close() }()
	if response.status < 200 || response.status >= 300 {
		return nil, readProblem(response, guard)
	}
	if response.status == 204 {
		return []byte("null"), nil
	}
	const maxResponse = 16 << 20
	data, err := io.ReadAll(io.LimitReader(response.body, maxResponse+1))
	if media(response.mime) != jsonType || err != nil || len(data) > maxResponse || !json.Valid(data) {
		return nil, issue(errcode.PLATFORM001, "response", "")
	}
	return data, nil
}

type wireProblem struct {
	Code                 errcode.Code
	Status               int
	RequestID            string
	OperationRef         string
	FirstAvailableCursor string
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
	if problem.Code == errcode.STREAM001 && validCursor(problem.FirstAvailableCursor) && guard.safeText(problem.FirstAvailableCursor) {
		result.firstAvailableCursor = problem.FirstAvailableCursor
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

var credentialText = regexp.MustCompile(`(?i)\b(?:cdn_(?:ai|cf|ci|en|et|pat|st|ses|session|login|step|recovery)_|tskey-|ghp_|github_pat_)[a-z0-9_-]+`)
var credentialFields = map[string]bool{
	"token": true, "accesstoken": true, "refreshtoken": true, "sessiontoken": true,
	"challengetoken": true, "password": true, "recoverycodes": true, "proof": true,
	"authorization": true, "cookie": true, "apikey": true, "clientsecret": true, "authkey": true,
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
		s.warnPublic()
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
			blockYAML(&document)
			encoder := yaml.NewEncoder(s.Stdout)
			encoder.SetIndent(2)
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
	if _, err := fmt.Fprintln(w, s.t("ui.field-tvalue")); err != nil {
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
	if _, err := fmt.Fprintln(w, s.t("ui.name-tid-tstatus")); err != nil {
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

func (s *session) warnPublic() {
	_, _ = fmt.Fprintln(s.Stderr, s.message(publicExposureWarningEN, publicExposureWarningKO))
}

func blockYAML(node *yaml.Node) {
	node.Style &^= yaml.FlowStyle | yaml.DoubleQuotedStyle
	for _, child := range node.Content {
		blockYAML(child)
	}
}
