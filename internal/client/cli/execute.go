package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/spf13/cobra"
)

const (
	jsonType   = "application/json"
	ndjsonType = "application/x-ndjson"
	waitLimit  = 10 * time.Minute
)

var cursorPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func validCursor(value string) bool {
	return len(value) <= 1024 && cursorPattern.MatchString(value)
}

func (s *session) addOperationFlags(cmd *cobra.Command, op operation) {
	flags := cmd.Flags()
	for _, name := range op.paths {
		flags.String(name, "", s.message("Required resource ID", "필수 리소스 ID"))
	}
	for _, query := range op.query {
		if query.wire == "Codename-Step-Up" {
			flags.Bool("step-up-stdin", false, s.message("Read the MFA proof from stdin", "표준 입력에서 MFA 증명 읽기"))
			if op.body {
				flags.String("request-file", "", s.message("Read request JSON from a file", "파일에서 요청 JSON 읽기"))
			}
			continue
		}
		label := s.message("Filter", "필터") + " (" + query.wire + ")"
		if query.kind == "bool" {
			flags.Bool(query.flag, false, label)
		} else {
			flags.String(query.flag, "", label)
		}
	}
	if op.body && op.ID != "logout" || op.ID == "planSecretSet" {
		flags.Bool("from-stdin", false, s.message("Read request input from stdin", "표준 입력에서 요청 읽기"))
	}
	if op.idempotent || op.ID == "planSecretSet" || op.ID == "applyChangePlan" {
		flags.String("idempotency-key", "", s.message("Reuse a request key", "기존 요청 키 재사용"))
	}
	if op.plan || op.ID == "planSecretSet" {
		flags.Bool("dry-run", false, s.message("Generate a plan", "계획 생성"))
	}
	switch op.ID {
	case "createToken":
		flags.String("kind", "", s.message("Token kind", "토큰 종류"))
		flags.String("credential-ref", "", s.message("Keyring credential name", "키링 자격 이름"))
	case "diffSpec":
		flags.Bool("exit-code", false, s.message("Exit 10 when there are changes", "변경이 있으면 종료 코드 10 반환"))
	case "streamOperation":
		flags.Duration("timeout", waitLimit, s.message("Maximum wait duration", "최대 대기 시간"))
	case "applyChangePlan":
		s.addApplyFlags(cmd)
	case "planSecretSet":
		s.addSecretFlags(cmd)
	}
}

func (s *session) execute(ctx context.Context, cmd *cobra.Command, args []string, op operation) error {
	if op.ID == "streamOperation" {
		if err := validateWait(cmd); err != nil {
			return err
		}
	}
	saved, err := s.selected(ctx)
	if err != nil {
		return err
	}
	if err := s.setOutput(saved.Output); err != nil {
		return err
	}
	scopes := s.scopes(saved)
	params, err := s.parameters(cmd, op, scopes)
	if err != nil {
		return err
	}
	input, err := s.input(cmd, args, op, scopes, params)
	if err != nil {
		return err
	}
	defer clear(input.body)
	defer clear(input.params)
	if op.ID == "createToken" {
		if err := s.validateTokenRequest(cmd, input.body); err != nil {
			return err
		}
	}
	accept, err := s.accept(op, params)
	if err != nil {
		return err
	}
	link, err := s.connect(ctx, saved, scopes, accept, false)
	if err != nil {
		return err
	}
	defer link.Credential.Destroy()
	guard := append(guardFor(link), input.proof)
	if s.NewClient == nil {
		return issue(errcode.PLATFORM001, "connection", "")
	}
	api, err := s.NewClient(ctx, link)
	if err != nil || api == nil {
		return issue(errcode.PLATFORM001, "connection", "")
	}
	if err := s.invoke(ctx, cmd, op, api, link, input, guard); err != nil {
		return err
	}
	if op.ID == "logout" {
		return s.clearSavedSession(ctx, saved)
	}
	return nil
}

func (s *session) parameters(cmd *cobra.Command, op operation, scopes map[string]string) (map[string]any, error) {
	params := map[string]any{"Accept-Language": s.language}
	for _, query := range op.query {
		if query.wire == "Codename-Step-Up" {
			continue
		}
		scope := queryScope(query.wire)
		value := scopes[scope]
		if cmd.Flags().Changed(query.flag) {
			value = cmd.Flags().Lookup(query.flag).Value.String()
		}
		if query.wire == "If-Match" && !digestPattern.MatchString(value) {
			return nil, issue(errcode.CLI001, "invalid", "--if-match")
		}
		if value == "" && !cmd.Flags().Changed(query.flag) {
			continue
		}
		parsed, err := parseFlag(query, value)
		if err != nil {
			return nil, err
		}
		params[query.wire] = parsed
		if scope != "" {
			scopes[scope] = value
		}
	}
	for _, scope := range []string{"org-id", "project-id", "environment-id"} {
		if value := scopes[scope]; value != "" && validate.UUID(value) != nil {
			return nil, issue(errcode.CLI001, "invalid", "--"+scope)
		}
	}
	return params, nil
}

func queryScope(wire string) string {
	switch wire {
	case "organizationRef":
		return "org-id"
	case "projectRef":
		return "project-id"
	case "environmentRef":
		return "environment-id"
	default:
		return ""
	}
}

func parseFlag(flag queryFlag, value string) (any, error) {
	invalid := issue(errcode.CLI001, "invalid", "--"+flag.flag)
	if value == "" || (flag.wire == "cursor" || flag.wire == "pageToken") && !validCursor(value) {
		return nil, invalid
	}
	switch flag.kind {
	case "int":
		number, err := strconv.Atoi(value)
		if err != nil || number < 1 || flag.wire == "limit" && number > 1000 {
			return nil, invalid
		}
		return number, nil
	case "bool":
		return value == "true", nil
	case "uid":
		if validate.UUID(value) != nil {
			return nil, invalid
		}
	case "timestamp":
		if _, err := time.Parse(time.RFC3339, value); err != nil {
			return nil, invalid
		}
	case "strings":
		return strings.Split(value, ","), nil
	}
	return value, nil
}

func (s *session) input(cmd *cobra.Command, args []string, op operation, scopes map[string]string, params map[string]any) (request, error) {
	if op.ID == "applyChangePlan" {
		return s.applyRequest(cmd, args)
	}
	if op.ID == "planSecretSet" {
		return s.secretRequest(cmd, args, scopes)
	}
	input, err := pathInputs(cmd, args, op.paths, scopes)
	if err != nil {
		return request{}, err
	}
	if op.idempotent {
		key, err := idempotencyKey(cmd)
		if err != nil {
			return request{}, err
		}
		params["Idempotency-Key"] = key
	}
	input.proof, err = s.readMutationProof(cmd)
	if err != nil {
		return request{}, err
	}
	if input.proof != "" {
		params["Codename-Step-Up"] = input.proof
	}
	input.params, err = json.Marshal(params)
	if err != nil {
		return request{}, err
	}
	switch {
	case op.ID == "logout":
		input.body = []byte("{}")
	case op.body:
		input.body, err = requestBody(cmd)
	}
	return input, err
}

func pathInputs(cmd *cobra.Command, args, paths []string, scopes map[string]string) (request, error) {
	input := request{ids: make([]client.UID, len(paths))}
	for i, name := range paths {
		value, _ := cmd.Flags().GetString(name)
		if i == len(paths)-1 && len(args) == 1 {
			if value != "" {
				return request{}, issue(errcode.CLI001, "arguments", "")
			}
			value = args[0]
		}
		value = first(value, scopes[name])
		id, err := requiredID(value, "--"+name)
		if err != nil {
			return request{}, err
		}
		input.ids[i] = id
		if _, ok := scopes[name]; ok {
			scopes[name] = value
		}
	}
	return input, nil
}

func requiredID(value, label string) (client.UID, error) {
	var id client.UID
	if value == "" {
		return id, issue(errcode.CLI001, "required", label)
	}
	if validate.UUID(value) != nil || id.UnmarshalText([]byte(value)) != nil {
		return id, issue(errcode.CLI001, "invalid", label)
	}
	return id, nil
}

func readStdin(cmd *cobra.Command, maximum int64) ([]byte, error) {
	fromStdin, _ := cmd.Flags().GetBool("from-stdin")
	if !fromStdin {
		return nil, issue(errcode.CLI001, "required", "--from-stdin")
	}
	value, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maximum+1))
	if err != nil || len(value) == 0 || int64(len(value)) > maximum {
		clear(value)
		return nil, issue(errcode.CLI001, "body", "--from-stdin")
	}
	return value, nil
}

func (s *session) accept(op operation, params map[string]any) (string, error) {
	logs := op.ID == "getAppLogs"
	stream := op.ID == "streamOperation"
	if s.output == "ndjson" && !logs && !stream {
		return "", issue(errcode.CLI001, "invalid", "--output")
	}
	if stream || logs && (params["follow"] == true || s.output == "ndjson") {
		return ndjsonType, nil
	}
	return jsonType, nil
}

func (s *session) invoke(ctx context.Context, cmd *cobra.Command, op operation, api client.ClientInterface, link Connection, input request, guard protector) error {
	if op.ID == "applyChangePlan" {
		return s.apply(ctx, cmd, api, link, input, guard)
	}
	if op.ID == "planSecretSet" {
		return s.setSecret(ctx, cmd, api, input, guard)
	}
	if op.ID == "streamOperation" {
		return s.wait(ctx, cmd, api, link, input, guard)
	}
	response, err := op.call(ctx, api, input)
	if err != nil {
		return executionError(err)
	}
	if op.ID == "createToken" {
		return s.tokenIssued(ctx, cmd, link, response, guard)
	}
	if link.Accept == ndjsonType {
		_, err = s.consumeStream(response, guard, "")
		return err
	}
	data, err := readJSON(response, guard)
	if err != nil {
		return err
	}
	if err := s.show(data, guard); err != nil {
		return err
	}
	return diffExit(cmd, op, data)
}

func decode[T any](data []byte) (T, error) {
	var value T
	if err := json.Unmarshal(data, &value); err != nil {
		return value, issue(errcode.CLI001, "body", "--from-stdin")
	}
	return value, nil
}

func executionError(err error) error {
	code := errcode.Of(err)
	if code != errcode.PLATFORM001 {
		return err
	}
	return issue(code, "connection", "")
}

func diffExit(cmd *cobra.Command, op operation, data []byte) error {
	exit, _ := cmd.Flags().GetBool("exit-code")
	if op.ID == "diffSpec" && exit {
		var diff client.SpecDifference
		if json.Unmarshal(data, &diff) == nil && len(diff.Diff) != 0 {
			return exitStatus(10)
		}
	}
	return nil
}

func guardFor(link Connection) protector {
	var guard protector
	_ = link.Credential.Reveal(func(value []byte) error {
		guard = protector{string(value)}
		return nil
	})
	return guard
}

func canceled(ctx context.Context, operationID string) error {
	if ctx.Err() != nil {
		return &failure{code: errcode.CLI002, text: "wait", operation: operationID}
	}
	return nil
}

func requestBody(cmd *cobra.Command) ([]byte, error) {
	path, _ := cmd.Flags().GetString("request-file")
	fromStdin, _ := cmd.Flags().GetBool("from-stdin")
	if path != "" {
		if fromStdin {
			return nil, issue(errcode.CLI001, "arguments", "")
		}
		return readRequestFile(path, "--request-file")
	}
	if proof, _ := cmd.Flags().GetBool("step-up-stdin"); proof {
		return nil, issue(errcode.CLI001, "required", "--request-file")
	}
	data, err := readStdin(cmd, maxRequestInput)
	if err != nil {
		return nil, err
	}
	return requestObject(data, "--from-stdin")
}

const maxRequestInput = 1 << 20

func readRequestFile(path, label string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, issue(errcode.CLI001, "body", label)
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, issue(errcode.CLI001, "body", label)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxRequestInput+1))
	if err != nil || len(data) > maxRequestInput {
		clear(data)
		return nil, issue(errcode.CLI001, "body", label)
	}
	return requestObject(data, label)
}

func requestObject(data []byte, label string) ([]byte, error) {
	trimmed := bytes.TrimSpace(data)
	if !json.Valid(trimmed) || trimmed[0] != '{' {
		clear(data)
		return nil, issue(errcode.CLI001, "body", label)
	}
	return data, nil
}
