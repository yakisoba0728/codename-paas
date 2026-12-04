package errcode

import (
	"errors"

	"github.com/codename-dev/codename/internal/platform/validate"
)

// Code identifies a failure across wire and local interfaces.
type Code string

func (code Code) Error() string { return string(code) }

// Entry describes the registry mapping. HTTPStatus is zero for codes with no HTTP projection.
type Entry struct {
	Title      string
	HTTPStatus int
	CLIExit    int
	Retryable  bool
}

// Lookup returns the registered mapping for code.
func Lookup(code Code) (Entry, bool) {
	entry, ok := registry[code]
	return entry, ok
}

// Error hides the internal cause from formatting while preserving errors.Is and errors.As.
type Error struct {
	code   Code
	cause  error
	detail string
	fields []FieldIssue
}

// FieldIssue locates one rejected request field by JSON pointer.
type FieldIssue struct {
	Path string `json:"path"`
	Code Code   `json:"code"`
}

// maxFieldIssues is the contract limit of Problem.errors.
const maxFieldIssues = 32

// Invalid rejects the request and names the fields that caused it.
func Invalid(paths ...string) *Error {
	paths = paths[:min(len(paths), maxFieldIssues)]
	fields := make([]FieldIssue, 0, len(paths))
	for _, path := range paths {
		fields = append(fields, FieldIssue{Path: path, Code: REQ006})
	}
	return &Error{code: REQ006, fields: fields}
}

// New attaches a code to an optional internal cause.
func New(code Code, cause error) *Error {
	if _, ok := Lookup(code); !ok {
		code = PLATFORM001
	}
	return &Error{code: code, cause: cause}
}

// RegistryCollectionInProgress is a resource conflict with a safe recovery hint.
var RegistryCollectionInProgress = &Error{code: RES002, detail: "수집이 끝난 뒤 다시 게시하고 이미지를 제출하세요."}

func (err *Error) Error() string    { return string(err.Code()) }
func (err *Error) GoString() string { return err.Error() }
func (err *Error) Unwrap() error    { return err.cause }
func (err *Error) Is(target error) bool {
	code, ok := target.(Code)
	return ok && code == err.Code()
}

// Code returns the stable classification.
func (err *Error) Code() Code {
	if err == nil || err.code == "" {
		return PLATFORM001
	}
	return err.code
}

// Of returns the outermost registered code of an error.
func Of(err error) Code {
	var coded *Error
	if errors.As(err, &coded) {
		return coded.Code()
	}
	var code Code
	if errors.As(err, &code) {
		if _, ok := Lookup(code); ok {
			return code
		}
	}
	return PLATFORM001
}

// Retryable is a hint to reconsider a request within its own authorization and budget.
func Retryable(err error) bool {
	entry, _ := Lookup(Of(err))
	return entry.Retryable
}

// Problem carries only fields safe for RFC 9457 projection.
type Problem struct {
	Type                 string       `json:"type"`
	Title                string       `json:"title"`
	Status               int          `json:"status"`
	Detail               string       `json:"detail"`
	Instance             string       `json:"instance"`
	Code                 Code         `json:"code"`
	RequestID            string       `json:"requestId"`
	Retryable            bool         `json:"retryable"`
	FirstAvailableCursor string       `json:"firstAvailableCursor,omitempty"`
	Errors               []FieldIssue `json:"errors,omitempty"`
}

// ToProblem requires a server-generated request ID.
func ToProblem(err error, requestID string) (Problem, error) {
	if validate.UUID(requestID) != nil {
		return Problem{}, REQ006
	}
	code := Of(err)
	entry, _ := Lookup(code)
	if entry.HTTPStatus == 0 {
		code = PLATFORM001
		entry = registry[code]
	}
	detail := entry.Title
	var fields []FieldIssue
	var coded *Error
	if errors.As(err, &coded) && coded != nil && coded.Code() == code {
		fields = coded.fields
		if coded.detail != "" {
			detail = coded.detail
		}
	}
	return Problem{
		Type:  "https://docs.codename.example/problems/" + string(code),
		Title: entry.Title, Status: entry.HTTPStatus, Detail: detail,
		Instance: "urn:uuid:" + requestID, Code: code, RequestID: requestID, Retryable: entry.Retryable, Errors: fields,
	}, nil
}

// BuildProblem projects a terminal build error into an operation's status.
func BuildProblem(code Code, requestID string) (Problem, error) {
	if (code != BUILD001 && code != BUILD002) || validate.UUID(requestID) != nil {
		return Problem{}, REQ006
	}
	entry := registry[code]
	return Problem{
		Type: "https://docs.codename.example/problems/" + string(code), Title: entry.Title,
		Status: 422, Detail: entry.Title, Instance: "urn:uuid:" + requestID, Code: code, RequestID: requestID,
	}, nil
}
