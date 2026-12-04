package rest

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/go-chi/chi/v5"

	"github.com/codename-dev/codename/internal/cp/rest/middleware"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
)

// kin-openapi supplies date-time and int64. Register the remaining
// syntactic formats used by the contract. Password and binary add no JSON constraints.
var requestStringFormats = openapi3.WithStringFormatValidators(map[string]openapi3.StringFormatValidator{
	"uri": openapi3.NewCallbackValidator(func(value string) error {
		target, err := parseURIReference(value)
		if err != nil || !target.IsAbs() {
			return validate.ErrInvalid
		}
		return nil
	}),
	"uri-reference": openapi3.NewCallbackValidator(func(value string) error {
		_, err := parseURIReference(value)
		return err
	}),
	"uuid": openapi3.NewCallbackValidator(func(value string) error {
		return validate.UUID(strings.ToLower(value))
	}),
	"json-pointer": openapi3.NewRegexpFormatValidator(`^(?:/(?:[^~/]|~[01])*)*$`),
})

var uriCharacters = regexp.MustCompile(`^(?:[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]|%[A-Fa-f0-9]{2})*$`)

func parseURIReference(value string) (*url.URL, error) {
	// url.Parse permits unescaped spaces and other characters in URL paths.
	if !uriCharacters.MatchString(value) || strings.Count(value, "#") > 1 {
		return nil, validate.ErrInvalid
	}
	return url.Parse(value)
}

func validateRequest(w http.ResponseWriter, r *http.Request, op operation) ([]byte, error) {
	if isStreamOperation(op.id) {
		if preferredStreamType(r.Header.Values("Accept"), op.id == "getAppLogs") == "" {
			return nil, errcode.REQ005
		}
	} else if err := middleware.CheckAccept(r); err != nil {
		return nil, err
	}
	if err := validateParameters(r, op); err != nil {
		return nil, err
	}

	requestBody := op.route.Operation.RequestBody
	if requestBody == nil {
		if r.ContentLength != 0 {
			return nil, errcode.REQ001
		}
		return nil, nil
	}
	data, err := middleware.ReadJSON(w, r)
	if err != nil {
		return nil, err
	}

	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		clear(data)
		return nil, errcode.REQ006
	}
	schema := requestBody.Value.Content["application/json"].Schema.Value
	if err := schema.VisitJSON(value, openapi3.EnableJSONSchema2020(), openapi3.VisitAsRequest(), requestStringFormats); err != nil {
		clear(data)
		var field *openapi3.SchemaError
		if op.id == "planRegistrySet" && errors.As(err, &field) {
			if path := field.JSONPointer(); len(path) == 1 && path[0] == "origin" {
				return nil, errcode.Invalid("/origin")
			}
		}
		return nil, errcode.REQ006
	}
	return data, nil
}

func validateParameters(r *http.Request, op operation) error {
	routeContext := chi.RouteContext(r.Context())
	params := make(map[string]string, len(routeContext.URLParams.Keys))
	for index, name := range routeContext.URLParams.Keys {
		value := routeContext.URLParams.Values[index]
		if name == "orgId" && validate.UUID(value) != nil {
			return errcode.REQ001
		}
		params[name] = value
	}
	input := &openapi3filter.RequestValidationInput{
		Request: r, PathParams: params, Route: &op.route,
		Options: &openapi3filter.Options{SchemaValidationOptions: []openapi3.SchemaValidationOption{requestStringFormats}},
	}
	for _, refs := range []openapi3.Parameters{op.route.PathItem.Parameters, op.route.Operation.Parameters} {
		for _, ref := range refs {
			if err := validateParameter(r, input, ref.Value); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateParameter(r *http.Request, input *openapi3filter.RequestValidationInput, parameter *openapi3.Parameter) error {
	if parameter.In == openapi3.ParameterInHeader && len(r.Header.Values(parameter.Name)) > 1 {
		return errcode.REQ001
	}
	if err := openapi3filter.ValidateParameter(r.Context(), input, parameter); err != nil {
		return errcode.REQ001
	}
	return nil
}
