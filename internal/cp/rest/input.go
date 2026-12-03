package rest

import (
	"encoding/json"
	"net/http"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/go-chi/chi/v5"

	"github.com/codename-dev/codename/internal/cp/rest/middleware"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
)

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
	if err := schema.VisitJSON(value, openapi3.EnableJSONSchema2020(), openapi3.VisitAsRequest()); err != nil {
		clear(data)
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
	input := &openapi3filter.RequestValidationInput{Request: r, PathParams: params, Route: &op.route}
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
