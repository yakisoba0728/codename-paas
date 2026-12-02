package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"mime"

	openapi "github.com/codename-dev/codename/internal/gen/openapi/client"
)

//go:generate python3 generate-bindings.py

const maxAPIResponse = 1 << 20

type apiResponse struct {
	status int
	media  string
	body   []byte
}

type invoke func(context.Context, *openapi.ClientWithResponses, json.RawMessage) (apiResponse, error)

func bind[Input any](call func(context.Context, *openapi.ClientWithResponses, Input) (apiResponse, error)) invoke {
	return func(ctx context.Context, api *openapi.ClientWithResponses, raw json.RawMessage) (apiResponse, error) {
		var input Input
		if err := jsonv2.Unmarshal(raw, &input); err != nil {
			return apiResponse{}, errInvalidInput
		}
		return call(ctx, api, input)
	}
}

func requestBody(raw json.RawMessage) io.Reader {
	if len(raw) == 0 {
		return bytes.NewBufferString("{}")
	}
	return bytes.NewReader(raw)
}

func readResponse(status int, contentType string, body io.ReadCloser) (apiResponse, error) {
	defer func() { _ = body.Close() }()
	media, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return apiResponse{}, err
	}
	data, err := io.ReadAll(io.LimitReader(body, maxAPIResponse+1))
	if err != nil {
		return apiResponse{}, err
	}
	if len(data) > maxAPIResponse {
		return apiResponse{}, errors.New("REST response exceeds the MCP byte limit")
	}
	return apiResponse{status, media, data}, nil
}
