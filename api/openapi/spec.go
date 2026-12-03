package openapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"io"

	"go.yaml.in/yaml/v3"
)

//go:embed openapi.yaml
var specification []byte

func JSON() (io.Reader, error) {
	var document map[string]any
	if err := yaml.Unmarshal(specification, &document); err != nil {
		return nil, err
	}
	data, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(data), nil
}
