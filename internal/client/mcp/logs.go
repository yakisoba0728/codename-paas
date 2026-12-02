package mcp

import (
	"encoding/json"
	"time"

	openapi "github.com/codename-dev/codename/internal/gen/openapi/client"
)

const (
	defaultLogLimit = 100
	maxLogLimit     = 200
	logWindow       = 15 * time.Minute
)

func logDefaults(params *openapi.GetAppLogsParams) *openapi.GetAppLogsParams {
	if params.Limit == nil {
		params.Limit = new(defaultLogLimit)
	}
	if params.From == nil && params.Cursor == nil {
		end := time.Now().UTC()
		if params.Until != nil {
			end = *params.Until
		}
		params.From = new(end.Add(-logWindow))
	}
	return params
}

func limitLogPage(payload, args object) {
	items := payload["items"].([]any)
	limit := int64(defaultLogLimit)
	if n, ok := args["limit"].(json.Number); ok {
		if count, err := n.Int64(); err == nil && count >= 1 && count <= maxLogLimit {
			limit = count
		}
	}
	if int64(len(items)) <= limit {
		return
	}
	// Resume after the last record returned rather than the upstream page's cursor.
	payload["items"] = items[:limit]
	payload["cursor"] = items[limit-1].(object)["cursor"]
	payload["truncated"] = true
	delete(payload, "gaps")
}
