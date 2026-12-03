package ports

import "time"

// LogSource binds a configured spool to its owner and the workload it may report.
type LogSource struct {
	Organization ID     `json:"organization"`
	Agent        ID     `json:"agent"`
	Epoch        ID     `json:"epoch"`
	Application  ID     `json:"application"`
	Service      ID     `json:"service,omitempty"`
	Operation    ID     `json:"operation,omitempty"`
	Kind         string `json:"kind"`
}

func (s LogSource) Valid() bool {
	return s.Organization != (ID{}) && s.Agent != (ID{}) && s.Epoch != (ID{}) && s.Application != (ID{}) &&
		(s.Kind == "runtime" || s.Kind == "build" && s.Operation != (ID{}))
}

type LogSession struct {
	Installation, Organization ID
	Session                    AgentSessionRef
}

type LogGrantSigning struct {
	Session    LogSession
	Source     LogSource
	Stream     ID
	NextOffset uint64
	IssuedAt   time.Time
	ExpiresAt  time.Time
}
