package ports

import (
	"context"
	"time"
)

type EdgeQuery struct {
	Scope                  TenantScope
	ID, Application, Group ID
	Service                *string
	AsOf, BeforeTime       time.Time
	Before                 ID
	Limit                  int32
}

type EdgeMetadata struct {
	ID                   ID
	Name                 string
	Generation           int64
	CreatedAt, UpdatedAt time.Time
}

func (m EdgeMetadata) CursorPosition() (ID, time.Time) { return m.ID, m.CreatedAt }

type EdgeDNSRecord struct {
	Phase    string
	Managed  *string
	Observed *string
	Origin   *string
}

type EdgeRoute struct {
	DNSRecords []EdgeDNSRecord
	EdgeMetadata
	Application, Tunnel, Account    ID
	Service, Host, Port             string
	Exposure, DNS, Routing          string
	Groups                          []ID
	ObservedGeneration              int64
	TLS                             *string
	LastProbe, CertificateExpiry    *time.Time
	PendingChange, PendingExposure  string
	PendingOperation, PendingTunnel ID
	Ownership                       PendingTXT
}

type EdgeTunnel struct {
	EdgeMetadata
	Group, Account, Remote ID
	Phase                  string
	ObservedGeneration     int64
	ConnectorCount         int
	LastChecked            *time.Time
}

type EdgeProviderAccount struct {
	EdgeMetadata
	Type, Account string
	Credential    ID
	Zones, Tags   []string
	Verified      *time.Time
	Checked       *time.Time
	Active        bool
	CheckOutcome  ProviderAccountOutcome
}

type EdgeNotification struct {
	EdgeMetadata
	EventTypes   []string
	LastDelivery *time.Time
	Outcome      string
}

type EdgeInventory interface {
	Routes(context.Context, EdgeQuery) ([]EdgeRoute, error)
	Tunnels(context.Context, EdgeQuery) ([]EdgeTunnel, error)
	ProviderAccounts(context.Context, EdgeQuery) ([]EdgeProviderAccount, error)
	Notifications(context.Context, EdgeQuery) ([]EdgeNotification, error)
}
