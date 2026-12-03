package ports

import "time"

type GitHubDelivery struct {
	HookID, DeliveryID ID
	Event, Signature   string
	Body               []byte
}

type QueuedGitHubDelivery struct {
	ID, Organization, Source, Secret ID
	Repository, Installation         int64
	Branch                           string
	Delivery                         GitHubDelivery
	ReceivedAt                       time.Time
}

type GitHubHeadObservation struct {
	Organization    ID
	Delivery        ID
	Revision        SourceRevision
	LookupStartedAt time.Time
}
