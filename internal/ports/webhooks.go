package ports

import (
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

type GitHubDelivery struct {
	HookID, DeliveryID ID
	Event, Signature   string
	Body               []byte
}

type GitHubVerification struct {
	Organization, Secret ID
	Delivery             GitHubDelivery
}

type QueuedGitHubDelivery struct {
	ID, Organization, Source, Secret ID
	Repository, Installation         int64
	Branch                           string
	Delivery                         GitHubDelivery
	ReceivedAt                       time.Time
}

type GitHubLookupKey struct {
	Organization ID
	Source       SourceConnectionRef
	Ref          ApprovedGitRef
}

type GitHubLookupFence struct {
	Number    work.Generation
	ExpiresAt time.Time
	ETag      string
}

type GitHubHeadObservation struct {
	Organization ID
	Delivery     ID
	Revision     SourceRevision
	Fence        work.Generation
	ETag         string
	NotModified  bool
	Failed       bool
}

type GitHubLookupResult struct {
	Admitted bool
	Accepted bool
	Next     GitHubLookupFence
}
