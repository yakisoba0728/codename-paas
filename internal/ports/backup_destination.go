package ports

import (
	"errors"
	"regexp"
	"strings"
)

// ErrCheckpointListingIntegrity means the destination responded with an invalid object listing.
var ErrCheckpointListingIntegrity = errors.New("invalid checkpoint object listing")

var (
	backupBucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	backupKeyPart    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

func BackupObjectPath(path string) bool {
	if len(path) > 512 {
		return false
	}
	for part := range strings.SplitSeq(path, "/") {
		if !backupKeyPart.MatchString(part) {
			return false
		}
	}
	return true
}

// BackupStorageScope returns canonical S3 coordinates and restricts egress to the approved prefix.
func BackupStorageScope(endpoint, bucket, prefix string) (string, ApprovedDestination, error) {
	if !backupBucketName.MatchString(bucket) || (prefix != "" && !BackupObjectPath(prefix)) {
		return "", ApprovedDestination{}, ErrDestination
	}
	origin, err := ApproveDestination(endpoint)
	if err != nil {
		return "", ApprovedDestination{}, err
	}
	address, err := origin.ResolveURL(endpoint)
	if err != nil {
		return "", ApprovedDestination{}, err
	}
	canonical := strings.TrimSuffix(address.String(), "/")
	scope, err := ApproveDestination(canonical + "/" + bucket + "/" + prefix)
	return canonical, scope, err
}
