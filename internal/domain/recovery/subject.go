package recovery

import (
	"encoding/hex"
	"strings"

	"github.com/codename-dev/codename/internal/platform/work"
)

const maxSubjectRefBytes = 256

type SubjectRef string

type SubjectKind string

const (
	SubjectInstallation  SubjectKind = "installation"
	SubjectDestination   SubjectKind = "destination"
	SubjectCheckpointKey SubjectKind = "checkpoint-key"
	SubjectAccount       SubjectKind = "account"
	SubjectSession       SubjectKind = "session"
	SubjectMembership    SubjectKind = "membership"
	SubjectProjectGrant  SubjectKind = "project-grant"
	SubjectToken         SubjectKind = "token"
	SubjectNode          SubjectKind = "node"
	SubjectCertificate   SubjectKind = "certificate"
	SubjectProvider      SubjectKind = "provider"
)

// SubjectKey includes the scope and every component needed to identify the row.
type SubjectKey struct {
	Kind                                   SubjectKind
	Organization, Project, User, Agent, ID work.ID
	Serial                                 string
	Destination, CheckpointKey             work.Digest
}

type subjectShape struct {
	kind SubjectKind
	path string
}

var subjectShapes = []subjectShape{
	{SubjectInstallation, "installation/:id"},
	{SubjectDestination, "installation/:id/destination/:destination"},
	{SubjectCheckpointKey, "installation/:id/checkpoint-key/:checkpoint-key"},
	{SubjectAccount, "user/:user"},
	{SubjectSession, "user/:user/session/:id"},
	{SubjectMembership, "org/:org/member/:user"},
	{SubjectProjectGrant, "org/:org/project/:project/grant/:user"},
	{SubjectToken, "org/:org/token/:id"},
	{SubjectNode, "org/:org/node/:agent"},
	{SubjectCertificate, "org/:org/node/:agent/cert/:serial"},
	{SubjectProvider, "org/:org/provider/:id"},
}

func (key *SubjectKey) idPart(part string) *work.ID {
	switch part {
	case ":org":
		return &key.Organization
	case ":project":
		return &key.Project
	case ":user":
		return &key.User
	case ":agent":
		return &key.Agent
	case ":id":
		return &key.ID
	default:
		return nil
	}
}

func (key SubjectKey) format(path string) SubjectRef {
	parts := strings.Split(path, "/")
	for index, part := range parts {
		if id := key.idPart(part); id != nil {
			parts[index] = id.String()
		} else if part == ":serial" {
			parts[index] = key.Serial
		} else if part == ":destination" {
			parts[index] = key.Destination.String()
		} else if part == ":checkpoint-key" {
			parts[index] = key.CheckpointKey.String()
		}
	}
	return SubjectRef(strings.Join(parts, "/"))
}

func (key SubjectKey) Ref() (SubjectRef, error) {
	for _, shape := range subjectShapes {
		if shape.kind == key.Kind {
			ref := key.format(shape.path)
			if parsed, err := ParseSubjectRef(string(ref)); err == nil && parsed == key {
				return ref, nil
			}
			break
		}
	}
	return "", ErrCheckpoint
}

func ParseSubjectRef(ref string) (SubjectKey, error) {
	if len(ref) > maxSubjectRefBytes {
		return SubjectKey{}, ErrCheckpoint
	}
	parts := strings.Split(ref, "/")
	for _, shape := range subjectShapes {
		pattern := strings.Split(shape.path, "/")
		if len(parts) != len(pattern) {
			continue
		}
		key := SubjectKey{Kind: shape.kind}
		if key.parseParts(pattern, parts) && string(key.format(shape.path)) == ref {
			return key, nil
		}
	}
	return SubjectKey{}, ErrCheckpoint
}

func (key *SubjectKey) parseParts(pattern, parts []string) bool {
	for index, part := range pattern {
		if !key.parsePart(part, parts[index]) {
			return false
		}
	}
	return true
}

func (key *SubjectKey) parsePart(part, value string) bool {
	if id := key.idPart(part); id != nil {
		parsed, err := work.ParseID(value)
		if err != nil || parsed == (work.ID{}) {
			return false
		}
		*id = parsed
		return true
	}
	switch part {
	case ":serial":
		if len(value) < 2 || len(value) > 40 {
			return false
		}
		serial, err := hex.DecodeString(value)
		if err != nil {
			return false
		}
		key.Serial = hex.EncodeToString(serial)
		return true
	case ":destination":
		return parseSubjectDigest(&key.Destination, value)
	case ":checkpoint-key":
		return parseSubjectDigest(&key.CheckpointKey, value)
	default:
		return value == part
	}
}

func parseSubjectDigest(digest *work.Digest, value string) bool {
	if len(value) != hex.EncodedLen(len(digest)) {
		return false
	}
	_, err := hex.Decode(digest[:], []byte(value))
	return err == nil && *digest != (work.Digest{})
}

func (key SubjectKey) matches(event EventKind, installation work.ID) bool {
	switch event {
	case CheckpointKeyDelegated:
		return key.Kind == SubjectCheckpointKey && key.ID == installation
	case TrustAdvanced:
		return key.Kind == SubjectInstallation && key.ID == installation
	case DestinationMoved:
		return key.Kind == SubjectDestination && key.ID == installation
	case AccountDisabled, AccountDeleted:
		return key.Kind == SubjectAccount
	case SessionRevoked:
		return key.Kind == SubjectSession
	case RoleRemoved:
		return key.Kind == SubjectMembership || key.Kind == SubjectProjectGrant
	case TokenRevoked:
		return key.Kind == SubjectToken
	case CertificateRevoked:
		return key.Kind == SubjectNode || key.Kind == SubjectCertificate
	case ProviderRevoked:
		return key.Kind == SubjectProvider
	default:
		return false
	}
}
