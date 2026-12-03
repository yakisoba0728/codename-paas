package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

const ObjectSize = 1 << 20

var (
	ErrStorage        = errors.New("backup storage request failed")
	ErrObjectMissing  = errors.New("backup object is missing")
	ErrObjectConflict = errors.New("another immutable object occupies the key")
	errDeleteDenied   = errors.New("backup object deletion denied")
	bucketName        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	keyPart           = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

type S3Config struct {
	Endpoint, Region, Bucket, Prefix string
	Account, AccessKeyID             string
	SecretKey, SessionToken          secretvalue.Value
}

type S3 struct {
	config S3Config
	egress ports.Egress
	scope  ports.ApprovedDestination
}

func NewS3(outbound ports.Egress, config S3Config) (*S3, error) {
	if outbound == nil || !bucketName.MatchString(config.Bucket) || !keyPart.MatchString(config.Region) ||
		!keyPart.MatchString(config.AccessKeyID) || !objectPath(config.Prefix) {
		return nil, ErrStorage
	}
	origin, err := ports.ApproveDestination(config.Endpoint)
	if err != nil {
		return nil, ErrStorage
	}
	endpoint, err := origin.ResolveURL(config.Endpoint)
	if err != nil {
		return nil, ErrStorage
	}
	// Presign with the same authority egress will put on the wire.
	config.Endpoint = strings.TrimSuffix(endpoint.String(), "/")
	scope, err := ports.ApproveDestination(config.Endpoint + "/" + config.Bucket + "/" + config.Prefix)
	if err != nil {
		return nil, ErrStorage
	}
	return &S3{config: config, egress: outbound, scope: scope}, nil
}

func objectPath(path string) bool {
	if len(path) > 512 {
		return false
	}
	for part := range strings.SplitSeq(path, "/") {
		if !keyPart.MatchString(part) {
			return false
		}
	}
	return true
}

func (s *S3) SeparateFrom(other *S3) bool {
	if s == nil || other == nil || s.config.AccessKeyID == other.config.AccessKeyID {
		return false
	}
	return s.config.Bucket != other.config.Bucket ||
		(s.config.Account != "" && other.config.Account != "" && s.config.Account != other.config.Account)
}

func (s *S3) Put(ctx context.Context, key string, body []byte) error {
	if len(body) == 0 || len(body) > ObjectSize {
		return ErrStorage
	}
	_, err := s.request(ctx, "PUT", key, body)
	return err
}

func (s *S3) Get(ctx context.Context, key string) ([]byte, error) {
	return s.request(ctx, "GET", key, nil)
}

func (s *S3) PutCheckpoint(ctx context.Context, sequence uint64, entry []byte) error {
	if sequence == 0 {
		return ErrStorage
	}
	return s.Put(ctx, "checkpoints/"+strconv.FormatUint(sequence, 10), entry)
}

func (s *S3) GetCheckpoint(ctx context.Context, sequence uint64) ([]byte, error) {
	if sequence == 0 {
		return nil, ErrStorage
	}
	return s.Get(ctx, "checkpoints/"+strconv.FormatUint(sequence, 10))
}

// Verify checks the configured role's write and read access inside its approved prefix.
func (s *S3) Verify(ctx context.Context) error {
	_, err := s.verifyProbe(ctx)
	return err
}

func (s *S3) verifyProbe(ctx context.Context) (string, error) {
	key, challenge := "probes/"+rand.Text(), []byte(rand.Text())
	if err := s.Put(ctx, key, challenge); err != nil {
		return "", err
	}
	stored, err := s.Get(ctx, key)
	if err != nil || !bytes.Equal(challenge, stored) {
		return "", ErrStorage
	}
	return key, nil
}

func (s *S3) request(ctx context.Context, method, key string, body []byte) ([]byte, error) {
	if !objectPath(key) {
		return nil, ErrStorage
	}
	signed, err := s.presign(ctx, method, s.config.Prefix+"/"+key)
	if err != nil || (method == "PUT" && signed.SignedHeader.Get("If-None-Match") != "*") {
		return nil, ErrStorage
	}
	response, err := s.egress.Do(ctx, s.scope, ports.BoundedRequest{
		Method: method, URL: signed.URL, Header: signed.SignedHeader, Body: body,
	})
	if err != nil {
		return nil, ErrStorage
	}
	switch {
	case method == "GET" && response.Status == 200 && len(response.Body) <= ObjectSize:
		return response.Body, nil
	case method == "PUT" && response.Status == 200:
		return nil, nil
	case method == "PUT" && (response.Status == 409 || response.Status == 412):
		existing, err := s.Get(ctx, key)
		if err != nil {
			return nil, ErrStorage
		}
		if !bytes.Equal(existing, body) {
			return nil, errors.Join(ErrStorage, ErrObjectConflict)
		}
		return nil, nil
	case method == "GET" && response.Status == 404:
		return nil, ErrObjectMissing
	case method == "DELETE" && response.Status == 204:
		return nil, nil
	case method == "DELETE" && response.Status == 403:
		return nil, errDeleteDenied
	default:
		return nil, ErrStorage
	}
}

func (s *S3) presign(ctx context.Context, method, key string) (*v4.PresignedHTTPRequest, error) {
	var result *v4.PresignedHTTPRequest
	err := s.config.SecretKey.Reveal(func(secret []byte) error {
		token := ""
		if s.config.SessionToken != (secretvalue.Value{}) {
			if err := s.config.SessionToken.Reveal(func(value []byte) error {
				token = string(value)
				return nil
			}); err != nil {
				return err
			}
		}
		credentials := aws.Credentials{AccessKeyID: s.config.AccessKeyID, SecretAccessKey: string(secret), SessionToken: token}
		if method == "LIST" {
			var err error
			result, err = s.presignCheckpointList(ctx, credentials, key)
			return err
		}
		client := s3.New(s3.Options{
			Region: s.config.Region, BaseEndpoint: aws.String(s.config.Endpoint), UsePathStyle: true,
			Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return credentials, nil
			}),
			RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		})
		presigner := s3.NewPresignClient(client, func(options *s3.PresignOptions) { options.Expires = time.Minute })
		bucket, object := aws.String(s.config.Bucket), aws.String(key)
		var err error
		switch method {
		case "PUT":
			result, err = presigner.PresignPutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: object, IfNoneMatch: aws.String("*")})
		case "DELETE":
			result, err = presigner.PresignDeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: object})
		default:
			result, err = presigner.PresignGetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: object})
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	// The shared egress sets the signed Host from the canonical request authority.
	result.SignedHeader.Del("Host")
	return result, nil
}
