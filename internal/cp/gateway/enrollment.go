package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type EnrollmentEvent struct {
	Address   netip.Addr
	Procedure string
	Admitted  bool
}

type EnrollmentAudit func(context.Context, EnrollmentEvent) error

const (
	enrollmentAttemptsPerPrefix = 12
	enrollmentPrefixesPerWindow = 4096
)

type attempts struct {
	mu       sync.Mutex
	end      time.Time
	count    map[netip.Addr]uint8
	overflow bool
}

func (a *attempts) admit(ip netip.Addr, now time.Time) (admitted, audit bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !now.Before(a.end) {
		a.end, a.count, a.overflow = now.Add(time.Minute), make(map[netip.Addr]uint8), false
	}
	count := a.count[ip]
	if !ip.IsValid() || (count == 0 && len(a.count) >= enrollmentPrefixesPerWindow) {
		audit = !a.overflow
		a.overflow = true
		return false, audit
	}
	if count <= enrollmentAttemptsPerPrefix {
		a.count[ip]++
	}
	return count < enrollmentAttemptsPerPrefix, count <= enrollmentAttemptsPerPrefix
}

func enrollmentAddress(remote string) netip.Addr {
	host, _, _ := net.SplitHostPort(remote)
	ip, _ := netip.ParseAddr(host)
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip
}

func Enrollment(certificate tls.Certificate, intake agentwire.EnrollmentIntake, audit EnrollmentAudit) (*http.Server, error) {
	if intake == nil || audit == nil {
		return nil, errors.New("incomplete enrollment configuration")
	}
	path, handler := agentwire.EnrollmentHandler(agentwire.EnrollmentIntake(decidedIntake{intake}))
	mux := http.NewServeMux()
	mux.Handle(path, handler)
	limit := new(attempts)
	return &http.Server{Addr: net.JoinHostPort("", strconv.Itoa(EnrollmentPort)),
		TLSConfig: agentwire.ServerTLS(certificate, nil), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := enrollmentAddress(r.RemoteAddr)
			admitted, record := limit.admit(ip, time.Now())
			procedure := "unknown"
			switch r.URL.Path {
			case path + "Enroll":
				procedure = "Enroll"
			case path + "Return":
				procedure = "Return"
			}
			ctx, cancel := context.WithTimeout(r.Context(), checkTimeout)
			defer cancel()
			if record {
				if err := audit(ctx, EnrollmentEvent{ip, procedure, admitted}); err != nil {
					http.Error(w, "enrollment unavailable", http.StatusServiceUnavailable)
					return
				}
			}
			if !admitted {
				http.Error(w, "enrollment rate limited", http.StatusTooManyRequests)
				return
			}
			if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
				http.Error(w, "TLS required", http.StatusUnauthorized)
				return
			}
			mux.ServeHTTP(w, r.WithContext(ctx))
		}),
	}, nil
}

// decidedIntake answers an enrollment call the signer refused as
// permission_denied and one that reached no decision (the signer or its store
// unavailable, a deadline) as unavailable.
type decidedIntake struct{ intake agentwire.EnrollmentIntake }

func (d decidedIntake) Enroll(ctx context.Context, req *agentwire.EnrollRequest) (*agentwire.EnrollResponse, error) {
	response, err := d.intake.Enroll(ctx, req)
	return response, enrollmentEnd(err)
}

func (d decidedIntake) Return(ctx context.Context, req *agentwire.ReturnRequest) (*agentwire.ReturnResponse, error) {
	response, err := d.intake.Return(ctx, req)
	return response, enrollmentEnd(err)
}

func enrollmentEnd(err error) error {
	switch {
	case err == nil:
		return nil
	case deniedByAuthority(err):
		return agentwire.Denied()
	default:
		return agentwire.Unavailable()
	}
}
