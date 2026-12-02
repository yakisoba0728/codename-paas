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

type attempts struct {
	mu    sync.Mutex
	end   time.Time
	count map[netip.Addr]uint8
}

func (a *attempts) allow(ip netip.Addr, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !now.Before(a.end) {
		a.end, a.count = now.Add(time.Minute), make(map[netip.Addr]uint8)
	}
	count := a.count[ip]
	if !ip.IsValid() || count >= 12 || (count == 0 && len(a.count) >= 4096) {
		return false
	}
	a.count[ip]++
	return true
}

func Enrollment(certificate tls.Certificate, intake agentwire.EnrollmentIntake, audit EnrollmentAudit) (*http.Server, error) {
	if intake == nil || audit == nil {
		return nil, errors.New("incomplete enrollment configuration")
	}
	path, handler := agentwire.EnrollmentHandler(intake)
	mux := http.NewServeMux()
	mux.Handle(path, handler)
	limit := new(attempts)
	return &http.Server{Addr: net.JoinHostPort("", strconv.Itoa(EnrollmentPort)),
		TLSConfig: agentwire.ServerTLS(certificate, nil), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			ip, _ := netip.ParseAddr(host)
			ip = ip.Unmap()
			admitted := limit.allow(ip, time.Now())
			procedure := "unknown"
			switch r.URL.Path {
			case path + "Enroll":
				procedure = "Enroll"
			case path + "Return":
				procedure = "Return"
			}
			ctx, cancel := context.WithTimeout(r.Context(), checkTimeout)
			defer cancel()
			if err := audit(ctx, EnrollmentEvent{ip, procedure, admitted}); err != nil {
				http.Error(w, "enrollment unavailable", http.StatusServiceUnavailable)
				return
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
