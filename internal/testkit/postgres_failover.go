//go:build integration

package testkit

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
	"github.com/testcontainers/testcontainers-go"
)

type PostgresFailover struct {
	lab               dockerRun
	network, password string
	primary           PostgresStandby
	proxy             *databaseProxy
}

type PostgresStandby struct {
	name, dsn string
	node      testcontainers.Container
}

// NewPostgresFailover starts a primary and keeps the application DSN stable
// when connections move to a separately promoted physical standby.
func NewPostgresFailover(t testing.TB) (*PostgresFailover, string) {
	t.Helper()
	return NewPostgresFailoverWithTimeout(t, liveTimeout)
}

func NewPostgresFailoverWithTimeout(t testing.TB, timeout time.Duration) (*PostgresFailover, string) {
	t.Helper()
	run := newLiveRunWithTimeout(t, "CODENAME_TEST_POSTGRES", timeout)
	run.name = "cn-r2i-pg-" + strings.ToLower(rand.Text())
	lab, err := newDockerRun(run)
	if err != nil {
		t.Fatal(err)
	}
	network := lab.name + "-network"
	_, err = lab.client.NetworkCreate(lab.ctx, network, client.NetworkCreateOptions{Labels: lab.labels()})
	if err != nil {
		t.Fatal(err)
	}
	password := rand.Text()
	primary, dsn, err := lab.postgresContainer("primary", network, password, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := lab.waitPostgres(dsn); err != nil {
		t.Fatal(err)
	}
	code, _, err := primary.Exec(lab.ctx, []string{"sh", "-ec",
		`printf '%s\n' 'host replication postgres samenet scram-sha-256' >> "$PGDATA/pg_hba.conf"
gosu postgres pg_ctl -D "$PGDATA" reload`})
	if err != nil || code != 0 {
		t.Fatalf("prepare PostgreSQL replication: exit %d: %v", code, err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := newDatabaseProxy(lab.ctx, u.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.close)
	u.Host = proxy.listener.Addr().String()
	cluster := &PostgresFailover{lab: lab, network: network, password: password,
		primary: PostgresStandby{name: lab.name + "-primary", node: primary, dsn: dsn}, proxy: proxy}
	return cluster, u.String()
}

const physicalStandbyEntrypoint = `
mkdir -p "$PGDATA"
chown postgres: "$PGDATA"
chmod 0700 "$PGDATA"
gosu postgres pg_basebackup --host="$PRIMARY_HOST" --username=postgres --pgdata="$PGDATA" --wal-method=stream --checkpoint=fast
gosu postgres touch "$PGDATA/standby.signal"
if [ "$FOLLOW_PRIMARY" = "yes" ]; then
    printf "primary_conninfo = 'host=%s user=postgres password=%s'\n" "$PRIMARY_HOST" "$PGPASSWORD" >> "$PGDATA/postgresql.auto.conf"
fi
exec docker-entrypoint.sh postgres
`

func (f *PostgresFailover) Standby(ctx context.Context, name string, follow bool) (PostgresStandby, error) {
	env := map[string]string{"PGPASSWORD": f.password, "PRIMARY_HOST": f.primary.name}
	if follow {
		env["FOLLOW_PRIMARY"] = "yes"
	}
	node, dsn, err := f.lab.postgresContainer(name, f.network, f.password, env, []string{"/bin/bash", "-ec", physicalStandbyEntrypoint})
	if err != nil {
		return PostgresStandby{}, err
	}
	bounded, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	err = waitReady(bounded, func(ctx context.Context) error {
		return standbyQuery(ctx, dsn, "SELECT pg_is_in_recovery()")
	})
	if err != nil {
		return PostgresStandby{}, fmt.Errorf("physical standby %s did not enter recovery: %w", name, err)
	}
	return PostgresStandby{name: f.lab.name + "-" + name, node: node, dsn: dsn}, nil
}

func (f *PostgresFailover) Switch(ctx context.Context, promoted PostgresStandby) error {
	// Fence the old database before promotion and close every existing proxy connection.
	timeout := 4 * time.Second
	f.proxy.route("")
	if err := f.primary.node.Stop(ctx, &timeout); err != nil {
		return err
	}
	if err := standbyQuery(ctx, promoted.dsn, "SELECT pg_promote(wait_seconds => 10)"); err != nil {
		return err
	}
	u, err := url.Parse(promoted.dsn)
	if err != nil {
		return err
	}
	f.proxy.route(u.Host)
	f.primary = promoted
	return nil
}

func standbyQuery(ctx context.Context, dsn, sql string) error {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	var passed bool
	if err := conn.QueryRow(ctx, sql).Scan(&passed); err != nil {
		return err
	}
	if !passed {
		return errors.New("PostgreSQL standby state did not match")
	}
	return nil
}

type databaseProxy struct {
	listener net.Listener
	mu       sync.Mutex
	upstream string
	conns    map[net.Conn]struct{}
}

func newDatabaseProxy(ctx context.Context, upstream string) (*databaseProxy, error) {
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &databaseProxy{listener: listener, upstream: upstream, conns: make(map[net.Conn]struct{})}
	go p.serve(ctx)
	return p, nil
}

func (p *databaseProxy) serve(ctx context.Context) {
	for {
		incoming, err := p.listener.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		upstream := p.upstream
		if upstream != "" {
			p.conns[incoming] = struct{}{}
		}
		p.mu.Unlock()
		if upstream == "" {
			_ = incoming.Close()
			continue
		}
		go p.bridge(ctx, incoming, upstream)
	}
}

func (p *databaseProxy) bridge(ctx context.Context, incoming net.Conn, upstream string) {
	defer func() {
		_ = incoming.Close()
		p.mu.Lock()
		delete(p.conns, incoming)
		p.mu.Unlock()
	}()
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	dial := LoopbackDialer(netip.AddrFrom4([4]byte{127, 0, 0, 1}))
	outgoing, err := dial(bounded, "tcp", upstream)
	cancel()
	if err != nil {
		return
	}
	defer func() { _ = outgoing.Close() }()
	go func() {
		_, _ = io.Copy(outgoing, incoming)
		_ = outgoing.Close()
	}()
	_, _ = io.Copy(incoming, outgoing)
}

func (p *databaseProxy) route(upstream string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.upstream = upstream
	for conn := range p.conns {
		_ = conn.Close()
	}
}

func (p *databaseProxy) close() {
	_ = p.listener.Close()
	p.route("")
}

// InterruptPrimary stops the fixture database and reopens its stable proxy after the outage.
func (f *PostgresFailover) InterruptPrimary(ctx context.Context, downtime time.Duration) error {
	f.proxy.route("")
	stop := 4 * time.Second
	if err := f.primary.node.Stop(ctx, &stop); err != nil {
		return err
	}
	timer := time.NewTimer(downtime)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	if err := f.primary.node.Start(ctx); err != nil {
		return err
	}
	port, err := network.ParsePort("5432/tcp")
	if err != nil {
		return err
	}
	address, err := postgresLoopbackAddress(ctx, f.primary.node, port)
	if err != nil {
		return err
	}
	dsn, err := url.Parse(f.primary.dsn)
	if err != nil {
		return err
	}
	dsn.Host = address
	if err := f.lab.waitPostgres(dsn.String()); err != nil {
		return err
	}
	f.primary.dsn = dsn.String()
	f.proxy.route(address)
	dsn.Host = f.proxy.listener.Addr().String()
	return f.lab.waitPostgres(dsn.String())
}
