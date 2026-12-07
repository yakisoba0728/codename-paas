//go:build linux && integration

package e2e

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

const (
	// labBlock is where each stack's lab network takes a /29: 192.52.193.0/24 is the AMT relay anycast prefix
	// (RFC 7450), public address space that a host reaches only when it runs an AMT gateway. The shipped egress dials
	// public addresses only, so the stubs that stand for public services need one. Before it takes a /29 the stack
	// checks that no host route but the default one and no host socket uses it.
	labBlock  = "192.52.193.0/24"
	labDomain = "lab.example.test"
	// labCAPath is where the role containers find the lab CA, which they trust as the installation host trusts its
	// system roots.
	labCAPath = "/etc/ssl/certs/codename-lab-ca.pem"
	// labIsolation gives the lab network's bridge no address: the network has no gateway, the host has no route into
	// it, and its containers, the role network's among them, reach one another and nothing else.
	labIsolation = "com.docker.network.bridge.gateway_mode_ipv4"
)

// labNetwork is an internal Docker network of public addresses without a gateway. Its containers reach one another and
// nothing else, and the host does not reach them: the stack's roles reach its services from the role network's
// namespace, which is on it, and resolve the lab names from the hosts file the role network holds.
type labNetwork struct {
	t      *testing.T
	docker *client.Client
	name   string
	labels map[string]string
	subnet netip.Prefix
	dir    string
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	// addresses are the lab's services with their addresses: s3 is the object storage and echo the TLS service the
	// stack's egress check reaches.
	addresses map[string]netip.Addr
}

func (s *fullStack) startLab() *labNetwork {
	s.t.Helper()
	l := &labNetwork{t: s.t, docker: s.engine, name: s.prefix + "-lab", labels: s.labels, dir: filepath.Join(s.dir, "lab"),
		addresses: map[string]netip.Addr{}}
	l.authority()
	l.subnet = l.create(s.ctx)
	l.addresses["s3"] = l.subnet.Addr().Next().Next()
	l.addresses[echoHost] = l.addresses["s3"].Next()
	return l
}

// authority creates the lab CA, which signs the lab services' certificates.
func (l *labNetwork) authority() {
	l.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require(l.t, err)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serialNumber(l.t), Subject: pkix.Name{CommonName: "codename e2e lab CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require(l.t, err)
	l.ca, err = x509.ParseCertificate(der)
	require(l.t, err)
	l.caKey = key
	require(l.t, os.WriteFile(filepath.Join(l.dir, "ca.pem"), pemBlock("CERTIFICATE", der), 0o644))
}

func serialNumber(t *testing.T) *big.Int {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	require(t, err)
	return serial
}

// issue returns a server certificate and key for a lab name.
func (l *labNetwork) issue(host string) (certificate, key []byte) {
	l.t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require(l.t, err)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serialNumber(l.t), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	// A lab service reached by address, such as the stack's loopback ACME authority, carries the address instead.
	if address := net.ParseIP(host); address != nil {
		template.DNSNames, template.IPAddresses = nil, []net.IP{address}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, l.ca, &private.PublicKey, l.caKey)
	require(l.t, err)
	encoded, err := x509.MarshalPKCS8PrivateKey(private)
	require(l.t, err)
	return pemBlock("CERTIFICATE", der), pemBlock("PRIVATE KEY", encoded)
}

// host is a lab service's name.
func (l *labNetwork) host(service string) string {
	if strings.Contains(service, ".") {
		return service
	}
	return service + "." + labDomain
}

// hostAddress is a lab service's address.
func (l *labNetwork) hostAddress(service string) netip.Addr { return l.addresses[service] }

// outsideAddress is an address of the lab block outside the lab's /29.
func (l *labNetwork) outsideAddress() netip.Addr {
	block := netip.MustParsePrefix(labBlock)
	next := l.subnet.Addr().As4()
	next[3] += 8
	if address := netip.AddrFrom4(next); block.Contains(address) {
		return address.Next().Next()
	}
	return block.Addr().Next().Next()
}

// hosts are the options that give a container the lab names in its hosts file. The role network's container holds
// them for every role that joins its namespace.
func (l *labNetwork) hosts() []string {
	var options []string
	for _, service := range slices.Sorted(maps.Keys(l.addresses)) {
		options = append(options, "--add-host", l.host(service)+":"+l.addresses[service].String())
	}
	return options
}

// trust are the options that give a container the lab CA as its trust roots.
func (l *labNetwork) trust() []string {
	return []string{"-v", filepath.Join(l.dir, "ca.pem") + ":" + labCAPath + ":ro", "-e", "SSL_CERT_FILE=" + labCAPath}
}

// create makes the lab network on the first free /29 of the lab block, starting at a random one, and removes it when
// the test ends.
func (l *labNetwork) create(ctx context.Context) netip.Prefix {
	l.t.Helper()
	block := netip.MustParsePrefix(labBlock)
	blocks := 1 << (29 - block.Bits())
	start := int(serialNumber(l.t).Int64() % int64(blocks))
	busy, err := hostAddresses()
	require(l.t, err)
	for i := range blocks {
		first := block.Addr().As4()
		first[3] = byte(((start + i) % blocks) * 8)
		subnet := netip.PrefixFrom(netip.AddrFrom4(first), 29)
		if slices.ContainsFunc(busy, subnet.Overlaps) {
			continue
		}
		labels := maps.Clone(l.labels)
		labels["codename.example/e2e-lab"] = l.name
		_, err := l.docker.NetworkCreate(ctx, l.name, client.NetworkCreateOptions{
			Driver: "bridge", Internal: true, Labels: labels, Options: map[string]string{labIsolation: "isolated"},
			IPAM: &network.IPAM{Config: []network.IPAMConfig{{Subnet: subnet}}},
		})
		if err != nil && strings.Contains(err.Error(), "overlap") {
			continue
		}
		require(l.t, err)
		l.t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if _, err := l.docker.NetworkRemove(ctx, l.name, client.NetworkRemoveOptions{}); err != nil && !errdefs.IsNotFound(err) {
				l.t.Errorf("remove the lab network %s: %v", l.name, err)
			}
		})
		return subnet
	}
	l.t.Fatalf("no /29 of %s is free for the lab network", labBlock)
	return netip.Prefix{}
}

// hostAddresses are the prefixes the host uses: the destinations of its IPv4 routes but the default one, and the
// IPv4 remote addresses of its TCP and UDP sockets, IPv4-mapped ones of IPv6 sockets among them.
func hostAddresses() ([]netip.Prefix, error) {
	var busy []netip.Prefix
	err := procTable("/proc/net/route", func(fields []string) error {
		if len(fields) < 8 || fields[0] == "Iface" {
			return nil
		}
		destination, err := procAddress(fields[1])
		if err != nil {
			return err
		}
		mask, err := procAddress(fields[7])
		if err != nil {
			return err
		}
		bits, _ := netipMaskBits(mask)
		if bits > 0 {
			busy = append(busy, netip.PrefixFrom(destination, bits).Masked())
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, table := range []string{"/proc/net/tcp", "/proc/net/udp", "/proc/net/tcp6", "/proc/net/udp6"} {
		err := procTable(table, func(fields []string) error {
			if len(fields) < 3 || fields[0] == "sl" {
				return nil
			}
			remote, _, _ := strings.Cut(fields[2], ":")
			address, err := procAddress(remote)
			if err != nil {
				return err
			}
			if address = address.Unmap(); address.Is4() && !address.IsUnspecified() {
				busy = append(busy, netip.PrefixFrom(address, 32))
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return busy, nil
}

func procTable(path string, row func([]string) error) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if err := row(strings.Fields(scanner.Text())); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// procAddress decodes an address as /proc/net prints it: 32-bit words of hexadecimal digits, each in host byte order,
// one for IPv4 and four for IPv6.
func procAddress(field string) (netip.Addr, error) {
	raw, err := hex.DecodeString(field)
	if err != nil || len(raw) != 4 && len(raw) != 16 {
		return netip.Addr{}, errors.New("unexpected /proc/net address " + field)
	}
	address := make([]byte, len(raw))
	for word := 0; word < len(raw); word += 4 {
		binary.BigEndian.PutUint32(address[word:], binary.LittleEndian.Uint32(raw[word:]))
	}
	parsed, _ := netip.AddrFromSlice(address)
	return parsed, nil
}

func netipMaskBits(mask netip.Addr) (int, bool) {
	value := binary.BigEndian.Uint32(mask.AsSlice())
	bits := 0
	for value&0x80000000 != 0 {
		bits++
		value <<= 1
	}
	return bits, value == 0
}
