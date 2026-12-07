// Package cpipc provides role-specific RPC over authenticated Unix sockets.
package cpipc

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/lifecycle"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	maxBody      = 512 << 10 // A canonical 256 KiB envelope fits after JSON base64 encoding.
	maxCalls     = 32
	callDeadline = 5 * time.Second
)

var (
	ErrConfig      = errors.New("invalid control plane IPC configuration")
	ErrDenied      = errors.New("control plane IPC denied")
	ErrUnavailable = errors.New("control plane IPC unavailable")
)

type Endpoint struct {
	Path    string
	PeerUID uint32
}

func (e Endpoint) Validate() error {
	if runtime.GOOS != "linux" || !filepath.IsAbs(e.Path) || filepath.Clean(e.Path) != e.Path ||
		e.PeerUID == 0 || os.Geteuid() <= 0 || int64(e.PeerUID) == int64(os.Geteuid()) {
		return ErrConfig
	}
	return nil
}

func (e Endpoint) listen(ctx context.Context) (*net.UnixListener, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	if !ownedSocketDirectory(filepath.Dir(e.Path)) {
		return nil, ErrConfig
	}
	l, err := bindSocket(ctx, e.Path)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := os.Chmod(e.Path, 0o660); err != nil {
		_ = l.Close()
		return nil, ErrUnavailable
	}
	return l, nil
}

type Server = lifecycle.Task

type request struct {
	Method string
	Body   json.RawMessage
}

type reply struct {
	Status string
	Body   json.RawMessage
}

type handler func(context.Context, json.RawMessage) (json.RawMessage, error)

func serve(ctx context.Context, e Endpoint, handlers map[string]handler) (*Server, error) {
	return serveWithRequestLimit(ctx, e, handlers, maxBody, false)
}

// serveWithRequestLimit bounds each request body. With releaseAfterRead a call
// frees its connection slot once its request is read, for handlers that queue
// under their own admission.
func serveWithRequestLimit(ctx context.Context, e Endpoint, handlers map[string]handler, limit uint32, releaseAfterRead bool) (*Server, error) {
	listener, err := e.listen(ctx)
	if err != nil {
		return nil, err
	}
	return lifecycle.Start(func() error {
		return serveConnections(ctx, listener, e.PeerUID, handlers, limit, releaseAfterRead)
	}), nil
}

func serveConnections(ctx context.Context, l *net.UnixListener, uid uint32, handlers map[string]handler, requestLimit uint32, releaseAfterRead bool) error {
	defer func() { _ = l.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	limit := make(chan struct{}, maxCalls)
	var active sync.WaitGroup
	defer active.Wait()
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() == nil {
				return ErrUnavailable
			}
			return nil
		}
		if !matchesPeer(conn, uid) {
			_ = conn.Close()
			continue
		}
		select {
		case limit <- struct{}{}:
			active.Go(func() {
				release := sync.OnceFunc(func() { <-limit })
				defer release()
				serveCallWithRequestLimit(ctx, conn, handlers, requestLimit, func() {
					if releaseAfterRead {
						release()
					}
				})
			})
		default:
			_ = conn.Close()
		}
	}
}

func serveCallWithRequestLimit(parent context.Context, conn *net.UnixConn, handlers map[string]handler, limit uint32, readDone func()) {
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(parent, callDeadline)
	defer cancel()
	if err := bindDeadline(ctx, conn); err != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	in, err := readLimitedFrame[request](conn, limit)
	readDone()
	if err != nil {
		return
	}
	defer clear(in.Body)
	h, allowed := handlers[in.Method]
	if !allowed {
		_ = writeFrame(conn, reply{Status: "denied"})
		return
	}
	handlerCtx, stopHandler := context.WithCancel(ctx)
	defer stopHandler()
	go func() {
		var extra [1]byte
		_, _ = conn.Read(extra[:])
		stopHandler()
	}()
	out, err := h(handlerCtx, in.Body)
	defer clear(out)
	switch {
	case errors.Is(err, ErrDenied):
		_ = writeFrame(conn, reply{Status: "denied"})
	case in.Method == supplyFinalize && errors.Is(err, errcode.RegistryCollectionInProgress):
		_ = writeFrame(conn, reply{Status: registryCollectionConflict})
	case transitionObservationCall(in.Method) && errors.Is(err, ports.ErrTransitionObservationPending):
		_ = writeFrame(conn, reply{Status: transitionObservationPending})
	case err != nil:
		_ = writeFrame(conn, reply{Status: "unavailable"})
	default:
		_ = writeFrame(conn, reply{Body: out})
	}
}

func procedure[I, O any](handle func(context.Context, I) (O, error)) handler {
	return func(ctx context.Context, body json.RawMessage) (json.RawMessage, error) {
		input, err := decode[I](body)
		if err != nil {
			return nil, ErrDenied
		}
		out, err := handle(ctx, input)
		if err != nil {
			return nil, err
		}
		return json.Marshal(out)
	}
}

func decode[T any](data []byte) (T, error) {
	var value T
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return value, err
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return value, ErrDenied
	}
	return value, nil
}

func writeFrame(w io.Writer, frame any) error {
	return writeLimitedFrame(w, frame, maxBody)
}

func writeLimitedFrame(w io.Writer, frame any, limit uint32) error {
	encoded, err := json.Marshal(frame)
	defer clear(encoded)
	size := len(encoded)
	if err != nil || size == 0 || size > webhookFrameLimit {
		return ErrDenied
	}
	frameSize := uint32(size)
	if frameSize > limit {
		return ErrDenied
	}
	buf := make([]byte, 4+size)
	defer clear(buf)
	binary.BigEndian.PutUint32(buf[:4], frameSize)
	copy(buf[4:], encoded)
	n, err := w.Write(buf)
	if err == nil && n != 4+size {
		return io.ErrShortWrite
	}
	return err
}

func readFrame[T any](r io.Reader) (T, error) {
	return readLimitedFrame[T](r, maxBody)
}

func readLimitedFrame[T any](r io.Reader, limit uint32) (T, error) {
	var zero T
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return zero, err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > limit {
		return zero, ErrDenied
	}
	body := make([]byte, size)
	defer clear(body)
	if _, err := io.ReadFull(r, body); err != nil {
		return zero, err
	}
	return decode[T](body)
}

func call[I, O any](parent context.Context, endpoint Endpoint, method string, input I) (O, error) {
	return callWithBudget[I, O](parent, endpoint, method, input, callDeadline)
}

func callWithBudget[I, O any](parent context.Context, endpoint Endpoint, method string, input I, budget time.Duration) (O, error) {
	return callWithRequestLimit[I, O](parent, endpoint, method, input, budget, maxBody, false)
}

func callWithRequestLimit[I, O any](parent context.Context, endpoint Endpoint, method string, input I, budget time.Duration, limit uint32, waitForCancellation bool) (O, error) {
	var zero O
	body, err := json.Marshal(input)
	defer clear(body)
	if err != nil || len(body) > int(limit) {
		return zero, ErrDenied
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	conn, err := dialPeer(ctx, endpoint.Path, endpoint.PeerUID)
	if err != nil {
		return zero, err
	}
	defer func() { _ = conn.Close() }()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return zero, ErrUnavailable
	}
	interrupt := conn.Close
	if waitForCancellation {
		// Keep reading until the signer has unwound the admission transaction.
		if err := conn.SetReadDeadline(deadline.Add(callDeadline)); err != nil {
			return zero, ErrUnavailable
		}
		interrupt = conn.(*net.UnixConn).CloseWrite
	}
	stop := context.AfterFunc(ctx, func() { _ = interrupt() })
	defer stop()
	out, err := exchangeWithRequestLimit[O](conn, request{Method: method, Body: body}, limit)
	if waitForCancellation && ctx.Err() != nil {
		return zero, ctx.Err()
	}
	return out, err
}

// DialLocalOperator connects to a Unix endpoint owned by the current OS user.
func DialLocalOperator(ctx context.Context, path string) (net.Conn, error) {
	uid := os.Geteuid()
	if uid < 0 || uint64(uid) > math.MaxUint32 || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrConfig
	}
	return dialPeer(ctx, path, uint32(uid))
}

func dialPeer(ctx context.Context, path string, uid uint32) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, ErrUnavailable
	}
	if !matchesPeer(conn.(*net.UnixConn), uid) {
		_ = conn.Close()
		return nil, ErrDenied
	}
	return conn, nil
}

func bindDeadline(ctx context.Context, conn net.Conn) error {
	deadline, _ := ctx.Deadline()
	return conn.SetDeadline(deadline)
}

func exchangeWithRequestLimit[O any](conn net.Conn, req request, limit uint32) (O, error) {
	var zero O
	if err := writeLimitedFrame(conn, req, limit); err != nil {
		return zero, ErrUnavailable
	}
	res, err := readFrame[reply](conn)
	if err != nil {
		return zero, ErrUnavailable
	}
	defer clear(res.Body)
	switch res.Status {
	case "denied":
		return zero, ErrDenied
	case registryCollectionConflict:
		if req.Method == supplyFinalize {
			return zero, errcode.RegistryCollectionInProgress
		}
	case transitionObservationPending:
		if transitionObservationCall(req.Method) {
			return zero, ports.ErrTransitionObservationPending
		}
	case "backup-unverified":
		if req.Method == backupArchiveCall {
			return zero, errcode.WORK002
		}
	case "backup-failed":
		if req.Method == backupArchiveCall {
			return zero, errcode.BACKUP001
		}
	case "":
		out, err := decode[O](res.Body)
		if err == nil {
			return out, nil
		}
	}
	return zero, ErrUnavailable
}
