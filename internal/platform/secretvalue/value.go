// Package secretvalue keeps plaintext behind an explicit, bounded reveal.
package secretvalue

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"sync"
)

const redacted = "[REDACTED]"

var (
	ErrUnavailable   = errors.New("secret value is unavailable")
	ErrSerialization = errors.New("secret value cannot be serialized")
)

type Value struct {
	state *valueState
}

type valueState struct {
	mu   sync.Mutex
	data []byte
}

// New copies the input. Its caller still owns and must clear the original bytes.
func New(plaintext []byte) Value {
	if len(plaintext) == 0 {
		return Value{}
	}
	return Value{state: &valueState{data: bytes.Clone(plaintext)}}
}

// Reveal lends a copy for the duration of use and clears it even when use panics.
func (v Value) Reveal(use func([]byte) error) error {
	if v.state == nil || use == nil {
		return ErrUnavailable
	}
	v.state.mu.Lock()
	snapshot := bytes.Clone(v.state.data)
	v.state.mu.Unlock()
	if len(snapshot) == 0 {
		return ErrUnavailable
	}
	defer clear(snapshot)
	return use(snapshot)
}

// Destroy clears the shared owner. Reveals already in progress clear their copies on return.
func (v Value) Destroy() {
	if v.state == nil {
		return
	}
	v.state.mu.Lock()
	defer v.state.mu.Unlock()
	clear(v.state.data)
	v.state.data = nil
}

func (Value) String() string               { return redacted }
func (Value) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte(redacted)) }
func (Value) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Value) MarshalJSON() ([]byte, error) { return nil, ErrSerialization }
func (Value) MarshalYAML() (any, error)    { return nil, ErrSerialization }
func (Value) MarshalText() ([]byte, error) { return nil, ErrSerialization }
func (*Value) UnmarshalJSON([]byte) error  { return ErrSerialization }
func (*Value) UnmarshalText([]byte) error  { return ErrSerialization }
