// Package websocket implements the bounded text-frame exchange used by the routing fixtures.
package websocket

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"unicode/utf8"
)

const maxText = 1024

var errFrame = errors.New("invalid WebSocket fixture frame")

func NewKey() string {
	var nonce [16]byte
	rand.Read(nonce[:])
	return base64.StdEncoding.EncodeToString(nonce[:])
}

func AcceptKey(key string) string {
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 16 {
		return ""
	}
	// RFC 6455 specifies SHA-1 for handshake interoperability.
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func ReadText(r io.Reader, masked bool) (string, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return "", err
	}
	if header[0] != 0x81 || (header[1]&0x80 != 0) != masked {
		return "", errFrame
	}
	size := int(header[1] & 0x7f)
	switch size {
	case 126:
		var length [2]byte
		if _, err := io.ReadFull(r, length[:]); err != nil {
			return "", err
		}
		size = int(binary.BigEndian.Uint16(length[:]))
		if size < 126 || size > maxText {
			return "", errFrame
		}
	case 127:
		return "", errFrame
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return "", err
		}
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return "", err
	}
	if masked {
		maskText(payload, mask)
	}
	if !utf8.Valid(payload) {
		return "", errFrame
	}
	return string(payload), nil
}

func WriteText(w io.Writer, message string, masked bool) error {
	if len(message) > maxText || !utf8.ValidString(message) {
		return errFrame
	}
	frame := []byte{0x81, byte(min(len(message), 126))}
	if len(message) >= 126 {
		frame = binary.BigEndian.AppendUint16(frame, uint16(len(message)))
	}
	if masked {
		var mask [4]byte
		rand.Read(mask[:])
		frame[1] |= 0x80
		frame = append(frame, mask[:]...)
		start := len(frame)
		frame = append(frame, message...)
		maskText(frame[start:], mask)
	} else {
		frame = append(frame, message...)
	}
	_, err := bytes.NewReader(frame).WriteTo(w)
	return err
}

func maskText(payload []byte, mask [4]byte) {
	for i := range payload {
		payload[i] ^= mask[i%len(mask)]
	}
}
