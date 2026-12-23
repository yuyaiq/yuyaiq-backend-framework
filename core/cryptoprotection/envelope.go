package cryptoprotection

import (
	"bytes"
	"encoding/binary"
)

const headerSize = 14
const MaxEnvelope = headerSize + MaxKeyReference + MaxCiphertext

// Envelope is an opaque protected object. Its routing metadata is public and
// not trustworthy until authenticated with the caller's expected key and binding.
type Envelope struct {
	key        string
	version    uint32
	ciphertext []byte
}

func (p Envelope) KeyReference() string { return p.key }
func (p Envelope) KeyVersion() uint32   { return p.version }
func (p Envelope) valid() error {
	if len(p.ciphertext) > MaxCiphertext {
		return ErrLimit
	}
	if p.version == 0 || !validKey(p.key) || len(p.ciphertext) == 0 {
		return ErrFormat
	}
	return nil
}
func fromProvider(key string, v uint32, c []byte) (Envelope, error) {
	p := Envelope{key: key, version: v, ciphertext: c}
	if e := p.valid(); e != nil {
		return Envelope{}, ErrResponse
	}
	return p, nil
}

// MarshalBinary emits YBFP, format byte, key-length byte, big-endian uint32
// version and ciphertext length, then key bytes and ciphertext verbatim.
func (p Envelope) MarshalBinary() ([]byte, error) {
	if err := p.valid(); err != nil {
		return nil, err
	}
	out := make([]byte, headerSize+len(p.key)+len(p.ciphertext))
	copy(out, "YBFP")
	out[4] = FormatVersion
	out[5] = byte(len(p.key))
	binary.BigEndian.PutUint32(out[6:10], p.version)
	binary.BigEndian.PutUint32(out[10:14], uint32(len(p.ciphertext)))
	copy(out[headerSize:], p.key)
	copy(out[headerSize+len(p.key):], p.ciphertext)
	return out, nil
}

// ParseEnvelope validates sizes before allocation and refuses trailing bytes.
func ParseEnvelope(raw []byte) (Envelope, error) {
	if len(raw) > MaxEnvelope {
		return Envelope{}, ErrLimit
	}
	if len(raw) < headerSize || string(raw[:4]) != "YBFP" || raw[4] != FormatVersion {
		return Envelope{}, ErrFormat
	}
	k := int(raw[5])
	v := binary.BigEndian.Uint32(raw[6:10])
	n := binary.BigEndian.Uint32(raw[10:14])
	if n > MaxCiphertext {
		return Envelope{}, ErrLimit
	}
	if k == 0 || k > MaxKeyReference || v == 0 || n == 0 || len(raw) != headerSize+k+int(n) {
		return Envelope{}, ErrFormat
	}
	key := string(raw[headerSize : headerSize+k])
	if !validKey(key) {
		return Envelope{}, ErrFormat
	}
	return Envelope{key, v, bytes.Clone(raw[headerSize+k:])}, nil
}
