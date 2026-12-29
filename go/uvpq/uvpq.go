// Package uvpq is UV-PQ for Go via cgo over the Rust core's C ABI (rust/uvpq-ffi/include/uvpq.h).
//
// Built on NIST FIPS 203/204/205, hybrid by default. Not yet externally audited. Every call first runs the
// module's power-on self-tests (once per process, SELF_TESTS.md).
//
// Build: link the static or shared library, e.g.
//
//	CGO_CFLAGS="-I$PWD/../rust/uvpq-ffi/include" CGO_LDFLAGS="-L$PWD/../rust/target/release -luvpq_ffi -lm -ldl -lpthread" go test ./...
package uvpq

/*
#include <stdlib.h>
#include "uvpq.h"
*/
import "C"

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"unsafe"
)

// KEM and signature suites (SPEC.md §3).
const (
	KemXWing         uint16 = 0x0001
	KemMLKEM1024P384 uint16 = 0x0002
	KemMLKEM1024     uint16 = 0x0003 // pure, opt-in
	SigMLDSA65Ed     uint16 = 0x0101
	SigMLDSA87Ed     uint16 = 0x0102
	SigSLHDSA128sEd  uint16 = 0x0103
	SigSLHDSA256sEd  uint16 = 0x0104
	SigMLDSA87       uint16 = 0x0105 // pure, opt-in
)

var codes = map[int]string{
	-1: "ENCODE", -2: "DECODE", -3: "VERSION", -4: "SUITE", -5: "POLICY", -6: "CONTEXT", -7: "NO_KEY", -8: "AUTH",
	-9: "TRUNCATED", -10: "UNSIGNED", -11: "SIGNER_UNKNOWN", -12: "BAD_SIGNATURE", -13: "KEY", -14: "KEM",
	-15: "BACKEND", -20: "NULL", -99: "PANIC",
}

// Error is a UV-PQ error; Code matches the TS / Rust / Dart / JVM / Python codes.
type Error struct {
	Status int
	Code   string
}

func (e *Error) Error() string { return fmt.Sprintf("UV-PQ error %s (%d)", e.Code, e.Status) }

func check(r C.int32_t) error {
	if r == 0 {
		return nil
	}
	c, ok := codes[int(r)]
	if !ok {
		c = "UNKNOWN"
	}
	return &Error{Status: int(r), Code: c}
}

// KeyPair is an encoded secret and public key object.
type KeyPair struct{ Secret, Public []byte }

// Opened is the result of Open.
type Opened struct {
	Plaintext []byte
	SignerKid []byte // nil if unsigned
}

// Frame encodes a list the way the C ABI expects: u32 big-endian length || bytes, per item.
func Frame(items [][]byte) []byte {
	var b bytes.Buffer
	for _, i := range items {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(i)))
		b.Write(l[:])
		b.Write(i)
	}
	return b.Bytes()
}

// in pins a Go slice for the duration of a call (cgo allows passing Go memory without Go pointers inside).
func in(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func take(b *C.uvpq_buf) []byte {
	defer C.uvpq_buf_free(b)
	if b.len == 0 {
		return []byte{}
	}
	return C.GoBytes(unsafe.Pointer(b.ptr), C.int(b.len))
}

func pair(f func(s, p *C.uvpq_buf) C.int32_t) (KeyPair, error) {
	var s, p C.uvpq_buf
	r := f(&s, &p)
	kp := KeyPair{take(&s), take(&p)}
	return kp, check(r)
}

// Version states the library version and its honest status.
func Version() string { return C.GoString(C.uvpq_version()) }

// SelfTest repeats the power-on known-answer tests.
func SelfTest() error { return check(C.uvpq_selftest()) }

func GenerateKemKey(suite uint16) (KeyPair, error) {
	return pair(func(s, p *C.uvpq_buf) C.int32_t { return C.uvpq_kem_generate_suite(C.uint16_t(suite), s, p) })
}

func GenerateSigKey(suite uint16) (KeyPair, error) {
	return pair(func(s, p *C.uvpq_buf) C.int32_t { return C.uvpq_sig_generate(C.uint16_t(suite), s, p) })
}

func PublicKey(secret []byte) ([]byte, error) {
	var o C.uvpq_buf
	sp, sl := in(secret)
	r := C.uvpq_public_key(sp, sl, &o)
	out := take(&o)
	return out, check(r)
}

func KeyID(public []byte) ([]byte, error) {
	out := make([]byte, 16)
	pp, pl := in(public)
	return out, check(C.uvpq_key_id(pp, pl, (*C.uint8_t)(unsafe.Pointer(&out[0]))))
}

func Seal(plaintext []byte, context string, recipients [][]byte, signer []byte) ([]byte, error) {
	ctx, rec := []byte(context), Frame(recipients)
	var o C.uvpq_buf
	a, al := in(plaintext)
	c, cl := in(ctx)
	rp, rl := in(rec)
	s, sl := in(signer)
	r := C.uvpq_seal(a, al, c, cl, rp, rl, s, sl, &o)
	out := take(&o)
	return out, check(r)
}

// OpenAllowV1 may be OR-ed into requireSignature to accept legacy v1 envelopes (not key-committing);
// without it Open refuses v1 with VERSION.
const OpenAllowV1 int32 = 4

// OpenEuStrict may be OR-ed into requireSignature to open under the opt-in EU strict policy
// (docs/EU_PROFILE.md); suites it does not list, such as 0x0103, are refused with POLICY.
const OpenEuStrict int32 = 8

// RequireSignature: 0 = default (signers given => required), 1 = always, 2 = allow unsigned; | OpenAllowV1.
func Open(envelope []byte, context string, keys, signers [][]byte, requireSignature int32) (Opened, error) {
	ctx, ks, ss := []byte(context), Frame(keys), Frame(signers)
	kid := make([]byte, 16)
	var o C.uvpq_buf
	e, el := in(envelope)
	c, cl := in(ctx)
	k, kl := in(ks)
	s, sl := in(ss)
	r := C.uvpq_open(e, el, c, cl, k, kl, s, sl, C.int32_t(requireSignature), &o, (*C.uint8_t)(unsafe.Pointer(&kid[0])))
	pt := take(&o)
	if err := check(r); err != nil {
		return Opened{}, err
	}
	if bytes.Equal(kid, make([]byte, 16)) {
		kid = nil
	}
	return Opened{pt, kid}, nil
}

func Rewrap(envelope []byte, keys, add, removeKids [][]byte) ([]byte, error) {
	ks, ad, rm := Frame(keys), Frame(add), bytes.Join(removeKids, nil)
	var o C.uvpq_buf
	e, el := in(envelope)
	k, kl := in(ks)
	a, al := in(ad)
	m, ml := in(rm)
	r := C.uvpq_rewrap(e, el, k, kl, a, al, m, ml, &o)
	out := take(&o)
	return out, check(r)
}

func Sign(secret []byte, context string, message []byte) ([]byte, error) {
	ctx := []byte(context)
	var o C.uvpq_buf
	s, sl := in(secret)
	c, cl := in(ctx)
	m, ml := in(message)
	r := C.uvpq_sign(s, sl, c, cl, m, ml, &o)
	out := take(&o)
	return out, check(r)
}

func verifyWith(f func(p *C.uint8_t, pl C.size_t, c *C.uint8_t, cl C.size_t, m *C.uint8_t, ml C.size_t, s *C.uint8_t, sl C.size_t) C.int32_t,
	public []byte, context string, message, signature []byte) (bool, error) {
	ctx := []byte(context)
	p, pl := in(public)
	c, cl := in(ctx)
	m, ml := in(message)
	s, sl := in(signature)
	r := f(p, pl, c, cl, m, ml, s, sl)
	if r < 0 {
		return false, check(r)
	}
	return r == 1, nil
}

// Verify under the default (hybrid) policy.
func Verify(public []byte, context string, message, signature []byte) (bool, error) {
	return verifyWith(func(p *C.uint8_t, pl C.size_t, c *C.uint8_t, cl C.size_t, m *C.uint8_t, ml C.size_t, s *C.uint8_t, sl C.size_t) C.int32_t {
		return C.uvpq_verify(p, pl, c, cl, m, ml, s, sl)
	}, public, context, message, signature)
}

// VerifyCNSA2 accepts only the pure ML-DSA-87 suite (0x0105).
func VerifyCNSA2(public []byte, context string, message, signature []byte) (bool, error) {
	return verifyWith(func(p *C.uint8_t, pl C.size_t, c *C.uint8_t, cl C.size_t, m *C.uint8_t, ml C.size_t, s *C.uint8_t, sl C.size_t) C.int32_t {
		return C.uvpq_verify_cnsa2(p, pl, c, cl, m, ml, s, sl)
	}, public, context, message, signature)
}

// VerifyEuStrict: EU strict policy (opt-in, docs/EU_PROFILE.md): only 0x0101, 0x0102, 0x0104; 0x0103 and 0x0105 are refused with POLICY.
func VerifyEuStrict(public []byte, context string, message, signature []byte) (bool, error) {
	return verifyWith(func(p *C.uint8_t, pl C.size_t, c *C.uint8_t, cl C.size_t, m *C.uint8_t, ml C.size_t, s *C.uint8_t, sl C.size_t) C.int32_t {
		return C.uvpq_verify_eu_strict(p, pl, c, cl, m, ml, s, sl)
	}, public, context, message, signature)
}

func VerifyMany(context string, message []byte, publics, signatures [][]byte) ([]bool, error) {
	ctx, fp, fs := []byte(context), Frame(publics), Frame(signatures)
	var o C.uvpq_buf
	c, cl := in(ctx)
	m, ml := in(message)
	p, pl := in(fp)
	s, sl := in(fs)
	r := C.uvpq_verify_many(c, cl, m, ml, p, pl, s, sl, &o)
	out := take(&o)
	if err := check(r); err != nil {
		return nil, err
	}
	res := make([]bool, len(out))
	for i, b := range out {
		res[i] = b == 1
	}
	return res, nil
}

func KemGenerateRaw(suite uint16) (KeyPair, error) {
	return pair(func(s, p *C.uvpq_buf) C.int32_t { return C.uvpq_kem_generate_raw(C.uint16_t(suite), s, p) })
}

func KemPublicFromSeed(suite uint16, seed []byte) ([]byte, error) {
	var o C.uvpq_buf
	s, sl := in(seed)
	r := C.uvpq_kem_generate_derand(C.uint16_t(suite), s, sl, &o)
	out := take(&o)
	return out, check(r)
}

func KemEncapsulate(suite uint16, public []byte) (ct, ss []byte, err error) {
	ss = make([]byte, 32)
	var o C.uvpq_buf
	p, pl := in(public)
	r := C.uvpq_kem_encapsulate(C.uint16_t(suite), p, pl, &o, (*C.uint8_t)(unsafe.Pointer(&ss[0])))
	ct = take(&o)
	return ct, ss, check(r)
}

func KemDecapsulate(suite uint16, seed, ct []byte) ([]byte, error) {
	ss := make([]byte, 32)
	s, sl := in(seed)
	c, cl := in(ct)
	return ss, check(C.uvpq_kem_decapsulate(C.uint16_t(suite), s, sl, c, cl, (*C.uint8_t)(unsafe.Pointer(&ss[0]))))
}

func ProtectWithKEK(secret, kek []byte, label string) ([]byte, error) {
	if len(kek) != 32 {
		return nil, &Error{-13, "KEY"}
	}
	lb := []byte(label)
	var o C.uvpq_buf
	s, sl := in(secret)
	l, ll := in(lb)
	r := C.uvpq_protect_kek(s, sl, (*C.uint8_t)(unsafe.Pointer(&kek[0])), l, ll, &o)
	out := take(&o)
	return out, check(r)
}

func UnprotectWithKEK(blob, kek []byte) ([]byte, error) {
	if len(kek) != 32 {
		return nil, &Error{-13, "KEY"}
	}
	var o C.uvpq_buf
	b, bl := in(blob)
	r := C.uvpq_unprotect_kek(b, bl, (*C.uint8_t)(unsafe.Pointer(&kek[0])), &o)
	out := take(&o)
	return out, check(r)
}
