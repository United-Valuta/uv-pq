package uvpq

// The same vectors and checks as the Dart, JVM and Python bindings.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

type vectors struct {
	Keys       map[string]map[string]string `json:"keys"`
	Signatures []map[string]any             `json:"signatures"`
	Envelopes  []map[string]any             `json:"envelopes"`
}

func hx(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func load(t *testing.T, name string, v any) {
	b, err := os.ReadFile("../../vectors/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestFrameAndStatus(t *testing.T) {
	if !bytes.Equal(Frame([][]byte{[]byte("ab"), {}}), []byte{0, 0, 0, 2, 'a', 'b', 0, 0, 0, 0}) {
		t.Fatal("frame")
	}
	if !strings.Contains(Version(), "not yet externally audited") {
		t.Fatal("version must state the honest status")
	}
	if err := SelfTest(); err != nil {
		t.Fatal(err)
	}
}

func TestTSVectors(t *testing.T) {
	var v vectors
	load(t, "uvpq-v1-vectors.json", &v)
	for _, n := range []string{"alice_kem", "bob_kem", "carol_kem", "signer_mldsa65_ed25519", "signer_mldsa87_ed25519"} {
		k := v.Keys[n]
		pk, err := PublicKey(hx(t, k["secret_object"]))
		if err != nil || !bytes.Equal(pk, hx(t, k["public_object"])) {
			t.Fatalf("%s public key: %v", n, err)
		}
		kid, _ := KeyID(pk)
		if !bytes.Equal(kid, hx(t, k["kid"])) {
			t.Fatalf("%s kid", n)
		}
	}
	for _, s := range v.Signatures {
		ctx, _ := s["context"].(string)
		if vc, ok := s["verify_context"].(string); ok {
			ctx = vc
		}
		ok, err := Verify(hx(t, v.Keys[s["signer"].(string)]["public_object"]), ctx, hx(t, s["message"].(string)), hx(t, s["object"].(string)))
		if err != nil || ok != s["expect"].(bool) {
			t.Fatalf("signature vector: %v %v", ok, err)
		}
	}
	signer := hx(t, v.Keys["signer_mldsa65_ed25519"]["public_object"])
	for _, e := range v.Envelopes {
		sk := hx(t, v.Keys[e["open_with"].(string)]["secret_object"])
		_, signed := e["signer"]
		req := int32(2)
		if signed {
			req = 1
		}
		_, err0 := Open(hx(t, e["object"].(string)), e["context"].(string), [][]byte{sk}, [][]byte{signer}, req)
		if v1 := e["object"].(string)[8:10] == "01"; v1 && code(err0) != "VERSION" {
			t.Fatalf("%s: v1 must be refused without OpenAllowV1: %v", e["name"], err0)
		} else if !v1 && err0 != nil {
			t.Fatalf("%s: v2 must open without OpenAllowV1: %v", e["name"], err0)
		}
		r, err := Open(hx(t, e["object"].(string)), e["context"].(string), [][]byte{sk}, [][]byte{signer}, req|OpenAllowV1)
		if err != nil || !bytes.Equal(r.Plaintext, hx(t, e["plaintext"].(string))) || (r.SignerKid != nil) != signed {
			t.Fatalf("%s: %v", e["name"], err)
		}
		if _, err := Open(hx(t, e["object"].(string)), "uv-test/wrong", [][]byte{sk}, nil, 0); code(err) != "CONTEXT" {
			t.Fatalf("wrong context: %v", err)
		}
	}
}

func TestSealOpenRewrapAllSuites(t *testing.T) {
	alice, _ := GenerateKemKey(KemXWing)
	bob, _ := GenerateKemKey(KemXWing)
	carol, _ := GenerateKemKey(KemXWing)
	big := make([]byte, 150000)
	for i := range big {
		big[i] = byte(i*7 + 3)
	}
	for _, suite := range []uint16{SigMLDSA65Ed, SigMLDSA87Ed, SigSLHDSA128sEd} {
		s, err := GenerateSigKey(suite)
		if err != nil {
			t.Fatal(err)
		}
		env, err := Seal(big, "uv-go/file", [][]byte{alice.Public, bob.Public}, s.Secret)
		if err != nil {
			t.Fatal(err)
		}
		r, err := Open(env, "uv-go/file", [][]byte{bob.Secret}, [][]byte{s.Public}, 1)
		kid, _ := KeyID(s.Public)
		if err != nil || !bytes.Equal(r.Plaintext, big) || !bytes.Equal(r.SignerKid, kid) {
			t.Fatalf("open: %v", err)
		}
		if _, err := Open(env, "uv-go/file", [][]byte{carol.Secret}, [][]byte{s.Public}, 0); code(err) != "NO_KEY" {
			t.Fatalf("carol: %v", err)
		}
		if _, err := Open(env, "uv-go/file", [][]byte{bob.Secret}, nil, 0); code(err) != "SIGNER_UNKNOWN" {
			t.Fatalf("no signers: %v", err)
		}
		bad := append([]byte{}, env...)
		bad[len(bad)-1] ^= 1
		if _, err := Open(bad, "uv-go/file", [][]byte{bob.Secret}, [][]byte{s.Public}, 0); err == nil {
			t.Fatal("tampered envelope opened")
		}
		ka, _ := KeyID(alice.Public)
		kb, _ := KeyID(bob.Public)
		moved, err := Rewrap(env, [][]byte{alice.Secret}, [][]byte{carol.Public}, [][]byte{ka, kb})
		if err != nil {
			t.Fatal(err)
		}
		if r, err := Open(moved, "uv-go/file", [][]byte{carol.Secret}, [][]byte{s.Public}, 0); err != nil || !bytes.Equal(r.Plaintext, big) {
			t.Fatalf("rewrapped: %v", err)
		}
	}
}

func TestPurePQAndRawKEMAndVerifyMany(t *testing.T) {
	s, _ := GenerateSigKey(SigMLDSA87)
	sig, err := Sign(s.Secret, "uv-go/cnsa2", []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := VerifyCNSA2(s.Public, "uv-go/cnsa2", []byte("m"), sig); !ok || err != nil {
		t.Fatalf("cnsa2: %v", err)
	}
	if _, err := Verify(s.Public, "uv-go/cnsa2", []byte("m"), sig); code(err) != "POLICY" {
		t.Fatalf("default policy must refuse pure: %v", err)
	}
	var xw map[string]string
	load(t, "xwing-draft11-vector1.json", &xw)
	if pk, _ := KemPublicFromSeed(KemXWing, hx(t, xw["sk"])); !bytes.Equal(pk, hx(t, xw["pk"])) {
		t.Fatal("x-wing pk")
	}
	if ss, _ := KemDecapsulate(KemXWing, hx(t, xw["sk"]), hx(t, xw["ct"])); !bytes.Equal(ss, hx(t, xw["ss"])) {
		t.Fatal("x-wing ss")
	}
	for _, suite := range []uint16{KemXWing, KemMLKEM1024P384} {
		kp, _ := KemGenerateRaw(suite)
		ct, ss, err := KemEncapsulate(suite, kp.Public)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := KemDecapsulate(suite, kp.Secret, ct); !bytes.Equal(got, ss) {
			t.Fatal("raw roundtrip")
		}
		ct[0] ^= 1
		if got, _ := KemDecapsulate(suite, kp.Secret, ct); bytes.Equal(got, ss) {
			t.Fatal("implicit rejection")
		}
	}
	a, _ := GenerateSigKey(SigMLDSA65Ed)
	sa, _ := Sign(a.Secret, "uv-go/vote", []byte("block"))
	res, err := VerifyMany("uv-go/vote", []byte("block"), [][]byte{a.Public, a.Public}, [][]byte{sa, sig})
	if err != nil || !res[0] || res[1] {
		t.Fatalf("verify many: %v %v", res, err)
	}
	kek := bytes.Repeat([]byte{7}, 32)
	blob, err := ProtectWithKEK(a.Secret, kek, "device")
	if err != nil {
		t.Fatal(err)
	}
	if back, _ := UnprotectWithKEK(blob, kek); !bytes.Equal(back, a.Secret) {
		t.Fatal("kek roundtrip")
	}
	if _, err := UnprotectWithKEK(blob, make([]byte, 32)); err == nil {
		t.Fatal("wrong kek accepted")
	}
}
