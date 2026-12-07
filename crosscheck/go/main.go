// Command mlkemcheck cross-checks raw ML-KEM-768/1024 (FIPS 203) between Go's standard library
// crypto/mlkem and the cases produced by UV-PQ's Rust core, the TS core (OpenSSL 3.5) and liboqs.
// Raw keys and ciphertexts only, not the UV-PQ envelope format. No cryptography is implemented here.
//
//	go run . verify  <in.json>   check every ML-KEM case; exit 1 on any mismatch
//	go run . produce <out.json>  write fresh Go-made cases for the other implementations
//
// JSON shape as in vectors/liboqs-0.16.0-crosscheck.json: kem: [{alg, dz (d||z), m?, pk, ct, ss}].
package main

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
)

type kemCase struct {
	Alg string `json:"alg"`
	DZ  string `json:"dz"`
	M   string `json:"m,omitempty"`
	PK  string `json:"pk"`
	CT  string `json:"ct"`
	SS  string `json:"ss"`
}

type doc struct {
	Producer string          `json:"producer,omitempty"`
	Liboqs   string          `json:"liboqs,omitempty"`
	Kem      []kemCase       `json:"kem"`
	Sig      json.RawMessage `json:"sig,omitempty"`
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

// One ML-KEM parameter set behind a small common interface.
type kem struct {
	keygen func(seed []byte) (ek []byte, decaps func([]byte) ([]byte, error), err error)
	encap  func(ek, m []byte) (ss, ct []byte, err error)
	gen    func() (seed, ek, ss, ct []byte, err error)
}

var kems = map[string]kem{
	"ml_kem_768": {
		keygen: func(seed []byte) ([]byte, func([]byte) ([]byte, error), error) {
			dk, err := mlkem.NewDecapsulationKey768(seed)
			if err != nil {
				return nil, nil, err
			}
			return dk.EncapsulationKey().Bytes(), dk.Decapsulate, nil
		},
		encap: func(ekb, m []byte) ([]byte, []byte, error) {
			ek, err := mlkem.NewEncapsulationKey768(ekb)
			if err != nil {
				return nil, nil, err
			}
			return mlkemtest.Encapsulate768(ek, m)
		},
		gen: func() ([]byte, []byte, []byte, []byte, error) {
			dk, err := mlkem.GenerateKey768()
			if err != nil {
				return nil, nil, nil, nil, err
			}
			ss, ct := dk.EncapsulationKey().Encapsulate()
			return dk.Bytes(), dk.EncapsulationKey().Bytes(), ss, ct, nil
		},
	},
	"ml_kem_1024": {
		keygen: func(seed []byte) ([]byte, func([]byte) ([]byte, error), error) {
			dk, err := mlkem.NewDecapsulationKey1024(seed)
			if err != nil {
				return nil, nil, err
			}
			return dk.EncapsulationKey().Bytes(), dk.Decapsulate, nil
		},
		encap: func(ekb, m []byte) ([]byte, []byte, error) {
			ek, err := mlkem.NewEncapsulationKey1024(ekb)
			if err != nil {
				return nil, nil, err
			}
			return mlkemtest.Encapsulate1024(ek, m)
		},
		gen: func() ([]byte, []byte, []byte, []byte, error) {
			dk, err := mlkem.GenerateKey1024()
			if err != nil {
				return nil, nil, nil, nil, err
			}
			ss, ct := dk.EncapsulationKey().Encapsulate()
			return dk.Bytes(), dk.EncapsulationKey().Bytes(), ss, ct, nil
		},
	},
}

func check(c kemCase) []string {
	k, ok := kems[c.Alg]
	if !ok {
		return []string{"unknown alg " + c.Alg}
	}
	var bad []string
	pk, ct, ss := unhex(c.PK), unhex(c.CT), unhex(c.SS)
	ek, decaps, err := k.keygen(unhex(c.DZ))
	if err != nil {
		return []string{"keygen(d||z): " + err.Error()}
	}
	if !bytes.Equal(ek, pk) {
		bad = append(bad, "keygen(d||z): pk differs")
	}
	if c.M != "" {
		ss2, ct2, err := k.encap(pk, unhex(c.M))
		switch {
		case err != nil:
			bad = append(bad, "encaps_derand: "+err.Error())
		case !bytes.Equal(ct2, ct) || !bytes.Equal(ss2, ss):
			bad = append(bad, "encaps_derand(m): ct/ss differ")
		}
	} else if _, _, err := k.encap(pk, make([]byte, 32)); err != nil {
		bad = append(bad, "pk rejected on import: "+err.Error())
	}
	got, err := decaps(ct)
	switch {
	case err != nil:
		bad = append(bad, "decaps: "+err.Error())
	case !bytes.Equal(got, ss):
		bad = append(bad, "decaps: ss differs")
	}
	// Implicit rejection: a flipped ciphertext byte yields a different key, not an error.
	t := bytes.Clone(ct)
	if len(t) > 0 {
		t[len(t)/2] ^= 1
	}
	if got, err := decaps(t); err != nil || bytes.Equal(got, ss) {
		bad = append(bad, "implicit rejection on tampered ct")
	}
	return bad
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: mlkemcheck verify <in.json> | produce <out.json>")
		os.Exit(2)
	}
	mode, path := os.Args[1], os.Args[2]
	switch mode {
	case "verify":
		raw, err := os.ReadFile(path)
		if err != nil {
			panic(err)
		}
		var d doc
		if err := json.Unmarshal(raw, &d); err != nil {
			panic(err)
		}
		n, failed := 0, 0
		for _, c := range d.Kem {
			n++
			if bad := check(c); len(bad) > 0 {
				failed++
				fmt.Printf("FAIL case %d %s: %s\n", n, c.Alg, strings.Join(bad, "; "))
			}
		}
		producer := d.Producer
		if producer == "" {
			producer = d.Liboqs
		}
		fmt.Printf("Go %s crypto/mlkem verified %s (producer %s): %d/%d ML-KEM cases agree\n", runtime.Version(), path, producer, n-failed, n)
		if failed > 0 || n == 0 {
			os.Exit(1)
		}
	case "produce":
		d := doc{Producer: "go " + runtime.Version() + " crypto/mlkem"}
		for _, alg := range []string{"ml_kem_768", "ml_kem_1024"} {
			for i := 0; i < 8; i++ {
				var c kemCase
				if i%2 == 0 {
					// Random keygen + random encapsulation (the production API path).
					seed, ek, ss, ct, err := kems[alg].gen()
					if err != nil {
						panic(err)
					}
					c = kemCase{Alg: alg, DZ: hex.EncodeToString(seed), PK: hex.EncodeToString(ek), CT: hex.EncodeToString(ct), SS: hex.EncodeToString(ss)}
				} else {
					// Seeded keygen + derandomized encapsulation (mlkemtest), so consumers can compare ct too.
					seed, m := make([]byte, 64), make([]byte, 32)
					rand.Read(seed)
					rand.Read(m)
					ek, _, err := kems[alg].keygen(seed)
					if err != nil {
						panic(err)
					}
					ss, ct, err := kems[alg].encap(ek, m)
					if err != nil {
						panic(err)
					}
					c = kemCase{Alg: alg, DZ: hex.EncodeToString(seed), M: hex.EncodeToString(m), PK: hex.EncodeToString(ek), CT: hex.EncodeToString(ct), SS: hex.EncodeToString(ss)}
				}
				d.Kem = append(d.Kem, c)
			}
		}
		out, err := json.Marshal(d)
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(path, out, 0o600); err != nil {
			panic(err)
		}
		fmt.Printf("Go %s: wrote %d ML-KEM cases\n", runtime.Version(), len(d.Kem))
	default:
		fmt.Fprintln(os.Stderr, "unknown mode", mode)
		os.Exit(2)
	}
}
