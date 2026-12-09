// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

// xwing-interop: the Go side of the X-Wing interoperability check (HPKE
// profile, section 8). Go's crypto/hpke seals to the profile vector's
// recipient key, the Rust library opens that and seals a reply, Go opens it.
//
//	go run . seal <vectors.json> <out.hex>   Go seals, writes enc||ct
//	go run . open <vectors.json> <in.hex>    Go opens the Rust reply
package main

import (
	"bytes"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// The messages each side seals; the other side checks it gets exactly these.
const fromGo = "sealed by Go crypto/hpke"
const fromRust = "sealed by ratls_client::xwing"

func main() {
	if len(os.Args) != 4 {
		fail(fmt.Errorf("usage: seal|open <vectors.json> <file.hex>"))
	}
	raw, err := os.ReadFile(os.Args[2])
	check(err)
	var v struct {
		SK   string `json:"recipient_private_key_hex"`
		Info string `json:"info_utf8"`
		AAD  string `json:"aad_utf8"`
	}
	check(json.Unmarshal(raw, &v))
	skb, err := hex.DecodeString(v.SK)
	check(err)
	sk, err := hpke.MLKEM768X25519().NewPrivateKey(skb)
	check(err)
	kdf, aead := hpke.HKDFSHA256(), hpke.AES256GCM()
	switch os.Args[1] {
	case "seal":
		enc, s, err := hpke.NewSender(sk.PublicKey(), kdf, aead, []byte(v.Info))
		check(err)
		ct, err := s.Seal([]byte(v.AAD), []byte(fromGo))
		check(err)
		check(os.WriteFile(os.Args[3], []byte(hex.EncodeToString(append(enc, ct...))), 0o644))
		fmt.Println("Go sealed", len(enc)+len(ct), "bytes")
	case "open":
		in, err := os.ReadFile(os.Args[3])
		check(err)
		sealed, err := hex.DecodeString(strings.TrimSpace(string(in)))
		check(err)
		if len(sealed) < 1120+16 {
			fail(fmt.Errorf("sealed message too short"))
		}
		r, err := hpke.NewRecipient(sealed[:1120], sk, kdf, aead, []byte(v.Info))
		check(err)
		pt, err := r.Open([]byte(v.AAD), sealed[1120:])
		check(err)
		if !bytes.Equal(pt, []byte(fromRust)) {
			fail(fmt.Errorf("Go opened %q, want %q", pt, fromRust))
		}
		fmt.Printf("Go opened %q\n", pt)
	default:
		fail(fmt.Errorf("unknown mode %q", os.Args[1]))
	}
}

func check(err error) {
	if err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "xwing-interop:", err)
	os.Exit(1)
}
