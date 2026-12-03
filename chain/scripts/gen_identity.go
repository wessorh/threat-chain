//go:build ignore

// Copyright (c) 2026 by Support Intelligence, Inc. All rights reserved.

// Command gen_identity generates a secp256k1 identity keypair and the
// DNSSEC-domain-proof signature for a ThreatAttest identity registration.
//
// It emits a JSON document on stdout describing the domain, selector, cosmos
// address, published-at timestamp, the generated keypair, the domain-proof
// signature, and the DNS TXT record that must be published in the zone.
//
// The domain-proof signature signs (SHA-256, then secp256k1 over):
//
//	tatkey-domain-proof|<domain>|<selector>|<cosmosAddr>|<publishedAt>
//
// using the same library (decred/dcrec/secp256k1) the chain verifies with, and
// normalizes S to the low-S form the chain requires.
//
// Usage:
//
//	go run scripts/gen_identity.go \
//	  -domain plan10.org -cosmos-addr tatst1... [-selector tat2026a] [-published-at 0]
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

type output struct {
	Domain      string `json:"domain"`
	Selector    string `json:"selector"`
	CosmosAddr  string `json:"cosmos_addr"`
	PublishedAt int64  `json:"published_at"`
	PrivKeyHex  string `json:"privkey_hex"`
	PubKeyHex   string `json:"pubkey_hex"`
	ProofSigHex string `json:"proof_sig_hex"`
	TXTName     string `json:"txt_name"`
	TXTRecord   string `json:"txt_record"`
}

func main() {
	domain := flag.String("domain", "", "domain name to bind (required)")
	selector := flag.String("selector", "tat2026a", "DNS selector label")
	cosmosAddr := flag.String("cosmos-addr", "", "cosmos bech32 address (required)")
	publishedAt := flag.Int64("published-at", 0, "unix proof-anchor timestamp (0 = now)")
	privkeyHex := flag.String("privkey", "", "reuse an existing 64-hex private key (default: generate a new one)")
	flag.Parse()

	if *domain == "" || *cosmosAddr == "" {
		fmt.Fprintln(os.Stderr, "usage: gen_identity -domain <domain> -cosmos-addr <addr> [-selector <s>] [-published-at <ts>]")
		os.Exit(2)
	}
	if *publishedAt == 0 {
		*publishedAt = time.Now().Unix()
	}

	var privKey *secp256k1.PrivateKey
	if *privkeyHex != "" {
		kb, err := hex.DecodeString(*privkeyHex)
		if err != nil || len(kb) != 32 {
			fmt.Fprintln(os.Stderr, "privkey must be 64 hex chars (32 bytes)")
			os.Exit(1)
		}
		privKey = secp256k1.PrivKeyFromBytes(kb)
	} else {
		var err error
		privKey, err = secp256k1.GeneratePrivateKey()
		if err != nil {
			fmt.Fprintln(os.Stderr, "generate key:", err)
			os.Exit(1)
		}
	}
	pubKey := privKey.PubKey()
	pubBytes := pubKey.SerializeCompressed()
	privBytes := privKey.Serialize()

	payload := fmt.Sprintf("tatkey-domain-proof|%s|%s|%s|%d", *domain, *selector, *cosmosAddr, *publishedAt)
	digest := sha256.Sum256([]byte(payload))

	sig := ecdsa.Sign(privKey, digest[:])
	r := sig.R()
	s := sig.S()
	if s.IsOverHalfOrder() {
		s.Negate() // low-S normalization — the chain rejects high-S
	}
	rb := r.Bytes()
	sb := s.Bytes()
	sigBytes := make([]byte, 64)
	copy(sigBytes[:32], rb[:])
	copy(sigBytes[32:], sb[:])

	// Self-verify, mirroring x/identity's verifySecp256k1Sig.
	var vr, vs secp256k1.ModNScalar
	if vr.SetByteSlice(sigBytes[:32]) || vs.SetByteSlice(sigBytes[32:]) {
		fmt.Fprintln(os.Stderr, "self-verify failed: scalar out of range")
		os.Exit(1)
	}
	if vs.IsOverHalfOrder() {
		fmt.Fprintln(os.Stderr, "self-verify failed: s over half order")
		os.Exit(1)
	}
	if !ecdsa.NewSignature(&vr, &vs).Verify(digest[:], pubKey) {
		fmt.Fprintln(os.Stderr, "self-verify failed: signature does not verify")
		os.Exit(1)
	}

	pubKeyHex := hex.EncodeToString(pubBytes)
	out := output{
		Domain:      *domain,
		Selector:    *selector,
		CosmosAddr:  *cosmosAddr,
		PublishedAt: *publishedAt,
		PrivKeyHex:  hex.EncodeToString(privBytes),
		PubKeyHex:   pubKeyHex,
		ProofSigHex: hex.EncodeToString(sigBytes),
		TXTName:     fmt.Sprintf("%s._tatkey.%s", *selector, *domain),
		TXTRecord:   fmt.Sprintf("v=TAT1 k=secp256k1 p=%s a=%s", pubKeyHex, *cosmosAddr),
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, "encode output:", err)
		os.Exit(1)
	}
}
