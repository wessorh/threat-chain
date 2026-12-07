package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	atttypes "github.com/threatattest/chain/x/attestation/types"
	pb "github.com/threatattest/chain/x/attestation/types/pb"
)

func TestBuildStixBundle(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	p := &pb.MsgPublishAttestation{
		Attester:          "tatst1abc",
		ArtifactType:      int32(atttypes.ArtifactType_FILE),
		ArtifactSha256:    sha,
		HollomanSignature: "h." + strings.Repeat("cd", 16),
		Severity:          int32(atttypes.SeverityLevel_HIGH),
		Tlp:               int32(atttypes.TLPLevel_AMBER),
		TtlSeconds:        3600,
		Confidence:        70,
		Description:       "test attestation",
		ThreatCategories:  []string{"TATST:MALWARE", "T1059.001", "TA0002"},
		MitreAttackIds:    []string{"T1059.001", "T1055"},
		RelatedTo:         []string{"deadbeef"},
	}

	b, err := buildStixBundle(p, "abc123", "deadbeef", 1042, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("buildStixBundle: %v", err)
	}

	var bundle struct {
		Type    string                   `json:"type"`
		Objects []map[string]interface{} `json:"objects"`
	}
	if err := json.Unmarshal(b, &bundle); err != nil {
		t.Fatalf("unmarshal bundle: %v", err)
	}
	if bundle.Type != "bundle" {
		t.Fatalf("bundle type = %q", bundle.Type)
	}

	counts := map[string]int{}
	var ind map[string]interface{}
	for _, o := range bundle.Objects {
		typ, _ := o["type"].(string)
		counts[typ]++
		if typ == "indicator" {
			ind = o
		}
	}

	if counts["indicator"] != 1 || counts["file"] != 1 || counts["identity"] != 1 || counts["malware"] != 1 {
		t.Fatalf("unexpected object counts: %v", counts)
	}
	if counts["relationship"] != 2 { // 1 indicates + 1 related-to
		t.Fatalf("relationship count = %d, want 2", counts["relationship"])
	}
	if ind == nil {
		t.Fatal("no indicator object")
	}

	if got := ind["pattern"]; got != "[file:hashes.'SHA-256' = '"+sha+"']" {
		t.Fatalf("pattern = %q", got)
	}

	markings, _ := ind["object_marking_refs"].([]interface{})
	if len(markings) != 1 || markings[0] != "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82" {
		t.Fatalf("object_marking_refs = %v", ind["object_marking_refs"])
	}
	if ind["confidence"] != float64(70) {
		t.Fatalf("confidence = %v", ind["confidence"])
	}

	extIDs := map[string]bool{}
	for _, e := range ind["external_references"].([]interface{}) {
		m := e.(map[string]interface{})
		extIDs[m["external_id"].(string)] = true
	}
	if !extIDs["T1059.001"] || !extIDs["T1055"] || !extIDs["abc123"] {
		t.Fatalf("external refs = %v", extIDs)
	}

	phases, _ := ind["kill_chain_phases"].([]interface{})
	if len(phases) != 1 {
		t.Fatalf("kill_chain_phases = %v", ind["kill_chain_phases"])
	}

	// Deterministic IDs: rebuilding the same attestation yields identical JSON.
	b2, err := buildStixBundle(p, "abc123", "deadbeef", 1042, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("second build: %v", err)
	}
	if string(b) != string(b2) {
		t.Fatal("buildStixBundle is not deterministic")
	}
}

func TestArtifactSCOMapping(t *testing.T) {
	cases := []struct {
		atype       atttypes.ArtifactType
		wantType    string
		wantPattern string
	}{
		{atttypes.ArtifactType_FILE, "file", "[file:hashes.'SHA-256' = 'aa']"},
		{atttypes.ArtifactType_URL, "url", "[url:value = 'https://example.com/x']"},
		{atttypes.ArtifactType_IPV4, "ipv4-addr", "[ipv4-addr:value = '1.2.3.4']"},
		{atttypes.ArtifactType_DOMAIN, "domain-name", "[domain-name:value = 'example.com']"},
		{atttypes.ArtifactType_EMAIL_BODY, "artifact", "[artifact:hashes.'SHA-256' = 'aa']"},
	}
	for _, c := range cases {
		p := &pb.MsgPublishAttestation{
			ArtifactType:   int32(c.atype),
			ArtifactSha256: "aa",
			RawValue:       "https://example.com/x",
		}
		switch c.atype {
		case atttypes.ArtifactType_IPV4:
			p.RawValue = "1.2.3.4"
		case atttypes.ArtifactType_DOMAIN:
			p.RawValue = "example.com"
		}
		sco, pattern := artifactSCO(p)
		if sco["type"] != c.wantType {
			t.Errorf("%v: sco type = %v, want %s", c.atype, sco["type"], c.wantType)
		}
		if pattern != c.wantPattern {
			t.Errorf("%v: pattern = %q, want %q", c.atype, pattern, c.wantPattern)
		}
	}
}
