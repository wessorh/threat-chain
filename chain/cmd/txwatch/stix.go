// Copyright (c) 2026 by Support Intelligence, Inc. All rights reserved.

// STIX 2.1 output for txwatch.
//
// Each MsgPublishAttestation becomes a small STIX 2.1 bundle: an indicator SDO
// (pattern over the artifact + confidence + TLP marking), a cyber-observable
// SCO for the artifact, one malware SDO per native threat category, an identity
// SDO for the attester, and "indicates" / "related-to" relationship SROs.
//
// The mapping is documented in docs/stix-taxii-review.md.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/cometbft/cometbft/types"
	sdk "github.com/cosmos/cosmos-sdk/types"

	atttypes "github.com/threatattest/chain/x/attestation/types"
	pb "github.com/threatattest/chain/x/attestation/types/pb"
)

// taNamespace is a fixed UUIDv5 namespace used to derive deterministic STIX
// object IDs from ThreatAttest data. The value is arbitrary but MUST NOT change
// once released, or consumers would see every object ID shift.
var taNamespace = uuid.MustParse("1c8a5f9e-2b6d-4a3e-9c1f-7d8b2a0e4f61")

// mitreIDRe matches MITRE ATT&CK tactic (TA####) and technique/sub-technique
// (T#### / T####.###) IDs.
var mitreIDRe = regexp.MustCompile(`^(TA\d{4}|T\d{4}(\.\d{3})?)$`)

// tlpMarkings maps ThreatAttest TLP levels to the OASIS-registered STIX 2.1
// TLP marking-definition IDs.
var tlpMarkings = map[atttypes.TLPLevel]string{
	atttypes.TLPLevel_WHITE: "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
	atttypes.TLPLevel_GREEN: "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
	atttypes.TLPLevel_AMBER: "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
	atttypes.TLPLevel_RED:   "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}

// mitreTactics maps MITRE ATT&CK Enterprise tactic IDs to their phase names so
// tactics in mitre_attack_ids can populate kill_chain_phases.
var mitreTactics = map[string]string{
	"TA0001": "initial-access",
	"TA0002": "execution",
	"TA0003": "persistence",
	"TA0004": "privilege-escalation",
	"TA0005": "defense-evasion",
	"TA0006": "credential-access",
	"TA0007": "discovery",
	"TA0008": "lateral-movement",
	"TA0009": "collection",
	"TA0010": "exfiltration",
	"TA0011": "command-and-control",
	"TA0040": "impact",
	"TA0042": "resource-development",
	"TA0043": "reconnaissance",
}

// printStix emits one STIX 2.1 bundle per MsgPublishAttestation in the
// transaction. It is the STIX equivalent of printPublish.
func printStix(data types.EventDataTx, tx sdk.Tx, hashStr string, blockTime time.Time, pretty bool) {
	attrs := publishEventAttrs(data)
	for _, msg := range tx.GetMsgs() {
		p, ok := msg.(*pb.MsgPublishAttestation)
		if !ok {
			continue
		}
		id := attrs[atttypes.AttributeKeyAttestationID]
		b, err := buildStixBundle(p, id, hashStr, data.Height, blockTime)
		if err != nil {
			fmt.Fprintf(os.Stderr, "txwatch: stix build error: %v\n", err)
			continue
		}
		if pretty {
			var buf bytes.Buffer
			if err := json.Indent(&buf, b, "", "  "); err == nil {
				fmt.Println(buf.String())
				continue
			}
		}
		fmt.Println(string(b))
	}
}

// buildStixBundle converts one attestation into a STIX 2.1 bundle.
func buildStixBundle(p *pb.MsgPublishAttestation, attestationID, txHash string, height int64, t time.Time) ([]byte, error) {
	if attestationID == "" {
		attestationID = "-"
	}
	if t.IsZero() {
		t = time.Now().UTC()
	}

	indID := stixID("indicator", "indicator:"+attestationID)
	attesterID := stixID("identity", "identity:"+p.Attester)

	cats, mitre := splitCategories(p.ThreatCategories)
	mitre = dedupe(append(mitre, p.MitreAttackIds...))

	sco, pattern := artifactSCO(p)
	sco["id"] = stixID(sco["type"].(string), "sco:"+p.ArtifactSha256)
	sco["created"] = stixTime(t)
	sco["modified"] = stixTime(t)

	objects := []map[string]interface{}{}

	// indicator
	ind := map[string]interface{}{
		"type":            "indicator",
		"spec_version":    "2.1",
		"id":              indID,
		"created":         stixTime(t),
		"modified":        stixTime(t),
		"name":            indicatorName(p, cats),
		"indicator_types": []string{"malicious-activity"},
		"pattern":         pattern,
		"valid_from":      stixTime(t),
		"labels":          []string{"malicious-activity"},
		"created_by_ref":  attesterID,
	}
	if p.Description != "" {
		ind["description"] = p.Description
	}
	if c := clampConfidence(p.Confidence); c > 0 {
		ind["confidence"] = c
	}
	if p.TtlSeconds > 0 {
		ind["valid_until"] = stixTime(t.Add(time.Duration(p.TtlSeconds) * time.Second))
	}
	if m := tlpMarkings[atttypes.TLPLevel(p.Tlp)]; m != "" {
		ind["object_marking_refs"] = []string{m}
	}

	// external references: MITRE techniques + the on-chain attestation id.
	extRefs := []map[string]interface{}{}
	phases := []map[string]interface{}{}
	for _, id := range mitre {
		if strings.HasPrefix(id, "TA") {
			if name, ok := mitreTactics[id]; ok {
				phases = append(phases, map[string]interface{}{
					"kill_chain_name": "mitre-attack",
					"phase_name":      name,
				})
			}
			continue
		}
		extRefs = append(extRefs, map[string]interface{}{
			"source_name": "mitre-attack",
			"external_id": id,
		})
	}
	extRefs = append(extRefs, map[string]interface{}{
		"source_name": "threatattest",
		"external_id": attestationID,
	})
	ind["external_references"] = extRefs
	if len(phases) > 0 {
		ind["kill_chain_phases"] = phases
	}

	// ThreatAttest-specific fields with no native STIX home.
	x := map[string]interface{}{
		"attestation_id": attestationID,
		"artifact_type":  atttypes.ArtifactType(p.ArtifactType).String(),
		"severity":       atttypes.SeverityLevel(p.Severity).String(),
		"tlp":            atttypes.TLPLevel(p.Tlp).String(),
		"attester":       p.Attester,
		"block_height":   height,
		"tx_hash":        txHash,
	}
	if p.HollomanSignature != "" {
		x["holloman_signature"] = p.HollomanSignature
	}
	if p.HammingMask != 0 {
		x["hamming_mask"] = p.HammingMask
	}
	if len(p.Tags) > 0 {
		x["tags"] = p.Tags
	}
	if p.AttesterDomain != "" {
		x["attester_domain"] = p.AttesterDomain
	}
	if p.AttesterSelector != "" {
		x["attester_selector"] = p.AttesterSelector
	}
	// TODO(research): map detection_rules to course-of-action SDOs (see review §7).
	ind["x_threatattest"] = x

	objects = append(objects, ind, sco)

	// identity
	objects = append(objects, map[string]interface{}{
		"type":           "identity",
		"spec_version":   "2.1",
		"id":             attesterID,
		"created":        stixTime(t),
		"modified":       stixTime(t),
		"name":           p.Attester,
		"identity_class": "organization",
	})

	// malware SDO + "indicates" relationship per native category.
	for _, cat := range cats {
		malID := stixID("malware", "malware:"+cat)
		objects = append(objects, map[string]interface{}{
			"type":         "malware",
			"spec_version": "2.1",
			"id":           malID,
			"created":      stixTime(t),
			"modified":     stixTime(t),
			"name":         cat,
			"is_family":    false,
			"labels":       []string{"malicious-activity"},
		})
		objects = append(objects, map[string]interface{}{
			"type":             "relationship",
			"spec_version":     "2.1",
			"id":               stixID("relationship", "rel:indicates:"+attestationID+":"+cat),
			"created":          stixTime(t),
			"modified":         stixTime(t),
			"relationship_type": "indicates",
			"source_ref":       indID,
			"target_ref":       malID,
		})
	}

	// "related-to" relationships to other attestations.
	for _, relID := range dedupe(p.RelatedTo) {
		objects = append(objects, map[string]interface{}{
			"type":             "relationship",
			"spec_version":     "2.1",
			"id":               stixID("relationship", "rel:related-to:"+attestationID+":"+relID),
			"created":          stixTime(t),
			"modified":         stixTime(t),
			"relationship_type": "related-to",
			"source_ref":       indID,
			"target_ref":       stixID("indicator", "indicator:"+relID),
		})
	}

	bundle := map[string]interface{}{
		"type":         "bundle",
		"spec_version": "2.1",
		"id":           "bundle--" + uuid.NewSHA1(taNamespace, []byte("bundle:"+attestationID)).String(),
		"objects":      objects,
	}
	return json.Marshal(bundle)
}

// artifactSCO builds the cyber-observable SCO and the STIX pattern for the
// attestation's artifact. The SCO is returned without its common properties
// (id/created/modified), which the caller stamps on.
func artifactSCO(p *pb.MsgPublishAttestation) (map[string]interface{}, string) {
	switch atttypes.ArtifactType(p.ArtifactType) {
	case atttypes.ArtifactType_URL:
		return map[string]interface{}{"type": "url", "value": p.RawValue},
			fmt.Sprintf("[url:value = '%s']", escapePattern(p.RawValue))
	case atttypes.ArtifactType_IPV4:
		return map[string]interface{}{"type": "ipv4-addr", "value": p.RawValue},
			fmt.Sprintf("[ipv4-addr:value = '%s']", p.RawValue)
	case atttypes.ArtifactType_DOMAIN:
		return map[string]interface{}{"type": "domain-name", "value": p.RawValue},
			fmt.Sprintf("[domain-name:value = '%s']", p.RawValue)
	case atttypes.ArtifactType_EMAIL_BODY:
		return map[string]interface{}{"type": "artifact", "hashes": artifactHashes(p)},
			fmt.Sprintf("[artifact:hashes.'SHA-256' = '%s']", p.ArtifactSha256)
	default: // FILE
		return map[string]interface{}{"type": "file", "hashes": artifactHashes(p)},
			fmt.Sprintf("[file:hashes.'SHA-256' = '%s']", p.ArtifactSha256)
	}
}

// artifactHashes returns the SHA-256 (plus holloman perceptual fingerprint when
// present) as a STIX hashes dictionary. STIX hashes is an open key set.
func artifactHashes(p *pb.MsgPublishAttestation) map[string]string {
	h := map[string]string{"SHA-256": p.ArtifactSha256}
	if p.HollomanSignature != "" {
		h["holloman"] = p.HollomanSignature
	}
	return h
}

// splitCategories separates native TATST categories from MITRE ATT&CK IDs.
func splitCategories(list []string) (cats, mitre []string) {
	for _, c := range list {
		if atttypes.ValidThreatCategories[c] {
			cats = append(cats, c)
		} else if mitreIDRe.MatchString(c) {
			mitre = append(mitre, c)
		}
	}
	return cats, mitre
}

// indicatorName derives a short, deterministic indicator name.
func indicatorName(p *pb.MsgPublishAttestation, cats []string) string {
	base := "threatattest attestation"
	if len(cats) > 0 {
		base = strings.Join(cats, ", ")
	}
	return base + " (" + atttypes.ArtifactType(p.ArtifactType).String() + ")"
}

// stixID derives a deterministic UUIDv5 STIX id of the form "<type>--<uuid>".
func stixID(typ, name string) string {
	return typ + "--" + uuid.NewSHA1(taNamespace, []byte(name)).String()
}

// stixTime formats a timestamp in the RFC 3339 style STIX expects (millis + Z).
func stixTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

// clampConfidence clamps an attester confidence value to STIX's 0–100 range.
func clampConfidence(c uint32) uint32 {
	if c > 100 {
		return 100
	}
	return c
}

// escapePattern escapes a value for use inside a single-quoted STIX pattern
// string literal (backslash and single quote).
func escapePattern(s string) string {
	return strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(s)
}

// dedupe returns ss with empty and duplicate entries removed, preserving order.
func dedupe(ss []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
