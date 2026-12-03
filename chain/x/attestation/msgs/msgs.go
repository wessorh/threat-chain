// Copyright (c) 2026 by Support Intelligence, Inc. All rights reserved.

package msgs

import (
	"fmt"
	"strconv"
	"time"

	sdk "github.com/cosmos/cosmos-sdk/types"

	"github.com/threatattest/chain/x/attestation/types"
)

// ============================================================
// MsgPublishAttestation
// ============================================================

// MsgPublishAttestation submits a new threat attestation to the chain.
type MsgPublishAttestation struct {
	Attester     string             `json:"attester"`
	ArtifactType types.ArtifactType `json:"artifact_type"`
	// ArtifactSHA256 is the canonical SHA-256 hex of the artifact.
	// For URL: SHA-256 of the normalized UTF-8 URL bytes.
	// For IPv4: SHA-256 of the 4-byte big-endian packed address.
	// For FILE: SHA-256 of the raw file bytes.
	// For EMAIL_BODY: SHA-256 of the normalized body bytes.
	ArtifactSHA256 string `json:"artifact_sha256"`
	// HollomanSignature is the holloman perceptual fingerprint in
	// "<order>.<32hex>" cluster-id form (Hilbert order + 128-bit fingerprint).
	// Optional for FILE/URL; required for EMAIL_BODY.
	HollomanSignature string `json:"holloman_signature,omitempty"`
	// HammingMask is the holloman hamming-mask suffix (0-128). The attestation
	// matches any artifact whose fingerprint is within this Hamming distance of
	// HollomanSignature. 0 = exact match.
	HammingMask int32 `json:"hamming_mask,omitempty"`
	// RawValue is the human-readable value (URL string, IPv4 string, or empty for files).
	RawValue         string                   `json:"raw_value,omitempty"`
	Severity         types.SeverityLevel      `json:"severity"`
	TLP              types.TLPLevel           `json:"tlp"`
	TTLSeconds       int64                    `json:"ttl_seconds"`
	Confidence       uint32                   `json:"confidence"`
	Description      string                   `json:"description,omitempty"`
	Tags             []string                 `json:"tags,omitempty"`
	ThreatCategories []string                 `json:"threat_categories,omitempty"`
	DetectionRules   []types.DetectionRuleRef `json:"detection_rules,omitempty"`
	RelatedTo        []string                 `json:"related_to,omitempty"`
	MitreAttackIDs   []string                 `json:"mitre_attack_ids,omitempty"`
	AttesterSig      string                   `json:"attester_sig"`
	// PUAInfo carries Potentially Unwanted Application metadata.
	// Must only be set when ArtifactType == FILE and ThreatCategories contains "TATST:PUA".
	PUAInfo *types.PUAMetadata `json:"pua_info,omitempty"`
	// AttesterDomain is the normalized domain name of the attester's DNS identity.
	// When set, the keeper will cross-check that a live DNS identity record exists
	// for msg.Attester with this domain and selector before storing the attestation.
	AttesterDomain string `json:"attester_domain,omitempty"`
	// AttesterSelector is the DNS selector for the attester's active TAT key record.
	AttesterSelector string `json:"attester_selector,omitempty"`
}

// Route implements sdk.Msg (legacy).
func (m *MsgPublishAttestation) Route() string { return types.ModuleName }

// Type implements sdk.Msg (legacy).
func (m *MsgPublishAttestation) Type() string { return "publish_attestation" }

// ValidateBasic performs stateless validation.
func (m *MsgPublishAttestation) ValidateBasic() error {
	if _, err := sdk.AccAddressFromBech32(m.Attester); err != nil {
		return types.ErrInvalidAttesterAddress
	}
	if m.ArtifactType == types.ArtifactType_UNSPECIFIED {
		return types.ErrInvalidArtifactType
	}
	if !types.IsValidSHA256Hex(m.ArtifactSHA256) {
		return types.ErrInvalidSHA256
	}
	if !types.IsValidHammingMask(m.HammingMask) {
		return types.ErrInvalidHammingMask
	}
	if m.HollomanSignature != "" && !types.IsValidHollomanSignature(m.HollomanSignature) {
		return types.ErrInvalidHollomanSignature
	}
	if m.ArtifactSHA256 == types.EmptySHA256 {
		return types.ErrInvalidSHA256
	}
	if m.TTLSeconds < types.MinTTLSeconds || m.TTLSeconds > types.MaxTTLSeconds {
		return types.ErrTTLOutOfRange
	}
	if m.Confidence > 100 {
		return types.ErrInvalidConfidence
	}
	if len(m.Description) > types.MaxDescriptionBytes {
		return types.ErrDescriptionTooLong
	}
	if types.ContainsHTML(m.Description) {
		return types.ErrHTMLNotAllowed
	}
	if len(m.Tags) > types.MaxTags {
		return types.ErrTooManyTags
	}
	for _, tag := range m.Tags {
		if len(tag) > types.MaxTagBytes {
			return types.ErrTagTooLong
		}
	}
	if len(m.ThreatCategories) > types.MaxThreatCategories {
		return types.ErrTooManyCategories
	}
	for _, cat := range m.ThreatCategories {
		if !types.IsValidThreatCategory(cat) {
			return types.ErrInvalidThreatCategory
		}
	}
	if len(m.RelatedTo) > types.MaxRelatedTo {
		return types.ErrTooManyRelatedTo
	}

	// Artifact-type-specific validation
	switch m.ArtifactType {
	case types.ArtifactType_URL:
		if m.RawValue == "" {
			return types.ErrMissingRawValue
		}
		normalized, err := types.NormalizeURL(m.RawValue)
		if err != nil {
			return types.ErrInvalidURL
		}
		expected := types.ArtifactSHA256ForURL(normalized)
		if expected != m.ArtifactSHA256 {
			return types.ErrSHA256Mismatch
		}
	case types.ArtifactType_IPV4:
		if m.RawValue == "" {
			return types.ErrMissingRawValue
		}
		if types.IsReservedIPv4(m.RawValue) {
			return types.ErrReservedIPv4
		}
		expected := types.ArtifactSHA256ForIPv4(m.RawValue)
		if expected != m.ArtifactSHA256 {
			return types.ErrSHA256Mismatch
		}
	case types.ArtifactType_FILE:
		// raw_value is optional (filename hint); SHA-256 is authoritative.
		if m.HollomanSignature == "" {
			return types.ErrHollomanSignatureRequired
		}
	case types.ArtifactType_EMAIL_BODY:
		// Identified by holloman perceptual fingerprint; SHA-256 is canonical.
		if m.HollomanSignature == "" {
			return types.ErrHollomanSignatureRequired
		}
	case types.ArtifactType_DOMAIN:
		if m.RawValue == "" {
			return types.ErrMissingRawValue
		}
		normDomain, err := types.NormalizeDomain(m.RawValue)
		if err != nil {
			return types.ErrInvalidDomain
		}
		expected := types.ArtifactSHA256ForDomain(normDomain)
		if expected != m.ArtifactSHA256 {
			return types.ErrDomainSHA256Mismatch
		}
	}

	// Cross-validate threat categories against artifact type
	for _, cat := range m.ThreatCategories {
		if !types.IsCategoryValidForArtifact(cat, m.ArtifactType) {
			return types.ErrCategoryArtifactMismatch
		}
	}

	// PUAInfo may only be set for FILE artifacts
	if m.PUAInfo != nil {
		if m.ArtifactType != types.ArtifactType_FILE {
			return types.ErrPUAInfoOnNonFile
		}
		if len(m.PUAInfo.BehaviorNotes) > 512 {
			return types.ErrPUABehaviorNotesToolong
		}
		if types.ContainsHTML(m.PUAInfo.BehaviorNotes) {
			return types.ErrHTMLNotAllowed
		}
	}

	// Validate detection rule refs
	for _, rule := range m.DetectionRules {
		if !types.IsValidCIDv1(rule.CID) {
			return types.ErrInvalidCID
		}
		if !types.IsValidSHA256Hex(rule.ContentSHA256) {
			return types.ErrInvalidSHA256
		}
	}

	// Validate attester DNS identity cross-reference (optional fields)
	if m.AttesterDomain != "" {
		if _, err := types.NormalizeDomain(m.AttesterDomain); err != nil {
			return types.ErrInvalidDomain.Wrapf("attester_domain: %v", err)
		}
		// selector is required when domain is provided
		if m.AttesterSelector == "" {
			return types.ErrInvalidDomain.Wrap("attester_selector is required when attester_domain is set")
		}
		// selector must be a valid DNS label (1-63 chars, alnum+hyphen)
		if len(m.AttesterSelector) > 63 {
			return types.ErrInvalidDomain.Wrapf("attester_selector too long: %d > 63", len(m.AttesterSelector))
		}
	}
	if m.AttesterSelector != "" && m.AttesterDomain == "" {
		return types.ErrInvalidDomain.Wrap("attester_domain is required when attester_selector is set")
	}

	return nil
}

// GetSigners returns the required signers.
func (m *MsgPublishAttestation) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Attester)
	return []sdk.AccAddress{addr}
}

// ProtoMessage implements proto.Message.
func (m *MsgPublishAttestation) ProtoMessage() {}

// Reset implements proto.Message.
func (m *MsgPublishAttestation) Reset() {}

// String implements proto.Message.
func (m *MsgPublishAttestation) String() string { return m.ArtifactSHA256 }

// ============================================================
// MsgEndorseAttestation
// ============================================================

// MsgEndorseAttestation adds an endorsement to an existing attestation.
type MsgEndorseAttestation struct {
	Endorser      string `json:"endorser"`
	AttestationID string `json:"attestation_id"`
	Comment       string `json:"comment,omitempty"`
}

func (m *MsgEndorseAttestation) Route() string { return types.ModuleName }
func (m *MsgEndorseAttestation) Type() string  { return "endorse_attestation" }

func (m *MsgEndorseAttestation) ValidateBasic() error {
	if _, err := sdk.AccAddressFromBech32(m.Endorser); err != nil {
		return types.ErrInvalidAttesterAddress
	}
	if m.AttestationID == "" {
		return types.ErrAttestationNotFound
	}
	if len(m.Comment) > types.MaxDescriptionBytes {
		return types.ErrDescriptionTooLong
	}
	if types.ContainsHTML(m.Comment) {
		return types.ErrHTMLNotAllowed
	}
	return nil
}

func (m *MsgEndorseAttestation) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Endorser)
	return []sdk.AccAddress{addr}
}

func (m *MsgEndorseAttestation) ProtoMessage()  {}
func (m *MsgEndorseAttestation) Reset()         {}
func (m *MsgEndorseAttestation) String() string { return m.AttestationID }

// ============================================================
// MsgRevokeAttestation
// ============================================================

// MsgRevokeAttestation revokes an attestation published by the sender.
type MsgRevokeAttestation struct {
	Attester      string `json:"attester"`
	AttestationID string `json:"attestation_id"`
	Reason        string `json:"reason,omitempty"`
}

func (m *MsgRevokeAttestation) Route() string { return types.ModuleName }
func (m *MsgRevokeAttestation) Type() string  { return "revoke_attestation" }

func (m *MsgRevokeAttestation) ValidateBasic() error {
	if _, err := sdk.AccAddressFromBech32(m.Attester); err != nil {
		return types.ErrInvalidAttesterAddress
	}
	if m.AttestationID == "" {
		return types.ErrAttestationNotFound
	}
	if len(m.Reason) > types.MaxDescriptionBytes {
		return types.ErrDescriptionTooLong
	}
	return nil
}

func (m *MsgRevokeAttestation) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Attester)
	return []sdk.AccAddress{addr}
}

func (m *MsgRevokeAttestation) ProtoMessage()  {}
func (m *MsgRevokeAttestation) Reset()         {}
func (m *MsgRevokeAttestation) String() string { return m.AttestationID }

// ============================================================
// MsgDisputeAttestation
// ============================================================

// MsgDisputeAttestation files a dispute against an existing attestation.
type MsgDisputeAttestation struct {
	Disputer      string              `json:"disputer"`
	AttestationID string              `json:"attestation_id"`
	Ground        types.DisputeGround `json:"ground"`
	Evidence      string              `json:"evidence,omitempty"`
	EvidenceCID   string              `json:"evidence_cid,omitempty"`
}

func (m *MsgDisputeAttestation) Route() string { return types.ModuleName }
func (m *MsgDisputeAttestation) Type() string  { return "dispute_attestation" }

func (m *MsgDisputeAttestation) ValidateBasic() error {
	if _, err := sdk.AccAddressFromBech32(m.Disputer); err != nil {
		return types.ErrInvalidAttesterAddress
	}
	if m.AttestationID == "" {
		return types.ErrAttestationNotFound
	}
	if m.Ground == types.DisputeGround_UNSPECIFIED {
		return types.ErrInvalidDisputeGround
	}
	if len(m.Evidence) > types.MaxDescriptionBytes {
		return types.ErrDescriptionTooLong
	}
	if types.ContainsHTML(m.Evidence) {
		return types.ErrHTMLNotAllowed
	}
	if m.EvidenceCID != "" && !types.IsValidCIDv1(m.EvidenceCID) {
		return types.ErrInvalidCID
	}
	return nil
}

func (m *MsgDisputeAttestation) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Disputer)
	return []sdk.AccAddress{addr}
}

func (m *MsgDisputeAttestation) ProtoMessage()  {}
func (m *MsgDisputeAttestation) Reset()         {}
func (m *MsgDisputeAttestation) String() string { return m.AttestationID }

// ============================================================
// MsgUpdateParams (governance)
// ============================================================

// MsgUpdateParams updates the module parameters via governance proposal.
type MsgUpdateParams struct {
	Authority string       `json:"authority"`
	Params    types.Params `json:"params"`
}

func (m *MsgUpdateParams) Route() string { return types.ModuleName }
func (m *MsgUpdateParams) Type() string  { return "update_params" }

func (m *MsgUpdateParams) ValidateBasic() error {
	if _, err := sdk.AccAddressFromBech32(m.Authority); err != nil {
		return types.ErrInvalidAttesterAddress
	}
	return m.Params.Validate()
}

func (m *MsgUpdateParams) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Authority)
	return []sdk.AccAddress{addr}
}

func (m *MsgUpdateParams) ProtoMessage()  {}
func (m *MsgUpdateParams) Reset()         {}
func (m *MsgUpdateParams) String() string { return "update_params" }

// ============================================================
// Response types
// ============================================================

type MsgPublishAttestationResponse struct {
	AttestationID string    `json:"attestation_id"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type MsgEndorseAttestationResponse struct {
	EndorsementCount uint32 `json:"endorsement_count"`
}

type MsgRevokeAttestationResponse struct{}

type MsgDisputeAttestationResponse struct {
	DisputeID    string `json:"dispute_id"`
	DisputeCount uint32 `json:"dispute_count"`
}

type MsgUpdateParamsResponse struct{}

// ============================================================
// MsgClaimReward — claim attestation incentive pool rewards
// ============================================================

// MsgClaimReward allows an attester to claim their share of the
// attestation module's incentive pool. Rewards are tier-scaled.
type MsgClaimReward struct {
	Attester string `json:"attester"`
}

// ValidateBasic performs stateless validation of MsgClaimReward.
func (m *MsgClaimReward) ValidateBasic() error {
	if _, err := sdk.AccAddressFromBech32(m.Attester); err != nil {
		return err
	}
	return nil
}

// Route returns the message route.
func (m *MsgClaimReward) Route() string { return types.ModuleName }

// Type returns the message type.
func (m *MsgClaimReward) Type() string { return "claim-reward" }

// GetSigners returns the expected signers.
func (m *MsgClaimReward) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Attester)
	return []sdk.AccAddress{addr}
}

// ProtoMessage is a no-op marker for the proto.Message interface.
func (*MsgClaimReward) ProtoMessage() {}
func (*MsgClaimReward) Reset()        {}
func (m *MsgClaimReward) String() string {
	return fmt.Sprintf("MsgClaimReward{%s}", m.Attester)
}

type MsgClaimRewardResponse struct {
	ClaimedAmount string `json:"claimed_amount"`
	PoolRemaining string `json:"pool_remaining"`
}

// ============================================================
// MsgSubscribe — API tier subscription
// ============================================================

// MsgSubscribe locks tokens to activate a paid API tier.
type MsgSubscribe struct {
	Subscriber string `json:"subscriber"`
	Tier       int32  `json:"tier"` // 0=FREE, 1=PRO, 2=ENTERPRISE
}

func (m *MsgSubscribe) ValidateBasic() error {
	if _, err := sdk.AccAddressFromBech32(m.Subscriber); err != nil {
		return err
	}
	if m.Tier < 0 || m.Tier > 2 {
		return types.ErrInvalidConfidence // reuse: out of range
	}
	return nil
}

func (m *MsgSubscribe) Route() string { return types.ModuleName }
func (m *MsgSubscribe) Type() string  { return "subscribe" }
func (m *MsgSubscribe) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Subscriber)
	return []sdk.AccAddress{addr}
}
func (*MsgSubscribe) ProtoMessage() {}
func (*MsgSubscribe) Reset()        {}
func (m *MsgSubscribe) String() string {
	return fmt.Sprintf("MsgSubscribe{%s tier=%d}", m.Subscriber, m.Tier)
}

type MsgSubscribeResponse struct {
	Tier        string `json:"tier"`
	ExpiresAt   int64  `json:"expires_at"`
	StakeLocked string `json:"stake_locked"`
}

// ============================================================
// MsgUnsubscribe — cancel API subscription
// ============================================================

// MsgUnsubscribe unlocks tokens and returns to the FREE tier.
type MsgUnsubscribe struct {
	Subscriber string `json:"subscriber"`
}

func (m *MsgUnsubscribe) ValidateBasic() error {
	if _, err := sdk.AccAddressFromBech32(m.Subscriber); err != nil {
		return err
	}
	return nil
}

func (m *MsgUnsubscribe) Route() string { return types.ModuleName }
func (m *MsgUnsubscribe) Type() string  { return "unsubscribe" }
func (m *MsgUnsubscribe) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Subscriber)
	return []sdk.AccAddress{addr}
}
func (*MsgUnsubscribe) ProtoMessage()    {}
func (*MsgUnsubscribe) Reset()           {}
func (m *MsgUnsubscribe) String() string { return fmt.Sprintf("MsgUnsubscribe{%s}", m.Subscriber) }

type MsgUnsubscribeResponse struct {
	UnlockedAmount string `json:"unlocked_amount"`
}

// ============================================================
// MsgDrainPool — governance-gated module-account sweep
// ============================================================

// MsgDrainPool transfers utatst out of the attestation module account to a
// recipient (e.g. a faucet). Only callable by the governance authority.
type MsgDrainPool struct {
	Authority string `json:"authority"`
	Recipient string `json:"recipient"`
	Amount    string `json:"amount"` // utatst, decimal string
}

func (m *MsgDrainPool) ValidateBasic() error {
	if _, err := sdk.AccAddressFromBech32(m.Authority); err != nil {
		return types.ErrInvalidAttesterAddress
	}
	if _, err := sdk.AccAddressFromBech32(m.Recipient); err != nil {
		return types.ErrInvalidAttesterAddress
	}
	amt, err := strconv.ParseInt(m.Amount, 10, 64)
	if err != nil || amt <= 0 {
		return fmt.Errorf("amount must be a positive decimal integer")
	}
	return nil
}

func (m *MsgDrainPool) Route() string { return types.ModuleName }
func (m *MsgDrainPool) Type() string  { return "drain-pool" }
func (m *MsgDrainPool) GetSigners() []sdk.AccAddress {
	addr, _ := sdk.AccAddressFromBech32(m.Authority)
	return []sdk.AccAddress{addr}
}
func (*MsgDrainPool) ProtoMessage() {}
func (*MsgDrainPool) Reset()        {}
func (m *MsgDrainPool) String() string {
	return fmt.Sprintf("MsgDrainPool{%s -> %s: %s}", m.Authority, m.Recipient, m.Amount)
}

type MsgDrainPoolResponse struct{}

// XXX_MessageName returns the fully-qualified message name used to derive the
// sdk.Msg type URL (and hence the MsgServiceRouter route key). Required so
// that each handwritten message resolves to a distinct type URL.
func (*MsgPublishAttestation) XXX_MessageName() string {
	return "threatattest.attestation.MsgPublishAttestation"
}
func (*MsgEndorseAttestation) XXX_MessageName() string {
	return "threatattest.attestation.MsgEndorseAttestation"
}
func (*MsgRevokeAttestation) XXX_MessageName() string {
	return "threatattest.attestation.MsgRevokeAttestation"
}
func (*MsgDisputeAttestation) XXX_MessageName() string {
	return "threatattest.attestation.MsgDisputeAttestation"
}
func (*MsgUpdateParams) XXX_MessageName() string {
	return "threatattest.attestation.MsgUpdateParams"
}
func (*MsgClaimReward) XXX_MessageName() string {
	return "threatattest.attestation.MsgClaimReward"
}
func (*MsgSubscribe) XXX_MessageName() string {
	return "threatattest.attestation.MsgSubscribe"
}
func (*MsgUnsubscribe) XXX_MessageName() string {
	return "threatattest.attestation.MsgUnsubscribe"
}
func (*MsgDrainPool) XXX_MessageName() string {
	return "threatattest.attestation.MsgDrainPool"
}
