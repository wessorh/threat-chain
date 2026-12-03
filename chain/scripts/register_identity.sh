#!/usr/bin/env bash
# Copyright (c) 2026 by Support Intelligence, Inc. All rights reserved.
# =============================================================================
# scripts/register_identity.sh — end-to-end DNS-bound identity registration.
#
# Phase 1 (generate): build a secp256k1 identity keypair, compute the domain
#   proof signature, and print the DNS TXT record you must publish in the
#   domain's DNSSEC-signed zone.
# Phase 2 (register): collect the DNSSEC evidence bundle and broadcast
#   MsgRegisterIdentity.
#
# Usage:
#   scripts/register_identity.sh \
#     --domain plan10.org \
#     --cosmos-addr tatst1... \
#     --from alice \
#     --chain-id threatattest-local-1 \
#     [--selector tat2026a] [--uri https://plan10.org/chain-identity] \
#     [--name "Alice"] [--node tcp://localhost:26657] \
#     [--home ~/.threatattestd-local] [--generate-only] [--yes]
#
# The URI defaults to https://<domain>/chain-identity.
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

DOMAIN=""
SELECTOR="tat2026a"
COSMOS_ADDR=""
URI=""            # defaults to https://<domain>/chain-identity
NAME=""
FROM=""
CHAIN_ID=""
NODE="tcp://localhost:26657"
HOME_DIR="$HOME/.threatattestd-local"
KEYRING="test"
BINARY="$ROOT_DIR/bin/threatattestd"
PUBLISHED_AT=0
GEN_ONLY=0
ASSUME_YES=0

usage() { sed -n 's/^# //p' "$0" | head -30; exit 2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain)        DOMAIN="$2"; shift ;;
    --selector)      SELECTOR="$2"; shift ;;
    --cosmos-addr)   COSMOS_ADDR="$2"; shift ;;
    --uri)           URI="$2"; shift ;;
    --name)          NAME="$2"; shift ;;
    --from)          FROM="$2"; shift ;;
    --chain-id)      CHAIN_ID="$2"; shift ;;
    --node)          NODE="$2"; shift ;;
    --home)          HOME_DIR="$2"; shift ;;
    --keyring)       KEYRING="$2"; shift ;;
    --binary)        BINARY="$2"; shift ;;
    --published-at)  PUBLISHED_AT="$2"; shift ;;
    --generate-only) GEN_ONLY=1 ;;
    --yes)           ASSUME_YES=1 ;;
    -h|--help)       usage ;;
    *) echo "unknown arg: $1" >&2; usage ;;
  esac
  shift
done

[[ -n "$DOMAIN" && -n "$COSMOS_ADDR" && -n "$FROM" && -n "$CHAIN_ID" ]] || {
  echo "error: --domain, --cosmos-addr, --from, --chain-id are required" >&2
  usage
}
[[ -n "$URI" ]] || URI="https://$DOMAIN/chain-identity"

OUT_JSON="$SCRIPT_DIR/identity-$DOMAIN.json"
EVIDENCE_JSON="$SCRIPT_DIR/evidence-$DOMAIN.json"

# ── Phase 1: generate ────────────────────────────────────────────────────────
if [[ "$GEN_ONLY" == "1" || ! -f "$OUT_JSON" ]]; then
  echo "== [1/3] generating identity keypair + domain proof =="
  ( cd "$ROOT_DIR" && go run "$SCRIPT_DIR/gen_identity.go" \
      -domain "$DOMAIN" -selector "$SELECTOR" -cosmos-addr "$COSMOS_ADDR" \
      -published-at "$PUBLISHED_AT" ) | tee "$OUT_JSON"
else
  echo "== [1/3] reusing keypair from $OUT_JSON =="
fi

read -r PUBKEY PRIVKEY PROOF_SIG PUBLISHED_AT TXT_NAME TXT_RECORD <<< "$(
  python3 -c "import json; d=json.load(open('$OUT_JSON')); print(d['pubkey_hex'], d['privkey_hex'], d['proof_sig_hex'], d['published_at'], d['txt_name'], d['txt_record'])"
)"

echo
echo "Publish this TXT record in the DNSSEC-signed zone for $DOMAIN:"
echo
echo "  $TXT_NAME.  3600  IN  TXT  \"$TXT_RECORD\""
echo

if [[ "$GEN_ONLY" == "1" ]]; then
  echo "Stopped after generation (--generate-only)."
  echo "State saved to $OUT_JSON — rerun without --generate-only to continue."
  exit 0
fi

# Re-sign the domain proof with a fresh published_at. The chain rejects a
# published_at older than 300s (ValidateBasic skew bound), so the timestamp
# stored at generation time is always stale by the time the record is live.
echo "  re-signing domain proof with a fresh published_at ..."
( cd "$ROOT_DIR" && go run "$SCRIPT_DIR/gen_identity.go" \
    -domain "$DOMAIN" -selector "$SELECTOR" -cosmos-addr "$COSMOS_ADDR" \
    -privkey "$PRIVKEY" -published-at 0 ) > "$OUT_JSON"
read -r PUBKEY PRIVKEY PROOF_SIG PUBLISHED_AT TXT_NAME TXT_RECORD <<< "$(
  python3 -c "import json; d=json.load(open('$OUT_JSON')); print(d['pubkey_hex'], d['privkey_hex'], d['proof_sig_hex'], d['published_at'], d['txt_name'], d['txt_record'])"
)"

if [[ "$ASSUME_YES" != "1" ]]; then
  read -rp "Published + DNSSEC-propagated? Press Enter to continue (Ctrl-C to abort): "
fi

# ── Phase 2: collect evidence + register ─────────────────────────────────────
echo
echo "== [2/3] collecting DNSSEC evidence bundle =="
"$SCRIPT_DIR/collect_evidence.sh" "$DOMAIN" "$SELECTOR" > "$EVIDENCE_JSON"
echo "  wrote $EVIDENCE_JSON"

echo
echo "== [3/3] broadcasting register-identity =="
ARGS=(tx identity register-identity
  --domain "$DOMAIN"
  --selector "$SELECTOR"
  --pubkey "$PUBKEY"
  --domain-proof-sig "$PROOF_SIG"
  --published-at "$PUBLISHED_AT"
  --evidence-file "$EVIDENCE_JSON"
  --uri "$URI")
[[ -n "$NAME" ]] && ARGS+=(--name "$NAME")
ARGS+=(--from "$FROM" --keyring-backend "$KEYRING" --home "$HOME_DIR"
  --node "$NODE" --chain-id "$CHAIN_ID" --fees 0utatst --gas 400000 --yes)

"$BINARY" "${ARGS[@]}"

echo
echo "Done. Identity is PENDING and becomes ACTIVE after the DNS verification epoch."
echo "Keep this private key safe (needed for key rotation): $PRIVKEY"
echo "State file: $OUT_JSON"
