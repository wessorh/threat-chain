# STIX 2.1 & TAXII 2.1 Review — for `txwatch`

Status: review + design (no code written yet)
Date: 2026-12-06
Applies to: `chain/cmd/txwatch` (listens to `MsgPublishAttestation` and emits threat intel)

---

## 1. Why STIX + TAXII

`txwatch` today emits two ad-hoc formats: raw message JSON (default) and a compact
`publish height=… id=… attester=… type=… sha256=… severity=… tlp=…` line
(`-publish-only`). Both are good for a human watching a terminal, but neither can be
consumed by a TIP, SIEM, or SOAR without a custom parser.

STIX and TAXII are the industry standard for exactly this:

- **STIX 2.1** — the *data model* (JSON). A language for describing threat intel:
  indicators, malware, identities, observables, relationships, markings.
- **TAXII 2.1** — the *transport* (REST/HTTPS). How you *serve* STIX over HTTP:
  API roots, collections, envelopes, manifests, pagination.

Both are OASIS standards (approved 10 June 2021), currently at **2.1** — there is no
2.2/3.0 as of this writing. STIX 1.x / TAXII 1.x are deprecated. Media types:

| Format | Media type |
|---|---|
| STIX 2.1 bundle | `application/stix+json;version=2.1` |
| TAXII 2.1 resource | `application/taxii+json;version=2.1` |

Goal: make `txwatch` emit **valid STIX 2.1 bundles** (drop-in for any TIP), and
optionally **serve them over TAXII 2.1** (drop-in for any feed collector).

---

## 2. STIX 2.1 — the data model (what we need)

Three kinds of objects, all sharing six required *common properties*:
`type`, `id`, `spec_version` (`"2.1"`), `created`, `modified` (RFC 3339 timestamps).

- **SDO** — *Structured Domain Object*. High-level intel: `indicator`, `malware`,
  `identity`, `relationship`, `attack-pattern`, `campaign`, `intrusion-set`, …
- **SCO** — *Cyber-observable Object*. The concrete artifact: `file`, `url`,
  `ipv4-addr`, `domain-name`, `artifact`, …
- **SRO** — *Structured Relationship Object*: `relationship` (`source_ref`,
  `target_ref`, `relationship_type`), and `sighting`.

A **Bundle** is the container object: `{"type":"bundle","spec_version":"2.1","objects":[…]}`.

Key vocabulary we rely on:

- `indicator` — a detection pattern for malicious activity. Required: `name`,
  `pattern` (STIX pattern expression), `valid_from`. Optional: `description`,
  `indicator_types`, `valid_until`, `confidence` (0–100), `labels`,
  `kill_chain_phases`, `external_references`, `created_by_ref`,
  `object_marking_refs`, `revoked`.
- `malware` — describes a malware family/category. Required: `name`, `is_family`.
- `identity` — an actor/org. Required: `name`, `identity_class`.
- SCOs — one per `artifact_type` (see §4.2).
- `marking-definition` — data marking; `definition_type: "tlp"` carries TLP (§4.3).

`confidence` is native to STIX (integer 0–100), so ThreatAttest `confidence` maps
one-to-one. **Severity is *not* a core STIX property** — it goes into a custom
property (see §4.5).

---

## 3. TAXII 2.1 — the transport (what we need)

TAXII is a read-mostly REST API. Resources (all paths end in `/`, `Accept:
application/taxii+json;version=2.1`):

| Method | Path | Resource |
|---|---|---|
| GET | `/taxii2/` (discovery) | `{title, api_roots:[…]}` |
| GET | `{api-root}/` | API root info |
| GET | `{api-root}/collections/` | collection list |
| GET | `{api-root}/collections/{id}/` | one collection |
| GET | `{api-root}/collections/{id}/manifest/` | manifest (metadata) |
| GET/POST | `{api-root}/collections/{id}/objects/` | **envelope** of objects |
| GET/DELETE | `{api-root}/collections/{id}/objects/{object-id}/` | one object |
| GET | `{api-root}/collections/{id}/objects/{object-id}/versions/` | version history |
| POST | `{api-root}/status/{status-id}/` | async status |

The **envelope** is the root payload for object reads (it replaces the TAXII 2.0 bundle):

```json
{ "objects": [ …STIX objects… ], "more": false, "next": null }
```

The **manifest** is a list of `manifest-record` entries: `{id, date_added, version,
media_types}`. Filtering uses `added_after` (RFC 3339), `limit`, `next` (pagination),
`match[id|type|version|spec_version]`. Object/manifest results are sorted ascending
by `date_added`, and responses carry `X-TAXII-Date-Added-First` / `-Last` headers.

---

## 4. Mapping `MsgPublishAttestation` → STIX 2.1

The attestation message (plus the `publish_attestation` event and the block) gives us:

`attester, artifact_type, holloman_signature, hamming_mask, raw_value, severity, tlp,
ttl_seconds, confidence, description, tags, threat_categories, detection_rules,
related_to, mitre_attack_ids, attester_sig, pua_info, attester_domain, attester_selector`
and `artifact_sha256`, `attestation_id` (event), `height`, `tx hash`.

### 4.1 Object-per-attestation model

Each publication becomes a small bundle of 5–6 objects:

| STIX object | Built from |
|---|---|
| `indicator` | the attestation itself — pattern over the artifact + confidence/valid window |
| one SCO | the concrete artifact (`file`/`url`/`ipv4-addr`/`domain-name`/`artifact`) |
| `malware` | primary `threat_category` (e.g. `TATST:MALWARE`) |
| `identity` | the `attester` account (and `attester_domain`) |
| `relationship` (`indicates`) | indicator → malware |
| `relationship` (`related-to`) | one per `related_to` entry (optional) |

`object_marking_refs` on the `indicator` carries TLP; `external_references` carry MITRE
ATT&CK IDs and the on-chain `attestation_id`.

### 4.2 Artifact → SCO + STIX pattern

| `artifact_type` | SCO `type` | SCO key | STIX indicator `pattern` |
|---|---|---|---|
| `FILE` | `file` | `hashes.SHA-256` | `[file:hashes.'SHA-256' = '<sha256>']` |
| `URL` | `url` | `value` | `[url:value = '<raw_value>']` |
| `IPV4` | `ipv4-addr` | `value` | `[ipv4-addr:value = '<raw_value>']` |
| `DOMAIN` | `domain-name` | `value` | `[domain-name:value = '<raw_value>']` |
| `EMAIL_BODY` | `artifact` | `hashes.SHA-256` | `[artifact:hashes.'SHA-256' = '<sha256>']` |

The holloman perceptual fingerprint has no SCO property; it is carried as a
**custom hash name** on the `hashes` dictionary (STIX `hashes` is an open key set):

```json
"hashes": { "SHA-256": "<sha256>", "holloman": "h.<32hex>" }
```

### 4.3 TLP → `marking-definition`

Use the OASIS-registered TLP marking definitions (referenced by ID, do **not** inline
a new one each time):

| TLP | `object_marking_refs` ID |
|---|---|
| `WHITE` | `marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9` |
| `GREEN` | `marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da` |
| `AMBER` | `marking-definition--f88d31f6-486f-44da-b317-01333bde0b82` |
| `RED` | `marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed` |

`UNSPECIFIED`/empty → no marking. (Optionally also embed the `marking-definition`
object itself in the bundle so consumers don't need to resolve the ID.)

### 4.4 Threat categories & MITRE

- **`threat_categories`** — `TATST:*` codes are not MITRE; they become `malware.name`
  / `labels` on the `malware` SDO. MITRE IDs in the list (`TA####`, `T####.###`) are
  split out.
- **`mitre_attack_ids`** — each becomes an `external_reference` on the `indicator`
  (`source_name: "mitre-attack"`, `external_id: "T1059.001"`). If a matching *tactic*
  (`TA####`) is present, it maps to `kill_chain_phases`
  (`kill_chain_name: "mitre-attack"`, `phase_name` from the tactic).

### 4.5 Fields with no native home → custom property

STIX 2.1 permits custom properties on SDOs; prefix them to avoid collisions. We add a
single namespaced extension object on the `indicator`:

```json
"x_threatattest": {
  "attestation_id":  "<hex>",
  "artifact_type":   "FILE",
  "holloman_signature": "h.<32hex>",
  "hamming_mask":    0,
  "severity":        "HIGH",
  "tlp":             "AMBER",
  "attester":        "tatst1…",
  "attester_domain": "plan10.org",
  "attester_selector": "tat2026a",
  "block_height":    1042,
  "tx_hash":         "<64hex>"
}
```

- `severity` → `x_threatattest.severity` (STIX has no severity on `indicator`).
- `ttl_seconds`/`expires_at` → native `valid_until` (and `published_at` → `valid_from`).
- `related_to` → `relationship` objects (`relationship_type: "related-to"`).
- `detection_rules` → out of scope for v1: either a `course-of-action` per rule or a
  custom `x_threatattest.detection_rules` array. Recommend carrying them as custom
  data first, mapping to `course-of-action` later.

### 4.6 Deterministic STIX IDs

STIX `id` must be `type--<RFC 4122 UUID>`. The on-chain `attestation_id` is a 64-char
SHA-256 hex, so it is **not** a valid STIX id. Generate **deterministic UUIDv5** from a
fixed ThreatAttest namespace UUID + a per-object salt:

```
id(indicator) = UUIDv5(namespace, "indicator:" + attestation_id)
id(sco)       = UUIDv5(namespace, "sco:"       + artifact_sha256)   // or raw_value
id(malware)   = UUIDv5(namespace, "malware:"   + primary_category)
id(identity)  = UUIDv5(namespace, "identity:"  + attester)
id(relation)  = UUIDv5(namespace, "rel:indicates:" + attestation_id)
```

Determinism matters: it makes `-replay` idempotent, lets consumers de-duplicate, and
keeps IDs stable across restarts.

---

## 5. Worked example (`FILE`, `TATST:MALWARE`, `HIGH`, `AMBER`)

```json
{
  "type": "bundle",
  "id": "bundle--3f2d1a0e-0000-4000-8000-000000000000",
  "spec_version": "2.1",
  "objects": [
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--4a0f0a0e-0000-4000-8000-000000000001",
      "created": "2026-12-06T18:00:00.000Z",
      "modified": "2026-12-06T18:00:00.000Z",
      "name": "Malware attestation",
      "description": "Detected by file hash",
      "indicator_types": ["malicious-activity"],
      "pattern": "[file:hashes.'SHA-256' = '8f14e45fceea167a5a36dedd4bea2543']",
      "valid_from": "2026-12-06T18:00:00.000Z",
      "valid_until": "2026-12-07T18:00:00.000Z",
      "confidence": 70,
      "labels": ["malicious-activity"],
      "created_by_ref": "identity--4a0f0a0e-0000-4000-8000-000000000004",
      "object_marking_refs": ["marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"],
      "external_references": [
        { "source_name": "mitre-attack", "external_id": "T1059.001" },
        { "source_name": "threatattest", "external_id": "<attestation_id>" }
      ],
      "x_threatattest": {
        "attestation_id": "<attestation_id>",
        "artifact_type": "FILE",
        "holloman_signature": "h.0123456789abcdef0123456789abcdef",
        "hamming_mask": 0,
        "severity": "HIGH",
        "tlp": "AMBER",
        "attester": "tatst1…",
        "block_height": 1042
      }
    },
    {
      "type": "file",
      "spec_version": "2.1",
      "id": "file--4a0f0a0e-0000-4000-8000-000000000002",
      "hashes": {
        "SHA-256": "8f14e45fceea167a5a36dedd4bea2543",
        "holloman": "h.0123456789abcdef0123456789abcdef"
      }
    },
    {
      "type": "malware",
      "spec_version": "2.1",
      "id": "malware--4a0f0a0e-0000-4000-8000-000000000003",
      "name": "TATST:MALWARE",
      "is_family": false,
      "labels": ["malicious-activity"]
    },
    {
      "type": "identity",
      "spec_version": "2.1",
      "id": "identity--4a0f0a0e-0000-4000-8000-000000000004",
      "name": "tatst1…",
      "identity_class": "organization"
    },
    {
      "type": "relationship",
      "spec_version": "2.1",
      "id": "relationship--4a0f0a0e-0000-4000-8000-000000000005",
      "relationship_type": "indicates",
      "source_ref": "indicator--4a0f0a0e-0000-4000-8000-000000000001",
      "target_ref": "malware--4a0f0a0e-0000-4000-8000-000000000003"
    }
  ]
}
```

(The UUIDs above are illustrative; the real implementation derives them per §4.6.)

---

## 6. Proposed `txwatch` changes

Add a new file `chain/cmd/txwatch/stix.go` (same `package main`) and wire flags in
`main.go`. Keep the existing text modes untouched.

**New flags**

| Flag | Default | Effect |
|---|---|---|
| `-stix` | `false` | emit one STIX 2.1 bundle per attestation (publish-only implied) |
| `-stix-pretty` | `false` | pretty-print bundles (default is one JSON line per bundle — good for streaming) |
| `-taxii-addr` | `""` | if set (e.g. `:9099`), also serve a read-only TAXII 2.1 collection over HTTP |

**Behavior**

- `-stix` routes every `MsgPublishAttestation` through `buildStixBundle(p, id, height,
  hash)` instead of `printPublish`. Output is newline-delimited JSON by default so a
  pipe keeps working; `-stix-pretty` pretty-prints.
- `-replay -stix` emits one bundle per historical attestation (same function), so a
  backfill is identical to the live feed.
- stdout stays the STIX stream; diagnostics remain on stderr (existing `logDebug`).

**TAXII serving (`-taxii-addr`)**

A minimal, read-only TAXII 2.1 server that buffers seen objects (in-memory, e.g. last
N or a TTL window) and serves:

- `GET /taxii2/` → discovery
- `GET /collections/` → one collection `{id:"threatattest-attestations", title, media_types:["application/stix+json;version=2.1"], can_read:true}`
- `GET /collections/<id>/manifest/` → manifest records
- `GET /collections/<id>/objects/` → envelope (`added_after`, `limit`, `next` paging)

Objects are the STIX SDOs/SCOs from §4 (flattened out of the bundles). Full POST
write support and `status` resources are out of scope — this is a **feed**, not a
general TAXII store.

---

## 7. Open questions to settle before implementing

1. **One `indicator` per artifact vs. per category** — if an attestation has two
   `threat_categories`, do we emit one indicator (with both `malware` targets) or one
   per category? Recommendation: one indicator, one `malware` per category, N
   `indicates` relationships.
2. **`detection_rules`** — carry as `x_threatattest.detection_rules` now, or map to
   `course-of-action` SDOs now? (Recommendation: custom property first.)
3. **TAXII persistence** — in-memory only (lost on restart) vs. backing store. For a
   streaming listener, in-memory + `-replay` to rehydrate is probably sufficient.
4. **`EMAIL_BODY` SCO choice** — `artifact` SCO (hashes-only) is the closest fit; a
   custom SCO/extension is an option if we want the holloman email fingerprint richer.
5. **Attester identity** — map to `identity_class: "organization"` always, or derive
   `individual`/`organization` from the attester tier? (`attester_tier` exists on the
   record but not on the message — the message has `attester_domain`.)

---

## 8. References

- STIX 2.1 spec (OASIS CTI TC) — https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html
- TAXII 2.1 spec (OASIS CTI TC) — https://docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html
- STIX/TAXII overview — https://scansearch.net/en/articles/security-information-sharing-stix-taxii/
- TAXII 2.1 envelope/manifest structure — https://docs.threatconnect.com/en/latest/rest_api/taxii/taxii_2.1.html
- Threat feed over STIX/TAXII 2.1 (worked guide) — https://github.com/jam0k/threatcluster-docs/blob/ea1edd6febc394ee1d3ed3d17dbf10264b760b3e/guides/stix-taxii-threat-intelligence-feed.md
