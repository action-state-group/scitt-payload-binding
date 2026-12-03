# CPB Conformance Vector Suite

Conformance vectors for **draft-mih-sokolov-scitt-payload-binding**, first
written for -03 (current posted revision: -06).
Historical `jcs-n` vectors retain their `-00` lineage. Implementors of the
Canonical Payload Binding (CPB) construction MUST pass all cases not marked
`must_fail: true` and MUST reject all cases marked `must_fail: true`.

The suite is spec-derived and payload-neutral. No domain vocabulary from
any specific payload profile appears in these vectors; examples use synthetic
payload classes (`temperature-record`, `authorization-doc`, `decision-record`,
`artifact-a`, `artifact-b`, `example-action-record`).

## Layout

```
vectors/
  CANONICALIZATION_DECLARATION.md   Versioned declaration of all transforms and domains
  generate.py                       One-command validation / regeneration / mutation check
  harness.py                        Cross-language conformance harness (both directions)
  jcs-n/kats/                       Known-Answer Tests for Algorithm jcs-n (§3.1)
  jcs-n/derived-id/                 Derived identifier construction (§4)
  jcs-n/assembled-preimage/         Assembled pre-images: member mapping (-06 Sections 6 and 9.1)
  jcs/pass/                         Active plain-JCS algorithm — PASS
  jcs/fail/                         Active plain-JCS algorithm — MUST-FAIL
  as-transmitted/pass/              Exact named-production byte selection — PASS
  as-transmitted/fail/              Raw-octet/textual-hex boundary — MUST-FAIL
  subject-binding-diff/             Plain-jcs vs historical-jcs-n discriminating pairs
  representation-contrast/          Raw 32-octet vs 64-character text boundary (§7.1)
  cpb-check/                        P/R grammar checker vectors (packaged with cpb-check)
  typed-refs/pass/                  Typed digest reference verification — PASS cases (§6)
  typed-refs/fail/                  Typed digest reference verification — MUST-FAIL cases (§6)
  profile-independence/pass/        Profile independence — conforming cases (§8)
  profile-independence/fail/        Profile independence — non-conforming MUST-FAIL cases (§8)
  domain-transforms/pass/           Domain transform PASS cases — stream reassembly (§3.1 + Declaration §6)
  domain-transforms/fail/           Domain transform MUST-FAIL cases — truncated stream
  multimodal/pass/                  Binary/multimodal content as base64 string (§3.1 + Declaration §7)
```

## One command

```sh
# Validate all pinned digests from inputs:
python3 vectors/generate.py vectors/

# Mutation check (flip one byte, verify digest changes):
python3 vectors/generate.py --mutate vectors/

# Test an external implementation against the full suite:
python3 vectors/harness.py verify-impl "<your-command>" vectors/

# Use our reference impl as the command in an external harness:
python3 vectors/harness.py reference-impl

# Run the standalone checker (no library dependencies):
python3 .github/check_vectors.py vectors/
```

## Assembled pre-images — family summary

Some payload classes bind neither the payload nor the payload minus an
exclusion set, but an object **assembled** from selected source fields. For
those, the algorithm plus the selected field set does not determine the
pre-image: the assembled object's member names and nesting are chosen by the
producer and are part of the bytes.

| ID | What it pins | Digest |
|---|---|---|
| jcs-n-assembled-01 | MUST-FAIL: two conforming readings of one declared field set produce different pre-images, differing only in one member name | `9707290f…` vs `7dd1096d…` |
| jcs-n-assembled-02 | The sufficient declaration: a `member_mapping` from source pointers to pre-image pointers, plus declared constants, from which exactly one pre-image is derivable | `9a43989d…` |

`jcs-n-assembled-02` is executed, not asserted: Category K in
`.github/check_vectors.py` applies the declared mapping to the source object and
requires the result to equal the vector's `input` exactly.

### `member_mapping` addressing and collision rules

Both `source_pointer` and `preimage_pointer` are **JSON Pointers (RFC 6901)**, not
dotted paths. A dotted path cannot address a literal member containing a dot: given
`{"a.b": 1, "a": {"b": 2}}`, `a.b` names both and resolves to the nested one, so the
top-level member is unreachable. As pointers these are `/a.b` and `/a/b`. The `~1`
and `~0` escapes are honoured in that order, so a member named `a/b` is `/a~1b`.

A mapping is **absent** or it is **declared**. `member_mapping: {}` is declared and
is rejected: a declared mapping MUST name at least one field or constant. Absence is
tested with `is None`, never with falsiness, because an empty declared mapping that
read as absent would skip Category K entirely.

All destinations share one namespace, whichever side produced them, and three
collisions are rejected:

| collision | example | why |
|---|---|---|
| duplicate destination | `/x` twice | two values claim one member; the pre-image is not determined |
| ancestor/descendant | `/a` and `/a/b` | one destination is inside the other; the result depends on write order |
| constant against field | field `/x`, constant `/x` | constants and fields are not separate namespaces |

**Arrays are out of scope** for this template element. A pointer that traverses an
array is rejected rather than guessed at, so array handling stays an explicit future
decision instead of an accident of implementation.

## Vector format

Each vector is a self-contained JSON object. Common fields:

| Field | Meaning |
|---|---|
| `id` | Unique vector identifier |
| `description` | What the vector exercises |
| `algorithm` | Canonicalization algorithm name (from Algorithm Registry) |
| `spec_ref` | Section of the draft that defines the tested behavior |
| `must_fail` | If `true`, a conforming implementation MUST reject this input |
| `failure_reason` | For MUST-FAIL: machine-readable reason token |
| `pre_image` | UTF-8 string of the JCS canonical bytes (the SHA-256 pre-image) |
| `pre_image_bytes_hex` | Hex encoding of the pre-image bytes |
| `digest` | Expected CANONICAL-DIGEST output (64-char lowercase hex for jcs-n) |

`as-transmitted` vectors use `container.bytes_hex` plus a
`byte_boundary_selector` naming an external specification's exact production.
Their `selected_bytes_hex` is an independently checked pin: the checker derives
the bytes from the container and selector before hashing them, so a vector cannot
self-certify by supplying only an asserted pre-image.

COSE fixture bytes (`protected_header.bytes_hex`, `cose_sign1_bytes_hex`) use
RFC 8949 Section 4.2.1 core deterministic encoding: definite lengths, shortest
arguments, and map keys in the bytewise lexicographic order of their encodings.
The checker decodes them strictly and requires each to equal its Section 4.2.1
re-encoding. Encoders that follow the RFC 7049 "canonical" (length-first) order
give different bytes when map keys mix major types.

Dedicated `jcs` PASS vectors use `input_json` as the authoritative JSON source
text and MUST carry an `input_data_model` review mirror. The checker parses the
source with duplicate-name rejection and requires the mirror to match before it
computes JCS; the differently named field also keeps the historical jcs-n-only
generator from accidentally normalizing an active-jcs vector.

## Algorithm as-transmitted — two-sided suite

| ID | Result | What it tests |
|---|---|---|
| as-transmitted-pass-01 | PASS | Reconstruct RFC 9052 Section 4.4 `Sig_structure` (`ToBeSigned`) from a COSE_Sign1 object, then SHA-256 the exact 23 selected octets |
| as-transmitted-fail-01 | MUST-FAIL | Reject the concrete substitution that hashes the 46 ASCII hexadecimal characters spelling those octets |

The pair uses the same container and selector, isolating the representation
boundary. Category N in `.github/check_vectors.py` also removes the failure
condition by replacing the bad candidate digest with the correct raw-octet
digest; the MUST-FAIL assertion must then flip. This mutation makes the negative
case executable rather than a descriptive pair of pinned hashes.

## Algorithm jcs — two-sided suite

| ID | Result | What it tests |
|---|---|---|
| jcs-pass-01 | PASS | Plain RFC 8785 JCS sorts member names while retaining null, empty-array, and empty-object members; pins canonical UTF-8 bytes and SHA-256 output |
| jcs-fail-01 | MUST-FAIL | Reject two member names that both decode to `a`, even though the second is written as `\u0061` |

The older `subject-binding-diff/` vectors remain valuable cross-algorithm
evidence, but they are not themselves a two-sided `jcs` registration suite:
their top-level records do not declare `algorithm: jcs`, and their rejection
side is a historical `jcs-n` rejection rather than an input `jcs` must reject.
The dedicated pair closes both gaps. Category O mutates the duplicate-name JSON
into its unique-name data model and requires the rejection assertion to flip.

## Algorithm jcs-n — KAT summary

| ID | Input | Digest |
|---|---|---|
| jcs-n-kat-01 | `{"b":"x","a":"y"}` | `7951deff...` |
| jcs-n-kat-02 | `{"a":null,"b":"x"}` | `b00eaa75...` |
| jcs-n-kat-03 | `{"a":[],"b":"x"}` | `b00eaa75...` |
| jcs-n-kat-04 | `{"a":{},"b":"x"}` | `b00eaa75...` |
| jcs-n-kat-05 | `{"b":"x"}` | `b00eaa75...` |
| jcs-n-kat-06 | `{"a":{"c":null},"b":"x"}` | `b00eaa75...` |
| jcs-n-kat-07 | `{"a":{"c":[]},"b":"x"}` | `b00eaa75...` |
| jcs-n-kat-08 | `{"id":"abc123","b":"x","a":"y"}` excl `{id}` | `7951deff...` |
| jcs-n-kat-09 | `{"id":null,"b":"x","a":"y"}` excl `{id}` | `7951deff...` |
| jcs-n-kat-10 | MUST-FAIL: float in digest-bearing field | — |
| jcs-n-kat-11 | `{"amount":"12.50","currency":"USD"}` | `3470d8bf...` |
| jcs-n-kat-12 | `{"Å":"v1","B":"v2"}` (key is NFD-decomposed `A`+combining-ring) | `0b985be8...` |
| jcs-n-nfc-contrast-01 | MUST-FAIL: same input as kat-12 under an NFC-normalising construction — different member order and digest | — |
| jcs-n-kat-14 | `{"outer":[{"x":null}]}` (array elements are not object members; E3 does not prune into arrays) | `0a6882b6...` |
| jcs-n-kat-15 | MUST-FAIL: float nested inside an array | — |
| jcs-n-kat-16 | MUST-FAIL: unsafe integer (2^53) nested inside an array | — |
| jcs-n-kat-17 | MUST-FAIL: integer ≥ 10^21 nested inside an array | — |
| jcs-n-kat-18 | `{"😀":1,"דּ":2}` (UTF-16 code-unit sort order, minimal pair) | `2aa3f508...` |
| jcs-n-kat-19 | RFC 8785 §3.2.3's seven-member sorting example, verbatim | `5e321556...` |
| jcs-n-kat-20 | MUST-FAIL: typed-ref digest with a trailing newline (representation mismatch) | — |
| jcs-n-kat-21 | MUST-FAIL: typed-ref digest with surrounding whitespace (representation mismatch) | — |
| jcs-n-kat-22 | `{"id":"x","sub":{"id":"y"}}` excl `{id}` — exclusion-set matching is top-level only | `1fa18622...` |
| jcs-n-kat-23 | ESC character (U+001B) in a value — canonical form uses `\u001b` (lowercase) | `f5d570fa...` |
| jcs-n-kat-24 | TAB character (U+0009) in a value — canonical form uses `\t` (short form, not `\u0009`) | `7ac9c6bd...` |
| jcs-n-kat-25 | Full control-character taxonomy: NUL, SOH, BEL, BS, TAB, LF, FF, CR, ESC, US in one value | `ed3c5000...` |
| jcs-n-kat-26 | Control character in a KEY: sort is by code unit (U+001F < U+0020), not by escaped bytes | `64e35d3d...` |
| jcs-n-esc-uppercase-contrast | MUST-FAIL: `\u001B` (uppercase B) is non-conforming; pins correct and wrong digests for harness check | — |
| jcs-n-tab-long-form-contrast | MUST-FAIL: `\u0009` instead of `\t` is non-conforming; pins correct and wrong digests | — |
| jcs-n-control-key-escaped-sort-contrast | MUST-FAIL: sorting keys by escaped bytes is wrong; pins correct (code-unit) and wrong (escaped) digests | — |
| jcs-n-kat-30 | 4-level deep nesting | `27e20f85...` |
| jcs-n-kat-31 | Nested tool schema (JSON Schema vocabulary) | `ca37149a...` |
| jcs-n-kat-32 | MUST-FAIL: exponent notation (`1e2`) | — |
| jcs-n-kat-33 | `{"count":9007199254740991,"limit":-9007199254740991}` — max safe integer boundary | `00eac020...` |
| jcs-n-kat-34 | 13-field mixed-type payload | `cb6f355c...` |
| jcs-n-kat-35 | MUST-FAIL: `-0` token rejected by the wire rule `(0|-?[1-9][0-9]*)` | — |
| jcs-n-kat-36 | `{"count":0}` — integer zero (token `0`) is a valid wire value | `618de7d9...` |
| jcs-n-kat-37 | MUST-FAIL: duplicate decoded Unicode member name `a` after JSON escape processing; no NFC normalization is applied | — |
| jcs-n-kat-38 | Control characters ESC (U+001B) and HT (U+0009) escaped as `\u001b` / `\t` | `d149a22a...` |

**E3 boundary group** (KATs 02–07): null, empty array, empty object, absent
field, nested-null, and nested-empty-array (bottom-up) all produce the same
canonical form `{"b":"x"}` and the same digest `b00eaa75...`. This
demonstrates the byte construction the spec states in §3.1: jcs-n defines the
byte outcome after absent-field normalization; the semantic equivalence
decision belongs to the payload class.

**NFC boundary pair** (KAT 12 / nfc-contrast-01): the key in both vectors is
the NFD-decomposed sequence `A` (U+0041) + COMBINING RING ABOVE (U+030A),
which Unicode NFC normalization would fold into the precomposed `Å`
(U+00C5). `jcs-n` performs no NFC normalization, so kat-12 pins the digest
for the decomposed key as-is. nfc-contrast-01 is a MUST-FAIL vector: it pins
the different digest (and different member order, since normalization also
changes the UTF-16 sort key) that a would-be NFC-normalizing implementation
would produce for the same input, so that class of deviation is caught.

**Exclusion-set depth** (KAT 22): `canonical_digest` matches exclusion-set
field names against the top-level members of the payload only (§4); a field
of the same name nested inside a member's value is not removed. KAT 22 pins
this behavior for `{"id":"x","sub":{"id":"y"}}` excluding `{id}` — the
top-level `id` is stripped but `sub.id` survives. A recursive-stripping
implementation forks on this vector.

**String-escape group** (KATs 23–26 + contrast vectors 27–29): JCS (RFC 8785
§3.2.2.2) defines two categories of string-character escaping:

1. **Named two-character escapes** for specific control characters: `\b`
   (U+0008), `\t` (U+0009), `\n` (U+000A), `\f` (U+000C), `\r` (U+000D),
   `\"` (U+0022), and `\\` (U+005C). These MUST be used where applicable;
   using the longer `\uXXXX` form for any of these characters is
   non-conforming and produces a different pre-image.

2. **Lowercase `\uXXXX` escapes** for all other control characters in
   U+0000–U+001F. The four hexadecimal digits MUST be lowercase (e.g.,
   `\u001b` for ESC, not `\u001B`). An uppercase hex digit changes the
   byte sequence and therefore the digest.

Characters above U+001F (other than `"` and `\`) are output as UTF-8 without
escaping, even if the source JSON used `\uXXXX` for them.

Key escaping follows the same rules: member names (keys) containing control
characters are escaped per RFC 8785 §3.2.2.2, and their sort order is
determined by the UTF-16 code units of the **unescaped** key string (RFC 8785
§3.2.3) — not by the byte sequence of the escaped serialization. KATs 23–26
pin the correct canonical bytes for each case. The three contrast vectors
(27–29) pin both the conforming digest and the non-conforming digest that a
miscapitalized, long-form, or escaped-sort implementation would produce, so
that a test harness can assert the library produces one and not the other.

🔴 **Cross-linked from `REGISTRY.md` §jcs-n implementation note** — this
group was added explicitly because prior vector sets had zero escaping coverage,
leaving a third-party Rust implementer with no KAT to build against for this
rule.

## Derived identifier summary

| ID | What it shows |
|---|---|
| derived-id-01 | Appendix A walkthrough: `temperature-record`, exclusion set `{record_id}` |
| derived-id-02 | MUST-FAIL: carried `record_id` does not match recomputed value |
| derived-id-03 | SD-encoded form hook: derived id computed over SD form, not plaintext |

## Typed reference summary

| ID | Result | What it tests |
|---|---|---|
| typed-ref-pass-01 | HISTORICAL EVALUATION PASS | Matching jcs-n digest under the declared context; no authenticated vintage claim |
| typed-ref-fail-01 | MUST-FAIL | Digest context mismatch (wrong exclusion set) |
| typed-ref-fail-02 | MUST-FAIL | Textual equality trap (same hex, incompatible contexts) |
| typed-ref-fail-03 | MUST-FAIL | Representation mismatch (`sha256-prefixed` vs `bare-hex`) |
| typed-ref-fail-04 | MUST-FAIL | Identifier inconsistent with context (digest produced without exclusion set) |
| typed-ref-fail-05 | MUST-FAIL | digest_alg inconsistent with the registered context (-01 §7.1) — SHA-512, MD5, an unregistered name, and the empty string, each carrying the otherwise-correct digest |
| typed-ref-fail-07 | MUST-FAIL, Unresolved (cause: `context`) | `cpb-refs` header carriage, purpose absent on a multi-context type — the verifier cannot select exactly one digest context |
| typed-ref-cpb01-01 | HISTORICAL EVALUATION PASS | ARP byte-agreement baseline (-01 §7, §7.1) — folded from Joel Hillier's `arp-typed-ref-cpb01-v0.1.json` (`88153dd1…673d`), vector 1 of 5; no authenticated vintage claim |
| typed-ref-cpb01-02 | MUST-FAIL | digest_alg inconsistent with the registered context (-01 §7.1) — ARP's independent exercise of the same gap as typed-ref-fail-05; folded byte-for-byte from the same source, vector 2 of 5. Vectors 3 (specification question, withdrawn), 4 (not applicable — this library constructs no log leaf) and 5 (ARP/CAID-side, not a CPB finding) were not folded |

### Unresolved cause taxonomy (issue #92)

CPB -06 (Section 4, Conventions and Definitions, and Section 9.1, Cross-Profile
Comparability) splits the Unresolved state into three causes: `context` (the
verifier cannot select exactly one authorized digest context), `unimplemented` (a
context was selected, but the verifier cannot execute its construction), and
`unavailable` (a context was selected and implemented, but the cited artifact
could not be obtained). Only `context` and `unimplemented` are within `lib/cpb`'s scope:
fetching the cited artifact happens before the library is called.

`typed-ref-fail-07`'s `verification.cause` field (`"context"`) is the first vector
to carry this label. The reference library already reports `context` and
`unimplemented` as two distinct exception classes, not one collapsed error —
`DigestContextResolutionError` / `PurposeRequiredError` / `PurposeMismatchError` for
`context`, and `UnsupportedDigestContextError` for `unimplemented` (`lib/cpb/typed_ref.py`).
`lib/tests/test_typed_refs.py::test_verification_resolves_the_complete_context_set`
and `::test_unsupported_contexts_participate_in_resolution_without_blocking_a_sibling`
already exercise one of each. A lenient implementation that reports both as one
generic "unresolved"/"denied" value — collapsing the two the way a caller of this
library would if it caught only the shared `TypedRefError` base class — loses the
distinction an operator needs to respond correctly: `context` needs a corrected
reference or profile declaration, `unimplemented` needs a verifier update, and
neither resolves by retrying, unlike `unavailable`.

Two outcomes of `lib/cpb` still differ from -06. It raises
`UnsupportedDigestContextError` for a context naming `cde-n`, which -06 Section
5.3 makes Failed. It also checks that it can execute the selected context before
it checks `digest_alg`, representation and algorithm status, so a mismatched
reference to a context it cannot execute is reported as `unimplemented`, where
-06 Section 9.1 makes it Failed.

## Representation contrast summary

| ID | Result | What it tests |
|---|---|---|
| representation-contrast-01 | PASS/discriminating pair | `bytes.fromhex(D)` is 32 octets; `D.encode("ascii")` is a distinct 64-octet input. Pinned SHA-256 values are vector self-checks, not a VDS leaf-hash definition |

## Profile independence summary

| ID | Result | What it tests |
|---|---|---|
| profile-independence-pass-01 | PASS | Conforming: Profile A cites Profile B via typed ref only |
| profile-independence-fail-01 | MUST-FAIL | Non-conforming: Profile A reads inside Profile B fields |

## Domain transform summary

| ID | Result | What it tests |
|---|---|---|
| domain-transform-pass-01 | PASS | Streaming API response reassembled from SSE delta chunks; digest over reassembled form |
| domain-transform-fail-01 | MUST-FAIL | Stream truncated before terminal chunk; `stream_incomplete` |

See `CANONICALIZATION_DECLARATION.md §5–6` for the domain and transform table.

## Multimodal summary

| ID | Result | What it tests |
|---|---|---|
| multimodal-pass-01 | PASS | Binary content carried as base64-encoded string; digest over the base64 string, not decoded bytes |

## Historical evidence — cited but not suite members

The following artifacts from the IETF 126 Vienna hackathon are cited here as
historical evidence for the interoperability of `jcs-n` across independently
written implementations. They are **not** conformance suite members; they remain
under their own declared digest contexts and owners.

- **Glyphzero `subject_digest` `0b4da06b...`** — two independent RFC 8785 JCS
  implementations (Rampalli/Glyphzero and AAC reference) produced byte-identical
  digests for the same PEDIGREE delegation record payload. Owner: Karthik Rampalli
  (Glyphzero). Source: Glyphzero PEDIGREE hackathon record (owner repo +
  pinned commit; coordinates confirmed 2026-07-25).

- **EP three-computation single digest `8cf0c36e...`** — three independent
  codebases produced byte-identical digests. Owner: Iman Schrock (EMILIA/EP).
  Source: EMILIA/EP hackathon record (confirmed 2026-07-24).

- **ORPRG canonical bytes** — retained under CP-JSON-2 digest context; cited
  via typed reference in the AAC interop record, not relabeled as `jcs-n`.
  Owner: Yong Bok Lee (Scott Lee), Meridian Verity Group. Source:
  ORPRG/Meridian hackathon record (confirmed 2026-07-24).

- **GAR CT leaf 166** — leaf constructed as SHA-256 of raw bytes of derived
  identifier (`bytes.fromhex(id)`, not `id.encode("utf-8")`). Owner: Tom Sato
  (GAR/SOOS). Source: gar-core.ts commit fe18f24 (confirmed 2026-07-25).

These are referenced by owner repo and pinned commit per the interop record
maintained in [agent-action-capsule/INTEROP.md](https://github.com/action-state-group/agent-action-capsule/blob/main/INTEROP.md).

## Registry coupling

On merge of this vector suite, the `jcs-n` entry in
[`REGISTRY.md`](../REGISTRY.md) gains a "Conformance vectors:" field citing
`vectors/jcs-n/` as the canonical test suite for the algorithm. This is a
single follow-up commit per the task specification.
