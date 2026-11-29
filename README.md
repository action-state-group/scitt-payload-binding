# Canonicalization Declaration for SCITT Signed Statements (CPB)

A SCITT Signed Statement that carries a digest can declare exactly which
canonicalization produced that digest, so anyone holding the content can
recompute it. This repository holds the Internet-Draft
[`draft-mih-sokolov-scitt-payload-binding`](https://datatracker.ietf.org/doc/draft-mih-sokolov-scitt-payload-binding/),
a Python library, the `cpb-check` command, and the conformance vectors.

**Install from a clone.** No package is published yet: there is no PyPI
release and no tagged release. The PyPI package named `cpb` is an unrelated
project; do not install it.

## Who this is for

- Authors of SCITT payload profiles who need a canonical form and a
  content-addressed identifier for their records.
- Implementers who cite other records by digest, or who check that two
  independently written systems derive the same identifier from the same
  content.

## Install

```sh
git clone https://github.com/action-state-group/scitt-payload-binding.git
cd scitt-payload-binding
python3 -m venv .venv && . .venv/bin/activate
pip install ./lib
```

Python 3.10 or later. The distribution name is `scitt-payload-binding`, the
import package is `cpb`, and the command is `cpb-check`.

## 5-minute quickstart

After the install above, from the repository root:

```sh
cpb-check --self-test
#   OK   01-basic.json  [conforming]
#   ... (one OK line per vector)
# self-test: 14/14 passed, 0 failed, 0 skipped (14 checked: conforming=3, non-conforming=11)

echo '{"type":"payment","amount":1250}' | cpb-check -
# -: verdict: conforming
#   note: grammar conformance check passed (Phase 1); no artifact or digest was verified (digest processing awaits Phase 2)

echo '{"type":"payment","amount":12.50}' | cpb-check -
# -: verdict: non-conforming
#   [R] $["amount"]: number token '12.50' is not in integer-token form; ...
```

`cpb-check <file.json>` checks a record in a file; `-` reads standard input;
`--json` prints machine-readable output. Exit codes: `0` conforming, `1`
non-conforming, `2` error.

The vector files under `vectors/cpb-check/` are wrapped test cases (an id, the
expected verdict, and the record), not bare records. `--self-test` runs them.

## What you get

**`cpb-check`** checks a JSON record against the draft's grammar rules: the P
rules (normal form: no `null`, empty-object or empty-array members) and the R
rules (wire layer: integer-only number tokens, no duplicate keys). Duplicate
keys are found by a raw-bytes lexer, because `json.loads` silently keeps only
the last value; `cpb-check` reports each duplicate at its JSON path.

A `conforming` result is a grammar result, not a verification. `cpb-check`
does not yet resolve a `canonicalization_id`, retrieve a cited artifact, or
recompute and compare a digest, so the `digest-mismatch` and `unknown-id`
verdicts are not produced yet.

**The `cpb` library** ([`lib/README.md`](lib/README.md)) implements
canonicalization, derived identifiers, typed digest references, and
`cpb-refs` header decoding, with no payload-profile semantics.

**The conformance vectors** ([`vectors/README.md`](vectors/README.md)). Start
with `vectors/jcs/` for the registered `jcs` algorithm and
`vectors/typed-refs/` for typed references. `vectors/subject-binding-diff/`
holds the pairs that tell `jcs` apart from the withdrawn `jcs-n`;
`vectors/jcs-n/kats/` is kept as the historical record for `jcs-n`.

## How CPB works

Independently written systems that anchor records to a
[SCITT](https://datatracker.ietf.org/wg/scitt/about/) Transparency Service
keep re-deriving the same construction. CPB states it once, as declarations a
payload profile makes rather than as a payload format:

1. **Canonicalize.** A payload profile declares one canonicalization algorithm
   and its exclusion set.
2. **Derive an identifier.** A content-addressed identifier is derived from the
   canonical form.
3. **Bind a receipt.** The Signed Statement is bound to its SCITT Receipt.
4. **Cite by digest.** A typed digest reference lets one record cite another
   by digest across profile boundaries.

A profile that declares its algorithm and exclusion set once inherits the
derived identifier, the receipt binding, and typed references without
restating the mechanics.

## Specification

- Current posted revision: **-06** (2026-10-26),
  [Datatracker](https://datatracker.ietf.org/doc/draft-mih-sokolov-scitt-payload-binding/).
  Source in this repository:
  [`spec/draft-mih-sokolov-scitt-payload-binding-06.md`](spec/draft-mih-sokolov-scitt-payload-binding-06.md)
  (`.txt` and `.xml` alongside; earlier revisions are kept in `spec/`).
- Status: an individual Internet-Draft. The intended venue is the SCITT
  Working Group (`scitt@ietf.org`).
- Name: revision -05 retitled the draft from "Canonical Payload Binding: A
  Signed Statement Construction Profile" to its current title. The draft name
  and the short name CPB did not change; the adopting working group is
  expected to settle both.

## Registries

The draft requests one new IANA registry, the **Canonicalization Algorithm
Registry** (Specification Required), and the registration of `cpb-refs` in the
existing COSE Header Parameters registry. The proposed initial contents are in
the draft; IANA becomes the registry authority if the document is published.

The draft neither creates nor depends on an artifact-type registry.
Artifact-type and digest-context declarations are owned by payload or
consuming profiles and are accepted only through stable normative references
those profiles select.

[`REGISTRY.md`](REGISTRY.md) and
[`spec/cpb-provisional-registry.md`](spec/cpb-provisional-registry.md) keep
earlier repository experiments and their provenance. They are not normative
for the draft, are not an alternative registry authority, and do not make an
artifact type or digest context valid by listing it.

## Payload profiles and implementations

Listed in alphabetical order. Each entry links to the project's own
repository, which states what it implements.

- [Agent Action Capsule](https://github.com/action-state-group/agent-action-capsule):
  a SCITT payload profile for agent actions that uses the CPB construction
  (site: [agentactioncapsule.org](https://agentactioncapsule.org)).
- [Certisyn-Inc/certisyn-drafts](https://github.com/Certisyn-Inc/certisyn-drafts):
  runs its Internet-Draft constructions against the CPB conformance vectors.
- [Laurent-Lemonnier/dps-scitt-decision-layer](https://github.com/Laurent-Lemonnier/dps-scitt-decision-layer):
  decision-provenance examples that carry references in the `cpb-refs`
  header.

To add an entry, open a pull request that links your repository.

Facilities common to many payload profiles (the draft's **Extensibility and
Cross-Cutting Facilities** section) are defined in companion documents rather
than restated per profile.

## Contributing and review

Review happens in the issue tracker; the pinned review thread is
[#1](https://github.com/action-state-group/scitt-payload-binding/issues/1).
Labels: `cpb` for the specification, `cpb-registry` for registry material and
canonicalization-algorithm registration work.

See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`GOVERNANCE.md`](GOVERNANCE.md),
[`MAINTAINERS.md`](MAINTAINERS.md), [`SECURITY.md`](SECURITY.md) and
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
