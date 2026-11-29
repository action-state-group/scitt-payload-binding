# CPB public site content — scaffold, not deployed

This directory is static content for a **separate, dedicated CPB site**, not
for `agentactioncapsule.org`. CPB is a payload-neutral construction; Agent
Action Capsule is one payload profile that uses it, alongside others, and does
not own it.

**Nothing here is deployed.** These are the files to publish
once the site is live — spec-first and minimal by design:
a Datatracker link, the Home-1 registry tables, the vector suite, an
implementations/registrants list, both co-authors, and one governance line.
No build step, no framework, no analytics, no styling beyond what plain
Markdown gives a static-site renderer for free.

## Files

| File | Purpose |
|---|---|
| [`index.md`](index.md) | Home page — what CPB is, and links to everything below. |
| [`registry.md`](registry.md) | Home-1: the live + provisional registry tables. **Generated** — see below. |
| [`vectors.md`](vectors.md) | The conformance vector suite as public evidence, with links into `vectors/`. |
| [`implementations.md`](implementations.md) | Registrants and implementations. **Non-AAC entries are listed first** — see ordering note in that file. |
| [`governance.md`](governance.md) | Change controller, donation-by-design intent, and the in-progress operational policy. |
| [`generate.py`](generate.py) | Regenerates `registry.md` from `registry.json` and `registry/entries/*.yaml` — the source of truth, not hand-copied prose. |

## Regenerating `registry.md`

```sh
python3 site/generate.py
```

Run this after any change to `registry.json` or `registry/entries/*.yaml` and
commit the result together, the same discipline `gen_registry.py` already
uses for `REGISTRY.md` → `registry.json`. `registry.md` is derived output;
hand-editing it will be overwritten the next time this runs.

## Link from `agentactioncapsule.org`

Any link from `agentactioncapsule.org` to CPB belongs in that site's own
repository, not here. It should point to CPB as a construction the profile
uses, not present CPB as part of Agent Action Capsule.
