# AGENTS.md

How to build, test and change this repository, the Canonicalization
Declaration (CPB) Internet-Draft (`spec/`), its Python library (`lib/`), the
registry and the conformance vectors (`vectors/`), for coding agents and new
contributors. The IETF contribution terms, licences, DCO and scope rules are
in [CONTRIBUTING.md](CONTRIBUTING.md); read it before your first change. Who
may land what is in [MAINTAINERS.md](MAINTAINERS.md), releases follow
[RELEASING.md](RELEASING.md), and vulnerabilities go to
[SECURITY.md](SECURITY.md).

## Prerequisites

- [uv](https://docs.astral.sh/uv/), for `scripts/check.sh` (it provides the
  Pythons).
- `kramdown-rfc` on `PATH` (`gem install kramdown-rfc`), to build the draft.

## Before every push

Run `scripts/check.sh`. It runs what CI runs on pull requests and main;
CONTRIBUTING.md, "Before every push", names the steps it does not run.

The dependency check there judges with this tree's own allowlist. CI also
requires the base branch's list on a pull request, so a change that adds a
dependency and lists it together passes locally and fails in CI.

## Rules

- Sign off every commit (`git commit -s`).
- This repository is public. The neutrality and leak-lint checks scan every
  pull request against term lists held in repository secrets; never add a list
  here.
- Dependencies on other `action-state-group` repositories are limited to those
  in `.github/neutrality-dependencies.json` (none today). Adding one takes a
  separate pull request that lists the repository there first. When the
  organisation publishes a new package name, add it to `packages` in that
  file: an unlisted bare name is treated as third-party.
- The draft is the source of truth. A wire-facing change comes with
  cross-checked evidence and MUST-reject tests.
