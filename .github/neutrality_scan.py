#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Neutrality gate — fail the build if reserved vocabulary appears in this repo.

This repository is a neutral public surface (the agentactioncapsule.org standard
site for the Agent Action Capsule specification). A small set of concepts is reserved
and must not appear here. The reserved list is deliberately NOT stored in this
repository — a public gate that enumerated the terms would itself disclose them.
Instead the list is supplied at run time via the ``NEUTRALITY_TERMS`` repository
secret, and this script is pure matching logic parameterized by that secret.

Fail-closed: if the secret is absent/empty the gate errors (exit 2) rather than
passing silently — a missing list must never read as "clean".

Secret schema (JSON):
    {"substring": [...], "word": [...], "allow_phrases": [...]}
  - substring   : matched case-insensitively anywhere
  - word        : matched case-insensitively at word boundaries (low-collision
                  short names that must not false-positive inside other words)
  - allow_phrases: already-public sentences that legitimately carry a token; a
                  match is exempt ONLY when it falls inside the span of such a
                  phrase on the same line — not every occurrence of the token on
                  the line (two-occurrence fix: track spans, not just presence).

Output redaction: unless ``NEUTRALITY_REVEAL`` is truthy, a failing run prints
one constant verdict: no term, file, line or count. CI never sets it, on any
event, because the build logs are public. Set it only for a local run.

Usage: python .github/neutrality_scan.py [ROOT=.]
       python .github/neutrality_scan.py --self-test
Exit 0 = clean; 1 = reserved vocabulary found (prints file:line); 2 = misconfig.
"""
from __future__ import annotations

import base64
import json
import os
import contextlib
import io
import re
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

SCAN_SUFFIXES = (
    ".html", ".py", ".go", ".md", ".rst", ".txt", ".xml", ".toml", ".cfg",
    ".yml", ".yaml", ".json",
)


WITHHELD_VERDICT = (
    "neutrality: content check failed. Details are withheld from CI logs; "
    "CONTRIBUTING.md says how a maintainer sees them."
)


def _load_config() -> tuple[re.Pattern[str], tuple[str, ...]]:
    raw = os.environ.get("NEUTRALITY_TERMS", "").strip()
    if not raw:
        print(
            "error: NEUTRALITY_TERMS secret is empty or unset. The neutrality "
            "gate is fail-closed — configure the repository secret. (On fork PRs "
            "secrets are withheld by design; run this gate on same-repo PRs.)",
            file=sys.stderr,
        )
        raise SystemExit(2)
    try:
        cfg = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"error: NEUTRALITY_TERMS is not valid JSON: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    substring = tuple(cfg.get("substring", ()))
    word = tuple(cfg.get("word", ()))
    allow = tuple(p.lower() for p in cfg.get("allow_phrases", ()))
    if not substring and not word:
        print("error: NEUTRALITY_TERMS carries no terms.", file=sys.stderr)
        raise SystemExit(2)
    parts = [re.escape(t) for t in substring]
    parts += [r"\b" + re.escape(t) + r"\b" for t in word]
    return re.compile("|".join(parts), re.IGNORECASE), allow


def _line_offenders(line: str, pattern: re.Pattern[str], allow: tuple[str, ...]) -> list[str]:
    """Return reserved-vocabulary hits in *line* that are NOT inside an allow-phrase span.

    Each allow-phrase match creates a character span [start, end) over the
    lowercased line.  A vocabulary hit is exempt only when its entire span falls
    inside one of those allow-phrase spans.  Two occurrences of the same term on
    one line are therefore handled correctly: one inside a phrase → exempt, one
    outside → flagged.
    """
    line_lower = line.lower()

    # Collect all allow-phrase spans (case-insensitive, over lowercased line).
    allow_spans: list[tuple[int, int]] = []
    for phrase in allow:
        start = 0
        while True:
            pos = line_lower.find(phrase, start)
            if pos < 0:
                break
            allow_spans.append((pos, pos + len(phrase)))
            start = pos + 1  # allow overlapping phrase matches

    hits: list[str] = []
    for m in pattern.finditer(line):
        ms, me = m.start(), m.end()
        # Exempt only if this hit's span is fully contained within an allow span.
        if any(s <= ms and me <= e for s, e in allow_spans):
            continue
        hits.append(m.group(0))
    return hits


_ECHO_OPEN = "<!-- ##markdown-source:\n"
#: The gzip header kramdown-rfc writes: no flags, so no name or comment field.
_ECHO_HEADER = bytes.fromhex("1f8b0800000000000003")
_ECHO_MAX_DECODED = 4 * 1024 * 1024


def _decode_echo(body: str) -> str | None:
    """The text *body* encodes when it is exactly one source echo, else ``None``."""
    try:
        raw = base64.b64decode("".join(body.split()), validate=True)
        if not raw.startswith(_ECHO_HEADER):
            return None
        member = zlib.decompressobj(wbits=31)
        out = member.decompress(raw, _ECHO_MAX_DECODED + 1)
        if not member.eof or member.unused_data or len(out) > _ECHO_MAX_DECODED:
            return None
        return out.decode("utf-8")
    except (ValueError, zlib.error):
        return None


def _split_source_echo(rel: Path, text: str) -> tuple[str, str]:
    """``(text to scan as written, decoded source echo or "")``.

    kramdown-rfc ends a draft's XML with the draft's markdown source, gzip and
    base64 encoded, in a comment just before ``</rfc>``. The base64 can spell a
    reserved substring by chance, so that one comment is scanned as what it
    decodes to. Everything else is scanned as written.
    """
    as_written = (text, "")
    if rel.parts[:1] != ("spec",) or not rel.name.startswith("draft-") or rel.suffix != ".xml":
        return as_written
    tail = text.rstrip()
    if not tail.endswith("</rfc>"):
        return as_written
    tail = tail.removesuffix("</rfc>").rstrip()
    start = tail.rfind(_ECHO_OPEN)
    if start < 0 or not tail.endswith("-->"):
        return as_written
    decoded = _decode_echo(tail[start + len(_ECHO_OPEN) : -len("-->")])
    if decoded is None:
        return as_written
    return text[:start], decoded


def _git_tracked_files(root: Path) -> list[Path] | None:
    """Every tracked path, exactly. ``-z`` separates names with NUL and never
    quotes them: without it, a name holding a non-ASCII character, a newline
    or a quote comes back quoted, names no file, and would be skipped. Ported
    from the scitt-cose neutrality scanner."""
    r = subprocess.run(["git", "ls-files", "-z"], check=False, cwd=root, capture_output=True)
    if r.returncode != 0:
        return None
    return [root / os.fsdecode(f) for f in r.stdout.split(b"\0") if f]


def _reveal_matches() -> bool:
    """Whether matched terms may be printed verbatim.

    Redaction is the DEFAULT, and the caller must opt in. The reserved list is
    withheld from this repository precisely so that it is not public; echoing a
    matched term back into a build log republishes the very thing the gate
    exists to protect. Under ``pull_request_target`` the scan is reachable from
    a fork, so on an untrusted run an outsider could recover the list one term
    at a time by submitting a wordlist and reading the output. Actions' log
    masking does not help here: it masks the whole ``NEUTRALITY_TERMS`` JSON
    payload, not the individual terms this script parses out and re-emits.

    Redaction of the term alone is not sufficient. ``path:line`` on a fork run
    describes content the SUBMITTER wrote, so a stranger can submit one candidate
    per line and read the reserved list out of the line numbers in the public log
    — a faster oracle than the per-term one it replaced. So an untrusted run emits
    the verdict and NOTHING that varies with the input: no path, no line, no count.
    That leaves one bit per pull request, which is irreducible for any gate that
    reports a verdict to an untrusted contributor, and is visible to a human each
    time.

    THIS ENVIRONMENT VARIABLE IS THE WHOLE SECURITY BOUNDARY. The workflow pins it
    to "false" on every event; only a maintainer's local run opts in. It reads as
    a convenience toggle and is not one.
    """
    return os.environ.get("NEUTRALITY_REVEAL", "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def scan(
    root: Path,
    pattern: re.Pattern[str],
    allow: tuple[str, ...],
    reveal: bool | None = None,
) -> list[str]:
    if reveal is None:
        reveal = _reveal_matches()
    tracked = _git_tracked_files(root)
    candidates: list[Path] = tracked if tracked is not None else sorted(root.rglob("*"))
    offenders: list[str] = []
    for path in candidates:
        path = Path(path)
        if not path.is_file() or path.suffix.lower() not in SCAN_SUFFIXES:
            continue
        if ".git/" in str(path):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        text, echo = _split_source_echo(path.relative_to(root), text)
        lines = list(enumerate(text.splitlines(), 1))
        # Hits in the decoded echo are reported at the comment's line.
        echo_line = text.count("\n") + 1
        lines += [(echo_line, line) for line in echo.splitlines()]
        for i, line in lines:
            hits = _line_offenders(line, pattern, allow)
            if not hits:
                continue
            rel = path.relative_to(root)
            if reveal:
                offenders.extend(f"{rel}:{i}: {tok!r}" for tok in hits)
            else:
                n = len(hits)
                offenders.append(
                    f"{rel}:{i}: {n} reserved term{'' if n == 1 else 's'} (redacted)"
                )
    return offenders


def _echo_self_tests(errors: list[str]) -> None:
    """Only a draft's own source echo is decoded; any other comment is scanned as written."""
    term = "zzmadeupterm"

    def encode(data: bytes, header: bytes = _ECHO_HEADER, trailer: bytes = b"") -> str:
        deflate = zlib.compressobj(wbits=-15)
        member = header + deflate.compress(data) + deflate.flush()
        member += zlib.crc32(data).to_bytes(4, "little") + len(data).to_bytes(4, "little")
        return base64.b64encode(member + trailer).decode("ascii")

    def draft(body: str, after: str = "") -> str:
        return f"<rfc>\n<t>clean</t>\n<!-- ##markdown-source:\n{body}\n\n-->\n{after}\n</rfc>\n"

    def hits(name: str, content: str, needle: str) -> list[str]:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            return scan(Path(td), re.compile(re.escape(needle)), (), reveal=True)

    xml = "spec/draft-x-00.xml"
    found = hits(xml, draft(encode(f"one\n{term}\n".encode())), term)
    if found != [f"{xml}:3: '{term}'"]:
        errors.append(f"echo test failed: a term in the decoded source was not reported: {found!r}")

    # A stretch of the base64 itself stands for a chance match: not reported when
    # the echo is decoded, reported whenever the comment is scanned as written.
    source = b"clean source text, nothing to report here\n"
    good = encode(source)
    if hits(xml, draft(good), good[16:28]):
        errors.append("echo test failed: a valid source echo was scanned as written")

    flagged_header = bytes.fromhex("1f8b0808000000000003") + b"n\0"
    broken_crc = bytearray(base64.b64decode(good))
    broken_crc[-8] ^= 1
    as_written = {
        "outside spec/": ("other/draft-x-00.xml", draft(good), good),
        "not a draft": ("spec/other.xml", draft(good), good),
        "not XML": ("spec/draft-x-00.md", draft(good), good),
        "not the last node": (xml, draft(good, after="<t>more</t>"), good),
        "unclosed": (xml, f"<rfc>\n<!-- ##markdown-source:\n{good}\n</rfc>\n", good),
    }
    for label, body in {
        "header with a name field": encode(source, header=flagged_header),
        "trailing data": encode(source, trailer=b"more"),
        "second member": encode(source, trailer=base64.b64decode(good)),
        "truncated": base64.b64encode(base64.b64decode(good)[:-4]).decode("ascii"),
        "bad checksum": base64.b64encode(bytes(broken_crc)).decode("ascii"),
        "not UTF-8": encode(b"\xff\xfe" + source),
        "decoded too large": encode(b"a" * (_ECHO_MAX_DECODED + 1)),
    }.items():
        as_written[label] = (xml, draft(body), body)
    for label, (name, content, body) in as_written.items():
        if not hits(name, content, body[16:28]):
            errors.append(f"echo test failed ({label}): the comment was not scanned as written")

    if not hits(xml, draft(term), term):
        errors.append("echo test failed: plain text in the comment was not reported")

    # Many unclosed openers must not make the run time grow quadratically.
    openers = "<!-- ##markdown-source:\n" * 100_000 + term + "\n"
    started = time.monotonic()
    for name, content in ((xml, f"<rfc>\n{openers}-->\n</rfc>\n"), ("doc.md", openers)):
        if not hits(name, content, term):
            errors.append(f"echo test failed: term after unclosed openers not reported in {name}")
    if time.monotonic() - started > 10:
        errors.append("echo test failed: scanning many unclosed openers took over 10 s")


def _run_self_tests() -> None:
    """Anton two-occurrence test: span-based allow-phrase exemption.

    One occurrence of the term inside the allow-phrase span → exempt.
    One occurrence outside → flagged.  Both on the same line.
    """
    errors: list[str] = []
    pattern = re.compile(r"reserved", re.IGNORECASE)
    allow: tuple[str, ...] = ("use of reserved keyword",)

    # Occurrence entirely outside any allow-phrase → must be flagged.
    line1 = "reserved word found here"
    hits1 = _line_offenders(line1, pattern, allow)
    if hits1 != ["reserved"]:
        errors.append(
            f"two-occurrence test 1 failed: expected ['reserved'], got {hits1!r}"
        )

    # Occurrence inside the allow-phrase → must be exempt.
    line2 = "see use of reserved keyword in docs"
    hits2 = _line_offenders(line2, pattern, allow)
    if hits2 != []:
        errors.append(
            f"two-occurrence test 2 failed: expected [], got {hits2!r}"
        )

    # Two occurrences on the same line: one inside the phrase (exempt), one outside (flagged).
    line3 = "reserved is bad but use of reserved keyword is documented"
    hits3 = _line_offenders(line3, pattern, allow)
    if len(hits3) != 1 or hits3[0].lower() != "reserved":
        errors.append(
            f"two-occurrence test 3 failed: expected exactly one 'reserved', got {hits3!r}"
        )

    _echo_self_tests(errors)

    # Redaction: the matched term must never appear in redacted output, and
    # must appear when the caller explicitly opts in. Run against a real tree
    # rather than _line_offenders, since scan() is what formats the output.
    # The stand-in term must not collide with the wording of the redaction
    # label itself, or "term absent from the output" cannot be asserted.
    secret_term = "zzsecretterm"
    pattern3 = re.compile(re.escape(secret_term), re.IGNORECASE)

    with tempfile.TemporaryDirectory() as td:
        troot = Path(td)
        (troot / "doc.md").write_text(
            f"{secret_term} here\nclean line\n{secret_term} and {secret_term}\n",
            encoding="utf-8",
        )

        redacted = scan(troot, pattern3, (), reveal=False)
        if any(secret_term in o.lower() for o in redacted):
            errors.append(
                f"redaction test failed: matched term echoed in redacted "
                f"output: {redacted!r}"
            )
        if redacted != [
            "doc.md:1: 1 reserved term (redacted)",
            "doc.md:3: 2 reserved terms (redacted)",
        ]:
            errors.append(
                f"redaction test failed: expected path:line + per-line count, "
                f"got {redacted!r}"
            )

        # The default path, with no reveal argument and no env set, is the one
        # a fork run actually takes — assert it directly. Passing reveal=False
        # above only proves the formatting branch, not that it is the default.
        prior = os.environ.pop("NEUTRALITY_REVEAL", None)
        try:
            defaulted = scan(troot, pattern3, ())
        finally:
            if prior is not None:
                os.environ["NEUTRALITY_REVEAL"] = prior
        if defaulted != redacted:
            errors.append(
                f"redaction-default test failed: with NEUTRALITY_REVEAL unset "
                f"scan() must redact, got {defaulted!r}"
            )

        revealed = scan(troot, pattern3, (), reveal=True)
        if revealed != [f"doc.md:1: '{secret_term}'",
                        f"doc.md:3: '{secret_term}'",
                        f"doc.md:3: '{secret_term}'"]:
            errors.append(
                f"reveal test failed: expected one entry per hit with the term, "
                f"got {revealed!r}"
            )

    # Default must be redacted: an unset NEUTRALITY_REVEAL is the untrusted
    # case, and this is the assertion that keeps redaction opt-in rather than
    # opt-out if the env plumbing is ever changed.
    for value, expected in (("", False), ("0", False), ("no", False),
                            ("1", True), ("true", True), ("YES", True)):
        prior = os.environ.get("NEUTRALITY_REVEAL")
        try:
            if value:
                os.environ["NEUTRALITY_REVEAL"] = value
            else:
                os.environ.pop("NEUTRALITY_REVEAL", None)
            if _reveal_matches() is not expected:
                errors.append(
                    f"reveal-env test failed: NEUTRALITY_REVEAL={value!r} "
                    f"should be {expected}"
                )
        finally:
            if prior is None:
                os.environ.pop("NEUTRALITY_REVEAL", None)
            else:
                os.environ["NEUTRALITY_REVEAL"] = prior

    # Untrusted output carries NOTHING that varies with the input. Redacting the
    # term is not enough: path:line on a fork run describes the submitter's own
    # content, so one candidate per line turns the log into a per-line oracle.
    # This asserts the whole-run output, not scan()'s return value, because main()
    # is what the log actually sees.
    with tempfile.TemporaryDirectory() as td:
        troot = Path(td)
        (troot / "secretfile.md").write_text(
            f"clean line\n{secret_term} here\nclean\n", encoding="utf-8"
        )
        prior = os.environ.get("NEUTRALITY_REVEAL")
        prior_terms = os.environ.get("NEUTRALITY_TERMS")
        try:
            os.environ.pop("NEUTRALITY_REVEAL", None)
            os.environ["NEUTRALITY_TERMS"] = json.dumps({"substring": [secret_term]})
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main([str(troot)])
            out_a = buf.getvalue()
            if rc != 1:
                errors.append(f"untrusted-output test: expected exit 1, got {rc}")

            # The invariant, asserted directly: untrusted output is CONSTANT.
            # A second tree differing in filename, line number, hit count and
            # which term fired must produce byte-identical output. This catches
            # leaks nobody thought to enumerate, which a list of forbidden
            # substrings cannot.
            (troot / "z.md").unlink(missing_ok=True)
            other = Path(td) / "second"
            other.mkdir()
            (other / "wholly-different-name.md").write_text(
                f"{secret_term}\n{secret_term} and {secret_term}\n",
                encoding="utf-8",
            )
            buf_b = io.StringIO()
            with contextlib.redirect_stdout(buf_b):
                rc_b = main([str(other)])
            out_b = buf_b.getvalue()
            if rc_b != 1:
                errors.append(f"untrusted-output test: expected exit 1, got {rc_b}")
            if out_a != out_b:
                errors.append(
                    "untrusted-output test failed: output varies with input — "
                    f"{out_a!r} vs {out_b!r}"
                )
            if "withheld" not in out_a:
                errors.append(
                    f"untrusted-output test failed: expected the withheld-details "
                    f"verdict, got {out_a!r}"
                )
        finally:
            if prior is None:
                os.environ.pop("NEUTRALITY_REVEAL", None)
            else:
                os.environ["NEUTRALITY_REVEAL"] = prior
            if prior_terms is None:
                os.environ.pop("NEUTRALITY_TERMS", None)
            else:
                os.environ["NEUTRALITY_TERMS"] = prior_terms

    # Every tracked name is scanned, however unusual: a non-ASCII character, a
    # space, a newline or a quote in a name must not hide the file from the
    # gate. Each name is the only file in its own checkout, so the gate's
    # verdict there depends on that file alone; it must match the verdict for
    # a plainly named file. git quotes all but the space without -z.
    if subprocess.run(["git", "--version"], check=False, capture_output=True).returncode == 0:
        saved = {k: os.environ.get(k) for k in ("NEUTRALITY_REVEAL", "NEUTRALITY_TERMS")}
        try:
            os.environ["NEUTRALITY_TERMS"] = json.dumps({"substring": [secret_term]})
            os.environ["NEUTRALITY_REVEAL"] = "false"
            verdicts: dict[str, tuple[int, str]] = {}
            with tempfile.TemporaryDirectory() as td:
                for i, name in enumerate(("plain.md", "café.md", "with space.md",
                                          "a\nb.md", 'q"x.md')):
                    troot = Path(td) / f"t{i}"
                    troot.mkdir()
                    try:
                        (troot / name).write_text(f"{secret_term}\n", encoding="utf-8")
                    except OSError:
                        continue  # the filesystem cannot hold this name
                    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(troot)]
                    subprocess.run(git + ["init", "-q"], check=True)
                    subprocess.run(git + ["add", "-A"], check=True)
                    subprocess.run(git + ["commit", "-q", "-m", "t"], check=True)
                    found = scan(troot, pattern3, (), reveal=True)
                    if found != [f"{name}:1: '{secret_term}'"]:
                        errors.append(f"tracked-name test failed: {name!r} was not scanned: {found!r}")
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                        rc = main([str(troot)])
                    verdicts[name] = (rc, buf.getvalue())
            expected = verdicts.get("plain.md")
            if expected is None or expected[0] != 1:
                errors.append(f"tracked-name test failed: the plain name did not fail the gate: {expected!r}")
            for name, verdict in verdicts.items():
                if verdict != expected:
                    errors.append(f"tracked-name test failed: the gate verdict for {name!r} is {verdict!r}")
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    # The CI setting, read from the workflow itself: one literal "false" on every
    # event, and with it a hit prints the constant verdict and nothing else.
    workflow = Path(__file__).resolve().parent / "workflows" / "neutrality.yml"
    # Every non-comment line naming the variable, so no other spelling can override it.
    settings = [
        line.strip()
        for line in workflow.read_text(encoding="utf-8").splitlines()
        if "NEUTRALITY_REVEAL" in line and not line.lstrip().startswith("#")
    ]
    if settings != ['NEUTRALITY_REVEAL: "false"']:
        errors.append(f'CI-setting test failed: expected one NEUTRALITY_REVEAL: "false", got {settings!r}')
    saved = {k: os.environ.get(k) for k in ("NEUTRALITY_REVEAL", "NEUTRALITY_TERMS")}
    try:
        os.environ["NEUTRALITY_TERMS"] = json.dumps({"substring": [secret_term]})
        os.environ["NEUTRALITY_REVEAL"] = "false"
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "doc.md").write_text(f"{secret_term}\n", encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = main([td])
        got = (rc, out.getvalue(), err.getvalue())
        if got != (1, WITHHELD_VERDICT + "\n", ""):
            errors.append(f"CI-setting test failed: got {got!r}")
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    if errors:
        print("NEUTRALITY SELF-TEST FAILURES:")
        for e in errors:
            print(f"  {e}")
        raise SystemExit(1)

    print("neutrality self-test: OK (span-based allow-phrase exemption; "
          "every tracked name scanned)")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv

    if argv and argv[0] == "--self-test":
        _run_self_tests()
        return 0

    root = Path(argv[0]) if argv else Path(".")
    pattern, allow = _load_config()
    offenders = scan(root, pattern, allow)
    if offenders:
        if not _reveal_matches():
            # Verdict only. The location count is the same oracle at lower
            # resolution, so it is withheld too.
            print(WITHHELD_VERDICT)
            return 1
        # "location(s)", not "hit(s)": a redacted entry collapses every hit on a
        # line into one entry carrying its own count, so entry count == hit
        # count only on a revealing run.
        print(
            f"NEUTRALITY VIOLATION: reserved vocabulary present "
            f"({len(offenders)} location(s)):"
        )
        for o in offenders:
            print(f"  {o}")
        print("\nThis public repo must carry none of the reserved vocabulary. "
              "Remove the flagged content.")
        return 1
    print("OK: no reserved vocabulary found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
