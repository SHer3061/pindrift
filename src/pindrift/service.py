"""Shared scan/pin operations used by the CLI, hook and desktop UI.

Keeping this pipeline in one place matters: ``check`` must never probe an unpinned
server, and every caller must agree on what "unknown" means. Callers render the
returned dataclasses; this module does not print or exit.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import store, trust
from .differ import Summary, compare, compare_skills, skill_missing, summarise
from .discover import ConfigSource, ServerSpec, SourceError, collect
from .fingerprint import build
from .models import (
    Finding,
    ServerFingerprint,
    ServerResult,
    Severity,
    SkillFingerprint,
    SkillResult,
    State,
    severity_at_least,
)
from .probe import DEFAULT_TIMEOUT, probe_spec
from .skills import build_skill, discover_skills


class BaselineError(RuntimeError):
    """A baseline was requested but could not be read or verified."""


class SelectionError(ValueError):
    """A server selector matched nothing, or matched more than one server."""


Progress = Callable[[int, int, str], None]


@dataclass
class ScanOptions:
    root: Path = field(default_factory=Path.cwd)
    include_project: bool = True
    dedupe: bool = False
    probe: str = "auto"  # auto | all | none
    timeout: float = DEFAULT_TIMEOUT
    fail_on: Severity = Severity.HIGH
    baseline_path: Path | None = None
    wanted: list[str] = field(default_factory=list)


@dataclass
class ScanReport:
    results: list[ServerResult]
    summary: Summary
    errors: list[SourceError]
    sources: list[ConfigSource]
    baseline_label: str
    pinned_ids: set[str]
    exit_code: int


def load_baseline(path: Path | None = None) -> tuple[dict[str, object], str]:
    """Load the comparison baseline, verifying a named file before use."""
    if path is not None:
        try:
            payload = store.load_path(path)
        except FileNotFoundError as exc:
            raise BaselineError(f"baseline not found: {path}") from exc
        except (OSError, ValueError) as exc:
            raise BaselineError(f"baseline is not a pin file: {path}: {exc}") from exc

        verdict = trust.verify(payload)
        if not verdict.ok:
            raise BaselineError(f"refusing to use baseline {path}: {verdict.detail}")
        stamp = payload.get("updated_at") or "no baseline"
        return payload, f"baseline {stamp} ({path})"

    payload = store.load()
    stamp = payload.get("updated_at") or "no baseline"
    return payload, f"baseline {stamp}"


def load_specs(
    *,
    root: Path | None = None,
    include_project: bool = True,
    dedupe: bool = False,
    aliases: dict[str, str] | None = None,
) -> tuple[list[ServerSpec], list[SourceError], list[ConfigSource]]:
    return collect(
        include_project=include_project,
        root=root or Path.cwd(),
        dedupe=dedupe,
        aliases=aliases,
    )


def fingerprint_spec(
    spec: ServerSpec, *, do_probe: bool, timeout: float
) -> ServerFingerprint:
    if not do_probe:
        return build(spec)
    tools, error = probe_spec(spec, timeout=timeout)
    return build(
        spec,
        tools=tools,
        probe_error=error,
        probed_at=store.utc_now() if tools is not None else None,
    )


def fingerprint_specs(
    specs: list[ServerSpec], *, do_probe: bool, timeout: float
) -> list[ServerFingerprint]:
    return [
        fingerprint_spec(spec, do_probe=do_probe, timeout=timeout) for spec in specs
    ]


def select(specs: list[ServerSpec], wanted: list[str]) -> list[ServerSpec]:
    if not wanted:
        return specs
    selected: list[ServerSpec] = []
    seen_ids: set[str] = set()
    for token in wanted:
        matches = [
            s
            for s in specs
            if token in s.all_aliases or s.server_id == token or s.name == token
        ]
        if not matches:
            matches = [s for s in specs if token.lower() in s.server_id.lower()]
        if not matches:
            raise SelectionError(f"no MCP server matched {token!r}")
        if len(matches) > 1:
            options = ", ".join(s.server_id for s in matches)
            raise SelectionError(f"{token!r} is ambiguous, matched: {options}")
        chosen = matches[0]
        if chosen.server_id not in seen_ids:
            seen_ids.add(chosen.server_id)
            selected.append(chosen)
    return selected


def _missing_results(
    payload: dict[str, object], seen: set[str]
) -> list[ServerResult]:
    """Pinned servers that no longer appear in any config."""
    results: list[ServerResult] = []
    for server_id in sorted(set(payload.get("pins") or {}) - seen):
        pin = store.from_payload(payload, server_id)
        if pin is None:
            continue
        results.append(
            ServerResult(
                fingerprint=pin,
                state=State.MISSING,
                findings=[
                    Finding(
                        server_id=server_id,
                        kind="server_missing",
                        severity=Severity.MEDIUM,
                        title="pinned server is no longer configured",
                        detail=(
                            "Either it was uninstalled, or the config entry was removed. "
                            "If that was not you, treat it as tampering."
                        ),
                        evidence=(
                            [f"last seen in {pin.source_config}"]
                            if pin.source_config
                            else []
                        ),
                    )
                ],
            )
        )
    return results


def scan(options: ScanOptions, progress: Progress | None = None) -> ScanReport:
    """Compare current server state against the baseline.

    ``probe`` is ``auto`` (only pinned servers), ``all`` or ``none``. The default
    never executes a server the user has not already approved.

    ``progress`` receives ``(done, total, server_id)`` as each target is completed.
    """
    if options.probe not in ("auto", "all", "none"):
        raise ValueError(f"unknown probe mode {options.probe!r}")

    payload, baseline_label = load_baseline(options.baseline_path)
    aliases = store.alias_map(payload)
    specs, errors, sources = load_specs(
        root=options.root,
        include_project=options.include_project,
        dedupe=options.dedupe,
        aliases=aliases,
    )
    # "Missing" means a pin that no longer appears in any discovered config. It must
    # be judged against every discovered spec, not just the ones the caller selected:
    # limiting a check to one server is not the same as the others disappearing.
    discovered_ids = {s.server_id for s in specs}
    specs = select(specs, options.wanted)

    pinned = set(payload.get("pins") or {})
    fingerprints: list[ServerFingerprint] = []
    total = len(specs)
    for index, spec in enumerate(specs):
        if options.probe == "none":
            do_probe = False
        elif options.probe == "all":
            do_probe = True
        else:
            do_probe = spec.server_id in pinned
        fingerprints.append(
            fingerprint_spec(spec, do_probe=do_probe, timeout=options.timeout)
        )
        if progress is not None:
            progress(index + 1, total, spec.server_id)

    results = [
        compare(store.from_payload(payload, fp.server_id), fp) for fp in fingerprints
    ]
    results.extend(_missing_results(payload, discovered_ids))
    results.sort(key=lambda r: (r.state == State.OK, r.fingerprint.server_id))

    summary = summarise(results)
    worst = [
        finding.severity
        for result in results
        for finding in result.findings
        if finding.kind != "unpinned"
    ]
    code = (
        2
        if worst and any(severity_at_least(s, options.fail_on) for s in worst)
        else 0
    )
    return ScanReport(
        results=results,
        summary=summary,
        errors=errors,
        sources=sources,
        baseline_label=baseline_label,
        pinned_ids=pinned,
        exit_code=code,
    )


# -- Agent skills -------------------------------------------------------------
# Skills are a separate entity with a separate store. This pipeline is shared by
# the CLI and (in a later stage) the UI; the host hook deliberately has no skill
# path, because a skill is not on the tool-call path.


@dataclass
class SkillScanReport:
    results: list[SkillResult]
    errors: list[SourceError]
    pinned_ids: set[str]
    exit_code: int

    @property
    def total(self) -> int:
        return len(self.results)


def load_skills(
    roots: list[tuple[str, Path]] | None = None,
) -> tuple[list[tuple[Any, str]], list[SourceError]]:
    """Discover skills and pair each parsed doc with its in-memory body."""
    docs, errors = discover_skills(roots)
    pairs: list[tuple[Any, str]] = []
    for doc in docs:
        pairs.append((doc, doc.body))
    return pairs, errors


def fingerprint_skills(
    pairs: list[tuple[Any, str]],
) -> tuple[list[SkillFingerprint], dict[str, str]]:
    """Build fingerprints and remember each body for in-memory content analysis."""
    fingerprints: list[SkillFingerprint] = []
    bodies: dict[str, str] = {}
    for doc, body in pairs:
        fingerprint = build_skill(doc)
        fingerprints.append(fingerprint)
        bodies[fingerprint.skill_id] = body
    return fingerprints, bodies


def scan_skills(
    *,
    roots: list[tuple[str, Path]] | None = None,
    fail_on: Severity = Severity.HIGH,
    wanted: list[str] | None = None,
) -> SkillScanReport:
    """Discover current skills, compare against pins, and grade the result."""
    pairs, errors = load_skills(roots)
    fingerprints, bodies = fingerprint_skills(pairs)
    payload = store.load_skills()
    pinned_ids = set(payload.get("skills", {}).keys())
    discovered_ids = {fp.skill_id for fp in fingerprints}

    results: list[SkillResult] = []
    for fingerprint in fingerprints:
        if wanted and fingerprint.skill_id not in wanted:
            continue
        pin = store.from_skills_payload(payload, fingerprint.skill_id)
        results.append(
            compare_skills(pin, fingerprint, body=bodies.get(fingerprint.skill_id, ""))
        )
    if not wanted:
        for skill_id in sorted(pinned_ids - discovered_ids):
            pin = store.from_skills_payload(payload, skill_id)
            if pin is not None:
                results.append(skill_missing(pin))

    results.sort(key=lambda r: (r.state == State.OK, r.fingerprint.skill_id))
    worst = [
        finding.severity
        for result in results
        for finding in result.findings
        if finding.kind not in ("skill_new",)
    ]
    code = (
        2
        if worst and any(severity_at_least(s, fail_on) for s in worst)
        else 0
    )
    return SkillScanReport(results=results, errors=errors, pinned_ids=pinned_ids, exit_code=code)


def pin_skills(
    ids: list[str], *, roots: list[tuple[str, Path]] | None = None
) -> list[SkillFingerprint]:
    """Record the current state of the selected skills as the trust baseline."""
    pairs, _ = load_skills(roots)
    fingerprints, _ = fingerprint_skills(pairs)
    by_id = {fp.skill_id: fp for fp in fingerprints}
    selected: list[SkillFingerprint] = []
    for skill_id in ids:
        fingerprint = by_id.get(skill_id)
        if fingerprint is None:
            raise SelectionError(f"unknown skill {skill_id!r}")
        selected.append(fingerprint)
    for fingerprint in selected:
        store.put_skill(fingerprint, reason="manual")
    return selected
