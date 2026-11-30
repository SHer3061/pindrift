# Task board

Tasks are cut so that **file ownership is disjoint**. That is deliberate: an agent IDE
that runs several agents in parallel worktrees only helps if the diffs do not collide.
Claim one task per worktree, and respect its file list.

## Ownership map

| Task | Owns these files | New files |
|---|---|---|
| T1 hook | `cli.py`, `tests/test_hook.py` | `src/pindrift/hook.py` |
| T2 trust | `store.py`, `tests/test_trust.py` | `src/pindrift/trust.py` |
| T3 discovery | `discover.py`, `tests/test_discover.py` | — |
| T3b pin identity | `models.py`, `store.py`, `discover.py`, `cli.py`, `tests/test_pin_identity.py` | `tests/test_pin_identity.py` |
| T4 capability | `capability.py`, `tests/test_capability.py` | `tests/fixtures/facet_corpus.jsonl` |
| T5 output | `report.py`, `tests/test_report.py` | `.github/actions/pindrift/action.yml` |
| T7 skills | `models.py`, `store.py`, `report.py`, `ui/`, `tests/test_skills.py` | `src/pindrift/skills.py` |

Anything not listed (models, fingerprint, probe, detect, differ, docs) is shared. If a
task genuinely needs a shared file, do it as its own small commit first so the others
rebase onto a stable base.

**Merge order:** T3 and T4 first (leaf behaviour, no cross-dependency), then T5, then
T1, then T2, then T3b. T3b changes the pin key that T2 and T5 build on, so it lands
after both.

---

## T1 — `agent-hook` subcommand

**Why.** `watch` polls. A host that calls a check immediately before each tool call is
strictly stronger, because the window between observation and use closes to zero. This
is the single highest-value remaining feature.

**Scope.** `pindrift hook --host claude-code` reads the hook payload from stdin,
resolves which server the pending tool call belongs to, compares its live manifest
against the pin, and exits:

- `0` allow (no findings at or above `--fail-on`)
- `2` deny (findings present), printing an agent-readable reason on stdout
- `1` on malformed input

Must degrade to allow-with-warning when the manifest cannot be fetched, and say so —
never block work because a probe timed out, but never report silence as safety either.

**Files.** `src/pindrift/hook.py` (new), `src/pindrift/cli.py`, `tests/test_hook.py`.

**Acceptance.** A test that feeds a synthetic hook payload for a drifted server and
asserts exit 2 plus a reason string containing the capability that was gained.

---

## T2 — signed shared baseline

**Why.** The pin file is an unsigned trust anchor. An attacker who can rewrite
`~/.pindrift/pins.json` approves their own drift. Teams also need one baseline
committed to the repo.

**Scope.** Ed25519 (or HMAC with a key from env, whichever lands smaller without a
dependency) signature over the canonical pin JSON; `pindrift trust init`,
`trust verify`, and a `--baseline <path>` flag that reads a repo-committed baseline
instead of the home directory.

**Constraint.** Ed25519 from the stdlib does not exist. Either implement HMAC-SHA256
over the canonicalised pin (acceptable: it proves the file was written by someone
holding the key) or argue explicitly in the PR why a dependency is worth it. Do not
silently add `cryptography`.

**Files.** `src/pindrift/trust.py` (new), `src/pindrift/store.py`, `tests/test_trust.py`.

**Acceptance.** Tampering with one byte of a pinned fingerprint makes verification
fail with a specific message.

---

## T3 — discovery coverage and dedupe

**Why.** Every client that appears is a reason for someone to bounce off the tool.

**Scope.** Add config locations as they ship (check Claude Code project scope, Cline,
Zed, JetBrains AI, Continue). Add `--dedupe` so the same server configured in three
clients is fingerprinted and reported once, while the report still names all clients.

**Files.** `src/pindrift/discover.py`, `tests/test_discover.py`.

**Acceptance.** A test with the same server in two client configs collapses to one
result and lists both clients.

---

## T3b — stable pin identity under dedupe

**Status.** Implemented. Canonical id plus persisted aliases (option 1): the pin file
gains an `aliases` object, a pin key is treated as an alias of itself for migration,
and `tests/test_pin_identity.py` covers the acceptance list below.

**Why.** `--dedupe` used to give the merged server the alphabetically first client's id. Add a
client that sorts earlier and `cursor:foo` becomes `claude-code:foo`: the old pin is
reported `missing`, the merged server is `new`, and any fingerprint keyed on the id
(notably T5's SARIF `partialFingerprints`) changes, reopening a CI alert for untouched
code. Until this is fixed, `--dedupe` is only safe when the set of clients is stable,
so it cannot become the default in CI.

**Scope.** Give a deduped server an identity that survives both client-set changes and
legitimate launch changes. Pick one deliberately:

1. **Persisted canonical id plus aliases.** Assign a canonical id the first time a group
   is pinned and record every `client:name` alias. On later runs, a matching alias
   reuses the canonical id and extends the alias set. Additions are free; removing every
   aliased client needs an explicit rule (match by name, or report `missing`).
2. **Persisted opaque id.** Generate a UUID at first pin and store a map from every
   `client:name` to it. Same alias-expansion problem, but no id ever leaks client order.

Do **not** derive the id by hashing the launch definition. `command`, `args` and `url`
are exactly what drift detection must observe: if they are part of the identity, a
legitimate `launch_changed` becomes `missing` + `new` under a different key, which is
worse than the current behaviour.

**Migration.** Pins written as `client:name` must keep resolving. Either read the old
key as an alias of the new canonical id, or ship a one-time rewrite during `load()`.
A pin file that silently loses entries is a security regression.

**Files.** `models.py`, `store.py`, `discover.py`, `cli.py`,
`tests/test_pin_identity.py` (new). Coordinate with T2 (pin-file schema and signing) and
T5 (SARIF `partialFingerprints`); both key on this identity.

**Acceptance.**

- Pin `cursor:foo`; add `claude-code:foo` with the same launch; `check --dedupe` stays
  `ok`, with no `missing`/`new` and the same canonical id.
- Change that server's command; `check --dedupe` reports `launch_changed` under the
  same canonical id, not `missing` plus `new`.
- Two servers with the same name but different launches remain distinct.
- A pin file written before this change still matches the same server.
- SARIF `partialFingerprints` do not change when a client is added or removed.

---

## T4 — capability rule quality

**Why.** This is the differentiator and the weakest part. Both false positives and
false negatives are real; today neither rate is measured.

**Scope.** Build a small labelled corpus (`tests/fixtures/facet_corpus.jsonl`: one
JSON object per line with `tool`, `expect_facets`, `note`), wire a test that asserts
per-facet precision and recall thresholds, then tune `FACETS` against it. Target:
no facet below 0.85 precision on the corpus. Adding facets is allowed but the corpus
is the contract.

**Files.** `src/pindrift/capability.py`, `tests/test_capability.py`,
`tests/fixtures/facet_corpus.jsonl` (new).

**Acceptance.** The corpus test reports precision/recall per facet and fails below
threshold. Include at least ten benign tools that must produce **no** facet — false
positives are what make users uninstall.

---

## T5 — SARIF fidelity and a reusable Action

**Why.** Gating CI is the adoption path that does not require trusting a new daemon.

**Scope.** Give each finding kind a real SARIF `rule` with `helpUri` pointing at
`docs/THREAT-MODEL.md` anchor, set `partialFingerprints` so results dedupe across
runs, and add `.github/actions/pindrift/action.yml` (composite) that installs the
tool, runs `check --format sarif`, uploads the file, and fails on threshold.

**Files.** `src/pindrift/report.py`, `tests/test_report.py` (new),
`.github/actions/pindrift/action.yml` (new).

**Acceptance.** `tests/test_report.py` validates the document against the SARIF 2.1.0
required fields (no network, no schema download — assert the shape directly).

---

## T7 — agent-skill fingerprinting (DSH included) — DSH scope done

**Status (2026-11-27).** DSH skills are implemented: separate `SkillFingerprint` and
`skills.json`, `skills scan/pin/check`, SARIF rules and a desktop Skills page, with
`tests/test_skills.py` covering the acceptance criteria. WorkBuddy / CodeBuddy / Claude
skill directories from the original Scope remain open.

**Why.** MCP discovery now covers the client configs listed in `README.md`, including
WorkBuddy and CodeBuddy. DSH has no MCP config: its tools are Cordis plugins and its
skills live under `~/.dsh/skills/*/SKILL.md`. Treating a skill as an MCP server would
misuse `transport`, `tools_hash` and the SARIF `server` field.

**Scope.** A separate `SkillFingerprint` model and store: parse SKILL.md frontmatter,
hash the whole skill directory (`SKILL.md`, `scripts/`, `references/`), expose a
`skills` view in the UI, and add SARIF rules. Cover DSH first, then WorkBuddy,
CodeBuddy and Claude skill directories.

**Non-goal.** Do not add a YAML parser for Cordis; report YAML plugin configs as
`unsupported` until there is a separate decision.

**Files.** `src/pindrift/skills.py`, `models.py`, `store.py`, `report.py`, `ui/`,
`docs/THREAT-MODEL.md`, `tests/test_skills.py`.

**Acceptance.** A changed `SKILL.md` or a changed script produces drift under the same
skill id; a removed skill is `missing`; an unreadable skill is `unknown`, never `ok`.

---

## Working in a worktree

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"
python -m pytest -q
```

`pip install -e` inside each worktree is required — the console script and the
editable path are per-environment. Keep `.venv` out of git (already ignored).
