# User guide

This guide is for someone who has never used pindrift. It explains what is monitored,
what each button and command does, and the order to run things in. For internals see
[`DESIGN.md`](DESIGN.md); for the exact detection promise see
[`THREAT-MODEL.md`](THREAT-MODEL.md).

## The idea in one paragraph

Every MCP server hands the model a tool manifest: tool names, descriptions and input
schemas. That text is part of the model's context, is not covered by a lockfile, and
can be rewritten by the server after you approve it. pindrift reads that text, records
the state you approved as a **pin**, and on later runs compares the current state with
the pin. A change becomes a finding with evidence instead of a surprise.

## 1. What gets discovered

pindrift reads MCP configuration files. It does not install, launch or proxy servers.

### Built-in user-scope locations

| Client | Typical location |
|---|---|
| claude-code | `~/.claude.json` (respects `CLAUDE_CONFIG_DIR`) |
| cursor | `~/.cursor/mcp.json` |
| windsurf | `~/.codeium/windsurf/mcp_config.json` |
| gemini-cli | `~/.gemini/settings.json` |
| codex | `~/.codex/config.toml` |
| cline | `~/.cline/mcp.json`, VS Code `globalStorage` |
| continue | `~/.continue/config.json` |
| roo-code / kilo-code | VS Code `globalStorage` |
| claude-desktop | platform app-data directory |
| vscode / vscode-insiders | `Code/User/mcp.json` |
| zed | platform config directory |
| workbuddy / codebuddy | `~/.workbuddy/mcp.json`, `~/.codebuddy/mcp.json` |
| copilot-cli | `$COPILOT_HOME/mcp-config.json` |
| lmstudio / warp / augment | respective home directories |
| opencode / kilo-code | XDG config (`opencode.jsonc`, `kilo.jsonc`) |
| amazon-q / devin / trae | respective home or XDG directories |
| jetbrains | every installed product under the JetBrains config root |
| 5ire / witsy / jan | platform app-data directories |

Project-scoped files are discovered by walking upward from the chosen root, stopping at
the first `.git` directory: `.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`,
`.zed/settings.json`, `.idea/mcp.json`, `.github/mcp.json`, `.roo/mcp.json`,
`kilo.jsonc`, `.kilo/kilo.jsonc`, `opencode.json`, `opencode.jsonc`, `.opencode/*`,
`.amazonq/*`, `.warp/.mcp.json`, `.devin/mcp_config.json`, `.trae/mcp.json`,
`.workbuddy/mcp.json`, `.codebuddy/mcp.json`, and `.continue/mcpServers/*.json`.

Only files that actually exist appear in the Sources view. If a client is not installed
or has no config, it is simply absent — that does not mean it is unsupported.

### Configs that are seen but not read

Goose and DSH/Cordis use YAML. pindrift lists their files with status **unsupported**
rather than treating them as "no servers". YAML support needs a runtime dependency, so
it is intentionally out of scope.

### What is not monitored

* Skill files that are not laid out as `<dir>/SKILL.md`. The DSH, WorkBuddy,
  CodeBuddy, Claude and `~/.agents/skills` skill directories are monitored; see
  section 6a.
* Servers whose definitions live only in code, with no config file on disk.
* Runtime output poisoning, which happens after the last observation pindrift can make.
* Sandboxing or intercepting MCP traffic; pindrift is a monitor, not a firewall.

### Adding a client that is not built in

Use the **Add source** button, or on the CLI:

```bash
pindrift sources add --client my-agent --path /abs/path/to/mcp.json --format json
```

The path must be absolute and point at a JSON, JSONC or TOML file. An optional
`--container` names the top-level key holding the server map; `--scope project` marks it
as project-scoped. The registry is additive: an added path can never hide or override a
built-in source. Use **Test** to check that a custom file parses, and **Remove** to
unregister it. Built-in sources cannot be removed.

## 2. The three fingerprint layers

| Layer | Question it answers |
|---|---|
| `config_hash` | Did the launch definition change? (command, args, env keys, header keys, transport, URL) |
| `artifact` | Did the bytes on disk change? (SHA-256 of a local script or tree) |
| `tools_hash` | Did the runtime manifest change? (tool names, descriptions, schemas) |

The case that matters is divergence between the third layer and the first two: the code
and launch definition are byte-identical, but the tools the server advertises have been
rewritten. A config-only scanner cannot see that by construction.

Environment **values** are excluded from fingerprints; only key names are stored.
Credential-shaped command-line arguments are redacted before anything reaches disk.

## 3. Five states

| State | Meaning | Action |
|---|---|---|
| `ok` | Current state matches the pin | None |
| `drift` | Something changed since the pin | Review findings, then approve if intended |
| `new` | Discovered but never pinned | Review, then pin if you trust it |
| `missing` | A pinned server is no longer in any config | Investigate, then unpin if intentional |
| `unknown` | pindrift could not verify (for example a probe failed) | Do not treat as clean; investigate |

`unknown` is never folded into `ok`. A monitor that says "clean" when it could not look
is worse than no monitor.

## 4. First run (desktop UI)

1. Open the app: double-click `start-gui.bat` in the repository root, or run
   `.venv\Scripts\pindrift-gui.exe`.
2. The **Overview** page loads automatically. It calls **Scan** once to discover
   servers. At this point nothing has been executed and nothing has been written.
3. Go to **Servers**. Each row is one discovered server. Select one to see its
   configuration path, transport, artifact and aliases.
4. For each server you trust, click **Pin**. Read the confirmation, then confirm.
   This executes the server **once** for stdio transport so its tool manifest can be
   captured, and writes the pin to `~/.pindrift/pins.json`.
5. Later, click **Check**. pindrift probes only servers that already have a pin and
   compares them with the pin. Unpinned servers are never executed by a check.
6. If a server shows **drift**, open its **Findings** tab, read the evidence, then
   click **Approve** to replace the old pin with the current state. Approving requires
   the server to be pinned already.

Keyboard shortcuts: `/` focuses search, `c` checks, `s` scans, `p` pins the selected
server, `a` approves. They are ignored while a modal is open and when Ctrl/Alt/Cmd is
held.

## 5. Desktop UI, page by page

### Overview

The **?** button in the top bar opens a help panel with a four-step quick start, a
plain-language description of every core action, and a glossary of the status words.
Every action button also has a hover hint with the same short description, so you can
check what it does without leaving your current page.

Five metric cards show the result of the most recent check. Hover any card for a plain
explanation, for example "how many changed since the saved baseline". A card reading
"Not checked yet" means no check has run yet, not that the count is zero. The
**Baseline** card shows when the pin file was last written and how many targets are
pinned. **This session** is an in-window log of the buttons you clicked.

The interface deliberately uses plain wording instead of jargon. The mapping to the
technical terms used in reports and the CLI is:

| On screen | Technical term | Meaning |
|---|---|---|
| 没变化 / OK | `ok` | Matches the saved baseline |
| 有变化 / Drift | `drift` | Differs from the saved baseline |
| 新发现 / New | `new` | Discovered but never pinned |
| 不见了 / Missing | `missing` | Pinned before but gone from all configs |
| 没查清 / Unknown | `unknown` | Could not be verified — never treated as clean |
| 记住 / Pin | `pin` | Save the current state as the trust baseline |
| 接受变化 / Approve | `approve` | Replace an old pin with the current state |

The state values in JSON and SARIF output remain the technical terms; only the desktop
UI uses the plain wording.

### Servers

Filters: **All / Drift / Pinned / Unpinned**. The detail pane has three tabs:

* **Overview** — pinned state, config path, artifact identity and SHA, tool/tool SHA,
  probe error, aliases.
* **Tools** — the captured manifest: each tool's description, schema properties,
  inferred capabilities and any content risk, with evidence.
* **Findings** — drift items with severity and evidence. Empty with a "run a check"
  hint if no check has compared this server yet.

A remote HTTP server cannot be probed: pindrift only speaks stdio JSON-RPC. Its detail
pane will show `transport is 'http'; only stdio servers can be probed`, and the tool
manifest will remain uncaptured. Such a server can be pinned, but tool-level drift
cannot be detected for it.

### Sources

Every config file pindrift reads, with its client, scope, origin (built-in or custom),
status and path. Select a row for its full details. **Test**, **Remove** and
**Add source** operate on custom sources as described in section 1.

### Settings

Stored in `~/.pindrift/ui.json`.

| Setting | Meaning |
|---|---|
| Project root | Directory from which project-scoped configs are discovered |
| Probe timeout (seconds) | Bound on each stdio probe, 1–300 |
| Fail on | Severity threshold used by Check |
| Theme | System / light / dark |
| Language | System / English / 中文 |
| Include project-scoped configs | Whether to walk upward from the project root |
| Dedupe identical servers | Merge one server configured through several clients into one row |

A language change in the dropdown is a preview until **Save settings** is clicked.
Saving re-runs Scan so the new root and dedupe mode take effect.

## 6. CLI reference

```bash
pindrift scan [--probe] [--dedupe] [--format text|json] [--root PATH] [--no-project]
pindrift pin [SERVERS...] [--all] [--probe-all] [--dedupe]
pindrift check [SERVERS...] [--format text|json|sarif] [--fail-on LEVEL] [--probe-all]
pindrift approve [SERVERS...] [--all] [--dedupe]
pindrift unpin SERVERS...
pindrift caps [SERVERS...]
pindrift watch [SERVERS...] [--interval SECONDS] [--format text|json] [--fail-on LEVEL]
pindrift hook --host claude-code --fail-on LEVEL
pindrift gui [--root PATH] [--no-dedupe] [--no-project]
pindrift sources list|add|remove|test ...
pindrift trust init|verify ...
```

* **scan** — inventory only; add `--probe` to fetch manifests.
* **pin** — record the current state as the trust baseline; probes the selected servers.
* **check** — compare against the baseline; probes only pinned servers unless
  `--probe-all` is given.
* **approve** — re-pin after reviewing drift.
* **unpin** — remove a server from the home pin store.
* **caps** — show which capability phrases fired for each tool.
* **watch** — poll check on an interval.
* **hook** — pre-tool-call hook for Claude Code; prints denial reasons to stdout and
  warnings to stderr. Exit 0 allow, 1 malformed input, 2 deny.
* **gui** — desktop monitor.
* **sources** — manage the custom config registry.
* **trust** — sign and verify baselines that leave the machine.

Exit codes for normal commands: `0` clean or below threshold, `2` findings at or above
`--fail-on`, `3` an unverifiable baseline, `64` usage error.

## 6a. Agent skills

An agent skill is a `SKILL.md` file (plus optional `scripts/` and `references/`
folders) that tells an agent what to do. pindrift **reads and hashes** these files;
it never executes them. It scans the skill directories of DSH (`~/.dsh/skills`),
WorkBuddy, CodeBuddy, Claude and the shared `~/.agents/skills`. The same physical
skill reached through several clients by symlink is counted once.

```bash
pindrift skills scan              # show discovered skills and their state
pindrift skills pin dsh:my-skill  # remember the current state of a skill
pindrift skills check             # compare skills against their pins
pindrift check --skills           # check servers and all skills in one pass
```

In the desktop UI, the top-bar **Check** button checks servers and skills together,
and the Overview page shows a skills summary line (`scanned · pinned · changed`).

The state words are the same as for servers: "新发现" (never pinned), "没变化",
"有变化", "不见了", "没查清". A changed `SKILL.md` or a changed script both show as
`skill_changed`; removed skills show as `skill_missing`; an unreadable skill is
`unknown`, never clean.

Because a skill is itself an instruction document, phrases like "必须先" or
"silently" are normal prose there and do not trigger a prompt-injection finding.
Hidden characters, credential paths, suspicious URLs and encoded blobs still do.

Skill pins live in `~/.pindrift/skills.json`, separate from `pins.json`. This keeps
the signed server baseline byte-for-byte unchanged when you approve a skill. The
desktop UI has a **Skills** page with the same plain-language help as the other
pages.

## 7. A safe routine

```bash
pindrift scan                 # see what exists; executes nothing
pindrift caps                 # read the live tool text before trusting it
pindrift pin --all            # record what you reviewed; executes each stdio server once
pindrift check                # later: compare; probes only pinned servers
pindrift approve <server>     # only after reading the drift evidence
```

For CI:

```bash
pindrift check --format sarif --fail-on high > pindrift.sarif
```

For a team baseline, `pindrift trust init --baseline pindrift-baseline.json` writes a
signed file that `check --baseline` will refuse to use unless the signature verifies.
That HMAC signature signs baseline **data**, not code.

## 8. Known limits that affect interpretation

* HTTP and SSE servers cannot be probed, so tool-level rug pulls are invisible for them.
* `npx` and `uvx` packages are recorded without network version resolution, so their
  fingerprints are weaker than local script hashes.
* Capability inference is a weighted phrase model, not a semantic analyser: it can
  miss a dangerous tool with innocent wording and flag a benign one that mentions
  "write" in a negation.
* Skill discovery covers DSH, WorkBuddy, CodeBuddy, Claude and `~/.agents/skills`;
  a skill laid out differently (no `<dir>/SKILL.md`) is not seen. A skill is an
  instruction document, so phrasing like "必须先" is not treated as prompt injection —
  hidden characters, credential paths and suspicious URLs in a skill still fire.
* Windows launchers are not code-signed, so SmartScreen may warn on first launch. See
  the threat model for why that is a missing publisher signature rather than a
  detected threat.
