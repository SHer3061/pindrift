"""Agent-skill discovery and fingerprinting.

Skills are not MCP servers: a skill is a ``SKILL.md`` file (optionally with a
``scripts/`` and ``references/`` tree) that tells an agent what to do. Reusing the
server fingerprint would misuse ``transport``, ``tools_hash`` and the SARIF server
field, so skills get their own model, store and discovery path.

No YAML dependency: frontmatter is parsed with a small, defensive scalar parser.
Malformed or exotic YAML degrades to "no metadata" rather than a crash, and the
whole skill directory is still hashed so any change is visible as drift.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path

from .detect import analyse_text
from .discover import SourceError
from .fingerprint import hash_tree
from .models import Artifact, SkillFingerprint

MAX_SKILL_BYTES = 256 * 1024
MAX_ANALYZE_BYTES = 64 * 1024
FRONTMATTER_KEYS = ("name", "description", "version", "license", "allowed-tools")
NON_SCALAR_MARKERS = ("[", "{", "|", ">")

# Client skill directories, in stable priority order. When several roots expose
# the same physical directory through symlinks, the first one wins the id.
SKILL_SOURCES = (
    ("dsh", ".dsh/skills"),
    ("workbuddy", ".workbuddy/skills"),
    ("claude", ".claude/skills"),
    ("codebuddy", ".codebuddy/skills"),
    ("agents", ".agents/skills"),
)


@dataclass
class SkillDoc:
    client: str
    skill_id: str
    path: Path
    name: str = ""
    description: str = ""
    frontmatter: dict[str, str] = field(default_factory=dict)
    body: str = ""
    read_error: str | None = None


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """Parse a minimal YAML frontmatter block, returning (fields, body).

    Only the first line may open the block and it must be exactly ``---``. A
    missing closing delimiter is not an error: the whole text is treated as body
    so the hash still captures it. Complex YAML values are skipped, never guessed.
    """
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    if end is None:
        return {}, text

    fields: dict[str, str] = {}
    for raw in lines[1:end]:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw[:1].isspace():  # continuation / nested value -- not a scalar we accept
            continue
        if ":" not in raw:
            continue
        key, value = raw.split(":", 1)
        key = key.strip()
        if key not in FRONTMATTER_KEYS:
            continue
        value = value.strip()
        if not value or any(marker in value for marker in NON_SCALAR_MARKERS):
            continue
        fields[key] = _strip_quotes(value)

    body = "\n".join(lines[end + 1 :])
    return fields, body


def _read_skill_md(path: Path) -> tuple[str, str | None]:
    try:
        raw = path.read_bytes()[:MAX_SKILL_BYTES]
    except OSError as exc:
        return "", f"unreadable: {exc}"
    text = raw.decode("utf-8-sig", "replace")
    if len(text) > MAX_ANALYZE_BYTES:
        text = text[:MAX_ANALYZE_BYTES]
    return text, None


def parse_skill_md(path: Path, client: str = "dsh") -> SkillDoc:
    """Parse one SKILL.md into a SkillDoc; the id comes from the directory name."""
    skill_id = f"{client}:{path.parent.name}"
    text, error = _read_skill_md(path)
    if error is not None:
        return SkillDoc(client=client, skill_id=skill_id, path=path, read_error=error)
    frontmatter, body = parse_frontmatter(text)
    return SkillDoc(
        client=client,
        skill_id=skill_id,
        path=path,
        name=frontmatter.get("name", ""),
        description=frontmatter.get("description", ""),
        frontmatter=frontmatter,
        body=body,
    )


def default_skill_roots() -> list[tuple[str, Path]]:
    """The client skill directories pindrift looks for, in stable priority order."""
    home = Path.home()
    return [(client, home / relative) for client, relative in SKILL_SOURCES]


def discover_skills(
    roots: list[tuple[str, Path]] | None = None,
) -> tuple[list[SkillDoc], list[SourceError]]:
    """Find agent skills across all known client directories.

    A skill directory is ``<root>/<name>/SKILL.md``. Several clients may expose
    the *same* physical skill through symlinks (claude, codebuddy and agents all
    point at ``~/.agents/skills``); those are deduplicated by real path so one
    skill is not counted three times. Two clients with the same directory *name*
    but different real directories (dsh vs workbuddy) are genuinely different
    skills and are both kept.

    ``roots`` is overridable for tests; production uses ``default_skill_roots()``.
    An unreadable directory is reported, never fatal.
    """
    sources = roots if roots is not None else default_skill_roots()
    docs: list[SkillDoc] = []
    errors: list[SourceError] = []
    seen: set[str] = set()
    for client, base in sources:
        if not base.is_dir():
            continue
        try:
            entries = sorted(p for p in base.iterdir() if p.is_dir())
        except OSError as exc:
            errors.append(
                SourceError(client, str(base), f"unreadable skill directory: {exc}")
            )
            continue
        for entry in entries:
            skill_md = entry / "SKILL.md"
            if not skill_md.is_file():
                continue
            real = os.path.realpath(entry)
            if real in seen:
                continue
            seen.add(real)
            docs.append(parse_skill_md(skill_md, client=client))
    return docs, errors


def _frontmatter_hash(frontmatter: dict[str, str]) -> str:
    blob = hashlib.sha256()
    for key in sorted(frontmatter):
        blob.update(key.encode("utf-8"))
        blob.update(b"\0")
        blob.update(frontmatter[key].encode("utf-8"))
        blob.update(b"\n")
    return blob.hexdigest()


def build_skill(doc: SkillDoc) -> SkillFingerprint:
    """Build a fingerprint from a parsed skill, hashing the whole skill tree."""
    artifact_hash, count = hash_tree(doc.path.parent)
    tree_hash = artifact_hash
    read_error = doc.read_error
    if tree_hash is None:
        read_error = read_error or "skill directory is empty or unreadable"
    fingerprint = SkillFingerprint(
        skill_id=doc.skill_id,
        client=doc.client,
        path=str(doc.path.parent),
        name=doc.name,
        description=doc.description,
        frontmatter_hash=_frontmatter_hash(doc.frontmatter),
        artifact=Artifact(
            kind="skill",
            target=str(doc.path.parent),
            sha256=tree_hash,
            files=count,
            note="directory hash of SKILL.md, scripts/ and references/",
        ),
        read_error=read_error,
    )
    return fingerprint


def analysis_text(fingerprint: SkillFingerprint, body: str) -> str:
    """Text handed to ``detect.analyse_text``: metadata plus skill body."""
    parts = [fingerprint.description, body]
    return "\n".join(part for part in parts if part)[:MAX_ANALYZE_BYTES]


def risk_for(fingerprint: SkillFingerprint, body: str):
    """Run content heuristics on a skill.

    Instruction phrases are deliberately excluded: a skill is an instruction
    document by design, so "必须先" or "silently" is normal prose there. Hidden
    characters, credential paths, suspicious URLs and encoded blobs still fire.
    """
    return analyse_text(analysis_text(fingerprint, body), instruction_phrases=False)
