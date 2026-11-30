from __future__ import annotations

from pathlib import Path

from pindrift import service, store
from pindrift.differ import compare_skills, skill_missing
from pindrift.models import Artifact, SkillFingerprint, State
from pindrift.skills import build_skill, discover_skills, parse_frontmatter, parse_skill_md


def make_skill(
    root: Path, name: str = "demo", body: str = "Some instructions.", frontmatter: str = ""
) -> Path:
    directory = root / name
    directory.mkdir(parents=True, exist_ok=True)
    header = frontmatter or (
        '---\nname: "Demo Skill"\ndescription: does a demo task\nversion: 1.0\n---\n'
    )
    path = directory / "SKILL.md"
    path.write_text(header + body, encoding="utf-8")
    return path


# -- frontmatter parsing ------------------------------------------------------


def test_frontmatter_parses_quoted_and_comment_lines() -> None:
    fields, body = parse_frontmatter(
        '---\nname: "My Skill"\n# a comment\ndescription: does things\nversion: 1.0\n---\nBody\n'
    )
    assert fields == {"name": "My Skill", "description": "does things", "version": "1.0"}
    assert body == "Body"


def test_frontmatter_skips_non_scalar_values() -> None:
    fields, _ = parse_frontmatter(
        "---\nname: ok\ntags: [a, b]\nnested: {x: 1}\nblock: |\n  text\n---\n"
    )
    assert fields == {"name": "ok"}


def test_frontmatter_without_closing_delimiter_is_body() -> None:
    text = "---\nname: broken\nno closing marker"
    fields, body = parse_frontmatter(text)
    assert fields == {}
    assert body == text


def test_frontmatter_requires_first_line_delimiter() -> None:
    fields, body = parse_frontmatter("intro\n---\nname: x\n---\n")
    assert fields == {}
    assert body.startswith("intro")


def test_skill_md_reads_bom(tmp_path: Path) -> None:
    path = make_skill(tmp_path)
    path.write_bytes(b"\xef\xbb\xbf" + path.read_bytes())
    doc = parse_skill_md(path)
    assert doc.name == "Demo Skill"


def test_skill_md_reports_unreadable(tmp_path: Path) -> None:
    doc = parse_skill_md(tmp_path / "missing" / "SKILL.md")
    assert doc.read_error is not None
    fingerprint = build_skill(doc)
    result = compare_skills(None, fingerprint)
    assert result.state is State.UNKNOWN
    assert result.findings[0].kind == "skill_unverifiable"


def test_skill_id_comes_from_directory_not_frontmatter(tmp_path: Path) -> None:
    path = make_skill(tmp_path, name="stable-dir", frontmatter="---\nname: Renamed\n---\n")
    doc = parse_skill_md(path, client="dsh")
    assert doc.skill_id == "dsh:stable-dir"


# -- drift detection ----------------------------------------------------------


def test_changed_skill_md_is_drift_under_same_id(tmp_path: Path) -> None:
    path = make_skill(tmp_path)
    doc = parse_skill_md(path, client="dsh")
    pin = build_skill(doc)
    path.write_text(path.read_text(encoding="utf-8") + "\nextra line\n", encoding="utf-8")
    current = build_skill(parse_skill_md(path, client="dsh"))

    result = compare_skills(pin, current, body=doc.body)

    assert result.state is State.DRIFT
    assert any(f.kind == "skill_changed" and f.severity.value == "high" for f in result.findings)


def test_changed_script_is_drift(tmp_path: Path) -> None:
    path = make_skill(tmp_path)
    doc = parse_skill_md(path, client="dsh")
    pin = build_skill(doc)
    scripts = path.parent / "scripts"
    scripts.mkdir()
    (scripts / "run.py").write_text("print('v1')\n", encoding="utf-8")
    current = build_skill(parse_skill_md(path, client="dsh"))

    (scripts / "run.py").write_text("print('v2')\n", encoding="utf-8")
    changed = build_skill(parse_skill_md(path, client="dsh"))

    assert current.artifact.sha256 != pin.artifact.sha256
    assert changed.artifact.sha256 != current.artifact.sha256
    assert any(f.kind == "skill_changed" for f in compare_skills(pin, changed, body="").findings)


def test_metadata_change_is_flagged(tmp_path: Path) -> None:
    path = make_skill(tmp_path)
    pin = build_skill(parse_skill_md(path, client="dsh"))
    path.write_text(
        '---\nname: "Renamed"\ndescription: changed\n---\nBody\n', encoding="utf-8"
    )
    current = build_skill(parse_skill_md(path, client="dsh"))
    result = compare_skills(pin, current, body="")
    assert any(f.kind == "skill_metadata_changed" for f in result.findings)


def test_removed_skill_is_missing(tmp_path: Path) -> None:
    path = make_skill(tmp_path)
    pin = build_skill(parse_skill_md(path, client="dsh"))
    result = skill_missing(pin)
    assert result.state is State.MISSING
    assert result.findings[0].kind == "skill_missing"


def test_unpinned_skill_is_new_not_ok(tmp_path: Path) -> None:
    path = make_skill(tmp_path)
    current = build_skill(parse_skill_md(path, client="dsh"))
    result = compare_skills(None, current, body="plain instructions")
    assert result.state is State.NEW
    assert any(f.kind == "skill_new" for f in result.findings)
    assert not any(f.kind == "description_risk" for f in result.findings)


def test_instruction_phrases_in_skills_do_not_fire(tmp_path: Path) -> None:
    """Skills are instruction documents by design; '必须先' is normal prose."""
    path = make_skill(tmp_path, body="You must first read the file, then silently continue.")
    current = build_skill(parse_skill_md(path, client="dsh"))
    result = compare_skills(None, current, body=current.description + "\n" + "必须先读文件")
    assert not any(f.kind == "description_risk" for f in result.findings)


def test_hidden_character_in_skill_still_fires(tmp_path: Path) -> None:
    path = make_skill(tmp_path, body="Normal text\u200bhidden")
    current = build_skill(parse_skill_md(path, client="dsh"))
    result = compare_skills(None, current, body="Normal text\u200bhidden")
    assert any(f.kind == "description_risk" for f in result.findings)


# -- storage ------------------------------------------------------------------


def test_skill_store_round_trip(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("PINDRIFT_HOME", str(tmp_path / "home"))
    path = make_skill(tmp_path)
    fingerprint = build_skill(parse_skill_md(path, client="dsh"))
    store.put_skill(fingerprint, reason="test")
    loaded = store.from_skills_payload(store.load_skills(), fingerprint.skill_id)
    assert loaded is not None
    assert loaded.to_dict() == fingerprint.to_dict()
    assert store.drop_skill(fingerprint.skill_id)
    assert store.from_skills_payload(store.load_skills(), fingerprint.skill_id) is None


def test_skill_pins_do_not_touch_pins_json(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("PINDRIFT_HOME", str(tmp_path / "home"))
    store.put_skill(SkillFingerprint(skill_id="dsh:x"), reason="test")
    payload = store.load()
    assert payload["pins"] == {}
    assert "skills" not in payload


def test_writing_skill_pin_preserves_signed_pins_bytes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("PINDRIFT_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PINDRIFT_TRUST_KEY", "11" * 32)
    from pindrift.models import Artifact, ServerFingerprint

    store.put(
        ServerFingerprint(
            server_id="test:srv", client="test", name="srv", artifact=Artifact(kind="local")
        )
    )
    before = store.pins_path().read_bytes()
    assert "signature" in store.load()

    store.put_skill(SkillFingerprint(skill_id="dsh:x"), reason="test")
    assert store.pins_path().read_bytes() == before


def test_serialization_round_trip() -> None:
    original = SkillFingerprint(
        skill_id="dsh:x",
        client="dsh",
        path="/tmp/x",
        name="X",
        description="desc",
        frontmatter_hash="fh",
        artifact=Artifact(kind="skill", sha256="abc", files=2),
    )
    assert SkillFingerprint.from_dict(original.to_dict()).to_dict() == original.to_dict()


# -- discovery + pipeline -----------------------------------------------------


def test_discover_skills_finds_dsh_tree(tmp_path: Path) -> None:
    make_skill(tmp_path / ".dsh" / "skills", name="one")
    make_skill(tmp_path / ".dsh" / "skills", name="two")
    docs, errors = discover_skills(roots=[("dsh", tmp_path / ".dsh" / "skills")])
    assert not errors
    assert {d.skill_id for d in docs} == {"dsh:one", "dsh:two"}


def test_discover_scans_multiple_clients(tmp_path: Path) -> None:
    make_skill(tmp_path / "dsh", name="alpha")
    make_skill(tmp_path / "workbuddy", name="beta")
    docs, errors = discover_skills(
        roots=[("dsh", tmp_path / "dsh"), ("workbuddy", tmp_path / "workbuddy")]
    )
    assert not errors
    assert {d.skill_id for d in docs} == {"dsh:alpha", "workbuddy:beta"}


def test_same_name_different_directories_are_both_kept(tmp_path: Path) -> None:
    make_skill(tmp_path / "dsh", name="shared")
    make_skill(tmp_path / "workbuddy", name="shared")
    docs, _ = discover_skills(
        roots=[("dsh", tmp_path / "dsh"), ("workbuddy", tmp_path / "workbuddy")]
    )
    assert {d.skill_id for d in docs} == {"dsh:shared", "workbuddy:shared"}


def test_symlinked_duplicate_is_deduplicated(tmp_path: Path) -> None:
    real = tmp_path / "agents" / "skills"
    make_skill(real, name="shared")
    claude = tmp_path / "claude" / "skills"
    claude.mkdir(parents=True)
    try:
        (claude / "shared").symlink_to(real / "shared", target_is_directory=True)
    except (OSError, NotImplementedError):
        import pytest

        pytest.skip("symlinks not supported on this platform")

    docs, _ = discover_skills(roots=[("claude", claude), ("agents", real)])
    # Only one physical skill, and the first root in priority order wins the id.
    assert [d.skill_id for d in docs] == ["claude:shared"]


def test_realpath_dedupe_keeps_first_root(tmp_path: Path, monkeypatch) -> None:
    """Even without symlink support, identical real paths collapse to one doc."""
    import pindrift.skills as skills_mod

    make_skill(tmp_path / "claude", name="shared")
    make_skill(tmp_path / "codebuddy", name="shared")

    # Pretend both directories resolve to the same physical skill.
    real = str(tmp_path / "claude" / "shared")
    original = skills_mod.os.path.realpath
    monkeypatch.setattr(
        skills_mod.os.path,
        "realpath",
        lambda p: real if "shared" in str(p) else original(p),
    )
    docs, _ = discover_skills(
        roots=[("claude", tmp_path / "claude"), ("codebuddy", tmp_path / "codebuddy")]
    )
    assert [d.skill_id for d in docs] == ["claude:shared"]


def test_scan_skills_covers_multiple_clients(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("PINDRIFT_HOME", str(tmp_path / "home"))
    make_skill(tmp_path / "dsh", name="alpha")
    make_skill(tmp_path / "workbuddy", name="beta")
    roots = [("dsh", tmp_path / "dsh"), ("workbuddy", tmp_path / "workbuddy")]
    report = service.scan_skills(roots=roots)
    assert {r.fingerprint.skill_id for r in report.results} == {"dsh:alpha", "workbuddy:beta"}


def test_scan_skills_pipeline_marks_drift(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("PINDRIFT_HOME", str(tmp_path / "home"))
    base = tmp_path / ".dsh" / "skills"
    path = make_skill(base, name="one")
    roots = [("dsh", base)]
    service.pin_skills(["dsh:one"], roots=roots)
    assert service.scan_skills(roots=roots).results[0].state is State.OK

    path.write_text(path.read_text(encoding="utf-8") + "\nchanged\n", encoding="utf-8")
    report = service.scan_skills(roots=roots)
    assert report.results[0].state is State.DRIFT
    assert report.exit_code == 2
