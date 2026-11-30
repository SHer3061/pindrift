from __future__ import annotations

from pathlib import Path

from pindrift import service, store
from pindrift.cli import main as cli_main
from pindrift.discover import ServerSpec
from pindrift.fingerprint import build
from pindrift.ui import app as ui_app
from pindrift.ui import controller


def spec() -> ServerSpec:
    return ServerSpec(
        client="test",
        name="srv",
        transport="stdio",
        command="node",
        args=["server.js"],
        source_path="/tmp/mcp.json",
    )


def test_gui_reports_missing_pywebview(monkeypatch) -> None:
    import sys

    monkeypatch.setitem(sys.modules, "webview", None)
    assert ui_app.main() == 64


def test_cli_gui_dispatches_to_app(monkeypatch) -> None:
    calls = []

    def fake_main(**kwargs):
        calls.append(kwargs)
        return 0

    monkeypatch.setattr(ui_app, "main", fake_main)
    assert cli_main(["gui"]) == 0
    assert calls[0]["include_project"] is None
    assert calls[0]["dedupe"] is None

    assert cli_main(["gui", "--no-dedupe", "--no-project"]) == 0
    assert calls[1]["dedupe"] is False
    assert calls[1]["include_project"] is False


def test_inventory_loads_without_probing(monkeypatch) -> None:
    item = spec()
    monkeypatch.setattr(service, "load_specs", lambda **_: ([item], [], []))
    monkeypatch.setattr(
        service,
        "fingerprint_specs",
        lambda specs, *, do_probe, timeout: [build(item)],
    )

    inventory = controller.load_inventory(controller.Settings(root=Path.cwd()))

    assert len(inventory.specs) == 1
    assert inventory.fingerprints[0].server_id == "test:srv"
    assert inventory.baseline_label.startswith("baseline ")


def test_pin_writes_to_the_store(monkeypatch) -> None:
    item = spec()
    monkeypatch.setattr(
        service, "fingerprint_specs", lambda specs, *, do_probe, timeout: [build(item)]
    )

    fingerprints = controller.pin([item], controller.Settings(root=Path.cwd()))

    assert store.get(fingerprints[0].server_id) is not None


def test_test_source_matches_by_id_not_client(tmp_path: Path) -> None:
    from pindrift import sources

    first = tmp_path / "first.json"
    second = tmp_path / "second.json"
    first.write_text('{"mcpServers": {}}', encoding="utf-8")
    second.write_text('{"mcpServers": {"s": {"command": "node"}}}', encoding="utf-8")
    first_source = sources.add(client="shared", path=str(first))
    second_source = sources.add(client="shared", path=str(second))

    count, lines = controller.test_source(second_source.id)

    assert first_source.id != second_source.id
    assert count == 1
    assert str(second) in "\n".join(lines)
    # A client name is not a unique identifier and must not pick one of many.
    _, ambiguous = controller.test_source("shared")
    assert "no source matched" in ambiguous[0]


def test_custom_source_appears_in_source_rows(tmp_path: Path) -> None:
    from pindrift import sources

    config = tmp_path / "mcp.json"
    config.write_text('{"mcpServers": {}}', encoding="utf-8")
    sources.add(client="my-agent", path=config)

    rows = controller.source_rows(controller.Settings(root=Path.cwd()))

    custom = [row for row in rows if row.origin == "custom"]
    assert any(row.client == "my-agent" and row.exists for row in custom)
