from __future__ import annotations

import re
import sys
import types
from importlib.resources import files
from pathlib import Path

from pindrift.ui import app as ui_app


def test_assets_are_embedded_and_offline() -> None:
    html = ui_app.build_html()
    assert "Content-Security-Policy" in html
    assert 'rel="icon"' in html
    assert "data:image/png;base64," in html
    assert "/*__PINDRIFT_CSS__*/" not in html
    assert "/*__PINDRIFT_JS__*/" not in html
    assert "innerHTML" not in html
    assert "http://" not in html
    assert "https://" not in html
    assert "file://" not in html


def test_create_window_receives_html_not_url(monkeypatch) -> None:
    calls = {}

    # Mirror the real pywebview signature: a stray kwarg must fail the test.
    def create_window(
        title,
        html=None,
        js_api=None,
        width=800,
        height=600,
        min_size=None,
        text_select=False,
    ):
        calls["kwargs"] = {
            "title": title,
            "html": html,
            "js_api": js_api,
            "width": width,
            "height": height,
            "min_size": min_size,
            "text_select": text_select,
        }
        return object()

    fake = types.SimpleNamespace(
        settings={},
        create_window=create_window,
        start=lambda **kwargs: calls.setdefault("start", kwargs),
        OPEN_DIALOG=object(),
    )
    monkeypatch.setitem(sys.modules, "webview", fake)

    assert ui_app.main(root=Path.cwd()) == 0
    assert "html" in calls["kwargs"]
    assert "url" not in calls["kwargs"]
    assert "icon" not in calls["kwargs"]
    if sys.platform == "win32":
        assert str(calls["start"]["icon"]).endswith("icon.ico")
    else:
        assert "icon" not in calls["start"]
    assert calls["start"]["debug"] is False
    assert calls["start"]["private_mode"] is True


def test_windows_app_id_is_set_before_windows_open(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(ui_app, "_set_windows_app_id", lambda: calls.append("app_id"))

    def create_window(*args, **kwargs):
        calls.append("window")
        return object()

    fake = types.SimpleNamespace(
        settings={},
        create_window=create_window,
        start=lambda **kwargs: calls.append("start"),
        OPEN_DIALOG=object(),
    )
    monkeypatch.setitem(sys.modules, "webview", fake)

    assert ui_app.main(root=Path.cwd()) == 0
    if sys.platform == "win32":
        assert calls[0] == "app_id"  # before any window is created


def test_ui_js_guards() -> None:
    js = ui_app._asset("app.js")
    assert "event.ctrlKey || event.metaKey || event.altKey" in js
    assert 'if (!$("modalHost").classList.contains("hidden")) return;' in js
    assert "const deadline = Date.now()" in js
    assert "timed out" in js
    assert "state.previewLanguage" in js


def _i18n_keys(language: str) -> set[str]:
    """Extract top-level keys from one language block of the JS I18N dictionary."""
    js = ui_app._asset("app.js")
    start = js.index(f"  {language}: {{")
    end = js.index("\n  },", start)
    return set(re.findall(r'^    "([^"]+)":', js[start:end], re.MULTILINE))


def test_en_and_zh_i18n_keys_match() -> None:
    """A missing key silently renders as the key name — catch that at test time."""
    en, zh = _i18n_keys("en"), _i18n_keys("zh")
    assert en == zh


def test_html_i18n_keys_exist() -> None:
    html = ui_app._asset("index.html")
    keys = _i18n_keys("en")
    used = set(re.findall(r'data-i18n(?:-placeholder|-title)?="([^"]+)"', html))
    assert used, "no data-i18n attributes found"
    assert used <= keys, f"unknown i18n keys: {sorted(used - keys)}"


def test_js_hint_wiring_is_present() -> None:
    js = ui_app._asset("app.js")
    assert 'querySelectorAll("[data-i18n-title]")' in js
    assert "pin.dataset.i18nTitle" in js
    assert "approve.dataset.i18nTitle" in js
    assert "hint.metric." in js
    assert "hint.state." in js
    assert "function openHelpModal()" in js
    assert '$("helpBtn").addEventListener("click", openHelpModal)' in js


def test_window_icon_is_a_valid_ico_container() -> None:
    data = (files("pindrift.ui.web") / "icon.ico").read_bytes()
    assert data[:4] == b"\x00\x00\x01\x00"  # ICO with one image
    assert data[22:26] == b"\x89PNG"  # PNG-compressed entry


def test_missing_webview_returns_usage(monkeypatch) -> None:
    monkeypatch.setitem(sys.modules, "webview", None)
    assert ui_app.main() == 64
