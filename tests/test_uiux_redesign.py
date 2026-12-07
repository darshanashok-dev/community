"""UI/UX redesign verification: design tokens, responsive CSS, CSP safety, and phase 2-6 hooks."""

import re
from pathlib import Path

import pytest

from app import create_app
from config import TestingConfig

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def client():
    app = create_app(TestingConfig)
    return app.test_client()


def test_design_system_css_tokens_and_responsive_breakpoints(client):
    css_res = client.get("/static/css/styles.css")
    assert css_res.status_code == 200
    css = css_res.get_data(as_text=True)

    for expected in [
        "--color-brand-primary: #1d4ed8",
        "--max-width: 75rem",
        ":focus-visible",
        "@media (max-width: 960px)",
        "@media (max-width: 900px)",
        "@media (max-width: 760px)",
        "@media (max-width: 480px)",
        "@media (prefers-reduced-motion: reduce)",
        ".checklist-option:has(input:checked)",
        ".step-card--done",
        ".perm-card__columns",
    ]:
        assert expected in css


def test_templates_have_no_inline_styles_or_phase_jargon():
    for html_file in (PROJECT_ROOT / "app" / "templates").rglob("*.html"):
        content = html_file.read_text(encoding="utf-8")
        assert not re.search(r"\bstyle\s*=", content, flags=re.IGNORECASE), f"Inline style in {html_file}"
        assert not re.search(r"\bphase\s+\d+\b", content, flags=re.IGNORECASE), f"Phase jargon in {html_file}"


def test_navigation_active_state_and_footer_helplines(client):
    home_html = client.get("/").get_data(as_text=True)
    assert 'aria-current="page"' in home_html
    assert 'id="nav-toggle"' in home_html
    assert 'aria-controls="primary-navigation"' in home_html
    assert "header-cta" in home_html
    assert "td-hero" in home_html
    assert "td-deck-shell" in home_html
    assert "td-marquee" in home_html
    assert "td-trio" in home_html
    assert "td-bento" in home_html
    assert "td-stack" in home_html
    assert "td-tabs" in home_html
    assert 'id="landing-sms-form"' in home_html
    assert 'id="landing-url-form"' in home_html
    assert 'id="landing-arrest-form"' in home_html
    assert "td-privacy-shell" in home_html
    assert "td-resource-row" in home_html
    assert "td-closing-cta" in home_html
    assert "helpline-chip" in home_html
    assert "added in Phase 3" not in home_html
    assert client.get("/static/js/home.js").status_code == 200


def test_analyser_results_include_quick_recheck_links_and_severity_accents(client):
    msg_res = client.post(
        "/message-analyser",
        data={
            "channel": "whatsapp",
            "message": "CBI officer says digital arrest warrant issued. Stay on video call.",
        },
    )
    assert msg_res.status_code == 200
    msg_html = msg_res.get_data(as_text=True)
    assert 'href="#message-analyser-form"' in msg_html
    assert "Check Another Message" in msg_html
    assert "indicator-item--caution" in msg_html

    url_res = client.post(
        "/url-analyser",
        data={"url": "http://192.0.2.45:8080/update/bank-app.apk"},
    )
    assert url_res.status_code == 200
    url_html = url_res.get_data(as_text=True)
    assert 'href="#url-analyser-form"' in url_html
    assert "Inspect Another URL" in url_html
    assert "result-panel--external" in url_html


def test_awareness_android_and_learning_ui_enhancements(client):
    da_html = client.get("/digital-arrest").get_data(as_text=True)
    assert 'href="#call-checklist"' in da_html
    assert "tactic-card" in da_html
    assert "stage-card" in da_html

    after_html = client.get("/after-scam").get_data(as_text=True)
    assert 'id="recovery-progress-fill"' in after_html

    android_html = client.get("/android-guide").get_data(as_text=True)
    assert 'href="#permission-context-helper"' in android_html
    assert "perm-card__columns" in android_html

    learning_html = client.get("/learning").get_data(as_text=True)
    assert 'id="learning-quiz-form"' in learning_html
    assert 'id="quiz-progress-text"' in learning_html
    assert 'id="quiz-progress-fill"' in learning_html
    assert "resource-list--cards" in learning_html
