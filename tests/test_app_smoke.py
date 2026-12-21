"""Headless smoke test: every page of the Streamlit app renders without an exception."""
import pathlib

import pytest
from streamlit.testing.v1 import AppTest

APP = str(pathlib.Path(__file__).resolve().parent.parent / "xss_hunter_v2.py")
PAGES = [
    "🎯 Scanner",
    "🛡️ Security Audit",
    "🔗 CORS Checker",
    "🔐 Reset ATO",
    "🤖 AI Assist",
    "📋 Findings",
    "🧬 Payload Lab",
    "📊 Report",
    "📖 Cheatsheet",
]


def test_navigation_lists_all_pages():
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    assert list(at.radio[0].options) == PAGES


@pytest.mark.parametrize("page", PAGES[1:])
def test_page_renders(page):
    at = AppTest.from_file(APP, default_timeout=60).run()
    at.radio[0].set_value(page).run()
    assert not at.exception
