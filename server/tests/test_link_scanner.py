"""
Unit tests for LinkScanner. Network and DB are mocked; no real HTTP or DB.
"""

from __future__ import annotations

import socket
from unittest.mock import MagicMock, patch

import pytest

from phishing_server.engine.findings import FindingKind, ScanFinding, ScannerSource
from phishing_server.scanners.link import LinkScanner
from phishing_server.scanners.link_config import LinkScannerConfig

def _public_ip(*_args, **_kwargs):
    """Simulate getaddrinfo returning a public IP."""
    return [(socket.AF_INET, None, None, None, ("93.184.216.34", 0))]


def _private_ip(*_args, **_kwargs):
    """Simulate getaddrinfo returning a private IP (SSRF block)."""
    return [(socket.AF_INET, None, None, None, ("192.168.1.1", 0))]


def _no_resolve(*_args, **_kwargs):
    raise socket.gaierror(-2, "Name or service not known")


# --- 1) No URLs ---
@patch("phishing_server.scanners.link.socket.getaddrinfo", side_effect=_public_ip)
def test_no_urls(_mock_getaddrinfo):
    scanner = LinkScanner(config=LinkScannerConfig(enable_redirect_expansion=False))
    findings = scanner.scan("no url here at all")
    assert len(findings) == 0


# --- 2) Single normal URL (no risk → no finding) ---
@patch("phishing_server.scanners.link.socket.getaddrinfo", side_effect=_public_ip)
def test_single_normal_url(_mock_getaddrinfo):
    config = LinkScannerConfig(enable_redirect_expansion=False, enable_html_inspection=False)
    scanner = LinkScanner(config=config)
    findings = scanner.scan("Check https://example.com/path")
    # Clean URL with no shortener/DB/SSRF/HTML risk produces no finding.
    assert len(findings) == 0


# --- 3) Multiple clean URLs (no risk → no findings) ---
@patch("phishing_server.scanners.link.socket.getaddrinfo", side_effect=_public_ip)
def test_multiple_urls(_mock_getaddrinfo):
    config = LinkScannerConfig(enable_redirect_expansion=False, enable_html_inspection=False)
    scanner = LinkScanner(config=config)
    text = "First https://a.com and second https://b.com"
    findings = scanner.scan(text)
    # Both URLs are clean → no findings.
    assert len(findings) == 0


# --- 4) Shortener detected (no expansion when disabled) ---
@patch("phishing_server.scanners.link.socket.getaddrinfo", side_effect=_public_ip)
def test_shortener_detected_no_expansion(_mock_getaddrinfo):
    config = LinkScannerConfig(enable_redirect_expansion=False, enable_html_inspection=False)
    scanner = LinkScanner(config=config)
    findings = scanner.scan("Visit https://bit.ly/abc123")
    shortener_findings = [f for f in findings if "Shortened" in f.message]
    assert len(shortener_findings) >= 1
    assert any(f.weight >= 35 for f in shortener_findings)


# --- 5) Shortener expansion success (mock redirect) ---
@patch("phishing_server.scanners.link.socket.getaddrinfo", side_effect=_public_ip)
def test_shortener_expansion_success(_mock_getaddrinfo):
    config = LinkScannerConfig(enable_redirect_expansion=True, enable_html_inspection=False)

    class MockResponse:
        def __init__(self, location=None):
            self.headers = {"Location": location} if location else {}
        def get(self, k, default=None):
            return self.headers.get(k, default)
        def getheader(self, k, default=None):
            return self.headers.get(k, default)
        def close(self):
            pass

    mock_opener = MagicMock()
    mock_opener.open.side_effect = [
        MockResponse("https://example.com/final"),  # HEAD bit.ly -> redirect
        None,  # HEAD example.com/final -> no redirect
    ]

    with patch("phishing_server.scanners.link.build_opener", return_value=mock_opener):
        scanner = LinkScanner(config=config)
        findings = scanner.scan("https://bit.ly/xyz")
    assert len(findings) >= 1
    assert any(f.source == ScannerSource.LINK for f in findings)


# --- 6) SSRF blocked (private IP) ---
@patch("phishing_server.scanners.link.socket.getaddrinfo", side_effect=_private_ip)
def test_ssrf_blocked_private_ip(_mock_getaddrinfo):
    config = LinkScannerConfig(enable_redirect_expansion=False, enable_html_inspection=False)
    scanner = LinkScanner(config=config)
    findings = scanner.scan("http://192.168.1.1/admin")
    ssrf_findings = [f for f in findings if "private" in f.message.lower() or "blocked" in f.message.lower()]
    assert len(ssrf_findings) >= 1
    assert any(f.weight == 100 for f in findings)


# --- 7) HTML inspection detects login form (mock HTML) ---
@patch("phishing_server.scanners.link.socket.getaddrinfo", side_effect=_public_ip)
def test_html_inspection_login_form(_mock_getaddrinfo):
    html_content = """
    <html><body>
    <form><input type="password" name="pwd"/><input type="submit"/></form>
    <p>Verify your account and enter OTP</p>
    </body></html>
    """
    config = LinkScannerConfig(enable_redirect_expansion=False, enable_html_inspection=True)

    with patch("phishing_server.scanners.link._fetch_html_safely", return_value=html_content):
        scanner = LinkScanner(config=config)
        findings = scanner.scan("https://example.com/login")
    phishing_indicator = [f for f in findings if "phishing indicators" in f.message.lower() or "password" in f.message.lower()]
    # If bs4 is installed we get HTML findings; otherwise we might not
    try:
        import bs4  # noqa: F401
        assert len(phishing_indicator) >= 1
    except ImportError:
        pass


# --- 8) Deterministic output ordering ---
@patch("phishing_server.scanners.link.socket.getaddrinfo", side_effect=_public_ip)
def test_deterministic_ordering(_mock_getaddrinfo):
    config = LinkScannerConfig(enable_redirect_expansion=False, enable_html_inspection=False)
    scanner = LinkScanner(config=config)
    text = "https://first.com and https://second.com"
    findings1 = scanner.scan(text)
    findings2 = scanner.scan(text)
    msg1 = [f.matched_text + "|" + f.message for f in findings1]
    msg2 = [f.matched_text + "|" + f.message for f in findings2]
    assert msg1 == msg2


# --- Normalization: tracking params stripped ---
def test_normalize_strips_tracking_params():
    from phishing_server.scanners.link import _normalize_url
    out = _normalize_url("https://example.com/path?utm_source=foo&id=1")
    assert out is not None
    assert "utm_source" not in out


# --- 9) Bare www URL: extracted and processed; clean URL → no finding ---
@patch("phishing_server.scanners.link.socket.getaddrinfo", side_effect=_public_ip)
def test_bare_www_extracted(_mock_getaddrinfo):
    config = LinkScannerConfig(enable_redirect_expansion=False, enable_html_inspection=False)
    scanner = LinkScanner(config=config)
    findings = scanner.scan("Go to www.example.com now")
    # Bare www is normalized to https://www.example.com; no risk → no finding.
    assert len(findings) == 0
