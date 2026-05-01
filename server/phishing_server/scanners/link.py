"""
Production LinkScanner: extract URLs, detect shorteners, expand redirects (with SSRF protection),
and optionally inspect HTML for phishing indicators.

Algorithm:
  1. Extract URLs from text (http/https, optional www).
  2. For each URL: normalize, check shortener, optionally expand redirects (HEAD then GET).
  3. Resolve host to IP and block private ranges (SSRF).
  4. Optionally fetch HTML and check for login/password/OTP indicators.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import List
from urllib.parse import urlparse, urlunparse, urljoin
from urllib.request import Request, urlopen, HTTPError, build_opener, HTTPRedirectHandler

from bs4 import BeautifulSoup

from ..engine.findings import ScanFinding, ScannerSource, FindingKind
from ..utils.logger import get_logger
from .base import BaseScanner
from .link_config import LinkScannerConfig

logger = get_logger(__name__)

# Tracking params to strip for normalized lookup (lowercase)
TRACKING_PARAMS = frozenset(
    "utm_source utm_medium utm_campaign utm_term utm_content fbclid gclid msclkid".split()
)

# Regex: http(s) and optional bare www (phase 1: strict; www without scheme normalized internally)
_URL_RE = re.compile(r"\b(https?://[^\s<>\"']+?)(?=[\s<>\"']|$)", re.IGNORECASE)
_WWW_BARE_RE = re.compile(r"\b(www\.[a-z0-9][-a-z0-9.]*\.(?:[a-z]{2,}|[a-z]{2}\.[a-z]{2}))(?=[\s<>\"']|$)", re.IGNORECASE)

# Private/local IP ranges (SSRF block)
_PRIVATE_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
_LOCALHOST_HOSTNAMES = frozenset({"localhost", "localhost.localdomain", "127.0.0.1"})


def _is_private_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return True


def _normalize_url(url: str) -> str | None:
    """Parse and normalize: lowercase host, default port, strip tracking params. Returns None if invalid."""
    try:
        p = urlparse(url.strip())
        if not p.scheme or not p.netloc:
            return None
        scheme = p.scheme.lower() if p.scheme else "https"
        if scheme not in ("http", "https"):
            return None
        host = p.hostname or ""
        host = host.lower().rstrip(".,;:)!?")
        port = p.port
        if port is None:
            port = 443 if scheme == "https" else 80
        path = p.path or "/"
        # Strip tracking query params
        qs_parts = []
        if p.query:
            from urllib.parse import parse_qs, urlencode

            params = parse_qs(p.query, keep_blank_values=False)
            filtered = {k: v for k, v in params.items() if k.lower() not in TRACKING_PARAMS}
            if filtered:
                qs_parts.append(urlencode(filtered, doseq=True))
        query = "&".join(qs_parts) if qs_parts else ""
        frag = p.fragment or ""
        netloc = host if port in (80, 443) else f"{host}:{port}"
        return urlunparse((scheme, netloc, path, "", query, frag))
    except Exception:
        return None


def _safe_resolve_host(host: str, timeout: float = 2.0) -> tuple[str | None, bool]:
    """
    Resolve hostname to an IP and check for private/local (SSRF protection).
    Returns (resolved_ip, is_safe). When blocked: is_safe=False and resolved_ip is
    the private IP we found (if any), or None for localhost/resolution failure.
    When safe: is_safe=True and resolved_ip is the first public IP.
    """
    if host.lower() in _LOCALHOST_HOSTNAMES:
        return (None, False)
    try:
        ips = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        first_public: str | None = None
        for family, _, _, _, sockaddr in ips:
            ip = sockaddr[0]
            if _is_private_ip(ip):
                return (ip, False)  # return the private IP so caller can show it
            if first_public is None:
                first_public = ip
        return (first_public, True)
    except (socket.gaierror, socket.timeout, OSError):
        pass
    return (None, False)


class _NoAutoRedirectHandler(HTTPRedirectHandler):
    """
    Does not auto-follow redirect - 3xx is returned so caller can read Location and follow manually.
    """

    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        return None  # do not follow, caller will handle redirect chain


def _expand_redirects(
    url: str,
    config: LinkScannerConfig,
    resolve_ssrf: bool = True,
) -> tuple[str, list[str], str | None]:
    """
    Follow redirects with HEAD (no auto-follow) with a manual hop limit.
    Returns (final_url, redirect_chain, error_message).
    """
    chain: list[str] = []
    current = url
    seen = {current}
    opener = build_opener(_NoAutoRedirectHandler)

    for _ in range(config.max_redirect_hops):
        chain.append(current)
        try:
            if resolve_ssrf:
                p = urlparse(current)
                host = p.hostname
                if host:
                    resolved_ip, is_safe = _safe_resolve_host(host, config.connect_timeout)
                    if not is_safe:
                        msg = "SSRF blocked (private/local host)"
                        if resolved_ip:
                            msg += f": {resolved_ip}"
                        return current, chain, msg
            req = Request(current, method="HEAD")
            req.add_header("User-Agent", "SafeMsg-LinkScanner")
            resp = opener.open(req, timeout=config.connect_timeout + config.read_timeout)
            redirect_location = resp.headers.get("Location")
            resp.close()
            if not redirect_location:
                return current, chain, None
            next_url = urljoin(current, redirect_location)
            if next_url in seen:
                return current, chain, "Redirect loop"
            seen.add(next_url)
            current = next_url
        except HTTPError as e:
            # With _NoAutoRedirectHandler, a 3xx response can be raised as HTTPError instead of
            # returning a response. Treat redirect codes like a normal redirect: read Location and follow.
            if e.code in (301, 302, 303, 307, 308):
                redirect_location = e.headers.get("Location")
                if redirect_location:
                    next_url = urljoin(current, redirect_location)
                    if next_url in seen:
                        return current, chain, "Redirect loop"
                    seen.add(next_url)
                    current = next_url
                else:
                    return current, chain, str(e)
            else:
                return current, chain, str(e)
        except Exception as e:
            return current, chain, str(e)
    return current, chain, "Max redirect hops exceeded"


def _fetch_html_safely(
    url: str,
    config: LinkScannerConfig,
    resolve_ssrf: bool = True,
) -> str | None:
    """Fetch URL body up to max_response_size. Returns None on failure or SSRF."""
    try:
        parsed_url = urlparse(url)
        host = parsed_url.hostname
        if host and resolve_ssrf:
            _, is_safe = _safe_resolve_host(host, config.connect_timeout)
            if not is_safe:
                return None
        req = Request(url)
        req.add_header("User-Agent", "SafeMsg-LinkScanner")
        with urlopen(
            req,
            timeout=config.connect_timeout + config.read_timeout,
        ) as resp:
            size = 0
            chunks = []
            while True:
                chunk = resp.read(8192)
                if not chunk:
                    break
                size += len(chunk)
                if size > config.max_response_size_bytes:
                    return None
                chunks.append(chunk)
            return b"".join(chunks).decode("utf-8", errors="replace")
    except Exception:
        return None


def _analyze_html(html: str) -> dict[str, bool | list[str]]:
    """
    Static HTML analysis: password fields, login-related keywords, meta refresh.
    Returns dict with keys like has_password_input, has_login_form, keywords_found, meta_refresh.
    """
    result: dict[str, bool | list[str]] = {
        "has_password_input": False,
        "has_login_form": False,
        "keywords_found": [],
        "meta_refresh": False,
    }
    keywords = ["verify account", "enter otp", "bank login", "verify your account", "confirm your identity"]
    html_lower = html.lower()
    for kw in keywords:
        if kw in html_lower:
            result["keywords_found"].append(kw)

    # BeautifulSoup parses the HTML into a tree so we can find specific tags (input, form, meta).
    # We look for: (1) password input, (2) form that looks like login (form + password or "login"/"sign in"),
    # (3) meta refresh with url= (auto-redirect). Malformed HTML is ignored (except pass).
    try:
        soup = BeautifulSoup(html, "html.parser")
        if soup.find("input", {"type": "password"}):
            result["has_password_input"] = True
        if soup.find("form") and (soup.find("input", {"type": "password"}) or "login" in html_lower or "sign in" in html_lower):
            result["has_login_form"] = True
        meta = soup.find("meta", attrs={"http-equiv": re.compile(r"refresh", re.I)})
        if meta and meta.get("content") and "url=" in (meta.get("content") or "").lower():
            result["meta_refresh"] = True
    except Exception:
        pass
    return result


class LinkScanner(BaseScanner):
    """Production link scanner: extraction, normalization, shortener expansion, DB lookup, optional HTML check."""

    def __init__(
        self,
        config: LinkScannerConfig | None = None,
        shortener_hosts: set[str] | None = None,
    ) -> None:
        self._config = config or LinkScannerConfig()
        self._shortener_hosts = shortener_hosts or set(self._config.shortener_hosts)

    def _extract_urls(self, text: str) -> list[str]:
        urls: list[str] = []
        for url_match in _URL_RE.finditer(text or ""):
            urls.append(url_match.group(1))
        for url_match in _WWW_BARE_RE.finditer(text or ""):
            # Prefix scheme for bare "www" domains. Full normalization is handled later in scan().
            urls.append("https://" + url_match.group(1))
        return urls

    def _normalize_url(self, url: str) -> str | None:
        return _normalize_url(url)

    def _is_shortener_host(self, host: str) -> bool:
        """True if host is a known shortener or a subdomain of one (e.g. track.bit.ly)."""
        host_lower = (host or "").lower()
        if host_lower in self._shortener_hosts:
            return True
        return any(host_lower.endswith("." + shortener) for shortener in self._shortener_hosts)

    def _safe_resolve_and_check_ssrf(self, host: str) -> tuple[bool, str | None]:
        """Return (is_safe, blocked_ip). When blocked, blocked_ip is the private IP if we resolved one, else None."""
        if host.lower() in _LOCALHOST_HOSTNAMES:
            return (False, None)
        resolved_ip, is_safe = _safe_resolve_host(host, self._config.connect_timeout)
        blocked_ip = resolved_ip if not is_safe else None
        return (is_safe, blocked_ip)

    def _expand_redirects(self, url: str) -> tuple[str, list[str], str | None]:
        return _expand_redirects(url, self._config, resolve_ssrf=True)

    def _fetch_html_safely(self, url: str) -> str | None:
        return _fetch_html_safely(url, self._config, resolve_ssrf=True)

    def _analyze_html(self, html: str) -> dict:
        return _analyze_html(html)

    def scan(self, text: str) -> List[ScanFinding]:
        findings: List[ScanFinding] = []
        seen_normalized: set[str] = set()
        try:
            urls = self._extract_urls(text)
        except Exception as e:
            logger.warning("link_scan_extract_error error_type=%s", type(e).__name__)
            return findings
        logger.info("link_scan_started url_count=%s", len(urls))
        for raw_url in urls:
            normalized_url = self._normalize_url(raw_url)
            if not normalized_url or normalized_url in seen_normalized:
                continue
            seen_normalized.add(normalized_url)

            url_parts = urlparse(normalized_url)
            host = (url_parts.hostname or "").lower()
            
            max_weight = 0
            meta: dict[str, object] = {"host": host, "normalized_url": normalized_url}

            # 1) SSRF: block private/local hosts
            safe, blocked_ip = self._safe_resolve_and_check_ssrf(host)
            if not safe:
                logger.warning("link_scan_ssrf_blocked")
                msg = "URL points to private/local network (blocked)"
                if blocked_ip:
                    msg += f" — IP: {blocked_ip}"
                meta_ssrf: dict[str, object] = {"host": host, "reason_code": "ssrf_blocked"}
                if blocked_ip:
                    meta_ssrf["blocked_ip"] = blocked_ip
                findings.append(
                    ScanFinding(
                        source=ScannerSource.LINK,
                        kind=FindingKind.SUSPICIOUS_LINK,
                        matched_text=raw_url,
                        weight=100,
                        message=msg,
                        metadata=meta_ssrf,
                    )
                )
                continue

            # 2) Shortener detection
            is_shortener = self._is_shortener_host(host)
            if is_shortener:
                shortener_weight = 35
                max_weight = max(max_weight, shortener_weight)
                findings.append(
                    ScanFinding(
                        source=ScannerSource.LINK,
                        kind=FindingKind.SUSPICIOUS_LINK,
                        matched_text=raw_url,
                        weight=shortener_weight,
                        message="Shortened URL detected.",
                        metadata={"host": host, "shortener": True},
                    )
                )

            # 3) Redirect expansion (when enabled in config)
            # We follow HTTP redirects (HEAD, Location) to get the real destination.
            # final_url starts as normalized_url and when we expand, it becomes the last URL in the chain.
            # Used later by HTML inspection, which fetches final_url.
            final_url = normalized_url
            redirect_chain: list[str] = []
            if self._config.enable_redirect_expansion:
                final_url, redirect_chain, err = self._expand_redirects(normalized_url)
                meta["final_url"] = final_url
                meta["redirect_chain"] = redirect_chain
                if err:
                    logger.warning("link_scan_redirect_expansion_failed")
                    meta["expand_error"] = err
                    max_weight = max(max_weight, 30)
                    findings.append(
                        ScanFinding(
                            source=ScannerSource.LINK,
                            kind=FindingKind.SUSPICIOUS_LINK,
                            matched_text=raw_url,
                            weight=max_weight,
                            message=f"Redirect expansion failed: {err}.",
                            metadata=dict(meta),
                        )
                    )
            # 4) HTML inspection (when enabled in config)
            # We fetch and analyze HTML for phishing indicators.
            # We only fetch HTML for the final URL (after redirects) to limit latency and abuse.
            if self._config.enable_html_inspection:
                html = self._fetch_html_safely(final_url)
                if html:
                    indicators = self._analyze_html(html)
                    extra = 0
                    if indicators.get("has_password_input"):
                        extra += 15
                    if indicators.get("has_login_form"):
                        extra += 10
                    if indicators.get("keywords_found"):
                        extra += 10
                    if indicators.get("meta_refresh"):
                        extra += 5
                    if extra > 0:
                        max_weight = min(100, max_weight + extra)
                        findings.append(
                            ScanFinding(
                                source=ScannerSource.LINK,
                                kind=FindingKind.SUSPICIOUS_LINK,
                                matched_text=raw_url,
                                weight=min(100, extra),
                                message="HTML contains phishing indicators (password/login/OTP(one-time-password)).",
                                metadata={**indicators, "final_url": final_url},
                            )
                        )

        logger.info("link_scan_completed finding_count=%s", len(findings))
        return findings
