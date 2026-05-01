"""
Configuration and constants for LinkScanner.

Safety constraints: timeouts, hop limits, and max response size are enforced
to avoid SSRF abuse and resource exhaustion. Shortener list is used for
redirect expansion; can be extended via DB.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Set

# Default URL shortener hostnames (lowercase). DB can supplement.
DEFAULT_SHORTENER_HOSTS: Set[str] = {
    "bit.ly", "bitly.com", "j.mp",
    "t.co", "tinyurl.com", "tiny.cc",
    "is.gd", "v.gd", "buff.ly",
    "ow.ly", "goo.gl", "rebrand.ly",
    "t.ly", "cutt.ly", "short.io",
    "bl.ink", "linktr.ee", "smart.link",
}


@dataclass(frozen=True)
class LinkScannerConfig:
    """Config for redirect expansion and fetch. All timeouts in seconds."""

    connect_timeout: float = 2.0
    read_timeout: float = 4.0
    max_redirect_hops: int = 5
    max_response_size_bytes: int = 1 * 1024 * 1024  # 1 MB
    shortener_hosts: Set[str] = field(default_factory=lambda: set(DEFAULT_SHORTENER_HOSTS))
    lookup_cache_ttl_seconds: float = 300.0
    # Enable redirect expansion (disable in tests or when no network desired)
    enable_redirect_expansion: bool = True
    # Enable HTML fetch for suspicious URLs (shortener after expand, or medium-risk DB)
    enable_html_inspection: bool = True
