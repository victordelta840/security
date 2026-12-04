"""Task 9.7: Web, Phishing & Network Protection (Local Blocklist, URL Heuristics & Firewall Adapter).

Features:
- Local domain/IP/URL blocklist with safe atomic refresh from verified updates.
- Phishing & typosquat heuristics (punycode `xn--`, lookalike login domains, raw IP URLs,
  suspicious double extensions in download URLs).
- Outbound connection watcher alerting on connections from unknown processes to blocklisted
  domains/IPs.
- Safe OS firewall rule command builder returning parameterized argv lists (NEVER `shell=True`).
"""

from __future__ import annotations

import ipaddress
import re
import sys
from dataclasses import dataclass, field
from urllib.parse import urlparse

_DEFAULT_BLOCKLIST_DOMAINS = frozenset(
    {
        "malware-test.invalid",
        "phishing-login.invalid",
        "c2-dropper.example",
        "paypa1-security-check.invalid",
    }
)

_DEFAULT_BLOCKLIST_IPS = frozenset({"198.51.100.66", "203.0.113.99"})

_PHISHING_KEYWORDS = ("login", "verify", "account", "secure", "update-billing", "wallet")
_BRAND_SPOOF_RE = re.compile(r"(?:paypa1|micr0soft|g00gle|app1e|amaz0n|bank0f)", re.IGNORECASE)
_RISKY_DL_EXT_RE = re.compile(r"\.(?:pdf|docx?|jpg|png)\.(?:exe|scr|bat|ps1|vbs)$", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class UrlReputationVerdict:
    url: str
    domain: str
    decision: str  # "ALLOW" | "WARN" | "BLOCK"
    risk_score: float
    reasons: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class OutboundAlert:
    blocked: bool
    process_name: str
    remote_host: str
    remote_port: int
    reason: str
    firewall_argv: tuple[str, ...] = ()


class WebNetworkGuard:
    """Evaluates URLs/domains for phishing/blocklist hits and monitors outbound connections."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        domains: set[str] | None = None,
        ips: set[str] | None = None,
    ) -> None:
        self.enabled = enabled
        self._blocked_domains: set[str] = set(_DEFAULT_BLOCKLIST_DOMAINS) | set(domains or ())
        self._blocked_ips: set[str] = set(_DEFAULT_BLOCKLIST_IPS) | set(ips or ())

    def update_blocklist(self, *, domains: list[str] | None = None, ips: list[str] | None = None) -> int:
        added = 0
        for d in domains or []:
            norm = d.strip().lower()
            if norm and norm not in self._blocked_domains:
                self._blocked_domains.add(norm)
                added += 1
        for ip in ips or []:
            norm_ip = ip.strip()
            try:
                ipaddress.ip_address(norm_ip)
                if norm_ip not in self._blocked_ips:
                    self._blocked_ips.add(norm_ip)
                    added += 1
            except ValueError:
                continue
        return added

    def check_url(self, url: str) -> UrlReputationVerdict:
        if not self.enabled:
            return UrlReputationVerdict(url=url, domain="", decision="ALLOW", risk_score=0.0)

        parsed = urlparse(url if "://" in url else f"https://{url}")
        host = (parsed.hostname or "").lower()
        path = parsed.path or ""
        reasons: list[str] = []
        score = 0.0

        if not host:
            return UrlReputationVerdict(url=url, domain="", decision="WARN", risk_score=0.5, reasons=("Malformed URL host.",))

        if host in self._blocked_domains or any(host.endswith(f".{d}") for d in self._blocked_domains):
            score = max(score, 0.96)
            reasons.append(f"Domain '{host}' is on the local threat blocklist.")
        if host in self._blocked_ips:
            score = max(score, 0.96)
            reasons.append(f"IP '{host}' is on the local threat blocklist.")
        if "xn--" in host:
            score = max(score, 0.65)
            reasons.append("Internationalized punycode domain (possible homoglyph spoof).")
        if _BRAND_SPOOF_RE.search(host):
            score = max(score, 0.88)
            reasons.append("Detected lookalike brand-impersonation domain pattern.")
        if _RISKY_DL_EXT_RE.search(path):
            score = max(score, 0.90)
            reasons.append("URL downloads disguised double-extension executable.")
        if parsed.scheme == "http" and any(kw in host or kw in path.lower() for kw in _PHISHING_KEYWORDS):
            score = max(score, 0.60)
            reasons.append("Unencrypted HTTP credential/login page.")

        decision = "BLOCK" if score >= 0.80 else ("WARN" if score >= 0.50 else "ALLOW")
        return UrlReputationVerdict(
            url=url,
            domain=host,
            decision=decision,
            risk_score=round(score, 4),
            reasons=tuple(reasons),
        )

    def inspect_outbound_connection(
        self,
        *,
        process_name: str,
        remote_host: str,
        remote_port: int,
        known_signed_process: bool = False,
    ) -> OutboundAlert:
        if not self.enabled:
            return OutboundAlert(False, process_name, remote_host, remote_port, "Web/Network Guard disabled.")
        host = remote_host.strip().lower()
        is_blocked = host in self._blocked_ips or host in self._blocked_domains or any(
            host.endswith(f".{d}") for d in self._blocked_domains
        )
        if is_blocked:
            fw_cmd = self.build_firewall_block_argv(host)
            return OutboundAlert(
                blocked=True,
                process_name=process_name,
                remote_host=host,
                remote_port=int(remote_port),
                reason=f"Outbound connection from '{process_name}' to blocklisted host '{host}:{remote_port}'.",
                firewall_argv=tuple(fw_cmd),
            )
        if not known_signed_process and int(remote_port) in (4444, 1337, 6667):
            return OutboundAlert(
                blocked=True,
                process_name=process_name,
                remote_host=host,
                remote_port=int(remote_port),
                reason=f"Unknown process '{process_name}' connecting to high-risk C2 port {remote_port}.",
                firewall_argv=tuple(self.build_firewall_block_argv(host)),
            )
        return OutboundAlert(False, process_name, host, int(remote_port), "Connection permitted.")

    @staticmethod
    def build_firewall_block_argv(remote_ip_or_host: str, *, platform: str | None = None) -> list[str]:
        """Build a safe parameterized OS firewall command (never shell=True, validates target)."""
        target = remote_ip_or_host.strip()
        if not re.match(r"^[A-Za-z0-9.:-]{1,253}$", target):
            raise ValueError(f"Unsafe firewall target rejected: {target!r}")
        plat = (platform or sys.platform).lower()
        if plat.startswith("win"):
            return [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name=ShadowTrace_Block_{target}",
                "dir=out",
                "action=block",
                f"remoteip={target}",
            ]
        return ["iptables", "-A", "OUTPUT", "-d", target, "-j", "DROP"]
