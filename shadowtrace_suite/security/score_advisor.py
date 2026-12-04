"""Task 5 (V3): 0-100 Security Score Calculator, Actionable Security Advisor, & Protection Matrix."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .advanced_levels import AdvancedSecurityLevel
from .policy_engine import SecurityPolicy


@dataclass(frozen=True, slots=True)
class AdvisorItem:
    """Actionable Security Advisor recommendation with icon, severity badge, and fix-it action."""

    item_id: str
    title: str
    description: str
    severity: str  # "critical" | "warning" | "info"
    severity_label: str
    color_hex: str
    icon_name: str
    fix_action_id: str
    fix_button_label: str


@dataclass(frozen=True, slots=True)
class SecurityScoreReport:
    """0-100 Security Score + Quick Heal top banner state + Security Advisor items."""

    score: int
    band: str  # "protected" | "attention" | "risk"
    banner_title: str
    banner_subtitle: str
    banner_color_hex: str
    advisor_items: tuple[AdvisorItem, ...] = field(default_factory=tuple)


# Canonical Protection Matrix comparing all 5 security levels across defense layers.
PROTECTION_MATRIX_ROWS: tuple[dict[str, Any], ...] = (
    {
        "feature": "Signature & Known-Threat Scan",
        "icon": "signature",
        "basic": "ON",
        "standard": "ON",
        "advanced": "ON",
        "maximum": "ON",
        "lockdown": "ON",
    },
    {
        "feature": "Heuristic Static Analyzer",
        "icon": "heuristic",
        "basic": "OFF",
        "standard": "Basic",
        "advanced": "Aggressive",
        "maximum": "Strict",
        "lockdown": "Strict",
    },
    {
        "feature": "Deep-Learning Classifier",
        "icon": "deep_learning",
        "basic": "OFF",
        "standard": "OFF",
        "advanced": "ON",
        "maximum": "Every Exec/Macro",
        "lockdown": "All Files",
    },
    {
        "feature": "Anti-Ransomware Guard & Canaries",
        "icon": "behavior_monitor",
        "basic": "OFF",
        "standard": "Canaries",
        "advanced": "ON",
        "maximum": "ON + Rollback",
        "lockdown": "Strict + Rollback",
    },
    {
        "feature": "Script & LOLBin Monitor",
        "icon": "warning",
        "basic": "OFF",
        "standard": "Alert",
        "advanced": "Alert + Score",
        "maximum": "Block High Risk",
        "lockdown": "Block All Unknown",
    },
    {
        "feature": "Web, Phishing & Network Guard",
        "icon": "real_time",
        "basic": "Blocklist",
        "standard": "ON",
        "advanced": "ON + Heuristic",
        "maximum": "Strict",
        "lockdown": "Strict",
    },
    {
        "feature": "USB & Removable Drive Control",
        "icon": "usb",
        "basic": "Manual",
        "standard": "Scan on Insert",
        "advanced": "Scan + Autorun Block",
        "maximum": "Scan + Autorun Block",
        "lockdown": "Block Unknown USB",
    },
    {
        "feature": "Archive Scanning Depth",
        "icon": "archives",
        "basic": "Depth 0",
        "standard": "Depth 1",
        "advanced": "Depth 3",
        "maximum": "Depth 5 + Installers",
        "lockdown": "Depth 5 + Installers",
    },
    {
        "feature": "Auto-Quarantine Threshold",
        "icon": "auto_quarantine",
        "basic": "Ask User",
        "standard": "Ask User",
        "advanced": "Score >= 90",
        "maximum": "Score >= 75",
        "lockdown": "Score >= 60",
    },
    {
        "feature": "Settings & Exclusion PIN Lock",
        "icon": "level_lockdown",
        "basic": "Optional",
        "standard": "Optional",
        "advanced": "Optional",
        "maximum": "Recommended",
        "lockdown": "Required",
    },
)


def compute_security_score(
    *,
    policy: SecurityPolicy,
    active_shields: int,
    total_shields: int = 4,
    definitions_age_days: float = 0.0,
    last_scan_age_days: float = 0.0,
    pending_threats: int = 0,
    audit_chain_valid: bool | None = True,
    protected_folders_count: int | None = None,
) -> SecurityScoreReport:
    """Compute a 0-100 Security Score and actionable fix-it Advisor items."""
    score = 100
    items: list[AdvisorItem] = []

    if policy.protection_paused:
        score -= 35
        items.append(
            AdvisorItem(
                item_id="protection_paused",
                title="Real-time protection is paused",
                description="Live file and shield monitoring are temporarily suspended.",
                severity="critical",
                severity_label="CRITICAL",
                color_hex="#EF4444",
                icon_name="warning",
                fix_action_id="resume_protection",
                fix_button_label="Turn On Now",
            )
        )

    disabled_shields = max(0, total_shields - active_shields)
    if disabled_shields > 0:
        score -= min(32, disabled_shields * 10)
        items.append(
            AdvisorItem(
                item_id="shields_disabled",
                title=f"{disabled_shields} real-time shield(s) turned off",
                description="Enable all supply-chain and file shields for full coverage.",
                severity="critical" if disabled_shields >= 2 else "warning",
                severity_label="CRITICAL" if disabled_shields >= 2 else "WARNING",
                color_hex="#EF4444" if disabled_shields >= 2 else "#F59E0B",
                icon_name="real_time",
                fix_action_id="enable_all_shields",
                fix_button_label="Turn On Shields",
            )
        )

    if pending_threats > 0:
        score -= min(30, 15 + pending_threats * 5)
        items.append(
            AdvisorItem(
                item_id="pending_threats",
                title=f"{pending_threats} pending threat(s) need attention",
                description="Review flagged files and move confirmed threats into Quarantine Vault.",
                severity="critical",
                severity_label="CRITICAL",
                color_hex="#EF4444",
                icon_name="status_infected",
                fix_action_id="review_threats",
                fix_button_label="Review Threats",
            )
        )

    if audit_chain_valid is False:
        score -= 25
        items.append(
            AdvisorItem(
                item_id="audit_tampered",
                title="Audit log integrity check failed",
                description="SHA-256 hash chain verification detected an unexpected modification.",
                severity="critical",
                severity_label="CRITICAL",
                color_hex="#EF4444",
                icon_name="warning",
                fix_action_id="inspect_audit",
                fix_button_label="Inspect Logs",
            )
        )

    if definitions_age_days >= 7:
        score -= 15 if definitions_age_days >= 14 else 10
        days_int = int(round(definitions_age_days))
        items.append(
            AdvisorItem(
                item_id="stale_definitions",
                title=f"Definitions are {days_int} days old",
                description="Update threat signatures and deep-learning metadata for latest protection.",
                severity="warning",
                severity_label="WARNING",
                color_hex="#F59E0B",
                icon_name="schedule",
                fix_action_id="update_definitions",
                fix_button_label="Update Now",
            )
        )

    if last_scan_age_days >= 7:
        score -= 10
        days_int = int(round(last_scan_age_days))
        items.append(
            AdvisorItem(
                item_id="stale_scan",
                title=f"No scan completed in {days_int} days",
                description="Run a Quick Scan to verify system health and recent downloads.",
                severity="warning",
                severity_label="WARNING",
                color_hex="#F59E0B",
                icon_name="nav_scan",
                fix_action_id="run_quick_scan",
                fix_button_label="Run Quick Scan",
            )
        )

    if policy.active_level == AdvancedSecurityLevel.BASIC:
        score -= 10
        items.append(
            AdvisorItem(
                item_id="basic_level",
                title="Security level is set to Basic",
                description="Switch to Standard (Recommended) or Advanced to enable heuristics and archive checks.",
                severity="info",
                severity_label="INFO",
                color_hex="#38BDF8",
                icon_name="level_standard",
                fix_action_id="set_standard_level",
                fix_button_label="Use Recommended",
            )
        )

    pf_count = (
        protected_folders_count
        if protected_folders_count is not None
        else len(policy.protected_folders)
    )
    if pf_count == 0:
        score -= 4
        items.append(
            AdvisorItem(
                item_id="no_protected_folders",
                title="No Protected Folders configured",
                description="Protect Documents, Desktop, or Photos with always-on Maximum anti-ransomware rules.",
                severity="info",
                severity_label="INFO",
                color_hex="#38BDF8",
                icon_name="archives",
                fix_action_id="configure_protected_folders",
                fix_button_label="Add Folders",
            )
        )

    final_score = max(0, min(100, int(score)))

    if final_score >= 80 and pending_threats == 0 and not policy.protection_paused and audit_chain_valid is not False:
        band = "protected"
        banner_title = "You are protected"
        banner_subtitle = f"Security Score: {final_score}/100 · Active Level: {policy.active_level.value.title()}"
        banner_color = "#10B981"
    elif final_score >= 55 and pending_threats == 0 and audit_chain_valid is not False:
        band = "attention"
        banner_title = "Attention needed"
        banner_subtitle = f"Security Score: {final_score}/100 · {len(items)} recommendation(s) available"
        banner_color = "#F59E0B"
    else:
        band = "risk"
        banner_title = "You are at risk"
        banner_subtitle = f"Security Score: {final_score}/100 · Immediate action recommended"
        banner_color = "#EF4444"

    return SecurityScoreReport(
        score=final_score,
        band=band,
        banner_title=banner_title,
        banner_subtitle=banner_subtitle,
        banner_color_hex=banner_color,
        advisor_items=tuple(items),
    )
