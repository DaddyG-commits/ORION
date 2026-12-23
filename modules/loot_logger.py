#!/usr/bin/env python3
"""
ORION LOOT LOGGER v1.0 — Artifact & Response Persistence Module
"""
import asyncio
from datetime import datetime
import hashlib
import json
import os
import re
from typing import Any

try:
    from modules.telegram_notifier import send_telegram_alert
except ImportError:
    async def send_telegram_alert(*args: Any, **kwargs: Any) -> None:
        return None

LOOT_DIR = os.getenv("ORION_LOOT_DIR", "loot_output")

CHALLENGE_PATTERNS = [
    r"<title>\s*security check\s*</title>",
    r"just a moment\.\.\.",
    r"checking your browser",
    r"cf-browser-verification",
    r"cdn-cgi/challenge-platform",
    r"__cf_chl_",
    r"ddos-guard",
    r"incapsula",
    r"sucuri website firewall",
    r'<meta\s+name=["\']robots["\']\s+content=["\']noindex,\s*nofollow["\']',
]
_CHALLENGE_RE = re.compile("|".join(CHALLENGE_PATTERNS), re.IGNORECASE)
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)
_background_tasks: set[asyncio.Task] = set()

NON_VERIFIED_FINDING_TYPES = {
    "ORION_ARTIFACT",
    "SESSION_SEED_HARVESTED",
    "DOM_BUNDLE_HARVEST",
    "DOM_BUNDLE_INSPECTION_ARTEFACTS",
}


def should_persist_loot(
    finding_type: str,
    status: int,
    body: str,
    extra_loot: dict[str, Any] | None = None,
    *,
    force: bool = False,
) -> tuple[bool, str]:
    """Filters out challenge pages, unverified artifacts, and non-actionable responses."""
    finding_upper = str(finding_type or "").strip().upper()
    if not force and (not finding_upper or finding_upper in NON_VERIFIED_FINDING_TYPES):
        return False, "Unverified artifact finding_type (pass force=True to persist)"

    if status in (401, 403, 404, 405, 406, 429, 502, 503):
        return False, f"HTTP {status}"

    content = body if isinstance(body, str) else ""
    extra_text = json.dumps(extra_loot, default=str) if isinstance(extra_loot, dict) else ""
    combined = f"{content}\n{extra_text}".strip()

    if not force and _CHALLENGE_RE.search(combined):
        return False, "Challenge/WAF page signature"

    stripped = content.lstrip().lower()
    is_html = stripped.startswith("<!doctype html") or stripped.startswith("<html")
    html_findings = {"XSS", "DOM_XSS", "OPEN_REDIRECT", "CORS_MISCONFIG", "HTML_INJECTION"}
    if not force and is_html and not any(tag in finding_upper for tag in html_findings):
        return False, "HTML shell for non-HTML finding"

    return True, ""


async def _send_alert_with_timeout(loot_type: str, details: dict[str, Any]) -> None:
    try:
        await asyncio.wait_for(send_telegram_alert(loot_type, details), timeout=8)
    except Exception:
        pass


def broadcast_tg_alert_sync(loot_type: str, details: dict[str, Any]) -> None:
    """Non-blockingly fires alerts from synchronous logger functions."""
    try:
        loop = asyncio.get_running_loop()
        if not loop.is_closed():
            task = loop.create_task(_send_alert_with_timeout(loot_type, details))
            _background_tasks.add(task)
            task.add_done_callback(_background_tasks.discard)
    except RuntimeError:
        try:
            asyncio.run(_send_alert_with_timeout(loot_type, details))
        except Exception:
            pass


def _sanitize_segment(raw: str, fallback: str) -> str:
    cleaned = _SCHEME_RE.sub("", str(raw or "")).replace("..", "")
    cleaned = _SAFE_NAME_RE.sub("_", cleaned).strip("._")
    return cleaned[:80] or fallback


def _coerce_status(raw_status: Any, default: int = 200) -> int:
    if isinstance(raw_status, bool):
        return default
    try:
        return int(raw_status)
    except (TypeError, ValueError):
        return default


def _has_verified_findings(payload: dict[str, Any]) -> bool:
    for key in ("findings", "verified_findings", "frames"):
        val = payload.get(key)
        if isinstance(val, list) and len(val) > 0:
            return True
    shared = payload.get("shared_context")
    if isinstance(shared, dict):
        for key in ("findings", "verified_findings"):
            val = shared.get(key)
            if isinstance(val, list) and len(val) > 0:
                return True
    return False


def save_session_loot(
    target: str,
    endpoint: str,
    finding_type: str,
    status: int,
    headers: dict[str, Any] | None,
    body: str,
    extra_loot: dict[str, Any] | None = None,
    *,
    force: bool = False,
) -> dict[str, Any] | None:
    status_code = _coerce_status(status, default=200)
    allowed, reason = should_persist_loot(
        finding_type,
        status_code,
        body,
        extra_loot,
        force=force,
    )
    if not allowed:
        print(
            f"\033[93m[~] Skipped artifact persistence [{finding_type}] on {endpoint}: {reason}\033[0m",
            flush=True,
        )
        return None

    os.makedirs(LOOT_DIR, exist_ok=True)
    now = datetime.now()
    timestamp = now.strftime("%Y%m%d_%H%M%S")
    micro_tag = f"{now.microsecond:06d}"

    safe_target = _sanitize_segment(target, "target")
    safe_endpoint = _sanitize_segment(endpoint, "root")
    safe_finding = _sanitize_segment(finding_type, "finding")

    body_content = body if isinstance(body, str) else str(body or "")
    loot_hash = hashlib.sha256(body_content.encode("utf-8", errors="ignore")).hexdigest()
    short_hash = loot_hash[:8]

    base_filename = os.path.join(
        LOOT_DIR,
        f"{safe_target}_{safe_endpoint}_{safe_finding}_{timestamp}_{micro_tag}_{short_hash}",
    )

    html_filename = f"{base_filename}_session_loot.html"
    with open(html_filename, "w", encoding="utf-8") as f:
        f.write(f"<!-- TARGET: {target} -->\n")
        f.write(f"<!-- ENDPOINT: {endpoint} -->\n")
        f.write(f"<!-- FINDING: {finding_type} (HTTP {status_code}) -->\n")
        f.write(f"<!-- INTEGRITY_HASH_SHA256: {loot_hash} -->\n")
        f.write(f"<!-- TIMESTAMP: {timestamp} -->\n\n")
        f.write(body_content)

    normalized_headers = (
        {str(k): str(v) for k, v in headers.items()}
        if isinstance(headers, dict)
        else {}
    )
    clean_extra = (
        {k: v for k, v in extra_loot.items() if k not in {"body", "headers"}}
        if isinstance(extra_loot, dict)
        else {}
    )

    json_filename = f"{base_filename}_metadata.json"
    loot_payload = {
        "target": target,
        "endpoint": endpoint,
        "finding_type": finding_type,
        "status": status_code,
        "headers": normalized_headers,
        "integrity_hash": loot_hash,
        "extra_loot": clean_extra,
        "timestamp": timestamp,
        "saved_files": [html_filename, json_filename],
    }
    with open(json_filename, "w", encoding="utf-8") as f:
        json.dump(loot_payload, f, indent=4, default=str)

    broadcast_tg_alert_sync(f"Loot Persisted [{finding_type}]", loot_payload)
    print(
        f"\033[92m[+] LOOT PERSISTED: Saved artifacts -> {html_filename} & {json_filename} [SHA-256: {loot_hash[:16]}...]\033[0m",
        flush=True,
    )
    return loot_payload


def run(input_data: dict[str, Any]) -> dict[str, Any]:
    """ORION worker entry point for loot_logger."""
    payload = input_data if isinstance(input_data, dict) else {}
    target = str(payload.get("target") or payload.get("url") or "").strip()
    body = payload.get("body") if payload.get("body") is not None else payload.get("data")
    force = bool(payload.get("force", False))
    finding_type = str(payload.get("finding_type") or "ORION_ARTIFACT")

    if not target and body is None:
        return {
            "status": "skipped",
            "module": "loot_logger",
            "reason": "No 'target' or 'body' provided in input_data.",
        }

    if not force and not _has_verified_findings(payload) and finding_type.upper() in NON_VERIFIED_FINDING_TYPES:
        return {
            "status": "skipped",
            "module": "loot_logger",
            "persisted": False,
            "reason": "No verified findings in payload (pass force=True to persist).",
            "saved_files": [],
            "integrity_hash": None,
            "record": None,
        }

    explicit_extra = payload.get("extra_loot") if isinstance(payload.get("extra_loot"), dict) else {}
    saved = save_session_loot(
        target=target or "target",
        endpoint=str(payload.get("endpoint") or "orion_exec"),
        finding_type=finding_type,
        status=_coerce_status(payload.get("status"), default=200),
        headers=payload.get("headers") if isinstance(payload.get("headers"), dict) else {},
        body=body if isinstance(body, str) else json.dumps(body, default=str),
        extra_loot=explicit_extra,
        force=force,
    )
    if saved is None:
        return {
            "status": "skipped",
            "module": "loot_logger",
            "persisted": False,
            "saved_files": [],
            "integrity_hash": None,
            "record": None,
        }
    return {
        "status": "completed",
        "module": "loot_logger",
        "persisted": True,
        "saved_files": saved["saved_files"],
        "integrity_hash": saved["integrity_hash"],
        "record": saved,
    }
