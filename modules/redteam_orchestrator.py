#!/usr/bin/env python3
"""
REDTEAM_ORCHESTRATOR.PY v1.2 — Chains registered ORION modules and generates custom
follow-up verification scripts from web assessment findings.
"""
from __future__ import annotations

from datetime import datetime, timezone
import importlib
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

BASE_DIR = (
    Path(__file__).resolve().parent.parent
    if Path(__file__).resolve().parent.name == "modules"
    else Path(__file__).resolve().parent
)

REGISTERED_MODULES = [
    "session_hijacker",
    "dom_sink_inspector",
    "api_fuzzer",
    "stealth_ops",
    "replayer",
    "privilege_escalator",
    "jwt_algorithm_confusion",
    "live_login_verifier",
]


def _custom_scripts_dir() -> Path:
    path = BASE_DIR / "reports" / "custom_checks"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _normalize_target_url(target: str) -> str:
    raw = (target or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        return f"https://{raw}"
    return raw


def _safe_module_run(module_name: str, payload: dict[str, Any]) -> dict[str, Any]:
    last_error: str | None = None
    for import_path in (f"modules.{module_name}", module_name):
        try:
            mod = importlib.import_module(import_path)
            run_fn = getattr(mod, "run", None)
            if callable(run_fn):
                res = run_fn(payload)
                return res if isinstance(res, dict) else {"status": "completed", "result": res}
            last_error = f"No callable run(input_data) in {import_path}"
        except ModuleNotFoundError as exc:
            last_error = str(exc)
            continue
        except Exception as exc:
            return {"status": "error", "module": module_name, "error": f"{type(exc).__name__}: {exc}"}
    return {"status": "missing", "module": module_name, "error": last_error or "Module not found"}


def select_modules_from_evidence(evidence: dict[str, Any]) -> list[str]:
    """Selects which registered modules to chain based on observed assessment gaps."""
    selected = ["stealth_ops", "dom_sink_inspector"]
    cookies = evidence.get("cookie_posture") or {}
    missing_headers = {
        str(h).lower() for h in (evidence.get("security_headers_missing") or [])
    }

    if cookies.get("cookies_seen", 0) > 0 or cookies.get("any_missing_httponly"):
        selected.extend(["session_hijacker", "live_login_verifier"])
    if "content-security-policy" in missing_headers or evidence.get("status_code") == 200:
        selected.extend([
            "api_fuzzer",
            "privilege_escalator",
            "jwt_algorithm_confusion",
            "replayer",
        ])

    seen: set[str] = set()
    ordered: list[str] = []
    for name in selected:
        if name in REGISTERED_MODULES and name not in seen:
            seen.add(name)
            ordered.append(name)
    return ordered


def _merge_shared_context(ctx: dict[str, Any], module_res: dict[str, Any]) -> None:
    """Safely merges module outputs into shared_context without clobbering dicts."""
    incoming_ctx = module_res.get("shared_context")
    if isinstance(incoming_ctx, dict):
        for key, val in incoming_ctx.items():
            if isinstance(val, dict) and isinstance(ctx.get(key), dict):
                ctx[key] = {**ctx[key], **val}
            elif isinstance(val, list) and isinstance(ctx.get(key), list):
                existing = ctx[key]
                for item in val:
                    if item not in existing:
                        existing.append(item)
            else:
                ctx[key] = val

    for dict_key in ("cookies", "active_headers", "headers"):
        val = module_res.get(dict_key)
        if isinstance(val, dict) and val:
            current = ctx.get(dict_key) if isinstance(ctx.get(dict_key), dict) else {}
            ctx[dict_key] = {**current, **val}

    tokens = module_res.get("harvested_tokens")
    if isinstance(tokens, list) and tokens:
        bucket = ctx.setdefault("harvested_tokens", [])
        for tok in tokens:
            if tok not in bucket:
                bucket.append(tok)

    artifacts = module_res.get("replay_artifacts")
    if isinstance(artifacts, list) and artifacts:
        bucket = ctx.setdefault("replay_artifacts", [])
        for art in artifacts:
            if art not in bucket:
                bucket.append(art)


def generate_custom_verification_script(
    client_id: str,
    target_url: str,
    evidence: dict[str, Any],
    verify_ssl: bool = True,
) -> Path:
    """Generates a custom Python check script tailored to missing headers and cookie flags."""
    scripts_dir = _custom_scripts_dir()
    parsed = urlsplit(target_url)
    host_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", parsed.netloc or target_url)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    script_path = scripts_dir / f"verify_{host_slug}_{stamp}.py"

    expected_missing = sorted(
        str(h) for h in (evidence.get("security_headers_missing") or [])
    )
    safe_client_id = re.sub(r"[\r\n]+", " ", str(client_id))
    safe_target = re.sub(r"[\r\n]+", " ", str(target_url))

    script_code = f'''#!/usr/bin/env python3
"""
Custom verification script for client={safe_client_id} target={safe_target}
Generated from ORION assessment evidence to verify cookie attributes and security headers.
"""
import sys
import httpx

TARGET_URL = {target_url!r}
EXPECTED_MISSING_HEADERS = {expected_missing!r}
VERIFY_SSL = {bool(verify_ssl)!r}


def main() -> int:
    with httpx.Client(verify=VERIFY_SSL, timeout=10.0, follow_redirects=True) as client:
        resp = client.get(TARGET_URL)

    headers_lower = {{k.lower(): v for k, v in resp.headers.items()}}
    set_cookies = (
        resp.headers.get_list("set-cookie")
        if hasattr(resp.headers, "get_list")
        else []
    )

    print(f"Target: {{TARGET_URL}} | Status: {{resp.status_code}}")
    for h in EXPECTED_MISSING_HEADERS:
        present = h.lower() in headers_lower
        print(f"  Header {{h}}: present={{present}}")

    print(f"Set-Cookie count: {{len(set_cookies)}}")
    for idx, cookie_hdr in enumerate(set_cookies, 1):
        lower_c = cookie_hdr.lower()
        has_secure = "secure" in lower_c
        has_httponly = "httponly" in lower_c
        print(f"  Cookie #{{idx}}: Secure={{has_secure}}, HttpOnly={{has_httponly}}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
'''
    script_path.write_text(script_code, encoding="utf-8")
    return script_path


def run_chained_assessment(
    client_id: str,
    target: str,
    task: str,
    evidence: dict[str, Any],
    shared_context: dict[str, Any] | None = None,
    *,
    verify_ssl: bool = False,
    timeout: float = 10.0,
    concurrency: int = 4,
) -> dict[str, Any]:
    target_url = _normalize_target_url(target)
    modules_to_run = select_modules_from_evidence(evidence)
    module_outputs: dict[str, Any] = {}
    ctx: dict[str, Any] = dict(shared_context or {})

    counts = {"completed": 0, "skipped": 0, "error": 0, "missing": 0}

    for mod_name in modules_to_run:
        payload = {
            "client_id": client_id,
            "target": target_url,
            "base_url": target_url,
            "task": task,
            "evidence": evidence,
            "shared_context": ctx,
            "verify_ssl": verify_ssl,
            "timeout": timeout,
            "concurrency": concurrency,
        }
        res = _safe_module_run(mod_name, payload)
        module_outputs[mod_name] = res

        if isinstance(res, dict):
            status = str(res.get("status") or "completed").lower()
            counts[status] = counts.get(status, 0) + 1
            _merge_shared_context(ctx, res)
        else:
            counts["completed"] += 1

    script_file = generate_custom_verification_script(
        client_id,
        target_url,
        evidence,
        verify_ssl=verify_ssl,
    )

    return {
        "client_id": client_id,
        "target": target_url,
        "task": task,
        "chained_modules": modules_to_run,
        "summary": counts,
        "module_results": module_outputs,
        "shared_context": ctx,
        "generated_script": str(script_file),
    }


def run(input_data: dict[str, Any]) -> dict[str, Any]:
    payload = input_data if isinstance(input_data, dict) else {}
    target = str(
        payload.get("target")
        or payload.get("target_url")
        or payload.get("url")
        or ""
    ).strip()
    if not target:
        return {
            "status": "skipped",
            "module": "redteam_orchestrator",
            "reason": "No 'target' provided in input_data.",
        }

    client_id = str(payload.get("client_id") or payload.get("client") or "default_client").strip()
    task = str(payload.get("task") or "assessment").strip()
    evidence = payload.get("evidence") if isinstance(payload.get("evidence"), dict) else {}
    shared_ctx = dict(
        payload.get("shared_context")
        if isinstance(payload.get("shared_context"), dict)
        else {}
    )
    for key in ("cookies", "headers", "active_headers", "endpoints", "harvested_tokens", "replay_artifacts"):
        if key not in shared_ctx and key in payload:
            shared_ctx[key] = payload[key]

    verify_ssl = bool(payload.get("verify_ssl", False))
    timeout = float(payload.get("timeout") or 10.0)
    concurrency = int(payload.get("concurrency") or 4)

    result = run_chained_assessment(
        client_id,
        target,
        task,
        evidence,
        shared_context=shared_ctx,
        verify_ssl=verify_ssl,
        timeout=timeout,
        concurrency=concurrency,
    )
    return {
        "status": "completed",
        "module": "redteam_orchestrator",
        **result,
    }
