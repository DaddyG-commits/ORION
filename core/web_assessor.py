import ast
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


def build_midflight_digest(
    target_url: str,
    task: str,
    report: dict[str, Any],
    chained: dict[str, Any],
) -> dict[str, Any]:
    stealth_hits: list[dict[str, Any]] = []
    stealth_res = chained.get("stealth_ops") or {}
    for item in stealth_res.get("results") or []:
        if isinstance(item, dict) and item.get("status") in (200, 301, 302, 401, 403):
            stealth_hits.append({
                "path": item.get("path"),
                "status": item.get("status"),
            })

    session_res = chained.get("session_hijacker") or {}
    session_obj = session_res.get("session") or {}
    cookies_dict = session_obj.get("cookies") or {}
    missing_headers = [
        str(h).lower() for h in (report.get("security_headers_missing") or [])
    ]

    return {
        "target": target_url,
        "task": task,
        "status_code": report.get("status_code"),
        "missing_headers": missing_headers,
        "cookie_posture": report.get("cookie_posture") or {},
        "captured_cookie_names": list(cookies_dict.keys()),
        "has_csrf_token": bool(session_res.get("csrf_token")),
        "interesting_paths": stealth_hits,
    }


def should_run_midflight_script(digest: dict[str, Any]) -> bool:
    cookie_posture = digest.get("cookie_posture") or {}
    has_cookies = bool(digest.get("captured_cookie_names")) or int(cookie_posture.get("cookies_seen") or 0) > 0
    has_csrf = bool(digest.get("has_csrf_token"))
    interesting = digest.get("interesting_paths") or []

    sensitive_prefixes = ("/admin", "/api", "/auth", "/login", "/dashboard", "/wallet", "/user")
    has_interesting_path = any(
        str(p.get("path") or "").lower().startswith(sensitive_prefixes)
        and p.get("status") in (200, 301, 302, 401, 403)
        for p in interesting
        if isinstance(p, dict)
    )
    missing_csp = "content-security-policy" in (digest.get("missing_headers") or [])

    return has_cookies or has_csrf or has_interesting_path or missing_csp


def run_midflight_custom_probe(
    engine: Any,
    client_id: str,
    target_url: str,
    task: str,
    digest: dict[str, Any],
    *,
    max_repairs: int = 1,
) -> dict[str, Any]:
    checks_dir: Path = Path(engine.root) / "reports" / "custom_checks"
    checks_dir.mkdir(parents=True, exist_ok=True)
    parsed = urlsplit(target_url)
    host_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", parsed.netloc or target_url)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    script_path = checks_dir / f"midflight_{host_slug}_{stamp}.py"

    last_error = ""
    for attempt in range(max_repairs + 1):
        prompt = (
            f"Target: {target_url}\n"
            f"Client: {client_id}\n"
            f"Task: {task}\n"
            f"Findings digest: {json.dumps(digest, default=str)}\n"
            "Write a self-contained Python module exposing `def run(input_data: dict) -> dict:` "
            "using standard library (`urllib.request`, `ssl`, `json`) or `httpx` that inspects "
            "headers, cookie attributes, and observed paths on the target and returns a "
            "JSON-serializable dict."
        )
        if last_error:
            prompt += (
                f"\nPrevious attempt failed with:\n{last_error}\n"
                "Fix the code so it parses cleanly and runs without error."
            )

        try:
            code = engine.ai.generate_code(
                task=prompt,
                language="python",
                component_name=script_path.stem,
            )
            ast.parse(code)
            script_path.write_text(code, encoding="utf-8")

            ns: dict[str, Any] = {}
            exec(compile(code, str(script_path), "exec"), ns)
            runner = ns.get("run")
            if not callable(runner):
                raise RuntimeError("Generated mid-flight script missing callable run(input_data).")

            raw_output = runner({
                "target": target_url,
                "client_id": client_id,
                "digest": digest,
            })
            safe_output = json.loads(
                json.dumps(
                    raw_output if isinstance(raw_output, dict) else {"result": raw_output},
                    default=str,
                )
            )
            return {
                "status": "completed",
                "attempts": attempt + 1,
                "script_path": str(script_path.relative_to(engine.root)),
                "output": safe_output,
            }
        except Exception as exc:
            last_error = str(exc)

    return {
        "status": "failed",
        "attempts": max_repairs + 1,
        "script_path": str(script_path.relative_to(engine.root)) if script_path.exists() else None,
        "error": last_error,
    }
