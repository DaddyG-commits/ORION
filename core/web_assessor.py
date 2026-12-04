import ast
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit


def build_midflight_digest(target_url: str, task: str, report: dict[str, Any], chained: dict[str, Any]) -> dict[str, Any]:
    stealth_hits = []
    stealth_res = chained.get("stealth_ops") or {}
    for item in stealth_res.get("results") or []:
        if isinstance(item, dict) and item.get("status") in (200, 301, 302, 401, 403):
            stealth_hits.append({"path": item.get("path"), "status": item.get("status")})

    session_res = chained.get("session_hijacker") or {}
    session_obj = session_res.get("session") or {}
    cookies_dict = session_obj.get("cookies") or {}

    return {
        "target": target_url,
        "task": task,
        "status_code": report.get("status_code"),
        "missing_headers": report.get("security_headers_missing") or [],
        "cookie_posture": report.get("cookie_posture") or {},
        "captured_cookie_names": list(cookies_dict.keys()),
        "has_csrf_token": bool(session_res.get("csrf_token")),
        "interesting_paths": stealth_hits,
    }


def should_run_midflight_script(digest: dict[str, Any]) -> bool:
    has_cookies = bool(digest.get("captured_cookie_names")) or (digest.get("cookie_posture") or {}).get("cookies_seen", 0) > 0
    has_csrf = bool(digest.get("has_csrf_token"))
    has_interesting_path = any(p.get("path") == "/admin" and p.get("status") == 200 for p in (digest.get("interesting_paths") or []))
    return has_cookies or has_csrf or has_interesting_path


def run_midflight_custom_probe(
    engine: Any,
    client_id: str,
    target_url: str,
    task: str,
    digest: dict[str, Any],
) -> dict[str, Any]:
    checks_dir: Path = Path(engine.root) / "reports" / "custom_checks"
    checks_dir.mkdir(parents=True, exist_ok=True)
    parsed = urlsplit(target_url)
    host_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", parsed.netloc or target_url)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    script_path = checks_dir / f"midflight_{host_slug}_{stamp}.py"

    prompt = (
        f"Target: {target_url}\n"
        f"Task: {task}\n"
        f"Findings digest: {digest}\n"
        "Write a safe, read-only Python verification script using httpx or urllib.request "
        "that checks response headers, status codes, and cookie/CSRF behavior on the target "
        "and returns a JSON-serializable dict from run(input_data: dict) -> dict."
    )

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

    output = runner({"target": target_url, "client_id": client_id, "digest": digest})
    return {
        "script_path": str(script_path.relative_to(engine.root)),
        "output": output if isinstance(output, dict) else {"result": output},
    }
