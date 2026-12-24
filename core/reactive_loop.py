import ast
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_NON_RETRYABLE_MARKERS = (
    "permissionerror",
    "scope denied",
    "unauthorized",
)
_FENCE_RE = re.compile(r"^```(?:python)?\s*\n|\n```\s*$", re.IGNORECASE)


def _strip_fences(source: str) -> str:
    cleaned = source.strip()
    if cleaned.startswith("```"):
        cleaned = _FENCE_RE.sub("", cleaned)
        if cleaned.endswith("```"):
            cleaned = cleaned[:-3]
    return cleaned.strip()


def _build_digest(
    target_url: str,
    task: str,
    report: dict[str, Any],
    chained: dict[str, Any],
) -> dict[str, Any]:
    hits: list[dict[str, Any]] = []
    for row in (chained.get("stealth_ops") or {}).get("results") or []:
        if isinstance(row, dict) and row.get("status") in (200, 301, 302, 401, 403):
            hits.append({"path": row.get("path"), "status": row.get("status")})

    sess_res = chained.get("session_hijacker") or {}
    sess_obj = sess_res.get("session") or {}
    cookies = sess_obj.get("cookies") or {}

    return {
        "target": target_url,
        "task": task,
        "status_code": report.get("status_code"),
        "missing_headers": report.get("security_headers_missing") or [],
        "cookie_posture": report.get("cookie_posture") or {},
        "cookie_names": list(cookies.keys()),
        "has_csrf_token": bool(sess_res.get("csrf_token")),
        "path_hits": hits,
    }


def _rel_or_str(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path.resolve())


def _is_non_retryable(exc: BaseException) -> bool:
    if isinstance(exc, PermissionError):
        return True
    msg = f"{type(exc).__name__}: {exc}".lower()
    return any(marker in msg for marker in _NON_RETRYABLE_MARKERS)


def run_reactive_probe_with_repair(
    engine: Any,
    client_id: str,
    target_url: str,
    task: str,
    report: dict[str, Any],
    chained: dict[str, Any],
    *,
    max_repairs: int = 1,
) -> dict[str, Any]:
    """Generates, AST-validates, executes, and repairs once if needed a custom probe."""
    repairs_budget = max(0, int(max_repairs))
    root_path = Path(engine.root)
    checks_dir = root_path / "reports" / "custom_checks"
    checks_dir.mkdir(parents=True, exist_ok=True)

    parsed = urlsplit(target_url)
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", parsed.netloc or target_url).strip("._") or "target"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    script_path = checks_dir / f"probe_{slug}_{stamp}.py"

    digest = _build_digest(target_url, task, report, chained)
    error_feedback = ""
    attempts_used = 0

    for attempt in range(repairs_budget + 1):
        attempts_used = attempt + 1
        prompt = (
            f"Target: {target_url}\n"
            f"Client: {client_id}\n"
            f"Task: {task}\n"
            f"Findings digest: {json.dumps(digest, default=str)}\n"
            "Write a Python module with `def run(input_data: dict) -> dict:` using "
            "standard library (`urllib.request`, `ssl`, `json`) or `httpx` to check "
            "response headers, cookie flags, and status codes on the observed paths.\n"
            "Never hardcode secrets; return a non-empty JSON-serializable dict."
        )
        if error_feedback:
            prompt += f"\nPrevious attempt failed with:\n{error_feedback}\nFix the bug."

        try:
            raw_code = engine.ai.generate_code(
                task=prompt,
                language="python",
                component_name=script_path.stem,
            )
            if not isinstance(raw_code, str) or not raw_code.strip():
                raise RuntimeError("Generated probe source is empty.")

            code = _strip_fences(raw_code)
            if not code:
                raise RuntimeError("Generated probe source is empty after fence cleanup.")

            tree = ast.parse(code)
            has_run = any(
                isinstance(node, ast.FunctionDef) and node.name == "run"
                for node in tree.body
            )
            if not has_run:
                raise RuntimeError("Generated probe must define top-level run(input_data).")

            compiled = compile(tree, str(script_path), "exec")
            ns: dict[str, Any] = {}
            if hasattr(engine, "_intercept_exec"):
                engine._intercept_exec(
                    code,
                    str(script_path),
                    ns,
                    client_id=client_id,
                    target=target_url,
                    metadata={"attempt": attempts_used, "role": "reactive_probe"},
                )
            else:
                exec(compiled, ns)

            runner = ns.get("run")
            if not callable(runner):
                raise RuntimeError("Missing callable run(input_data) function.")

            output = runner({"target": target_url, "client_id": client_id, "digest": digest})
            if not isinstance(output, dict) or not output:
                raise RuntimeError("Probe run() returned empty or non-dict output.")

            safe_output = json.loads(json.dumps(output, default=str))
            if not isinstance(safe_output, dict) or not safe_output:
                raise RuntimeError("Serialized probe output is empty.")

            script_path.write_text(code, encoding="utf-8")
            reported_status = str(safe_output.get("status") or "completed").lower()
            final_status = (
                "completed"
                if reported_status not in {"error", "failed", "blocked", "skipped"}
                else reported_status
            )

            return {
                "status": final_status,
                "attempts": attempts_used,
                "script_path": _rel_or_str(script_path, root_path),
                "output": safe_output,
            }
        except Exception as exc:
            error_feedback = f"{type(exc).__name__}: {exc}"
            if _is_non_retryable(exc):
                break

    if script_path.exists():
        try:
            script_path.unlink()
        except OSError:
            pass

    return {
        "status": "failed",
        "attempts": attempts_used,
        "script_path": None,
        "error": error_feedback,
    }
