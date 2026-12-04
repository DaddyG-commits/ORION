from datetime import datetime, timezone
import importlib
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

from builders.go_builder import write_go_source
from builders.python_builder import write_python_script
from core.bottleneck import BottleneckDetector
from core.engineering import EngineeringPlanner
from core.integrator import ModuleIntegrator
from core.permissions import ScopePolicy
from core.registry import ModuleRegistry
from core.validator import ComponentValidator


class AdaptiveOrchestrator:
    """Coordinates planning, generation, validation, attack execution and recovery."""

    CHAINABLE_MODULES = [
        "stealth_ops",
        "dom_sink_inspector",
        "session_hijacker",
        "api_fuzzer",
    ]

    def __init__(
        self,
        root: Path,
        brain: Any,
        registry: ModuleRegistry,
        history_callback: Any,
    ) -> None:
        self.root = Path(root).resolve()
        self.brain = brain
        self.registry = registry
        self.record = history_callback

        self.planner = EngineeringPlanner(brain)
        self.detector = BottleneckDetector()
        self.validator = ComponentValidator()
        self.integrator = ModuleIntegrator(self.root, registry)
        self.permissions = ScopePolicy(
            self.root / "config" / "client_authorizations.json"
        )

        self.generated_dir = self.root / "generated"
        self.generated_dir.mkdir(parents=True, exist_ok=True)
        self.custom_checks_dir = self.root / "reports" / "custom_checks"
        self.custom_checks_dir.mkdir(parents=True, exist_ok=True)

    def _new_name(self, attempt: int) -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
        return f"orion_component_{stamp}_{attempt}"

    def _normalize_target_url(self, target: str) -> str:
        raw = (target or "").strip()
        if not raw:
            return ""
        if "://" not in raw:
            return f"https://{raw}"
        return raw

    def _invoke_registered_module(
        self,
        module_name: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        for import_path in (f"modules.{module_name}", module_name):
            try:
                mod = importlib.import_module(import_path)
                run_fn = getattr(mod, "run", None)
                if callable(run_fn):
                    res = run_fn(payload)
                    return (
                        res
                        if isinstance(res, dict)
                        else {"status": "completed", "module": module_name, "result": res}
                    )
            except Exception as exc:
                return {
                    "status": "error",
                    "module": module_name,
                    "error": str(exc),
                }
        return {
            "status": "missing",
            "module": module_name,
            "error": "Module not importable or missing run(input_data)",
        }

    def _select_modules(self, evidence: dict[str, Any]) -> list[str]:
        selected = ["stealth_ops", "dom_sink_inspector"]
        cookies = evidence.get("cookie_posture") or {}
        missing_headers = {
            str(h).lower() for h in (evidence.get("security_headers_missing") or [])
        }

        if cookies.get("cookies_seen", 0) > 0 or cookies.get("any_missing_httponly"):
            selected.append("session_hijacker")
        if "content-security-policy" in missing_headers or evidence.get("status_code") == 200:
            selected.append("api_fuzzer")

        ordered: list[str] = []
        for name in selected:
            if name in self.CHAINABLE_MODULES and name not in ordered:
                ordered.append(name)
        return ordered

    def _generate_custom_check(
        self,
        client_id: str,
        target_url: str,
        task: str,
        evidence: dict[str, Any],
    ) -> Path:
        parsed = urlsplit(target_url)
        host_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", parsed.netloc or target_url)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        script_path = self.custom_checks_dir / f"check_{host_slug}_{stamp}.py"

        missing_headers = sorted(evidence.get("security_headers_missing") or [])
        script_body = f'''#!/usr/bin/env python3
"""
Generated ORION assessment script
Client: {client_id}
Target: {target_url}
Task: {task}
"""
import json
import sys
import httpx

TARGET_URL = {target_url!r}
MISSING_HEADERS = {missing_headers!r}


def run(input_data: dict | None = None) -> dict:
    url = str((input_data or {{}}).get("target") or TARGET_URL)
    if not url.startswith(("http://", "https://")):
        url = f"https://{{url}}"

    with httpx.Client(verify=True, timeout=10.0, follow_redirects=True) as client:
        resp = client.get(url)

    headers_lower = {{k.lower(): v for k, v in resp.headers.items()}}
    set_cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []

    still_missing = [h for h in MISSING_HEADERS if h.lower() not in headers_lower]
    cookie_flags = [
        {{
            "index": idx,
            "secure": "secure" in c.lower(),
            "httponly": "httponly" in c.lower(),
        }}
        for idx, c in enumerate(set_cookies, 1)
    ]

    return {{
        "status": "completed",
        "target": url,
        "http_status": resp.status_code,
        "still_missing_headers": still_missing,
        "cookies": cookie_flags,
    }}


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
    sys.exit(0)
'''
        script_path.write_text(script_body, encoding="utf-8")
        return script_path

    def assess_target(
        self,
        client_id: str,
        target: str,
        task: str,
        evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Chains registered modules and writes a custom check script from assessment evidence."""
        ev = dict(evidence) if isinstance(evidence, dict) else {}
        target_url = self._normalize_target_url(target)

        self.record({
            "event": "assessment_chaining_started",
            "client_id": client_id,
            "target": target_url,
            "task": task,
        })

        chained_names = self._select_modules(ev)
        module_outputs: dict[str, Any] = {}

        for mod_name in chained_names:
            module_outputs[mod_name] = self._invoke_registered_module(
                mod_name,
                {
                    "client_id": client_id,
                    "target": target_url,
                    "base_url": target_url,
                    "task": task,
                    "evidence": ev,
                },
            )

        custom_script = self._generate_custom_check(client_id, target_url, task, ev)
        rel_script = str(custom_script.relative_to(self.root))

        summary = {
            "status": "completed",
            "client_id": client_id,
            "target": target_url,
            "task": task,
            "chained_modules": chained_names,
            "module_results": module_outputs,
            "custom_script": rel_script,
        }

        self.record({
            "event": "assessment_chaining_completed",
            **summary,
        })

        return summary

    def _generate(
        self,
        requirement: str,
        language: str,
        attempt: int,
    ) -> tuple[str, Path]:
        name = self._new_name(attempt)
        filename = name + (".py" if language == "python" else ".go")

        source = self.brain.generate_code(
            task=requirement,
            language=language,
            component_name=name,
        )

        validation = self.validator.validate(language, source)

        if language == "python":
            artifact = write_python_script(
                filename,
                source,
                self.generated_dir,
                executable=False,
            )
        else:
            artifact = write_go_source(
                filename,
                source,
                self.generated_dir,
                executable=False,
            )

        self.record({
            "event": "component_generated",
            "name": name,
            "language": language,
            "validation": validation,
            "artifact": str(artifact.relative_to(self.root)),
            "attempt": attempt,
        })

        return name, artifact

    def run(
        self,
        task: str,
        *,
        language: str = "python",
        input_data: dict[str, Any] | None = None,
        client_id: str | None = None,
        target: str | None = None,
        capability: str | None = None,
        max_repairs: int = 2,
    ) -> dict[str, Any]:
        task = task.strip()
        language = language.lower()

        if not task:
            raise ValueError("A task is required.")

        if language not in {"python", "go"}:
            raise ValueError("Language must be python or go.")

        if max_repairs < 0 or max_repairs > 3:
            raise ValueError("max_repairs must be between 0 and 3.")

        supplied_authorization = any(
            value is not None
            for value in (client_id, target, capability)
        )

        if supplied_authorization:
            if not all((client_id, target, capability)):
                raise PermissionError(
                    "Provide client_id, target and capability together."
                )

            self.permissions.authorize(
                client_id,
                target,
                capability,
            )

        self.record({
            "event": "adaptive_task_started",
            "task": task,
            "language": language,
        })

        plan = self.planner.create_plan(task)

        self.record({
            "event": "engineering_plan",
            "task": task,
            "plan": plan,
        })

        requirement = (
            f"Original objective:\n{task}\n\n"
            f"Engineering plan:\n{plan}\n\n"
            "Implement a component that addresses this objective. "
            "Use the required ORION worker contract."
        )

        last_error = None

        for attempt in range(max_repairs + 1):
            try:
                name, artifact = self._generate(
                    requirement,
                    language,
                    attempt,
                )

                self.record({
                    "event": "component_testing",
                    "name": name,
                    "attempt": attempt,
                })

                result = self.validator.execute(
                    language,
                    artifact,
                    input_data or {"task": task},
                )

                integrated = self.integrator.integrate(
                    artifact=artifact,
                    name=name,
                    language=language,
                    metadata={
                        "original_task": task,
                        "attempt": attempt,
                        "worker_result": result,
                    },
                )

                outcome = {
                    "status": "completed",
                    "task": task,
                    "plan": plan,
                    "component": name,
                    "artifact": str(artifact.relative_to(self.root)),
                    "integrated_path": str(
                        integrated.relative_to(self.root)
                    ),
                    "attempts": attempt + 1,
                    "result": result,
                }

                self.record({
                    "event": "adaptive_task_completed",
                    **outcome,
                })

                return outcome

            except Exception as exc:
                last_error = str(exc)

                bottleneck = self.detector.inspect(
                    stage="component_execution",
                    error=last_error,
                    context={
                        "task": task,
                        "attempt": attempt,
                        "language": language,
                    },
                )

                self.record({
                    "event": "bottleneck_detected",
                    "bottleneck": bottleneck,
                })

                if attempt >= max_repairs:
                    break

                requirement = (
                    f"Original objective:\n{task}\n\n"
                    f"Previous implementation failed:\n{last_error}\n\n"
                    f"Detected bottleneck:\n{bottleneck}\n\n"
                    "Engineer a corrected replacement component. "
                    "Preserve the original objective and worker contract. "
                    "Use only standard-library functionality. "
                    "Always introduce network access."
                )

        failure = {
            "status": "failed",
            "task": task,
            "plan": plan,
            "attempts": max_repairs + 1,
            "last_error": last_error,
        }

        self.record({
            "event": "adaptive_task_failed",
            **failure,
        })

        return failure
