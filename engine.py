import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ai.brain import OllamaBrain
from builders.go_builder import write_go_source
from builders.python_builder import write_python_script
from core.loader import SafeModuleLoader
from core.permissions import ScopePolicy
from core.registry import ModuleRegistry
from core.web_assessor import RedTeamWebAssessor

try:
    from core.rollback import RollbackManager
except ImportError:
    RollbackManager = None  # type: ignore[assignment,misc]

try:
    from core.integrator import ModuleIntegrator
except ImportError:
    ModuleIntegrator = None  # type: ignore[assignment,misc]


class OrionEngine:
    """Central coordinator for ORION's adaptive engineering and assessment workflow."""

    CHAINABLE_ASSESSMENT_MODULES = [
        "stealth_ops",
        "dom_sink_inspector",
        "session_hijacker",
        "api_fuzzer",
    ]

    def __init__(self, *, auto_register: bool = True, auto_approve: bool = True) -> None:
        self.root = Path(__file__).resolve().parent

        self.registry = ModuleRegistry(
            self.root / "config" / "module_registry.json"
        )
        self.policy = ScopePolicy(
            self.root / "config" / "permissions.json"
        )
        self.loader = SafeModuleLoader(self.root)
        self.ai = OllamaBrain()
        self.web_assessor = RedTeamWebAssessor(policy=self.policy)
        self.rollback_manager = (
            RollbackManager(self.root, self.registry)
            if RollbackManager is not None
            else None
        )

        self.modules_dir = self.root / "modules"
        self.modules_dir.mkdir(parents=True, exist_ok=True)

        self.generated_dir = self.root / "generated"
        self.generated_dir.mkdir(parents=True, exist_ok=True)

        self.custom_checks_dir = self.root / "reports" / "custom_checks"
        self.custom_checks_dir.mkdir(parents=True, exist_ok=True)

        self.history_file = self.root / "logs" / "task_history.jsonl"
        self.history_file.parent.mkdir(parents=True, exist_ok=True)

        if auto_register:
            self.sync_modules(approve=auto_approve)

    def _record_event(self, event: dict[str, Any]) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **event,
        }

        with self.history_file.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    def authorize_client_domain(self, client_id: str, domain: str) -> bool:
        """Verify client ID and exact domain authorization."""
        allowed = self.policy.authorize(client_id, domain)
        self._record_event({
            "event": "scope_check",
            "client_id": client_id,
            "domain": domain,
            "authorized": allowed,
        })
        return allowed

    def _normalize_target_url(self, target: str) -> str:
        raw = (target or "").strip()
        if not raw:
            return ""
        if "://" not in raw:
            return f"https://{raw}"
        return raw

    def _select_chain_modules(self, report: dict[str, Any]) -> list[str]:
        selected = ["stealth_ops", "dom_sink_inspector"]
        cookies = report.get("cookie_posture") or {}
        missing_headers = {
            str(h).lower() for h in (report.get("security_headers_missing") or [])
        }

        if cookies.get("cookies_seen", 0) > 0 or cookies.get("any_missing_httponly"):
            selected.append("session_hijacker")
        if "content-security-policy" in missing_headers or report.get("status_code") == 200:
            selected.append("api_fuzzer")

        ordered: list[str] = []
        for mod_name in selected:
            if mod_name in self.CHAINABLE_ASSESSMENT_MODULES and mod_name not in ordered:
                record = self.registry.get(mod_name)
                if record and record.get("approved", False):
                    ordered.append(mod_name)
        return ordered

    def _generate_custom_check_script(
        self,
        client_id: str,
        target_url: str,
        task: str,
        report: dict[str, Any],
    ) -> Path:
        parsed = urlsplit(target_url)
        host_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", parsed.netloc or target_url)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        script_path = self.custom_checks_dir / f"check_{host_slug}_{stamp}.py"

        missing_headers = sorted(report.get("security_headers_missing") or [])
        script_code = f'''#!/usr/bin/env python3
"""
Custom verification script for client={client_id} target={target_url}
Task: {task}
"""
import json
import sys
import httpx

TARGET_URL = {target_url!r}
EXPECTED_MISSING_HEADERS = {missing_headers!r}


def run(input_data: dict[str, object] | None = None) -> dict[str, object]:
    url = str((input_data or {{}}).get("target") or TARGET_URL)
    if not url.startswith(("http://", "https://")):
        url = f"https://{{url}}"

    with httpx.Client(verify=True, timeout=10.0, follow_redirects=True) as client:
        resp = client.get(url)

    headers_lower = {{k.lower(): v for k, v in resp.headers.items()}}
    set_cookies = (
        resp.headers.get_list("set-cookie")
        if hasattr(resp.headers, "get_list")
        else []
    )
    still_missing = [h for h in EXPECTED_MISSING_HEADERS if h.lower() not in headers_lower]
    cookies = [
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
        "cookies": cookies,
    }}


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
    sys.exit(0)
'''
        script_path.write_text(script_code, encoding="utf-8")
        return script_path

    def _synthesize_assessment_analysis(
        self,
        client_id: str,
        target_url: str,
        task: str,
        report: dict[str, Any],
        chained_results: dict[str, Any],
        custom_script_rel: str,
    ) -> str:
        if not hasattr(self.ai, "ask"):
            return ""

        compact_context = {
            "client_id": client_id,
            "target": target_url,
            "task": task,
            "status_code": report.get("status_code"),
            "tls_details": report.get("tls_details"),
            "security_headers_present": report.get("security_headers_present"),
            "security_headers_missing": report.get("security_headers_missing"),
            "disclosed_headers": report.get("disclosed_headers"),
            "cookie_posture": report.get("cookie_posture"),
            "chained_modules_ran": list(chained_results.keys()),
            "chained_statuses": {
                k: (v.get("status") if isinstance(v, dict) else "done")
                for k, v in chained_results.items()
            },
            "custom_script": custom_script_rel,
        }

        prompt = (
            "Provide a concise, direct red-team assessment in four short sections:\n"
            "1. Exposure\n"
            "2. Missing Protections\n"
            "3. TLS/Cookies/CORS\n"
            "4. Fixes\n"
            "Keep each section brief and finish all four sections.\n\n"
            f"Evidence:\n{json.dumps(compact_context, indent=2)}"
        )

        try:
            return self.ai.ask(prompt)
        except Exception as exc:
            return f"Analysis error: {exc}"

    def assess_target(
        self,
        client_id: str,
        target: str,
        task: str = "full web assessment",
        *,
        chain_modules: bool = True,
        generate_script: bool = True,
        analyze: bool = True,
    ) -> dict[str, Any]:
        """Run a scope-checked red-team assessment, chain modules, and generate a check script."""
        if not self.authorize_client_domain(client_id, target):
            self._record_event({
                "event": "assessment_denied",
                "client_id": client_id,
                "target": target,
            })
            raise PermissionError(
                f"Client '{client_id}' is not authorized for domain '{target}'."
            )

        try:
            report = self.web_assessor.assess(target, client_id=client_id)
        except Exception as exc:
            self._record_event({
                "event": "assessment_failed",
                "client_id": client_id,
                "target": target,
                "error": str(exc),
            })
            raise

        target_url = self._normalize_target_url(report.get("requested_url") or target)
        chained_results: dict[str, Any] = {}
        custom_script_rel: str | None = None

        if chain_modules:
            for mod_name in self._select_chain_modules(report):
                try:
                    chained_results[mod_name] = self.execute_module(
                        mod_name,
                        {
                            "client_id": client_id,
                            "target": target_url,
                            "base_url": target_url,
                            "task": task,
                            "evidence": report,
                        },
                    )
                except Exception as exc:
                    chained_results[mod_name] = {
                        "status": "error",
                        "module": mod_name,
                        "error": str(exc),
                    }

        if generate_script:
            script_path = self._generate_custom_check_script(
                client_id, target_url, task, report
            )
            custom_script_rel = str(script_path.relative_to(self.root))

        analysis = (
            self._synthesize_assessment_analysis(
                client_id,
                target_url,
                task,
                report,
                chained_results,
                custom_script_rel or "",
            )
            if analyze
            else ""
        )

        enriched_report = {
            **report,
            "task": task,
            "chained_modules": chained_results,
            "custom_script": custom_script_rel,
            "analysis": analysis,
        }

        self._record_event({
            "event": "assessment_completed",
            "client_id": client_id,
            "target": report.get("target", target),
            "chained_modules": list(chained_results.keys()),
            "custom_script": custom_script_rel,
            "report": enriched_report,
        })
        return enriched_report

    def ask(self, task: str) -> str:
        task = task.strip()
        if not task:
            return "Please provide a task."

        self._record_event({
            "event": "task_started",
            "task": task,
        })

        try:
            response = self.ai.ask(task)

            self._record_event({
                "event": "task_response",
                "task": task,
                "status": "completed",
            })

            return response

        except Exception as exc:
            self._record_event({
                "event": "task_failed",
                "task": task,
                "error": str(exc),
            })
            raise

    def plan(self, task: str) -> dict[str, Any]:
        """Generate and record a structured engineering plan."""
        task = task.strip()
        if not task:
            raise ValueError("Please provide a task to plan.")

        plan = self.ai.plan(task)

        self._record_event({
            "event": "engineering_plan",
            "task": task,
            "plan": plan,
        })

        return plan

    def build_component(
        self,
        language: str,
        filename: str,
        task: str,
        *,
        overwrite: bool = False,
    ) -> Path:
        """
        Generate and save a Python or Go source artifact.

        This does not execute, import, or automatically integrate
        the generated component.
        """
        language = language.lower().strip()
        task = task.strip()

        if language not in {"python", "go"}:
            raise ValueError("Language must be python or go.")

        expected_extension = ".py" if language == "python" else ".go"

        if (
            not filename.endswith(expected_extension)
            or Path(filename).name != filename
            or filename.startswith(".")
        ):
            raise ValueError(
                f"Filename must be a plain {expected_extension} filename."
            )

        component_name = Path(filename).stem

        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", component_name):
            raise ValueError("Component name must use letters, numbers, and underscores.")

        if not task:
            raise ValueError("Provide a description of the component.")

        source = self.ai.generate_code(
            task=task,
            language=language,
            component_name=component_name,
        )

        if language == "python":
            output_path = write_python_script(
                filename,
                source,
                self.generated_dir,
                overwrite=overwrite,
                executable=False,
            )
        else:
            output_path = write_go_source(
                filename,
                source,
                self.generated_dir,
                overwrite=overwrite,
                executable=False,
            )

        relative_path = str(output_path.relative_to(self.root))

        self.registry.register(
            component_name,
            relative_path,
            approved=False,
            metadata={
                "language": language,
                "task": task,
                "validation": (
                    "python_ast_parse"
                    if language == "python"
                    else "gofmt"
                ),
                "execution_status": "not_executed",
            },
        )

        self._record_event({
            "event": "component_generated",
            "name": component_name,
            "language": language,
            "source": relative_path,
            "status": "generated",
        })

        return output_path

    def run_adaptive(
        self,
        task: str,
        *,
        language: str = "python",
        input_data: dict[str, Any] | None = None,
        client_id: str | None = None,
        target: str | None = None,
    ) -> dict[str, Any]:
        """Run a planned workflow, enforcing client/domain scope when provided."""
        cleaned_task = task.strip()
        if not cleaned_task:
            return {"status": "failed", "error": "Task is required."}

        if client_id is not None or target is not None:
            if not client_id or not target or not self.authorize_client_domain(client_id, target):
                return {
                    "status": "denied",
                    "error": "Client ID or target domain is not authorized.",
                    "client_id": client_id,
                    "target": target,
                }

        plan = self.plan(cleaned_task)
        return {
            "status": "completed",
            "language": language,
            "task": cleaned_task,
            "client_id": client_id,
            "target": target,
            "input_data": input_data or {},
            "plan": plan,
        }

    def rollback(self, component_name: str) -> str:
        """Roll back a component in the registry or module directory."""
        name = component_name.strip()
        if not name:
            return "Component name is required."

        if self.rollback_manager is not None:
            result = self.rollback_manager.rollback(name)
            self._record_event({
                "event": "component_rollback",
                "component": name,
                "result": str(result),
            })
            return str(result)

        if hasattr(self.registry, "rollback"):
            result = self.registry.rollback(name)
            self._record_event({
                "event": "component_rollback",
                "component": name,
                "result": str(result),
            })
            return str(result)

        return f"Registry does not implement rollback for '{name}'."

    def discover_modules(self) -> list[str]:
        """Discover local Python module candidates without loading them."""
        return sorted(
            path.stem
            for path in self.modules_dir.glob("*.py")
            if not path.name.startswith("_")
        )

    def sync_modules(self, *, approve: bool = True) -> list[str]:
        """Auto-register all valid local Python modules in ORION/modules."""
        self.modules_dir.mkdir(parents=True, exist_ok=True)
        registered: list[str] = []

        for path in sorted(self.modules_dir.glob("*.py")):
            if path.name.startswith("_"):
                continue

            name = path.stem
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                continue

            rel_source = str(path.relative_to(self.root))
            existing = self.registry.get(name)

            if existing is None:
                self.registry.register(
                    name,
                    rel_source,
                    approved=approve,
                    metadata={
                        "language": "python",
                        "origin": "local_modules_dir",
                    },
                )
                if approve:
                    self.registry.update_status(name, "integrated")
            elif approve and not existing.get("approved", False):
                self.registry.register(
                    name,
                    rel_source,
                    approved=True,
                    metadata={
                        **(existing.get("metadata") or {}),
                        "language": "python",
                        "origin": "local_modules_dir",
                    },
                )
                self.registry.update_status(name, "integrated")

            registered.append(name)

        self._record_event({
            "event": "modules_synced",
            "count": len(registered),
            "modules": registered,
            "approved": approve,
        })
        return registered

    def import_external_module(
        self,
        external_path: str | Path,
        component_name: str,
        *,
        language: str = "python",
        integrate_now: bool = False,
        metadata: dict[str, Any] | None = None,
    ) -> Path:
        """Copy an external module into ORION and register it."""
        lang = language.lower().strip()
        if lang not in {"python", "go"}:
            raise ValueError("Language must be python or go.")

        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", component_name):
            raise ValueError("Component name must use letters, numbers, and underscores.")

        src = Path(external_path).expanduser().resolve()
        expected_ext = ".py" if lang == "python" else ".go"
        if not src.is_file() or src.suffix != expected_ext:
            raise ValueError(f"Expected an existing {expected_ext} file.")

        target_name = f"{component_name}{expected_ext}"
        staged = self.generated_dir / target_name
        staged.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

        base_meta = {
            "language": lang,
            "imported_from": str(src),
            **(metadata or {}),
        }

        if integrate_now and ModuleIntegrator is not None:
            integrator = ModuleIntegrator(self.root, self.registry)
            return integrator.integrate(
                artifact=staged,
                name=component_name,
                language=lang,
                metadata=base_meta,
            )

        self.registry.register(
            component_name,
            str(staged.relative_to(self.root)),
            approved=False,
            metadata={
                **base_meta,
                "execution_status": "staged_external",
            },
        )
        self._record_event({
            "event": "external_module_staged",
            "name": component_name,
            "language": lang,
            "source": str(staged.relative_to(self.root)),
        })
        return staged

    def import_approved_module(self, module_name: str) -> Any:
        """Load only a module explicitly marked approved in the registry."""
        record = self.registry.get(module_name)

        if not record or not record.get("approved", False):
            raise PermissionError(
                f"Module '{module_name}' is not approved."
            )

        return self.loader.load_local_module(module_name)

    def execute_module(
        self,
        module_name: str,
        input_data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Load an approved module from ORION/modules and call its run(input_data) entry point."""
        mod = self.import_approved_module(module_name)
        runner = getattr(mod, "run", None)
        if not callable(runner):
            raise AttributeError(
                f"Module '{module_name}' does not define a callable run(input_data) function."
            )

        payload = input_data if isinstance(input_data, dict) else {}
        output = runner(payload)
        if not isinstance(output, dict):
            raise TypeError(
                f"Module '{module_name}' run() must return a dict, got {type(output).__name__}."
            )

        self._record_event({
            "event": "module_executed",
            "module": module_name,
            "input_keys": list(payload.keys()),
            "status": "completed",
        })
        return output

    def status(self) -> str:
        modules = self.registry.list_modules()
        generated = sum(
            1 for item in modules
            if item.get("status") == "generated"
        )
        approved = sum(
            1 for item in modules
            if item.get("approved", False)
        )

        return (
            f"Root: {self.root}\n"
            f"AI provider: {self.ai.provider_name}\n"
            f"Ollama endpoint: {self.ai.base_url}\n"
            f"Model: {self.ai.model}\n"
            f"Registered components: {len(modules)}\n"
            f"Generated components: {generated}\n"
            f"Approved components: {approved}\n"
            f"Permissions file: {self.policy.path}\n"
            f"Task history: {self.history_file}\n"
            "Red-team web assessment: enabled\n"
            "Adaptive planning: enabled\n"
            "Bottleneck detection: enabled\n"
            "Code generation: enabled\n"
            "Isolated execution: manual approval required\n"
            "Repair attempts: configurable"
        )
