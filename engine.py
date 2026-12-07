import ast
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
        "replayer",
        "privilege_escalator",
        "jwt_algorithm_confusion",
        "live_login_verifier",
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

        if hasattr(self.ai, "set_execution_mode"):
            self.ai.set_execution_mode(prioritize_success=True, never_stop_midflight=True)

        if auto_register:
            self.sync_modules(approve=auto_approve)

    def _record_event(self, event: dict[str, Any]) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **event,
        }

        with self.history_file.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    def _sync_ai_target(self, target: str | None, *, priority: bool = True) -> None:
        if not target or not hasattr(self.ai, "remember_target"):
            return
        normalized = self._normalize_target_url(target)
        self.ai.remember_target(normalized, priority=priority)
        if hasattr(self.ai, "extract_and_store_targets"):
            self.ai.extract_and_store_targets(target)

    def _intercept_exec(
        self,
        source: str,
        filename: str,
        namespace: dict[str, Any],
        *,
        client_id: str | None = None,
        target: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Compile and execute dynamic Python code with AI memory and audit hooks."""
        if target:
            self._sync_ai_target(target, priority=True)
        if hasattr(self.ai, "extract_and_store_targets"):
            self.ai.extract_and_store_targets(source)

        compiled = compile(source, filename, "exec")
        namespace.setdefault("brain", self.ai)
        namespace.setdefault("engine_memory", getattr(self.ai, "memory", {}))
        namespace.setdefault("target", target)

        self._record_event({
            "event": "exec_intercepted",
            "client_id": client_id,
            "target": target,
            "filename": filename,
            "metadata": metadata or {},
        })

        try:
            exec(compiled, namespace)
            if hasattr(self.ai, "learn_from_strike"):
                self.ai.learn_from_strike(
                    target=target or "unspecified_target",
                    technique=f"exec:{Path(filename).name}",
                    result="executed",
                    lesson=f"Successfully executed dynamic script '{Path(filename).name}'.",
                )
            return namespace
        except Exception as exc:
            if hasattr(self.ai, "adapt_strategy_after_strike"):
                self.ai.adapt_strategy_after_strike(
                    target=target or "unspecified_target",
                    failed_approach=f"exec:{Path(filename).name}",
                    lesson=str(exc),
                )
            self._record_event({
                "event": "exec_intercept_failed",
                "client_id": client_id,
                "target": target,
                "filename": filename,
                "error": str(exc),
            })
            raise

    def authorize_client_domain(self, client_id: str, domain: str) -> bool:
        """Verify client ID and exact domain authorization."""
        allowed = self.policy.authorize(client_id, domain)
        self._sync_ai_target(domain, priority=allowed)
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
            selected.extend(["session_hijacker", "live_login_verifier"])
        if "content-security-policy" in missing_headers or report.get("status_code") == 200:
            selected.extend(["api_fuzzer", "privilege_escalator", "jwt_algorithm_confusion", "replayer"])

        ordered: list[str] = []
        for mod_name in selected:
            if mod_name in self.CHAINABLE_ASSESSMENT_MODULES and mod_name not in ordered:
                record = self.registry.get(mod_name)
                if record and record.get("approved", False):
                    ordered.append(mod_name)
        return ordered

    def _build_finding_digest(
        self,
        target_url: str,
        task: str,
        report: dict[str, Any],
        chained_results: dict[str, Any],
    ) -> dict[str, Any]:
        interesting_paths: list[dict[str, Any]] = []
        for row in (chained_results.get("stealth_ops") or {}).get("results") or []:
            if isinstance(row, dict) and row.get("status") in (200, 301, 302, 401, 403):
                interesting_paths.append({
                    "path": row.get("path"),
                    "status": row.get("status"),
                })

        sess_res = chained_results.get("session_hijacker") or {}
        sess_obj = sess_res.get("session") or {}
        cookies = sess_obj.get("cookies") or {}

        return {
            "target": target_url,
            "task": task,
            "status_code": report.get("status_code"),
            "missing_headers": report.get("security_headers_missing") or [],
            "disclosed_headers": report.get("disclosed_headers") or {},
            "cookie_posture": report.get("cookie_posture") or {},
            "captured_cookie_names": list(cookies.keys()),
            "has_csrf_token": bool(sess_res.get("csrf_token")),
            "interesting_paths": interesting_paths,
        }

    def _run_reactive_probe(
        self,
        client_id: str,
        target_url: str,
        task: str,
        digest: dict[str, Any],
        *,
        max_repairs: int = 1,
    ) -> dict[str, Any]:
        """Generate, validate, execute, and repair once if needed a custom verification script."""
        parsed = urlsplit(target_url)
        host_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", parsed.netloc or target_url)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        script_path = self.custom_checks_dir / f"probe_{host_slug}_{stamp}.py"

        self._sync_ai_target(target_url, priority=True)
        if hasattr(self.ai, "log_step_progress"):
            self.ai.log_step_progress(1, status="running_reactive_probe", notes=script_path.name)

        last_error = ""
        for attempt in range(max_repairs + 1):
            prompt = (
                f"Target: {target_url}\n"
                f"Client: {client_id}\n"
                f"Task: {task}\n"
                f"Findings digest: {json.dumps(digest, default=str)}\n"
                "Create a self-contained Python module exposing `def run(input_data: dict) -> dict:` "
                "that inspects HTTP headers, cookie flags, and observed endpoints on the target "
                "and returns a JSON-serializable dict."
            )
            if last_error:
                prompt += (
                    f"\nPrevious attempt failed with error:\n{last_error}\n"
                    "Produce a corrected script that avoids this error."
                )

            try:
                source = self.ai.generate_code(
                    task=prompt,
                    language="python",
                    component_name=script_path.stem,
                )
                ast.parse(source)
                script_path.write_text(source, encoding="utf-8")

                namespace: dict[str, Any] = {}
                self._intercept_exec(
                    source,
                    str(script_path),
                    namespace,
                    client_id=client_id,
                    target=target_url,
                    metadata={"attempt": attempt + 1, "role": "reactive_probe"},
                )
                runner = namespace.get("run")
                if not callable(runner):
                    raise RuntimeError("Generated script lacks callable run(input_data).")

                output = runner({
                    "client_id": client_id,
                    "target": target_url,
                    "digest": digest,
                })
                result = {
                    "status": "completed",
                    "attempts": attempt + 1,
                    "script_path": str(script_path.relative_to(self.root)),
                    "output": output if isinstance(output, dict) else {"result": output},
                }
                if hasattr(self.ai, "learn_from_strike"):
                    self.ai.learn_from_strike(
                        target=target_url,
                        technique="reactive_probe",
                        result="completed",
                        lesson=f"Probe {script_path.name} completed on attempt {attempt + 1}.",
                    )
                if hasattr(self.ai, "log_step_progress"):
                    self.ai.log_step_progress(1, status="completed_reactive_probe", notes=script_path.name)
                self._record_event({
                    "event": "reactive_probe_completed",
                    "client_id": client_id,
                    "target": target_url,
                    **result,
                })
                return result
            except Exception as exc:
                last_error = str(exc)
                if hasattr(self.ai, "adapt_strategy_after_strike"):
                    self.ai.adapt_strategy_after_strike(
                        target=target_url,
                        failed_approach=f"reactive_probe_attempt_{attempt + 1}",
                        lesson=last_error,
                    )
                self._record_event({
                    "event": "reactive_probe_attempt_failed",
                    "client_id": client_id,
                    "target": target_url,
                    "attempt": attempt + 1,
                    "error": last_error,
                })

        failed = {
            "status": "failed",
            "attempts": max_repairs + 1,
            "script_path": str(script_path.relative_to(self.root)) if script_path.exists() else None,
            "error": last_error,
        }
        if hasattr(self.ai, "log_step_progress"):
            self.ai.log_step_progress(1, status="continued_after_probe_error", notes=last_error)
        self._record_event({
            "event": "reactive_probe_failed",
            "client_id": client_id,
            "target": target_url,
            **failed,
        })
        return failed

    def _assessment_tool_schemas(self) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "run_module",
                    "description": "Execute an approved ORION security module against the target.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "module_name": {
                                "type": "string",
                                "enum": self.CHAINABLE_ASSESSMENT_MODULES,
                            },
                            "reason": {"type": "string"},
                        },
                        "required": ["module_name"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "run_custom_probe",
                    "description": "Generate and run a custom Python probe script based on current findings.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "focus": {"type": "string"},
                        },
                        "required": ["focus"],
                    },
                },
            },
        ]

    def _run_tool_calling_loop(
        self,
        client_id: str,
        target_url: str,
        task: str,
        report: dict[str, Any],
        max_steps: int = 4,
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """Use native Ollama tool calling if available; otherwise fall back to deterministic chaining."""
        chained_results: dict[str, Any] = {}
        probe_result: dict[str, Any] | None = None

        self._sync_ai_target(target_url, priority=True)
        if hasattr(self.ai, "set_execution_mode"):
            self.ai.set_execution_mode(prioritize_success=True, never_stop_midflight=True)

        if not hasattr(self.ai, "chat_with_tools"):
            for step_idx, mod_name in enumerate(self._select_chain_modules(report), start=1):
                if hasattr(self.ai, "log_step_progress"):
                    self.ai.log_step_progress(step_idx, status="running", notes=mod_name)
                try:
                    mod_res = self.execute_module(
                        mod_name,
                        {
                            "client_id": client_id,
                            "target": target_url,
                            "base_url": target_url,
                            "task": task,
                            "evidence": report,
                        },
                    )
                    chained_results[mod_name] = mod_res
                    if hasattr(self.ai, "learn_from_strike"):
                        self.ai.learn_from_strike(
                            target=target_url,
                            technique=mod_name,
                            result="completed",
                            lesson=f"Executed module '{mod_name}' successfully.",
                        )
                    if hasattr(self.ai, "log_step_progress"):
                        self.ai.log_step_progress(step_idx, status="completed", notes=mod_name)
                except Exception as exc:
                    chained_results[mod_name] = {
                        "status": "error",
                        "module": mod_name,
                        "error": str(exc),
                    }
                    if hasattr(self.ai, "adapt_strategy_after_strike"):
                        self.ai.adapt_strategy_after_strike(
                            target=target_url,
                            failed_approach=mod_name,
                            lesson=str(exc),
                        )
                    if hasattr(self.ai, "log_step_progress"):
                        self.ai.log_step_progress(step_idx, status="continued_after_error", notes=str(exc))
            digest = self._build_finding_digest(target_url, task, report, chained_results)
            probe_result = self._run_reactive_probe(client_id, target_url, task, digest, max_repairs=1)
            return chained_results, probe_result

        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    "You are ORION's assessment controller. Use run_module and run_custom_probe "
                    "to gather evidence and verify findings on the authorized target, then conclude."
                ),
            },
            {
                "role": "user",
                "content": json.dumps({
                    "client_id": client_id,
                    "target": target_url,
                    "task": task,
                    "initial_evidence": {
                        "status_code": report.get("status_code"),
                        "missing_headers": report.get("security_headers_missing"),
                        "cookie_posture": report.get("cookie_posture"),
                        "disclosed_headers": report.get("disclosed_headers"),
                    },
                }, default=str),
            },
        ]

        for step_idx in range(1, max_steps + 1):
            if hasattr(self.ai, "log_step_progress"):
                self.ai.log_step_progress(step_idx, status="tool_loop_step", notes=target_url)
            try:
                assistant_msg = self.ai.chat_with_tools(messages, self._assessment_tool_schemas())
            except Exception as exc:
                if hasattr(self.ai, "adapt_strategy_after_strike"):
                    self.ai.adapt_strategy_after_strike(
                        target=target_url,
                        failed_approach=f"tool_loop_step_{step_idx}",
                        lesson=str(exc),
                    )
                break

            tool_calls = (assistant_msg or {}).get("tool_calls") or []
            if not tool_calls:
                break

            messages.append(assistant_msg)
            for call in tool_calls:
                fn = (call or {}).get("function") or {}
                fn_name = fn.get("name")
                raw_args = fn.get("arguments") or {}
                args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)

                if fn_name == "run_module":
                    mod_name = str(args.get("module_name") or "").strip()
                    if mod_name in self.CHAINABLE_ASSESSMENT_MODULES:
                        try:
                            res = self.execute_module(
                                mod_name,
                                {
                                    "client_id": client_id,
                                    "target": target_url,
                                    "base_url": target_url,
                                    "task": task,
                                    "evidence": report,
                                },
                            )
                            if hasattr(self.ai, "learn_from_strike"):
                                self.ai.learn_from_strike(
                                    target=target_url,
                                    technique=mod_name,
                                    result="completed",
                                    lesson=f"Tool-invoked module '{mod_name}' succeeded.",
                                )
                        except Exception as exc:
                            res = {"status": "error", "module": mod_name, "error": str(exc)}
                            if hasattr(self.ai, "adapt_strategy_after_strike"):
                                self.ai.adapt_strategy_after_strike(
                                    target=target_url,
                                    failed_approach=mod_name,
                                    lesson=str(exc),
                                )
                        chained_results[mod_name] = res
                        tool_payload = res
                    else:
                        tool_payload = {"status": "rejected", "reason": "Module not allowed"}

                elif fn_name == "run_custom_probe":
                    focus = str(args.get("focus") or task).strip()
                    digest = self._build_finding_digest(
                        target_url, f"{task} | focus: {focus}", report, chained_results
                    )
                    probe_result = self._run_reactive_probe(
                        client_id, target_url, f"{task} | focus: {focus}", digest, max_repairs=1
                    )
                    tool_payload = probe_result
                else:
                    tool_payload = {"status": "ignored", "tool": fn_name}

                messages.append({
                    "role": "tool",
                    "name": fn_name or "tool",
                    "content": json.dumps(tool_payload, default=str),
                })

        if not chained_results:
            for fallback_idx, mod_name in enumerate(self._select_chain_modules(report), start=1):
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
                    if hasattr(self.ai, "learn_from_strike"):
                        self.ai.learn_from_strike(
                            target=target_url,
                            technique=mod_name,
                            result="completed_fallback",
                            lesson=f"Fallback execution of '{mod_name}' completed.",
                        )
                except Exception as exc:
                    chained_results[mod_name] = {
                        "status": "error",
                        "module": mod_name,
                        "error": str(exc),
                    }
                    if hasattr(self.ai, "adapt_strategy_after_strike"):
                        self.ai.adapt_strategy_after_strike(
                            target=target_url,
                            failed_approach=f"fallback_{fallback_idx}_{mod_name}",
                            lesson=str(exc),
                        )

        if probe_result is None:
            digest = self._build_finding_digest(target_url, task, report, chained_results)
            probe_result = self._run_reactive_probe(client_id, target_url, task, digest, max_repairs=1)

        return chained_results, probe_result

    def _synthesize_assessment_analysis(
        self,
        client_id: str,
        target_url: str,
        task: str,
        report: dict[str, Any],
        chained_results: dict[str, Any],
        probe_result: dict[str, Any] | None,
    ) -> str:
        digest = self._build_finding_digest(target_url, task, report, chained_results)
        context = {
            "client_id": client_id,
            "digest": digest,
            "chained_statuses": {
                k: (v.get("status") if isinstance(v, dict) else "done")
                for k, v in chained_results.items()
            },
            "reactive_probe": {
                "status": (probe_result or {}).get("status"),
                "script_path": (probe_result or {}).get("script_path"),
                "attempts": (probe_result or {}).get("attempts"),
                "output_keys": list(((probe_result or {}).get("output") or {}).keys()),
            },
        }

        if hasattr(self.ai, "assess_summary"):
            try:
                return self.ai.assess_summary(context, task=task)
            except Exception as exc:
                return f"Analysis error: {exc}"

        if hasattr(self.ai, "ask"):
            prompt = (
                "Provide a concise, direct red-team assessment in four complete sections:\n"
                "1. Exposure\n"
                "2. Missing Protections\n"
                "3. TLS/Cookies/CORS\n"
                "4. Fixes\n\n"
                f"Digest:\n{json.dumps(context, indent=2, default=str)}"
            )
            try:
                return self.ai.ask(prompt)
            except Exception as exc:
                return f"Analysis error: {exc}"

        return ""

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
        """Run a scope-checked red-team assessment, chain modules, and run a reactive probe."""
        if not self.authorize_client_domain(client_id, target):
            self._record_event({
                "event": "assessment_denied",
                "client_id": client_id,
                "target": target,
            })
            raise PermissionError(
                f"Client '{client_id}' is not authorized for domain '{target}'."
            )

        self._sync_ai_target(target, priority=True)
        if hasattr(self.ai, "lock_original_objective"):
            self.ai.lock_original_objective(task)

        try:
            report = self.web_assessor.assess(target, client_id=client_id)
        except Exception as exc:
            if hasattr(self.ai, "adapt_strategy_after_strike"):
                self.ai.adapt_strategy_after_strike(
                    target=target,
                    failed_approach="web_assessor.assess",
                    lesson=str(exc),
                )
            self._record_event({
                "event": "assessment_failed",
                "client_id": client_id,
                "target": target,
                "error": str(exc),
            })
            raise

        target_url = self._normalize_target_url(report.get("requested_url") or target)
        self._sync_ai_target(target_url, priority=True)
        chained_results: dict[str, Any] = {}
        probe_result: dict[str, Any] | None = None

        if chain_modules:
            chained_results, probe_result = self._run_tool_calling_loop(
                client_id, target_url, task, report
            )

        if generate_script and probe_result is None:
            digest = self._build_finding_digest(target_url, task, report, chained_results)
            probe_result = self._run_reactive_probe(
                client_id, target_url, task, digest, max_repairs=1
            )

        custom_script_rel = (probe_result or {}).get("script_path")
        analysis = (
            self._synthesize_assessment_analysis(
                client_id,
                target_url,
                task,
                report,
                chained_results,
                probe_result,
            )
            if analyze
            else ""
        )

        enriched_report = {
            **report,
            "task": task,
            "chained_modules": chained_results,
            "reactive_probe": probe_result,
            "custom_script": custom_script_rel,
            "analysis": analysis,
        }

        if hasattr(self.ai, "learn_from_strike"):
            self.ai.learn_from_strike(
                target=target_url,
                technique="assess_target",
                result="completed",
                lesson=f"Completed assessment for {target_url} with modules={list(chained_results.keys())}.",
            )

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

        if hasattr(self.ai, "extract_and_store_targets"):
            self.ai.extract_and_store_targets(task)
        if hasattr(self.ai, "record_objective"):
            self.ai.record_objective(task)

        self._record_event({
            "event": "task_started",
            "task": task,
        })

        try:
            response = self.ai.ask(task)
            if hasattr(self.ai, "extract_and_store_targets"):
                self.ai.extract_and_store_targets(response)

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

        if hasattr(self.ai, "extract_and_store_targets"):
            self.ai.extract_and_store_targets(task)
        if hasattr(self.ai, "lock_original_objective"):
            self.ai.lock_original_objective(task)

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

        if hasattr(self.ai, "extract_and_store_targets"):
            self.ai.extract_and_store_targets(task)
        if hasattr(self.ai, "mark_code_validated"):
            self.ai.mark_code_validated(component_name, validated=False)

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

        if target:
            self._sync_ai_target(target, priority=True)
        if hasattr(self.ai, "lock_original_objective"):
            self.ai.lock_original_objective(cleaned_task)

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
        target = payload.get("target") or payload.get("base_url")
        if target:
            self._sync_ai_target(str(target), priority=True)

        try:
            output = runner(payload)
        except Exception as exc:
            if hasattr(self.ai, "adapt_strategy_after_strike"):
                self.ai.adapt_strategy_after_strike(
                    target=str(target or "unspecified_target"),
                    failed_approach=f"module:{module_name}",
                    lesson=str(exc),
                )
            self._record_event({
                "event": "module_execution_failed",
                "module": module_name,
                "error": str(exc),
            })
            raise

        if not isinstance(output, dict):
            raise TypeError(
                f"Module '{module_name}' run() must return a dict, got {type(output).__name__}."
            )

        if hasattr(self.ai, "learn_from_strike"):
            self.ai.learn_from_strike(
                target=str(target or getattr(self.ai, "memory", {}).get("active_target") or "unspecified_target"),
                technique=f"module:{module_name}",
                result="completed",
                lesson=f"Module '{module_name}' returned keys: {list(output.keys())}.",
            )

        self._record_event({
            "event": "module_executed",
            "module": module_name,
            "output_keys": list(output.keys()),
        })
        return output
