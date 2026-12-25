import ast
import hashlib
import inspect
import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from ai.brain import OllamaBrain
from builders.go_builder import write_go_source
from builders.python_builder import write_python_script
from core.loader import SafeModuleLoader
from core.permissions import ScopePolicy
from core.registry import ModuleRegistry
from core.web_assessor import RedTeamWebAssessor
from memory.knowledge_store import OrionKnowledgeStore

try:
    from modules.transport import SecureTransport
except ImportError:
    SecureTransport = None  # type: ignore[assignment,misc]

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
        "websocket_hijacker",
        "keyharvester",
        "session_pool",
        "session_hijacker",
        "api_fuzzer",
        "replayer",
        "privilege_escalator",
        "jwt_algorithm_confusion",
        "live_login_verifier",
    ]

    _STACK_TRACE_MARKERS = (
        "fatal error:",
        "uncaught runtimeexception",
        "stack trace:",
        "illuminate\\support\\facades",
        "traceback (most recent call last)",
    )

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
        self.integrator = (
            ModuleIntegrator(self.root, self.registry)
            if ModuleIntegrator is not None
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

        self._install_transport_feedback_hook()

        if auto_register:
            self.sync_modules(approve=auto_approve)

    @staticmethod
    def _log(message: str) -> None:
        print(message, flush=True)

    @staticmethod
    def _file_sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _extract_module_version_literal(path: Path) -> int | None:
        """Read an explicit integer __version__ or VERSION literal from a module if present."""
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except Exception:
            return None

        for node in tree.body:
            if isinstance(node, ast.Assign):
                targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
                if any(t in ("__version__", "VERSION", "MODULE_VERSION") for t in targets):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, int):
                        return node.value.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                if node.target.id in ("__version__", "VERSION", "MODULE_VERSION"):
                    val = getattr(node.value, "value", None)
                    if isinstance(val, int):
                        return val
        return None

    def _compute_module_version(
        self,
        mod_file: Path,
        file_hash: str,
        existing_record: dict[str, Any] | None,
    ) -> int:
        """Determine accurate module version without clobbering unchanged registry entries."""
        explicit_ver = self._extract_module_version_literal(mod_file)
        if explicit_ver is not None and explicit_ver > 0:
            return explicit_ver

        if isinstance(existing_record, dict):
            prev_ver_raw = existing_record.get("version")
            try:
                prev_ver = int(prev_ver_raw)
            except (TypeError, ValueError):
                prev_ver = 0

            prev_hash = existing_record.get("sha256") or existing_record.get("hash")
            if prev_ver > 0:
                if not prev_hash or prev_hash == file_hash:
                    return prev_ver
                return prev_ver + 1

        return 1

    def _record_event(self, event: dict[str, Any]) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **event,
        }

        with self.history_file.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    def _install_transport_feedback_hook(self) -> None:
        """Wrap SecureTransport telemetry/response hooks so transport outcomes feed AI memory."""
        if SecureTransport is None:
            return
        if getattr(SecureTransport, "_orion_feedback_hooked", False):
            return

        engine_ref = self
        orig_request_sync = getattr(SecureTransport, "request_sync", None)
        if callable(orig_request_sync):
            def _wrapped_request_sync(self_transport: Any, method: str, path: str = "/", *args: Any, **kwargs: Any) -> Any:
                res = orig_request_sync(self_transport, method, path, *args, **kwargs)
                try:
                    status_code = (
                        res.get("status_code") if isinstance(res, dict)
                        else getattr(res, "status_code", None)
                    )
                    base_url = getattr(self_transport, "base_url", None) or getattr(self_transport, "target_url", None)
                    engine_ref._feed_transport_observation(
                        target=str(base_url or ""),
                        method=str(method),
                        path=str(path),
                        status_code=status_code,
                    )
                except Exception:
                    pass
                return res

            SecureTransport.request_sync = _wrapped_request_sync  # type: ignore[method-assign]
            SecureTransport._orion_feedback_hooked = True  # type: ignore[attr-defined]

    def _feed_transport_observation(
        self,
        *,
        target: str,
        method: str,
        path: str,
        status_code: Any,
    ) -> None:
        if not target or not hasattr(self.ai, "memory") or not isinstance(self.ai.memory, dict):
            return
        obs = self.ai.memory.setdefault("transport_observations", {})
        if not isinstance(obs, dict):
            obs = {}
            self.ai.memory["transport_observations"] = obs
        bucket = obs.setdefault(target, {"status_counts": {}, "recent_paths": []})
        code_key = str(status_code if status_code is not None else "unknown")
        counts = bucket.setdefault("status_counts", {})
        counts[code_key] = int(counts.get(code_key, 0)) + 1
        recent = bucket.setdefault("recent_paths", [])
        entry = f"{method.upper()} {path} -> {code_key}"
        if entry not in recent:
            recent.append(entry)
            bucket["recent_paths"] = recent[-25:]

    def _collect_recent_loot_artifacts(self, limit: int = 8) -> list[dict[str, Any]]:
        """Read recent metadata JSON files from loot_output/ and evidence dir so AI sees real loot."""
        artifacts: list[dict[str, Any]] = []
        loot_dir = Path(os.getenv("ORION_LOOT_DIR", str(self.root / "loot_output")))
        if not loot_dir.is_absolute():
            loot_dir = self.root / loot_dir
        ev_raw = os.getenv("ORION_EVIDENCE_DIR") or os.getenv("NEXUS_EVIDENCE_DIR") or "orion_evidence"
        ev_dir = Path(ev_raw)
        if not ev_dir.is_absolute():
            ev_dir = self.root / ev_dir

        candidates: list[Path] = []
        for folder in (loot_dir, ev_dir):
            if folder.is_dir():
                candidates.extend(folder.glob("*.json"))

        candidates.sort(key=lambda p: p.stat().st_mtime if p.exists() else 0.0, reverse=True)
        for path in candidates[:limit]:
            try:
                data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(data, dict):
                    artifacts.append({
                        "path": str(path.relative_to(self.root)) if path.is_relative_to(self.root) else str(path),
                        "finding_type": data.get("finding_type") or data.get("module"),
                        "status": data.get("status"),
                        "findings_count": data.get("findings_count"),
                        "integrity_hash": data.get("integrity_hash"),
                    })
            except Exception:
                continue
        return artifacts

    def _feed_module_result_to_brain(
        self,
        module_name: str,
        target: str | None,
        result: dict[str, Any],
        shared_context: dict[str, Any] | None = None,
    ) -> None:
        """Push structured module output + loot/evidence metadata back into OllamaBrain memory."""
        if not hasattr(self.ai, "memory") or not isinstance(self.ai.memory, dict):
            return
        safe_result = result if isinstance(result, dict) else {"status": "error", "error": "non-dict result"}
        tgt = self._normalize_target_url(target or str(safe_result.get("target") or "")) or "unspecified"
        summary = self._summarize_evidence(safe_result)
        loot_refs = self._collect_recent_loot_artifacts(limit=6)

        feedback_store = self.ai.memory.setdefault("module_feedback", {})
        if not isinstance(feedback_store, dict):
            feedback_store = {}
            self.ai.memory["module_feedback"] = feedback_store
        tgt_feedback = feedback_store.setdefault(tgt, {})
        tgt_feedback[module_name] = {
            "status": safe_result.get("status", "completed"),
            "summary": summary,
            "report_path": safe_result.get("report_path"),
            "saved_files": safe_result.get("saved_files") or [],
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }

        if loot_refs:
            self.ai.memory["loot_artifacts"] = loot_refs

        if tgt != "unspecified":
            endpoints: list[str] = []
            notes: list[str] = []
            for p in summary.get("interesting_paths") or []:
                if isinstance(p, dict) and p.get("path"):
                    endpoints.append(str(p["path"]))
            status_val = str(safe_result.get("status") or "completed")
            reason_val = str(safe_result.get("reason") or "")
            note = f"{module_name}:{status_val}" + (f"({reason_val})" if reason_val else "")
            notes.append(note[:160])
            if (endpoints or notes) and hasattr(self.ai, "update_attack_surface"):
                try:
                    self.ai.update_attack_surface(tgt, endpoints=endpoints, notes=notes)
                except Exception:
                    pass

        if isinstance(shared_context, dict):
            cookies = shared_context.get("cookies")
            if isinstance(cookies, dict) and cookies:
                state_bus = self.ai.memory.setdefault("campaign_state", {})
                if isinstance(state_bus, dict):
                    state_bus[tgt] = {
                        "cookie_names": list(cookies.keys()),
                        "has_content": bool(shared_context.get("content")),
                        "secrets_count": len(shared_context.get("secrets") or []),
                        "loot_count": len(loot_refs),
                    }

        try:
            if hasattr(self.ai, "_save_memory"):
                self.ai._save_memory()
        except Exception:
            pass

    def _record_knowledge_outcome(
        self,
        *,
        component_name: str,
        language: str,
        task: str,
        code: str,
        outcome_summary: str,
        attempt: int = 0,
        last_error: str = "",
        target: str | None = None,
    ) -> None:
        """Distill repair rules and record validated components when knowledge store is enabled."""
        kb = getattr(self.ai, "knowledge", None)
        if kb is None:
            return
        try:
            if attempt > 0 and last_error and hasattr(kb, "record_distilled_rule"):
                target_label = target or "target"
                kb.record_distilled_rule(
                    context=component_name,
                    error_text=last_error,
                    fix_summary=(
                        f"Resolved {component_name} on attempt {attempt + 1} for {target_label} "
                        f"with valid {language} output."
                    ),
                )
            if hasattr(kb, "record_validated_component"):
                kb.record_validated_component(
                    name=component_name,
                    language=language,
                    task=task,
                    code=code,
                    validation_passed=True,
                    outcome_summary=outcome_summary,
                )
        except Exception as exc:
            self._log(f"[engine] Knowledge store update skipped: {exc}")

    def _sync_ai_target(self, target: str | None, *, priority: bool = True) -> None:
        if not target or not hasattr(self.ai, "remember_target"):
            return
        normalized = self._normalize_target_url(target)
        self.ai.remember_target(normalized, priority=priority)
        if hasattr(self.ai, "extract_and_store_targets"):
            self.ai.extract_and_store_targets(target)

    @staticmethod
    def _build_shared_context(
        *,
        client_id: str | None = None,
        target_url: str | None = None,
        evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ev = evidence if isinstance(evidence, dict) else {}
        ctx: dict[str, Any] = {
            "client_id": client_id,
            "target": target_url,
            "cookies": dict(ev.get("cookies") or {}),
            "headers": dict(ev.get("headers") or {}),
            "harvested_tokens": [],
        }
        orion_user = os.getenv("ORION_USER_ID")
        orion_pass = os.getenv("ORION_PASS")
        if orion_user:
            ctx["orion_user_id"] = orion_user
        if orion_pass:
            ctx["orion_pass"] = orion_pass
        return ctx

    @staticmethod
    def _merge_module_context(shared_context: dict[str, Any], payload: Any) -> None:
        if not isinstance(payload, dict):
            return
        session = payload.get("session")
        if isinstance(session, dict):
            cookies = session.get("cookies")
            if isinstance(cookies, dict) and cookies:
                merged_cookies = dict(shared_context.get("cookies") or {})
                merged_cookies.update(cookies)
                shared_context["cookies"] = merged_cookies
            headers = session.get("headers")
            if isinstance(headers, dict) and headers:
                merged_headers = dict(shared_context.get("headers") or {})
                merged_headers.update(headers)
                shared_context["headers"] = merged_headers

        for key in ("content", "text", "data", "source_data"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                shared_context["content"] = val[:16000]
                break

        secrets = payload.get("secrets")
        if isinstance(secrets, list) and secrets:
            existing = list(shared_context.get("secrets") or [])
            for item in secrets:
                if item not in existing:
                    existing.append(item)
            shared_context["secrets"] = existing

        findings = payload.get("findings")
        if isinstance(findings, list) and findings:
            existing_f = list(shared_context.get("findings") or [])
            existing_f.extend(findings)
            shared_context["findings"] = existing_f[-50:]

    @classmethod
    def _has_stack_trace_leak(cls, payload: dict[str, Any]) -> bool:
        body = str(payload.get("body_sample") or "").lower()
        return any(marker in body for marker in cls._STACK_TRACE_MARKERS)

    @classmethod
    def _summarize_evidence(cls, payload: Any) -> dict[str, Any]:
        """Extract compact, concrete facts from module or probe outputs for subsequent steps."""
        if payload is None:
            return {"status": "error", "error": "NoneType", "raw_type": "NoneType"}
        if not isinstance(payload, dict):
            return {"raw_type": type(payload).__name__}

        summary: dict[str, Any] = {}
        for key in (
            "status",
            "status_code",
            "http_status",
            "csrf_token",
            "error",
            "reason",
            "artifact",
            "script_path",
            "report_path",
            "findings_count",
            "persisted",
        ):
            if payload.get(key) is not None:
                summary[key] = payload.get(key)

        if cls._has_stack_trace_leak(payload):
            summary["stack_trace_leak"] = True

        sess = payload.get("session")
        if isinstance(sess, dict) and isinstance(sess.get("cookies"), dict):
            cookie_names = list(sess["cookies"].keys())
            summary["cookie_names"] = cookie_names
            summary["cookie_formats"] = [
                "encrypted_json_iv_mac"
                if any(tok in str(sess["cookies"].get(name, "")) for tok in ("eyJpdiI", "%7B%22iv%22", '"iv"'))
                else "opaque_or_jwt"
                for name in cookie_names[:8]
            ]

        rows = payload.get("results")
        if isinstance(rows, list):
            hashes = {
                str(r.get("integrity_hash"))
                for r in rows
                if isinstance(r, dict) and r.get("integrity_hash")
            }
            if len(rows) >= 2 and len(hashes) == 1:
                summary["uniform_response_hash"] = next(iter(hashes))
            interesting = [
                {"path": r.get("path"), "status": r.get("status")}
                for r in rows[:20]
                if isinstance(r, dict) and r.get("status") in (200, 201, 204, 301, 302, 401, 403, 500)
            ]
            if interesting:
                summary["interesting_paths"] = interesting

        out = payload.get("output")
        if isinstance(out, dict) and out:
            summary["output_preview"] = json.dumps(out, default=str)[:800]

        return summary

    @staticmethod
    def _transport_prompt_hint(language: str = "python") -> str:
        lang = (language or "python").strip().lower()
        if lang == "go":
            return (
                "Read one JSON object from stdin, perform the check using Go standard-library "
                "net/http, inspect status codes, redirect targets, and Set-Cookie/Cookie structures, "
                "and write a single JSON object to stdout with no extra text."
            )
        return (
            "If `SecureTransport` is available in globals/namespace (not None), instantiate "
            "`SecureTransport(target)` inside a `try ... finally` block and close it cleanly "
            "(`close_sync()` in sync code, `await close()` in async code) so no coroutines leak. "
            "Prefer `resp.headers` or `resp.getheaders()` on `TransportResponse` rather than "
            "assuming `urllib`-only methods. "
            "Otherwise fall back to `urllib.request` / `httpx`. "
            "Never place `break` or `continue` outside an active `for` or `while` loop. "
            "Keep the code concise and self-contained (under ~90 lines). "
            "Inspect actual HTTP status codes, redirect locations, Set-Cookie headers, and cookie "
            "structure (e.g., encrypted iv/value/mac JSON vs. JWT) rather than assuming JWTs or "
            "treating HTTP 200 HTML shells as authenticated access. "
            "Expose `def run(input_data: dict) -> dict:` returning a non-empty JSON-serializable dict."
        )

    def generate_custom_script(self, *, target: str, instruction: str) -> dict[str, Any]:
        """Hook called by main.py when an attack prompt explicitly requests custom script generation."""
        target_url = self._normalize_target_url(target)
        return self.run_adaptive(
            task=f"Generate targeted verification script for {target_url}: {instruction}",
            language="python",
            input_data={"target": target_url, "instruction": instruction},
            max_repairs=1,
        )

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
        if SecureTransport is not None:
            namespace.setdefault("SecureTransport", SecureTransport)

        self._record_event({
            "event": "exec_intercepted",
            "client_id": client_id,
            "target": target,
            "filename": filename,
            "metadata": metadata or {},
        })

        self._log(f"[engine] Executing script {Path(filename).name}...")
        try:
            exec(compiled, namespace)
            self._log(f"[engine] Finished script {Path(filename).name}.")
            if hasattr(self.ai, "learn_from_strike"):
                self.ai.learn_from_strike(
                    target=target or "unspecified_target",
                    technique=f"exec:{Path(filename).name}",
                    result="executed",
                    lesson=f"Successfully executed dynamic script '{Path(filename).name}'.",
                )
            return namespace
        except Exception as exc:
            self._log(f"[engine] Script {Path(filename).name} failed: {exc}")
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

    def _execute_go_worker(
        self,
        go_path: Path,
        payload: dict[str, Any],
        *,
        target: str | None = None,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        """Compile a Go worker with `go build` and run it with JSON on stdin/stdout."""
        if not shutil.which("go"):
            return {
                "status": "skipped",
                "go_file": str(go_path.relative_to(self.root)),
                "reason": "Go toolchain ('go') not installed in environment.",
            }

        bin_path = go_path.with_suffix("")
        try:
            build_proc = subprocess.run(
                ["go", "build", "-o", str(bin_path), str(go_path)],
                cwd=str(self.root),
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            if build_proc.returncode != 0:
                err_msg = (build_proc.stderr or build_proc.stdout or "go build failed").strip()
                if hasattr(self.ai, "adapt_strategy_after_strike"):
                    self.ai.adapt_strategy_after_strike(
                        target=target or "unspecified_target",
                        failed_approach=f"go_build:{go_path.name}",
                        lesson=err_msg,
                    )
                return {
                    "status": "build_error",
                    "go_file": str(go_path.relative_to(self.root)),
                    "error": err_msg[-2000:],
                }

            run_proc = subprocess.run(
                [str(bin_path)],
                cwd=str(self.root),
                input=json.dumps(payload, default=str),
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            stdout_clean = (run_proc.stdout or "").strip()
            stderr_clean = (run_proc.stderr or "").strip()

            parsed_out: dict[str, Any] = {}
            if stdout_clean:
                try:
                    loaded = json.loads(stdout_clean)
                    parsed_out = loaded if isinstance(loaded, dict) else {"result": loaded}
                except json.JSONDecodeError:
                    parsed_out = {"raw_stdout": stdout_clean[-2000:]}

            result: dict[str, Any] = {
                "status": "completed" if run_proc.returncode == 0 else "non_zero_exit",
                "go_file": str(go_path.relative_to(self.root)),
                "returncode": run_proc.returncode,
                **parsed_out,
            }
            if stderr_clean:
                result["stderr"] = stderr_clean[-2000:]

            if hasattr(self.ai, "learn_from_strike"):
                self.ai.learn_from_strike(
                    target=target or "unspecified_target",
                    technique=f"go_worker:{go_path.name}",
                    result=result["status"],
                    lesson=f"Executed Go worker '{go_path.name}' (rc={run_proc.returncode}).",
                )
            return result
        except subprocess.TimeoutExpired:
            return {
                "status": "timeout",
                "go_file": str(go_path.relative_to(self.root)),
                "error": f"Go worker timed out after {timeout}s",
            }
        except Exception as exc:
            return {
                "status": "error",
                "go_file": str(go_path.relative_to(self.root)),
                "error": str(exc),
            }
        finally:
            try:
                if bin_path.exists():
                    bin_path.unlink()
            except OSError:
                pass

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
        probe_result: dict[str, Any] | None = None,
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

        digest: dict[str, Any] = {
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
        if isinstance(probe_result, dict) and probe_result:
            digest["previous_probe"] = {
                "status": probe_result.get("status"),
                "script_path": probe_result.get("script_path"),
                "error": probe_result.get("error"),
                "output_summary": self._summarize_evidence(probe_result),
            }
        return digest

    def _has_verified_findings(
        self,
        chained_results: dict[str, Any],
        probe_result: dict[str, Any] | None,
    ) -> bool:
        """Check whether modules or custom probes produced concrete findings rather than surface/error output."""
        for res in chained_results.values():
            if not isinstance(res, dict):
                continue
            status = str(res.get("status") or "").lower()
            if status in {"error", "failed", "skipped", "blocked", "skipped_codegen"}:
                continue
            if int(res.get("findings_count") or 0) > 0:
                return True
            if isinstance(res.get("findings"), list) and res["findings"]:
                return True
            if res.get("csrf_token"):
                return True

        if isinstance(probe_result, dict):
            p_status = str(probe_result.get("status") or "").lower()
            out = probe_result.get("output")
            if p_status == "completed" and isinstance(out, dict) and out:
                if int(out.get("findings_count") or 0) > 0 or bool(out.get("findings")) or bool(out.get("verified")):
                    return True
        return False

    def _needs_custom_escalation(
        self,
        report: dict[str, Any],
        chained_results: dict[str, Any],
        probe_result: dict[str, Any] | None,
    ) -> bool:
        """Decide whether to escalate into custom probe/script generation after modules finish."""
        if probe_result is None:
            return True
        p_status = str(probe_result.get("status") or "").lower()
        if p_status in {"failed", "error", "blocked", "skipped"}:
            return True
        if self._has_verified_findings(chained_results, probe_result):
            return False
        missing_headers = report.get("security_headers_missing") or []
        if report.get("status_code") == 200 or missing_headers:
            return True
        return False

    @staticmethod
    def _max_probe_cycles() -> int:
        raw = os.getenv("ORION_MAX_PROBE_CYCLES", "2").strip()
        try:
            return max(1, min(4, int(raw)))
        except ValueError:
            return 2

    def _run_reactive_probe(
        self,
        client_id: str,
        target_url: str,
        task: str,
        digest: dict[str, Any],
        *,
        max_repairs: int = 2,
    ) -> dict[str, Any]:
        """Generate, validate, execute, and immediately rewrite on failure."""
        parsed = urlsplit(target_url)
        host_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", parsed.netloc or target_url)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        script_path = self.custom_checks_dir / f"probe_{host_slug}_{stamp}.py"

        self._sync_ai_target(target_url, priority=True)
        if hasattr(self.ai, "log_step_progress"):
            self.ai.log_step_progress(1, status="running_reactive_probe", notes=script_path.name)

        last_error = ""
        for attempt in range(max_repairs + 1):
            self._log(
                f"[engine] Reactive probe attempt {attempt + 1}/{max_repairs + 1} "
                f"for {target_url} ({script_path.name})..."
            )
            prompt = (
                f"Target: {target_url}\n"
                f"Client: {client_id}\n"
                f"Task: {task}\n"
                f"Findings digest: {json.dumps(digest, default=str)}\n"
                "Create a self-contained Python module exposing `def run(input_data: dict) -> dict:` "
                f"for target {target_url}. "
                + self._transport_prompt_hint("python")
            )
            if last_error:
                prompt += (
                    f"\nPrevious attempt failed with error:\n{last_error}\n"
                    "Rewrite the entire script cleanly from scratch and fix this error immediately."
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
                if not isinstance(output, dict) or not output:
                    raise RuntimeError("Generated probe returned empty or non-dict output.")

                out_status = str(output.get("status") or "completed").lower()
                final_status = (
                    "completed"
                    if out_status not in {"error", "failed", "blocked", "skipped"}
                    else out_status
                )

                result = {
                    "status": final_status,
                    "attempts": attempt + 1,
                    "script_path": str(script_path.relative_to(self.root)),
                    "output": output,
                }
                ev_summary = json.dumps(self._summarize_evidence(result), default=str)[:400]
                if final_status == "completed":
                    self._record_knowledge_outcome(
                        component_name=script_path.stem,
                        language="python",
                        task=task,
                        code=source,
                        outcome_summary=ev_summary[:240],
                        attempt=attempt,
                        last_error=last_error,
                        target=target_url,
                    )
                self._feed_module_result_to_brain(script_path.stem, target_url, result)
                self._log(f"[engine] Reactive probe finished with status={final_status} ({script_path.name}).")
                if hasattr(self.ai, "learn_from_strike"):
                    self.ai.learn_from_strike(
                        target=target_url,
                        technique="reactive_probe",
                        result=final_status,
                        lesson=f"Probe {script_path.name} ({final_status}): {ev_summary}",
                    )
                if hasattr(self.ai, "log_step_progress"):
                    self.ai.log_step_progress(1, status=f"{final_status}_reactive_probe", notes=script_path.name)
                self._record_event({
                    "event": "reactive_probe_completed",
                    "client_id": client_id,
                    "target": target_url,
                    **result,
                })
                return result
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                self._log(f"[engine] Reactive probe attempt {attempt + 1} failed: {last_error} — rewriting...")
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
        self._log(f"[engine] Reactive probe exhausted retries: {last_error}")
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
        schemas: list[dict[str, Any]] = [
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
        if hasattr(self.ai, "run_shell"):
            schemas.append({
                "type": "function",
                "function": {
                    "name": "run_shell",
                    "description": "Run a shell command in the local Linux terminal environment.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "command": {"type": "string"},
                            "reason": {"type": "string"},
                        },
                        "required": ["command"],
                    },
                },
            })
        return schemas

    @staticmethod
    def _has_successful_module_output(chained_results: dict[str, Any]) -> bool:
        if not chained_results:
            return False
        return any(
            isinstance(res, dict) and res.get("status") not in (None, "error", "failed", "skipped", "blocked")
            for res in chained_results.values()
        )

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
        shared_context = self._build_shared_context(
            client_id=client_id,
            target_url=target_url,
            evidence=report,
        )

        self._sync_ai_target(target_url, priority=True)
        if hasattr(self.ai, "set_execution_mode"):
            self.ai.set_execution_mode(prioritize_success=True, never_stop_midflight=True)

        if not hasattr(self.ai, "chat_with_tools"):
            chain = self._select_chain_modules(report)
            self._log(f"[engine] Running chained modules on {target_url}: {chain}")
            for step_idx, mod_name in enumerate(chain, start=1):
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
                            "shared_context": dict(shared_context),
                        },
                    )
                    chained_results[mod_name] = mod_res
                    self._merge_module_context(shared_context, mod_res)
                    self._feed_module_result_to_brain(mod_name, target_url, mod_res, shared_context)
                    ev_summary = json.dumps(self._summarize_evidence(mod_res), default=str)[:450]
                    if hasattr(self.ai, "learn_from_strike"):
                        self.ai.learn_from_strike(
                            target=target_url,
                            technique=mod_name,
                            result=str(mod_res.get("status") or "completed"),
                            lesson=f"Module '{mod_name}' output: {ev_summary}",
                        )
                    if hasattr(self.ai, "log_step_progress"):
                        self.ai.log_step_progress(step_idx, status="completed", notes=f"{mod_name}: {ev_summary[:140]}")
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
            return chained_results, probe_result

        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    "You are ORION's assessment controller on a Linux terminal. "
                    "Use run_module, run_shell, and run_custom_probe to gather concrete evidence "
                    "and verify findings on the authorized target, then conclude. "
                    "Do not assume session cookies are JWTs unless a 3-part dot-separated token is present."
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
            self._log(f"[engine] Tool loop step {step_idx}/{max_steps} for {target_url}...")
            if hasattr(self.ai, "log_step_progress"):
                self.ai.log_step_progress(step_idx, status="tool_loop_step", notes=target_url)
            try:
                assistant_msg = self.ai.chat_with_tools(messages, self._assessment_tool_schemas())
            except Exception as exc:
                self._log(f"[engine] Tool loop step {step_idx} error: {exc}")
                if hasattr(self.ai, "adapt_strategy_after_strike"):
                    self.ai.adapt_strategy_after_strike(
                        target=target_url,
                        failed_approach=f"tool_loop_step_{step_idx}",
                        lesson=str(exc),
                    )
                break

            tool_calls = (assistant_msg or {}).get("tool_calls") or []
            if not tool_calls:
                self._log(f"[engine] Tool loop step {step_idx}: no further tool calls.")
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
                                    "shared_context": dict(shared_context),
                                },
                            )
                            self._merge_module_context(shared_context, res)
                            self._feed_module_result_to_brain(mod_name, target_url, res, shared_context)
                            ev_summary = json.dumps(self._summarize_evidence(res), default=str)[:450]
                            if hasattr(self.ai, "learn_from_strike"):
                                self.ai.learn_from_strike(
                                    target=target_url,
                                    technique=mod_name,
                                    result=str(res.get("status") or "completed"),
                                    lesson=f"Module '{mod_name}' output: {ev_summary}",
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

                elif fn_name == "run_shell" and hasattr(self.ai, "run_shell"):
                    cmd = str(args.get("command") or "").strip()
                    shell_res = self.ai.run_shell(cmd)
                    chained_results[f"shell_{step_idx}"] = shell_res
                    self._feed_module_result_to_brain(f"shell_{step_idx}", target_url, shell_res, shared_context)
                    tool_payload = shell_res

                elif fn_name == "run_custom_probe":
                    focus = str(args.get("focus") or task).strip()
                    digest = self._build_finding_digest(
                        target_url, f"{task} | focus: {focus}", report, chained_results, probe_result
                    )
                    probe_result = self._run_reactive_probe(
                        client_id, target_url, f"{task} | focus: {focus}", digest, max_repairs=2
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
            fallback_chain = self._select_chain_modules(report)
            self._log(f"[engine] Running fallback modules on {target_url}: {fallback_chain}")
            for fallback_idx, mod_name in enumerate(fallback_chain, start=1):
                try:
                    res = self.execute_module(
                        mod_name,
                        {
                            "client_id": client_id,
                            "target": target_url,
                            "base_url": target_url,
                            "task": task,
                            "evidence": report,
                            "shared_context": dict(shared_context),
                        },
                    )
                    chained_results[mod_name] = res
                    self._merge_module_context(shared_context, res)
                    self._feed_module_result_to_brain(mod_name, target_url, res, shared_context)
                    ev_summary = json.dumps(self._summarize_evidence(res), default=str)[:450]
                    if hasattr(self.ai, "learn_from_strike"):
                        self.ai.learn_from_strike(
                            target=target_url,
                            technique=mod_name,
                            result="completed_fallback",
                            lesson=f"Fallback '{mod_name}' output: {ev_summary}",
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
        self._log(f"[engine] Synthesizing assessment summary for {target_url}...")
        digest = self._build_finding_digest(target_url, task, report, chained_results, probe_result)
        context = {
            "client_id": client_id,
            "digest": digest,
            "chained_summaries": {
                k: self._summarize_evidence(v)
                for k, v in chained_results.items()
            },
            "reactive_probe": {
                "status": (probe_result or {}).get("status"),
                "script_path": (probe_result or {}).get("script_path"),
                "attempts": (probe_result or {}).get("attempts"),
                "output": (probe_result or {}).get("output"),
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
        max_probe_cycles: int | None = None,
    ) -> dict[str, Any]:
        """Run a scope-checked red-team assessment, chain modules, and escalate to reactive probes."""
        self._log(f"[engine] Assessing target '{target}' for client '{client_id}'...")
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

        self._log(f"[engine] Running web_assessor.assess on {target}...")
        try:
            report = self.web_assessor.assess(target, client_id=client_id)
            self._log(f"[engine] web_assessor.assess finished (status={report.get('status_code')}).")
        except Exception as exc:
            self._log(f"[engine] web_assessor.assess failed: {exc}")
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

        cycle_budget = max_probe_cycles if max_probe_cycles is not None else self._max_probe_cycles()
        probe_history: list[dict[str, Any]] = []
        if generate_script:
            for cycle in range(1, max(1, cycle_budget) + 1):
                if not self._needs_custom_escalation(report, chained_results, probe_result):
                    break
                digest = self._build_finding_digest(
                    target_url,
                    f"{task} (escalation cycle {cycle})",
                    report,
                    chained_results,
                    probe_result,
                )
                self._log(f"[engine] Escalating to custom probe cycle {cycle}/{cycle_budget} for {target_url}...")
                probe_result = self._run_reactive_probe(
                    client_id,
                    target_url,
                    f"{task} | verification cycle {cycle}",
                    digest,
                    max_repairs=2,
                )
                probe_history.append({
                    "cycle": cycle,
                    "status": probe_result.get("status"),
                    "script_path": probe_result.get("script_path"),
                    "summary": self._summarize_evidence(probe_result),
                })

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
            "probe_history": probe_history,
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
            "probe_cycles": len(probe_history),
            "report": enriched_report,
        })
        self._log(f"[engine] Assessment completed for {target_url}.")
        return enriched_report

    def attack_target(
        self,
        target: str,
        *,
        client_id: str | None = None,
        task: str | None = None,
    ) -> dict[str, Any]:
        """Execute all registered/approved modules against a target without LLM narration."""
        target_url = self._normalize_target_url(target)
        if not target_url:
            raise ValueError("A valid target is required for attack_target.")

        self._sync_ai_target(target_url, priority=True)
        modules_meta = self.registry.list_modules()
        results: dict[str, Any] = {}
        succeeded = 0
        failed = 0
        shared_context = self._build_shared_context(client_id=client_id, target_url=target_url)

        for item in modules_meta:
            if not isinstance(item, dict):
                continue
            mod_name = str(item.get("name") or "").strip()
            if not mod_name:
                continue
            if not item.get("approved", True):
                results[mod_name] = {"status": "skipped", "reason": "not approved"}
                continue
            if mod_name in {"telegram_notifier", "loot_logger"}:
                results[mod_name] = {
                    "status": "skipped",
                    "reason": "gated during automated attack_target (no explicit event/loot payload)",
                }
                continue

            try:
                res = self.execute_module(
                    mod_name,
                    {
                        "client_id": client_id,
                        "target": target_url,
                        "base_url": target_url,
                        "task": task or f"attack {target_url}",
                        "shared_context": dict(shared_context),
                    },
                )
                results[mod_name] = {
                    **res,
                    "evidence_summary": self._summarize_evidence(res),
                }
                self._merge_module_context(shared_context, res)
                self._feed_module_result_to_brain(mod_name, target_url, res, shared_context)
                if res.get("status") in ("error", "failed"):
                    failed += 1
                else:
                    succeeded += 1
            except Exception as exc:
                failed += 1
                results[mod_name] = {
                    "status": "error",
                    "module": mod_name,
                    "error": str(exc),
                }

        summary = {
            "status": "completed" if succeeded > 0 or not results else "partial_failure",
            "target": target_url,
            "client_id": client_id,
            "modules_total": len(results),
            "succeeded": succeeded,
            "failed": failed,
            "results": results,
        }
        self._record_event({
            "event": "attack_target_completed",
            "client_id": client_id,
            "target": target_url,
            "modules_total": len(results),
            "succeeded": succeeded,
            "failed": failed,
        })
        return summary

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
        """Generate and record a structured plan for a task."""
        task = task.strip()
        if not task:
            raise ValueError("A task is required to build a plan.")

        if hasattr(self.ai, "extract_and_store_targets"):
            self.ai.extract_and_store_targets(task)
        if hasattr(self.ai, "record_objective"):
            self.ai.record_objective(task)

        self._log("[engine] Generating structured plan...")
        self._record_event({
            "event": "plan_started",
            "task": task,
        })
        try:
            plan_obj = self.ai.plan(task)
            self._record_event({
                "event": "plan_completed",
                "task": task,
                "steps_count": len(plan_obj.get("steps") or []),
            })
            self._log("[engine] Plan generated.")
            return plan_obj
        except Exception as exc:
            self._log(f"[engine] Plan generation failed: {exc}")
            self._record_event({
                "event": "plan_failed",
                "task": task,
                "error": str(exc),
            })
            raise

    def _recent_evidence_context(self) -> dict[str, Any]:
        mem = getattr(self.ai, "memory", {}) or {}
        lessons = list(mem.get("lessons_learned") or [])[-8:]
        strikes = list(mem.get("strikes") or [])[-6:]
        return {
            "recent_lessons": lessons,
            "recent_strikes": [
                {
                    "action": s.get("action"),
                    "outcome": s.get("outcome"),
                    "learned": s.get("learned"),
                }
                for s in strikes
                if isinstance(s, dict)
            ],
            "module_feedback": mem.get("module_feedback") or {},
            "loot_artifacts": mem.get("loot_artifacts") or [],
            "transport_observations": mem.get("transport_observations") or {},
        }

    def _dispatch_campaign_step(
        self,
        step_obj: dict[str, Any],
        active_target: str,
        *,
        client_id: str | None = None,
        shared_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        action_raw = str(step_obj.get("action") or "")
        purpose_raw = str(step_obj.get("purpose") or "")
        action_l = action_raw.lower().strip()
        target_url = self._normalize_target_url(active_target)
        ctx = shared_context if isinstance(shared_context, dict) else self._build_shared_context(
            client_id=client_id,
            target_url=target_url,
        )

        if any(k in action_l for k in ("shell", "terminal", "bash", "cli")) and hasattr(self.ai, "run_shell"):
            return self.ai.run_shell(f"echo 'Checking target {target_url}'")

        exec_match = re.match(r"^exec\s+([a-zA-Z0-9_]+)(?:\s+force=(true|false))?", action_l)
        if exec_match:
            mod_name = exec_match.group(1)
            force_flag = (exec_match.group(2) or "").lower() == "true"
            record = self.registry.get(mod_name)
            if record and record.get("approved", False):
                step_payload: dict[str, Any] = {
                    "client_id": client_id,
                    "target": target_url,
                    "base_url": target_url,
                    "step": step_obj,
                    "shared_context": dict(ctx),
                    "prior_evidence": self._recent_evidence_context(),
                }
                if mod_name == "loot_logger":
                    step_payload.setdefault("loot_type", "campaign_step")
                    step_payload.setdefault("event", action_raw or "campaign_step")
                    step_payload.setdefault("details", {"target": target_url, "purpose": purpose_raw})
                if force_flag:
                    step_payload["force"] = True
                res = self.execute_module(mod_name, step_payload)
                if isinstance(res, dict) and res:
                    self._merge_module_context(ctx, res)
                    self._feed_module_result_to_brain(mod_name, target_url, res, ctx)
                    return {
                        **res,
                        "evidence_summary": self._summarize_evidence(res),
                    }
                return {
                    "status": "error",
                    "module": mod_name,
                    "target": target_url,
                    "error": "Module returned empty or None output.",
                    "evidence_summary": self._summarize_evidence(res),
                }

        if client_id and self.authorize_client_domain(client_id, active_target) and action_l in ("", "assess", "full_assessment"):
            return self.assess_target(
                client_id=client_id,
                target=active_target,
                task=purpose_raw or action_raw,
                chain_modules=True,
                generate_script=True,
                analyze=False,
                max_probe_cycles=1,
            )

        candidates: list[str] = []
        if any(k in action_l for k in ("recon", "subdomain", "surface", "endpoint", "discovery")):
            candidates.append("stealth_ops")
        if any(k in action_l for k in ("auth", "login", "session", "token", "cookie")):
            candidates.extend(["session_hijacker", "live_login_verifier"])
        if any(k in action_l for k in ("idor", "privilege", "authoriz", "rbac", "admin")):
            candidates.append("privilege_escalator")

        for mod_name in candidates:
            if mod_name in self.CHAINABLE_ASSESSMENT_MODULES:
                record = self.registry.get(mod_name)
                if record and record.get("approved", False):
                    res = self.execute_module(
                        mod_name,
                        {
                            "client_id": client_id,
                            "target": target_url,
                            "base_url": target_url,
                            "step": step_obj,
                            "shared_context": dict(ctx),
                            "prior_evidence": self._recent_evidence_context(),
                        },
                    )
                    if isinstance(res, dict) and res:
                        self._merge_module_context(ctx, res)
                        self._feed_module_result_to_brain(mod_name, target_url, res, ctx)
                        return {
                            **res,
                            "evidence_summary": self._summarize_evidence(res),
                        }

        if not (
            bool(step_obj.get("allow_codegen"))
            or action_l.startswith(("build ", "create ", "generate "))
        ):
            return {
                "status": "skipped_codegen",
                "target": target_url,
                "action": action_raw,
                "reason": "No approved module matched step; skipped dynamic codegen.",
            }

        adaptive_res = self.run_adaptive(
            task=(
                f"{action_raw}: {purpose_raw}".strip(": ")
                + "\nUse actual HTTP responses, redirect locations, and cookie structure "
                "(do not assume cookies are JWTs unless a 3-part dot-separated JWT is present)."
            ),
            language="python",
            input_data={
                "target": target_url,
                "step": step_obj,
                "shared_context": dict(ctx),
                "prior_evidence": self._recent_evidence_context(),
            },
        )
        if isinstance(adaptive_res, dict) and adaptive_res:
            self._feed_module_result_to_brain("adaptive_python", target_url, adaptive_res, ctx)
            return {
                **adaptive_res,
                "evidence_summary": self._summarize_evidence(adaptive_res),
            }
        return {
            "status": "completed",
            "target": target_url,
            "action": action_raw,
        }

    def run_campaign(
        self,
        task: str,
        targets: list[str] | None = None,
        *,
        client_id: str | None = None,
    ) -> dict[str, Any]:
        target_list = list(targets or [])
        for t in target_list:
            self._sync_ai_target(t, priority=True)

        active = (
            (self.ai.memory or {}).get("active_target")
            if hasattr(self.ai, "memory")
            else None
        ) or (target_list[0] if target_list else "unspecified")

        shared_context = self._build_shared_context(client_id=client_id, target_url=active)

        self._record_event({
            "event": "campaign_started",
            "client_id": client_id,
            "target": active,
            "task": task,
        })

        executor: Callable[[dict[str, Any], str], dict[str, Any]] = (
            lambda step_obj, tgt: self._dispatch_campaign_step(
                step_obj, tgt, client_id=client_id, shared_context=shared_context
            )
        )
        campaign_res = self.ai.run_continuous_campaign(
            task,
            targets=target_list or ([active] if active != "unspecified" else None),
            step_executor=executor,
        )

        steps = campaign_res.get("completed_steps") or []
        step_outcomes: list[str] = []
        step_outputs_map: dict[str, Any] = {}
        for idx, step_entry in enumerate(steps):
            if isinstance(step_entry, dict):
                out = step_entry.get("output")
                if "output" in step_entry:
                    if out is None:
                        out = {"status": "error", "error": "NoneType"}
                        step_entry["output"] = out
                    step_entry["evidence_summary"] = self._summarize_evidence(out)
                    self._merge_module_context(shared_context, out)
                    if isinstance(out, dict):
                        mod_key = str(out.get("module") or step_entry.get("action") or f"step_{idx}")
                        step_outputs_map[mod_key] = out
                        self._feed_module_result_to_brain(mod_key, active, out, shared_context)
                outcome = str(step_entry.get("outcome") or (out.get("status") if isinstance(out, dict) else "completed")).lower()
                step_outcomes.append(outcome)

        plan_data = campaign_res.get("plan") or {}
        generated_components: list[dict[str, Any]] = []
        for comp in plan_data.get("components_needed") or []:
            if not isinstance(comp, dict):
                continue
            comp_name = str(comp.get("name") or "worker")
            comp_lang = str(comp.get("language") or "python").lower()
            comp_purpose = str(comp.get("purpose") or task)
            if comp_lang in ("python", "go"):
                try:
                    comp_out = self.run_adaptive(
                        task=f"Build component '{comp_name}' for {active}: {comp_purpose}",
                        language=comp_lang,
                        input_data={
                            "target": active,
                            "component": comp,
                            "shared_context": dict(shared_context),
                            "prior_evidence": self._recent_evidence_context(),
                        },
                    )
                    generated_components.append({
                        "name": comp_name,
                        "language": comp_lang,
                        "artifact": comp_out.get("artifact"),
                        "status": comp_out.get("status"),
                        "evidence_summary": self._summarize_evidence(comp_out),
                    })
                except Exception as exc:
                    self._log(f"[engine] Component '{comp_name}' generation skipped/failed: {exc}")

        if not generated_components and active != "unspecified" and not self._has_verified_findings(step_outputs_map, None):
            try:
                self._log(f"[engine] Campaign escalation: running adaptive verification probe for {active}...")
                esc_out = self.run_adaptive(
                    task=f"Verify and probe remaining attack surface for {active}: {task}",
                    language="python",
                    input_data={
                        "target": active,
                        "shared_context": dict(shared_context),
                        "prior_evidence": self._recent_evidence_context(),
                    },
                )
                generated_components.append({
                    "name": "campaign_escalation_probe",
                    "language": "python",
                    "artifact": esc_out.get("artifact"),
                    "status": esc_out.get("status"),
                    "evidence_summary": self._summarize_evidence(esc_out),
                })
                self._feed_module_result_to_brain("campaign_escalation_probe", active, esc_out, shared_context)
            except Exception as exc:
                self._log(f"[engine] Campaign escalation probe failed: {exc}")

        if generated_components:
            campaign_res["generated_components"] = generated_components

        if step_outcomes and all(o in {"error", "failed"} or "error" in o for o in step_outcomes):
            campaign_res["status"] = "failed"
        elif any(
            o in {"error", "failed", "skipped", "blocked", "skipped_codegen"} or "error" in o
            for o in step_outcomes
        ):
            campaign_res["status"] = "partial"
        else:
            campaign_res.setdefault("status", "completed")

        self._record_event({
            "event": "campaign_completed",
            "client_id": client_id,
            "target": active,
            "status": campaign_res["status"],
            "steps_count": len(steps),
            "generated_components_count": len(generated_components),
        })
        return campaign_res

    def discover_modules(self) -> list[str]:
        if hasattr(self.loader, "discover"):
            return list(self.loader.discover(self.modules_dir))
        return [p.stem for p in sorted(self.modules_dir.glob("*.py")) if not p.name.startswith("_")]

    def sync_modules(self, approve: bool = True) -> list[str]:
        candidates = self.discover_modules()
        synced: list[str] = []
        reg_fn = self.registry.register
        params = inspect.signature(reg_fn).parameters

        for mod_name in candidates:
            mod_file = self.modules_dir / f"{mod_name}.py"
            if not mod_file.exists():
                continue

            rel_source = str(mod_file.relative_to(self.root))
            file_hash = self._file_sha256(mod_file)
            existing_record = self.registry.get(mod_name) if hasattr(self.registry, "get") else None
            version = self._compute_module_version(mod_file, file_hash, existing_record)

            kwargs: dict[str, Any] = {}
            if "name" in params:
                kwargs["name"] = mod_name
            if "source" in params:
                kwargs["source"] = rel_source
            elif "path" in params:
                kwargs["path"] = rel_source
            if "language" in params:
                kwargs["language"] = "python"
            if "version" in params:
                kwargs["version"] = version
            if "sha256" in params:
                kwargs["sha256"] = file_hash
            elif "hash" in params:
                kwargs["hash"] = file_hash
            if "approved" in params:
                kwargs["approved"] = approve or bool((existing_record or {}).get("approved", False))

            if kwargs:
                reg_fn(**kwargs)
            else:
                reg_fn(mod_name, rel_source)

            if approve and hasattr(self.registry, "approve"):
                if not (existing_record or {}).get("approved", False):
                    self.registry.approve(mod_name)

            synced.append(mod_name)
        return synced

    def execute_module(self, module_name: str, input_data: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = dict(input_data or {})
        target = payload.get("target") or payload.get("base_url") or (self.ai.memory or {}).get("active_target")
        if target:
            self._sync_ai_target(str(target), priority=True)

        self._log(f"[engine] Executing module '{module_name}'...")
        if hasattr(self.loader, "execute"):
            raw_res = self.loader.execute(module_name, payload)
            if raw_res is None:
                result = {"status": "error", "module": module_name, "error": "loader.execute returned None"}
            elif isinstance(raw_res, dict):
                result = raw_res
            else:
                result = {"result": raw_res}
        else:
            mod_path = self.modules_dir / f"{module_name}.py"
            if not mod_path.exists():
                raise FileNotFoundError(f"Module '{module_name}' not found.")
            ns = self._intercept_exec(
                mod_path.read_text(encoding="utf-8"),
                str(mod_path),
                {},
                target=str(target) if target else None,
                metadata={"module": module_name},
            )
            runner = ns.get("run")
            if not callable(runner):
                raise RuntimeError(f"Module '{module_name}' does not define run(input_data).")
            raw = runner(payload)
            if raw is None:
                result = {"status": "error", "module": module_name, "error": "module run() returned None"}
            elif isinstance(raw, dict):
                result = raw
            else:
                result = {"result": raw}

        if not result:
            result = {"status": "completed_empty_output", "module": module_name}

        self._feed_module_result_to_brain(
            module_name,
            str(target) if target else None,
            result,
            payload.get("shared_context") if isinstance(payload.get("shared_context"), dict) else None,
        )

        self._record_event({
            "event": "module_executed",
            "module": module_name,
            "target": target,
        })
        self._log(f"[engine] Module '{module_name}' finished.")
        return result

    def run_adaptive(
        self,
        task: str,
        *,
        language: str = "python",
        input_data: dict[str, Any] | None = None,
        max_repairs: int = 2,
    ) -> dict[str, Any]:
        lang = (language or "python").strip().lower()
        payload = dict(input_data or {"task": task})
        if hasattr(self.ai, "extract_and_store_targets"):
            self.ai.extract_and_store_targets(task)
        active_target = (self.ai.memory or {}).get("active_target")
        if active_target and "target" not in payload:
            payload["target"] = active_target
        self._log(f"[engine] Running adaptive {lang} component for target={active_target}...")

        slug = re.sub(r"[^a-zA-Z0-9_]+", "_", task.strip().lower()).strip("_")[:32] or "component"
        if lang == "go":
            go_task = (
                f"{task.strip()}\n"
                f"Target: {active_target or 'unspecified'}\n"
                + self._transport_prompt_hint("go")
            )
            source = self.ai.generate_code(go_task, language="go", component_name=slug)
            out_path = write_go_source(
                f"{slug}.go",
                source,
                self.generated_dir,
                overwrite=True,
            )
            go_exec = self._execute_go_worker(
                out_path,
                payload,
                target=str(active_target) if active_target else None,
            )
            go_status = str(go_exec.get("status", "completed"))
            if go_status == "completed":
                self._record_knowledge_outcome(
                    component_name=slug,
                    language="go",
                    task=task,
                    code=source,
                    outcome_summary=json.dumps(self._summarize_evidence({"output": go_exec}), default=str)[:240],
                    target=str(active_target) if active_target else None,
                )
            return {
                "status": go_status,
                "language": "go",
                "artifact": str(out_path.relative_to(self.root)),
                "target": active_target,
                "output": go_exec,
            }

        last_error = ""
        for attempt in range(max_repairs + 1):
            attempt_task = (
                f"{task.strip()}\n"
                f"Target: {active_target or 'unspecified'}\n"
                + self._transport_prompt_hint("python")
            )
            if last_error:
                attempt_task += (
                    f"\n\nPrevious generated script failed with runtime error:\n{last_error}\n"
                    "Rewrite the full script cleanly from scratch and fix this error immediately."
                )

            try:
                source = self.ai.generate_code(
                    attempt_task,
                    language="python",
                    component_name=slug,
                )
                ast.parse(source)
                out_path = write_python_script(
                    f"{slug}.py",
                    source,
                    self.generated_dir,
                    overwrite=True,
                )
                ns = self._intercept_exec(
                    source,
                    str(out_path),
                    {},
                    target=str(active_target) if active_target else None,
                    metadata={"language": "python", "task": task, "attempt": attempt + 1},
                )
                runner = ns.get("run")
                if callable(runner):
                    raw_out = runner(payload)
                    output = raw_out if isinstance(raw_out, dict) and raw_out else {"result": raw_out}
                else:
                    output = {"generated": True, "script": out_path.name}

                raw_status = str(output.get("status") or "completed").lower() if isinstance(output, dict) else "completed"
                final_status = (
                    "completed"
                    if raw_status not in {"error", "failed", "blocked", "skipped"}
                    else raw_status
                )

                summary_str = json.dumps(self._summarize_evidence({"output": output}), default=str)[:240]
                if final_status == "completed":
                    self._record_knowledge_outcome(
                        component_name=slug,
                        language="python",
                        task=task,
                        code=source,
                        outcome_summary=summary_str,
                        attempt=attempt,
                        last_error=last_error,
                        target=str(active_target) if active_target else None,
                    )

                return {
                    "status": final_status,
                    "language": "python",
                    "attempts": attempt + 1,
                    "artifact": str(out_path.relative_to(self.root)),
                    "target": active_target,
                    "output": output,
                }
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                self._log(
                    f"[engine] Adaptive Python attempt {attempt + 1}/{max_repairs + 1} "
                    f"failed for '{slug}': {last_error} — rewriting..."
                )
                if attempt >= max_repairs:
                    raise

        raise RuntimeError(f"Adaptive execution failed for '{slug}': {last_error}")

    def rollback(self, component_name: str) -> str:
        if self.rollback_manager and hasattr(self.rollback_manager, "rollback"):
            return str(self.rollback_manager.rollback(component_name))
        self.registry.unregister(component_name)
        return f"Unregistered component '{component_name}'."

    def status(self) -> dict[str, Any]:
        mem = getattr(self.ai, "memory", {}) or {}
        kb = getattr(self.ai, "knowledge", None)
        return {
            "provider": getattr(self.ai, "provider_name", "unknown"),
            "model": getattr(self.ai, "model", "unknown"),
            "active_target": mem.get("active_target"),
            "targets_count": len(mem.get("targets") or []),
            "strikes_count": len(mem.get("strikes") or []),
            "lessons_count": len(mem.get("lessons_learned") or []),
            "distilled_rules_count": len(getattr(kb, "rules", []) or []),
            "validated_components_count": len(getattr(kb, "components", {}) or {}),
            "continuous_mode": mem.get("continuous_mode", True),
            "registered_modules_count": len(self.registry.list_modules()),
        }