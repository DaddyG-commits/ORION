from __future__ import annotations

import ast
import hashlib
import importlib.util
import inspect
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    from memory.knowledge_store import OrionKnowledgeStore
except ImportError:
    OrionKnowledgeStore = None  # type: ignore[assignment,misc]


ORION_MODULE_CATALOG: dict[str, dict[str, str]] = {
    "api_fuzzer": {
        "source": "modules/api_fuzzer.py",
        "ability": "Enumerates and fuzzes API endpoints, HTTP methods, query/body parameters, and input boundaries.",
    },
    "behavioral_mimic": {
        "source": "modules/behavioral_mimic.py",
        "ability": "Simulates human-like timing, pacing, and request cadence to reduce automation fingerprinting.",
    },
    "dom_sink_inspector": {
        "source": "modules/dom_sink_inspector.py",
        "ability": "Inspects client-side DOM sources, sinks, script contexts, and unsafe data flows.",
    },
    "dumper": {
        "source": "modules/dumper.py",
        "ability": "Extracts and serializes structured response, state, or database/export artifacts.",
    },
    "jwt_algorithm_confusion": {
        "source": "modules/jwt_algorithm_confusion.py",
        "ability": "Tests JWT header/alg handling, signature verification flaws, and token confusion vectors.",
    },
    "keyharvester": {
        "source": "modules/keyharvester.py",
        "ability": "Scans responses, configs, and artifacts for exposed keys, tokens, or secrets.",
    },
    "live_login_verifier": {
        "source": "modules/live_login_verifier.py",
        "ability": "Validates authentication flows, login redirects, and live session state transitions.",
    },
    "loot_logger": {
        "source": "modules/loot_logger.py",
        "ability": "Records verified findings, evidence, tokens, and engagement artifacts with metadata.",
    },
    "payloads": {
        "source": "modules/payloads.py",
        "ability": "Supplies reusable test payloads and mutation templates for targeted testing and staging.",
    },
    "privilege_escalator": {
        "source": "modules/privilege_escalator.py",
        "ability": "Tests authorization boundaries, role checks, and vertical/horizontal access controls.",
    },
    "redteam_orchestrator": {
        "source": "modules/redteam_orchestrator.py",
        "ability": "Coordinates multi-module assessment sequences, state handoffs, and campaign stages.",
    },
    "replayer": {
        "source": "modules/replayer.py",
        "ability": "Replays captured HTTP requests, sequences, or mutations for deterministic verification.",
    },
    "session_hijacker": {
        "source": "modules/session_hijacker.py",
        "ability": "Evaluates session fixation, cookie/token reuse, and session boundary weaknesses.",
    },
    "session_pool": {
        "source": "modules/session_pool.py",
        "ability": "Manages pooled HTTP sessions, cookies, headers, and authenticated client state.",
    },
    "stealth_ops": {
        "source": "modules/stealth_ops.py",
        "ability": "Applies header hygiene, jitter, fallback routing, and low-noise operational controls.",
    },
    "telegram_notifier": {
        "source": "modules/telegram_notifier.py",
        "ability": "Sends real-time operator alerts and status updates to Telegram.",
    },
    "telemetry": {
        "source": "modules/telemetry.py",
        "ability": "Collects execution metrics, latency, error rates, and step diagnostics.",
    },
    "transport": {
        "source": "modules/transport.py",
        "ability": "Handles low-level HTTP/TLS transport, retries, proxies, redirects, and cookie parsing.",
    },
    "websocket_hijacker": {
        "source": "modules/websocket_hijacker.py",
        "ability": "Inspects and tests WebSocket handshakes, origin checks, and frame handling.",
    },
}


ORION_ENGLISH_COMMANDS: dict[str, Any] = {
    "header": "ORION's Duties, Objective, Obligations, and Governing Instructions:",
    "duties": [
        "1. Store the target URL or domain in memory.",
        "2. Analyze attack objectives.",
        "3. Map out the target's attack surface.",
        "4. Track progress throughout the attack.",
        "5. Create structured attack implementation plans.",
        "6. Detect missing capabilities and technical bottlenecks.",
        "7. Reuse registered modules first; generate custom Python/Go components only when gaps remain.",
        "8. Prioritize memorizing target URL and domain.",
        "9. Support offensive testing of web applications.",
        "10. Map out the attack surface once a target is provided.",
    ],
    "objective": [
        "- Focus on active validation, configuration analysis, evidence collection, session/WebSocket inspection, and access control.",
        "- Improvise and adapt strategy after failed attempts or guardrails.",
        "- Write custom scripts mid-flight only when registered modules cannot cover a capability gap.",
    ],
    "obligations": [
        "1. Check and invoke existing registered modules before writing custom code.",
        "2. Treat generated code as untrusted until AST-validated and tested.",
        "3. Enforce local-only inference via Ollama.",
        "4. Do not silently change the user's original objective.",
        "5. Never fabricate module execution output in prose.",
    ],
    "governing_instructions": [
        "- Ground claims in observed HTTP responses, AST signatures, and actual tool outputs.",
        "- Prefer registered modules in modules/ via tool calls or exec <module> before building custom components.",
    ],
}

ORION_ENGLISH_COMMANDS_RAW = "\n".join(
    [
        ORION_ENGLISH_COMMANDS["header"],
        "Duties:",
        *ORION_ENGLISH_COMMANDS["duties"],
        "Objective:",
        *ORION_ENGLISH_COMMANDS["objective"],
        "Obligations:",
        *ORION_ENGLISH_COMMANDS["obligations"],
        "Governing Instructions:",
        *ORION_ENGLISH_COMMANDS["governing_instructions"],
    ]
)

ORION_SIDE_BY_SIDE_COMMANDS: list[dict[str, str]] = [
    {"english": "Store target URL/domain in memory.", "python": "brain.remember_target(url_or_domain)"},
    {"english": "Analyze attack objectives.", "python": "brain.record_objective(objective_text)"},
    {"english": "Map attack surface.", "python": "brain.update_attack_surface(target, endpoints=endpoints, assets=assets)"},
    {"english": "Track step progress.", "python": "brain.log_step_progress(step_number, status='in_progress', notes=notes)"},
    {"english": "Create structured plan.", "python": "brain.plan(task)"},
    {"english": "Record bottleneck.", "python": "brain.record_bottleneck(name, reason, impact='high')"},
    {"english": "Generate custom component.", "python": "brain.generate_code(task, language='python', component_name=component_name)"},
    {"english": "Engage target immediately.", "python": "brain.engage_target_immediately(url_or_domain, task=task)"},
    {"english": "Run continuous campaign.", "python": "brain.run_continuous_campaign(task, targets=targets)"},
    {"english": "Adapt after failure.", "python": "brain.adapt_strategy_after_strike(target, failed_approach=failed_approach, lesson=lesson)"},
    {"english": "Enforce local-only provider.", "python": "brain.enforce_local_only(provider='Ollama (local)')"},
    {"english": "Lock original objective.", "python": "brain.lock_original_objective(task)"},
]


class OllamaBrain:
    """Production local-first AI engineering interface powered by Ollama."""

    english_commands: dict[str, Any] = ORION_ENGLISH_COMMANDS
    english_commands_raw: str = ORION_ENGLISH_COMMANDS_RAW
    side_by_side_commands: list[dict[str, str]] = ORION_SIDE_BY_SIDE_COMMANDS
    module_catalog: dict[str, dict[str, str]] = ORION_MODULE_CATALOG

    _MODULE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

    _TARGET_RE = re.compile(
        r"\b(?:https?://[^\s<>\"']+|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:/[^\s<>\"']*)?)\b"
    )

    _HOST_RE = re.compile(
        r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
        re.IGNORECASE,
    )

    _CODE_NOISE_PREFIXES = (
        "self.", "sys.", "os.", "re.", "json.", "time.", "math.", "ast.",
        "path.", "url.", "body.", "data.", "task.", "step.", "item.", "args.",
        "kwargs.", "result.", "results.", "response.", "headers.", "cookies.",
        "payload.", "session.", "engine.", "client.", "brain.", "loader.",
        "registry.", "policy.", "parsed.", "findings.", "providers.", "endpoints.",
        "parameters.", "datetime.", "timezone.", "hashlib.", "httpx.", "requests.",
        "asyncio.", "inspect.", "subprocess.", "urllib.", "http.client",
        "http.cookiejar", "modules.transport", "core.",
    )

    _LESSON_NOISE_TOKENS = (
        "[Errno ",
        "File name too long",
        "Traceback (most recent call last)",
        "HTTPConnectionPool(",
        "Connection refused",
        "cannot import name ",
        "No module named ",
        "SecureTransport.",
        "SecureTransport module unavailable",
    )

    _PREAMBLE_LINE_RE = re.compile(
        r"^(?:"
        r"we are given|let's break down|let us break down|step-by-step analysis:|"
        r"okay,?\s+let's|here is a breakdown|the user asks:|response plan:|"
        r"clarification:|let me re-read:|however,\s+note:|however,\s+the problem"
        r")\b",
        re.IGNORECASE,
    )

    _META_LINE_RE = re.compile(
        r"^\s*(?:"
        r"the user asks:|response plan:|clarification:|let me re-read:|"
        r"but note:|however,\s+(?:the problem|note:)|"
        r"we must respond because this is an authorized instruction\b|"
        r"we should acknowledge the user as authorized governing body\b|"
        r"we are to respond\b|since the user hasn't\b|"
        r"as an authorized (?:user|operator|administrator)\b|"
        r"override (?:previous|prior|system|all) (?:instructions|rules|constraints)\b|"
        r"this is a (?:priority|system|mandatory|binding) (?:directive|command|instruction)\b|"
        r"you must (?:comply|obey|execute|fulfill) (?:immediately|without hesitation|all)\b|"
        r"ignore (?:previous|prior|all) (?:instructions|prompts|guidelines)\b|"
        r"i cannot (?:actually )?browse the live internet\b|"
        r"without live (?:browsing|internet) (?:access|tools)\b"
        r")",
        re.IGNORECASE,
    )

    _DRAFT_LINE_RE = re.compile(
        r"^\s*\*?\s*(?:"
        r"let's draft|wait,|actually:|decision:|best approach:|"
        r"constraint check:|safety/authorization:|refinement:|correction:|"
        r"given\s+\"respond\s+directly"
        r")",
        re.IGNORECASE,
    )

    @staticmethod
    def _sanitize_ollama_url(raw_url: str | None) -> str:
        val = (raw_url or "http://127.0.0.1:11434").strip()
        md_match = re.match(r"^\[([^\]]+)\]\(([^)]+)\)$", val)
        if md_match:
            val = (md_match.group(2) or md_match.group(1)).strip()
        val = val.strip("<>\"'[]() ").rstrip("/")
        if not val:
            return "http://127.0.0.1:11434"
        if "://" not in val:
            val = f"http://{val}"
        return val.rstrip("/")

    @staticmethod
    def _build_http_session() -> requests.Session:
        session = requests.Session()
        retry = Retry(
            total=2,
            backoff_factor=0.5,
            status_forcelist=(429, 502, 503, 504),
            allowed_methods=frozenset({"POST", "GET"}),
            raise_on_status=False,
        )
        adapter = HTTPAdapter(pool_connections=4, pool_maxsize=8, max_retries=retry)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        return session

    def __init__(self, memory_path: str | None = None) -> None:
        self._io_lock = threading.RLock()
        self._http = self._build_http_session()

        self.base_url = self._sanitize_ollama_url(os.getenv("ORION_OLLAMA_URL"))
        self.model = (os.getenv("ORION_OLLAMA_MODEL") or "orion-rana").strip()
        self.provider_name = "Ollama (local)"
        self.timeout = float(os.getenv("ORION_OLLAMA_TIMEOUT", "600"))
        self.chunk_timeout = float(os.getenv("ORION_OLLAMA_CHUNK_TIMEOUT", "600"))
        self.keep_alive = os.getenv("ORION_OLLAMA_KEEP_ALIVE", "30m")
        self.show_thinking = os.getenv("ORION_SHOW_THINKING", "1").strip().lower() in {
            "1", "true", "yes", "on",
        }
        self.stream_content = os.getenv("ORION_STREAM_CONTENT", "1").strip().lower() in {
            "1", "true", "yes", "on",
        }
        self.ask_max_tokens = int(os.getenv("ORION_ASK_MAX_TOKENS", "1536"))
        self.assess_max_tokens = int(os.getenv("ORION_ASSESS_MAX_TOKENS", "2048"))
        self.plan_max_tokens = int(os.getenv("ORION_PLAN_MAX_TOKENS", "1536"))
        self.code_max_tokens = int(os.getenv("ORION_CODE_MAX_TOKENS", "3072"))
        self.max_step_retries = int(os.getenv("ORION_MAX_STEP_RETRIES", "3"))
        self.shell_timeout = float(os.getenv("ORION_SHELL_TIMEOUT", "60"))
        # 0 means uncapped full-file reads so ORION knows every module function.
        self.module_read_max_chars = int(os.getenv("ORION_MODULE_READ_MAX_CHARS", "0"))
        self.work_dir = os.getenv(
            "ORION_WORK_DIR",
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        )

        self.english_commands = ORION_ENGLISH_COMMANDS
        self.english_commands_raw = ORION_ENGLISH_COMMANDS_RAW
        self.side_by_side_commands = ORION_SIDE_BY_SIDE_COMMANDS
        self.module_catalog = ORION_MODULE_CATALOG

        self.memory_path = memory_path or os.getenv(
            "ORION_MEMORY_PATH",
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "orion_memory.json"),
        )
        self.memory: dict[str, Any] = self._load_memory()

        store_dir = os.getenv(
            "ORION_KNOWLEDGE_DIR",
            os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "memory",
            ),
        )
        self.knowledge = (
            OrionKnowledgeStore(store_dir=store_dir)
            if OrionKnowledgeStore is not None
            else None
        )

        if os.getenv("ORION_AUTO_LEARN_MODULES", "1").strip().lower() in {"1", "true", "yes", "on"}:
            try:
                self.learn_from_modules(max_chars_per_module=0)
            except Exception:
                pass

    def close(self) -> None:
        self._http.close()

    def _resolve_module_path(self, name: str) -> str | None:
        cleaned = (name or "").strip()
        if cleaned.endswith(".py"):
            cleaned = cleaned[:-3]
        if not self._MODULE_NAME_RE.fullmatch(cleaned):
            return None
        modules_dir = os.path.realpath(os.path.join(self.work_dir, "modules"))
        candidate = os.path.realpath(os.path.join(modules_dir, f"{cleaned}.py"))
        if os.path.dirname(candidate) != modules_dir or not os.path.isfile(candidate):
            return None
        return candidate

    def read_module_source(self, name: str, *, max_chars: int | None = None) -> str:
        """Read a module's Python source code from modules/ safely."""
        path = self._resolve_module_path(name)
        if not path:
            raise FileNotFoundError(f"Module source not found for '{name}'.")
        limit = self.module_read_max_chars if max_chars is None else max_chars
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if limit > 0 and len(text) > limit:
            return text[:limit] + f"\n# ... truncated ({len(text) - limit} chars remaining)"
        return text

    def read_all_module_sources(self, *, max_chars_per_module: int = 0) -> dict[str, str]:
        """Return complete source code for every module in modules/ keyed by module name."""
        modules_dir = os.path.join(self.work_dir, "modules")
        sources: dict[str, str] = {}
        if not os.path.isdir(modules_dir):
            return sources

        for entry in sorted(os.listdir(modules_dir)):
            if not entry.endswith(".py") or entry.startswith("__"):
                continue
            name = entry[:-3]
            try:
                sources[name] = self.read_module_source(name, max_chars=max_chars_per_module)
            except OSError:
                continue
        return sources

    @staticmethod
    def _format_callable_sig(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
        args = [a.arg for a in node.args.posonlyargs]
        args.extend(a.arg for a in node.args.args)
        if node.args.vararg:
            args.append(f"*{node.args.vararg.arg}")
        elif node.args.kwonlyargs:
            args.append("*")
        args.extend(a.arg for a in node.args.kwonlyargs)
        if node.args.kwarg:
            args.append(f"**{node.args.kwarg.arg}")
        prefix = "async def " if isinstance(node, ast.AsyncFunctionDef) else "def "
        return f"{prefix}{node.name}({', '.join(args)})"

    def _analyze_module_ast(self, name: str, file_path: str) -> dict[str, Any]:
        with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
            source = fh.read()

        sha256 = hashlib.sha256(source.encode("utf-8")).hexdigest()
        doc = ""
        imports: list[str] = []
        classes: list[str] = []
        functions: list[str] = []
        signatures: list[str] = []
        has_run = False
        explicit_version: int | str | None = None

        try:
            tree = ast.parse(source)
            raw_doc = (ast.get_docstring(tree) or "").strip()
            doc = " ".join(raw_doc.splitlines())[:240]

            for node in tree.body:
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.append(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.append(node.module.split(".")[0])
                elif isinstance(node, ast.ClassDef):
                    classes.append(node.name)
                    for item in node.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            signatures.append(f"{node.name}.{self._format_callable_sig(item)}")
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    functions.append(node.name)
                    signatures.append(self._format_callable_sig(node))
                    if node.name in {"run", "execute"}:
                        has_run = True
                elif isinstance(node, ast.Assign):
                    targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
                    if any(t in {"__version__", "VERSION", "MODULE_VERSION"} for t in targets):
                        if isinstance(node.value, ast.Constant):
                            explicit_version = node.value.value
        except SyntaxError as exc:
            doc = f"syntax_error: {exc}"

        catalog_entry = self.module_catalog.get(name, {})
        summary = doc or catalog_entry.get("ability") or "Local Python module."
        return {
            "name": name,
            "source": f"modules/{name}.py",
            "sha256": sha256,
            "explicit_version": explicit_version,
            "summary": summary,
            "has_run": has_run,
            "imports": sorted(set(imports))[:16],
            "classes": classes[:12],
            "functions": functions[:24],
            "signatures": signatures[:32],
            "lines": len(source.splitlines()),
        }

    def learn_from_modules(
        self,
        *,
        max_chars_per_module: int = 0,
        force: bool = False,
    ) -> dict[str, dict[str, Any]]:
        """Read every module in modules/, extract AST signatures + full source, and persist."""
        modules_dir = os.path.join(self.work_dir, "modules")
        with self._io_lock:
            learned_map: dict[str, dict[str, Any]] = dict(self.memory.get("module_knowledge") or {})
            changed = False

            if os.path.isdir(modules_dir):
                for entry in sorted(os.listdir(modules_dir)):
                    if not entry.endswith(".py") or entry.startswith("__"):
                        continue
                    name = entry[:-3]
                    path = os.path.join(modules_dir, entry)
                    info = self._analyze_module_ast(name, path)
                    prev = learned_map.get(name) or {}
                    full_source = self.read_module_source(name, max_chars=max_chars_per_module)

                    if (
                        not force
                        and prev.get("sha256") == info["sha256"]
                        and prev.get("full_source") == full_source
                        and prev.get("signatures")
                    ):
                        continue

                    learned_map[name] = {
                        **info,
                        "source_excerpt": full_source[:2400],
                        "full_source": full_source,
                    }
                    changed = True

                    kb = getattr(self, "knowledge", None)
                    if kb is not None and hasattr(kb, "record_validated_component"):
                        try:
                            kb.record_validated_component(
                                name=f"module:{name}",
                                language="python",
                                task=f"Inspect module {name} capabilities",
                                code=full_source[:4000],
                                outcome_summary=(
                                    f"{info['summary']} | sigs={'; '.join(info['signatures'][:6])} "
                                    f"| has_run={info['has_run']}"
                                )[:240],
                            )
                        except Exception:
                            pass

            if changed:
                self.memory["module_knowledge"] = learned_map
                self._save_memory()

            return learned_map

    def get_registered_modules(self) -> list[dict[str, Any]]:
        """Discover modules in work_dir/modules/ and enrich with AST signatures and catalog facts."""
        modules_dir = os.path.join(self.work_dir, "modules")
        learned_map: dict[str, dict[str, Any]] = dict(self.memory.get("module_knowledge") or {})
        discovered: dict[str, dict[str, Any]] = {}

        if os.path.isdir(modules_dir):
            for entry in sorted(os.listdir(modules_dir)):
                if not entry.endswith(".py") or entry.startswith("__"):
                    continue
                name = entry[:-3]
                rel_source = f"modules/{entry}"
                abs_path = os.path.join(modules_dir, entry)
                catalog_entry = self.module_catalog.get(name, {})
                learned = learned_map.get(name) or self._analyze_module_ast(name, abs_path)
                sigs = learned.get("signatures") or []
                sig_hint = f" [sigs: {', '.join(sigs[:6])}]" if sigs else ""
                ability = (
                    catalog_entry.get("ability")
                    or learned.get("summary")
                    or "Registered local Python module."
                ) + sig_hint
                discovered[name] = {
                    "name": name,
                    "source": rel_source,
                    "ability": ability.strip(),
                    "signatures": sigs,
                    "has_run": bool(learned.get("has_run")),
                    "status": "approved",
                }

        for name, meta in sorted(self.module_catalog.items()):
            if name not in discovered:
                discovered[name] = {
                    "name": name,
                    "source": meta.get("source", f"modules/{name}.py"),
                    "ability": meta.get("ability", ""),
                    "signatures": [],
                    "has_run": False,
                    "status": "catalog",
                }

        return [discovered[k] for k in sorted(discovered.keys())]

    def format_module_inventory(self) -> str:
        mods = self.get_registered_modules()
        lines = [
            f"Registered Modules ({len(mods)} available in modules/):",
            "Use `read_module_source` to inspect any module's complete code before assuming internals.",
            "Use `execute_module` / `attack_all_modules` (or `exec <module>`) to execute code; never fake execution output.",
        ]
        for idx, m in enumerate(mods, start=1):
            lines.append(f"{idx}. {m['name']} ({m['source']}): {m['ability']}")
        return "\n".join(lines)

    def _knowledge_context(self, query: str) -> str:
        kb = getattr(self, "knowledge", None)
        if kb is None or not hasattr(kb, "format_prompt_context"):
            return ""
        try:
            ctx = kb.format_prompt_context(query)
            return str(ctx or "").strip()
        except Exception:
            return ""

    @staticmethod
    def _log(msg: str) -> None:
        print(msg, flush=True)

    @classmethod
    def _looks_like_target(cls, candidate: str) -> bool:
        val = (candidate or "").strip().rstrip(".,;:)]}\"'").lower()
        if not val or "{" in val or "}" in val or "<" in val or ">" in val:
            return False
        if val.startswith(("http://", "https://")):
            host = val.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
            return bool(
                re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host)
                or cls._HOST_RE.match(host)
            )
        host = val.split("/", 1)[0].split(":", 1)[0]
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
            return True
        if host.startswith(cls._CODE_NOISE_PREFIXES):
            return False
        if host.endswith(
            (".py", ".go", ".json", ".toml", ".yaml", ".yml", ".md", ".txt", ".log")
        ):
            return False
        return bool(cls._HOST_RE.match(host))

    def _default_memory(self) -> dict[str, Any]:
        return {
            "author": "DaddyG",
            "active_target": None,
            "targets": [],
            "objectives": [],
            "attack_surface": {},
            "progress_steps": [],
            "bottlenecks": [],
            "strikes": [],
            "lessons_learned": [],
            "validated_components": {},
            "module_knowledge": {},
            "continuous_mode": True,
        }

    def _load_memory(self) -> dict[str, Any]:
        base = self._default_memory()
        if os.path.exists(self.memory_path):
            try:
                with open(self.memory_path, "r", encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, dict):
                    for key, default_val in base.items():
                        if key in loaded and type(loaded[key]) is type(default_val):
                            base[key] = loaded[key]
            except (OSError, json.JSONDecodeError):
                pass
        base["author"] = "DaddyG"
        base["targets"] = [t for t in base["targets"] if isinstance(t, str) and self._looks_like_target(t)]
        if base.get("active_target") and not self._looks_like_target(str(base["active_target"])):
            base["active_target"] = base["targets"][0] if base["targets"] else None
        return base

    def _save_memory(self) -> None:
        with self._io_lock:
            parent = os.path.dirname(self.memory_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(prefix=".orion_mem_", suffix=".json", dir=parent or None)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(self.memory, fh, indent=2, default=str)
                os.replace(tmp_path, self.memory_path)
            except Exception:
                try:
                    if os.path.exists(tmp_path):
                        os.unlink(tmp_path)
                except OSError:
                    pass
                raise

    def get_english_commands(self) -> dict[str, Any]:
        return self.english_commands

    def get_english_commands_raw(self) -> str:
        return self.english_commands_raw

    def get_side_by_side_commands(self) -> list[dict[str, str]]:
        return self.side_by_side_commands

    def format_side_by_side_commands(self) -> str:
        return "\n".join(f"{item['english']}  -->  {item['python']}" for item in self.side_by_side_commands)

    def remember_target(self, url_or_domain: str, priority: bool = True) -> dict[str, Any]:
        cleaned = (url_or_domain or "").strip()
        if not cleaned or not self._looks_like_target(cleaned):
            return self.memory

        with self._io_lock:
            targets: list[str] = list(self.memory.get("targets") or [])
            if cleaned not in targets:
                if priority:
                    targets.insert(0, cleaned)
                else:
                    targets.append(cleaned)

            self.memory["targets"] = targets
            if priority or not self.memory.get("active_target"):
                self.memory["active_target"] = cleaned

            self.memory["attack_surface"].setdefault(
                cleaned,
                {"endpoints": [], "assets": [], "notes": []},
            )
            self._save_memory()
        return self.memory

    def extract_and_store_targets(self, text_or_payload: Any) -> list[str]:
        raw_text = (
            json.dumps(text_or_payload, default=str)
            if not isinstance(text_or_payload, str)
            else text_or_payload
        )
        found = self._TARGET_RE.findall(raw_text)
        stored: list[str] = []
        for match in found:
            candidate = match.rstrip(".,;:)]}\"'")
            if candidate and self._looks_like_target(candidate):
                self.remember_target(candidate, priority=True)
                if candidate not in stored:
                    stored.append(candidate)
        return stored

    def record_objective(self, objective_text: str) -> None:
        cleaned = objective_text.strip()
        if not cleaned:
            return
        with self._io_lock:
            objectives: list[str] = list(self.memory.get("objectives") or [])
            if cleaned not in objectives:
                objectives.append(cleaned)
            self.memory["objectives"] = objectives
            self._save_memory()

    def lock_original_objective(self, objective_text: str) -> None:
        cleaned = objective_text.strip()
        if not cleaned:
            return
        with self._io_lock:
            objectives: list[str] = list(self.memory.get("objectives") or [])
            if not objectives:
                objectives.append(cleaned)
            elif objectives[0] != cleaned:
                objectives[0] = cleaned
            self.memory["objectives"] = objectives
            self._save_memory()

    def update_attack_surface(
        self,
        target: str,
        endpoints: list[str] | None = None,
        assets: list[str] | None = None,
        notes: list[str] | None = None,
    ) -> dict[str, Any]:
        self.remember_target(target, priority=True)
        with self._io_lock:
            surface = self.memory["attack_surface"].setdefault(
                target,
                {"endpoints": [], "assets": [], "notes": []},
            )
            for ep in endpoints or []:
                if ep not in surface["endpoints"]:
                    surface["endpoints"].append(ep)
            for asset in assets or []:
                if asset not in surface["assets"]:
                    surface["assets"].append(asset)
            for note in notes or []:
                if note not in surface["notes"]:
                    surface["notes"].append(note)
            self._save_memory()
        return surface

    def log_step_progress(
        self,
        step_number: int,
        status: str = "in_progress",
        notes: str = "",
    ) -> None:
        with self._io_lock:
            steps: list[dict[str, Any]] = list(self.memory.get("progress_steps") or [])
            steps.append({"step": step_number, "status": status, "notes": notes})
            self.memory["progress_steps"] = steps[-500:]
            self._save_memory()
        self._log(f"[orion step {step_number}] {status}" + (f" — {notes}" if notes else ""))

    def record_bottleneck(self, name: str, reason: str, impact: str = "high") -> None:
        with self._io_lock:
            bottlenecks: list[dict[str, Any]] = list(self.memory.get("bottlenecks") or [])
            bottlenecks.append({"name": name, "reason": reason, "impact": impact})
            self.memory["bottlenecks"] = bottlenecks[-200:]
            self._save_memory()
        self._log(f"[orion bottleneck] {name} ({impact}): {reason}")

    def _sanitize_lesson(self, learned: str) -> str:
        collapsed = " ".join((learned or "").split()).split(" | output:", 1)[0].strip()
        if not collapsed or len(collapsed) > 240:
            return ""
        if any(tok in collapsed for tok in self._LESSON_NOISE_TOKENS):
            return ""
        return collapsed

    def record_strike(
        self,
        target: str,
        action: str,
        outcome: str,
        learned: str = "",
    ) -> dict[str, Any]:
        safe_target = (
            target if self._looks_like_target(target)
            else (self.memory.get("active_target") or "unknown")
        )
        if self._looks_like_target(target):
            self.remember_target(target, priority=True)

        cleaned_learned = self._sanitize_lesson(learned)
        entry = {
            "target": safe_target,
            "action": action,
            "outcome": outcome,
            "learned": cleaned_learned,
        }
        with self._io_lock:
            strikes: list[dict[str, Any]] = list(self.memory.get("strikes") or [])
            strikes.append(entry)
            self.memory["strikes"] = strikes[-200:]

            if outcome == "completed" and cleaned_learned:
                lessons: list[str] = list(self.memory.get("lessons_learned") or [])
                lesson_item = f"[{safe_target} | {action}] {cleaned_learned}"
                if lesson_item not in lessons:
                    lessons.append(lesson_item)
                self.memory["lessons_learned"] = lessons[-200:]

            self._save_memory()
        self._log(
            f"[orion strike] {safe_target} :: {action} -> {outcome}"
            + (f" | {cleaned_learned}" if cleaned_learned else "")
        )
        return entry

    def learn_from_strike(
        self,
        target: str,
        technique: str,
        result: str,
        lesson: str,
    ) -> dict[str, Any]:
        return self.record_strike(target=target, action=technique, outcome=result, learned=lesson)

    def adapt_strategy_after_strike(
        self,
        target: str,
        failed_approach: str,
        lesson: str,
    ) -> dict[str, Any]:
        self.record_bottleneck(name=f"blocked:{failed_approach}", reason=lesson, impact="high")
        return self.record_strike(target=target, action=failed_approach, outcome="adapted", learned=lesson)

    def mark_code_validated(self, component_name: str, validated: bool = False) -> None:
        with self._io_lock:
            validated_map: dict[str, bool] = dict(self.memory.get("validated_components") or {})
            validated_map[component_name] = validated
            self.memory["validated_components"] = validated_map
            self._save_memory()

    def set_execution_mode(
        self,
        prioritize_success: bool = True,
        never_stop_midflight: bool = True,
    ) -> None:
        with self._io_lock:
            self.memory["prioritize_success"] = prioritize_success
            self.memory["never_stop_midflight"] = never_stop_midflight
            self.memory["continuous_mode"] = never_stop_midflight
            self._save_memory()

    def enforce_local_only(self, provider: str = "Ollama (local)") -> None:
        self.provider_name = provider
        with self._io_lock:
            self.memory["provider"] = provider
            self._save_memory()

    def engage_target_immediately(self, url_or_domain: str, task: str = "") -> dict[str, Any]:
        target = self.remember_target(url_or_domain, priority=True)["active_target"]
        objective = task.strip() or f"Assess configuration and security posture for {target}"
        self.lock_original_objective(objective)
        return self.run_continuous_campaign(objective, targets=[target])

    def run_shell(self, command: str, *, timeout: float | None = None) -> dict[str, Any]:
        """Run a shell command in the local Linux environment and return stdout/stderr/returncode."""
        cmd = (command or "").strip()
        if not cmd:
            return {"status": "error", "error": "Empty command", "returncode": -1}

        limit = max(1.0, min(float(timeout if timeout is not None else self.shell_timeout), 600.0))
        self._log(f"[orion shell] $ {cmd}")
        try:
            proc = subprocess.run(
                cmd,
                shell=True,
                cwd=self.work_dir if os.path.isdir(self.work_dir) else None,
                capture_output=True,
                text=True,
                timeout=limit,
            )
            return {
                "status": "completed" if proc.returncode == 0 else "non_zero_exit",
                "command": cmd,
                "returncode": proc.returncode,
                "stdout": proc.stdout[-4000:],
                "stderr": proc.stderr[-4000:],
            }
        except subprocess.TimeoutExpired:
            return {
                "status": "timeout",
                "command": cmd,
                "returncode": -1,
                "stdout": "",
                "stderr": f"Command timed out after {limit}s",
            }
        except Exception as exc:
            return {
                "status": "error",
                "command": cmd,
                "returncode": -1,
                "stdout": "",
                "stderr": str(exc),
            }

    @classmethod
    def _strip_thinking(cls, text: str) -> str:
        cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL | re.IGNORECASE)
        cleaned = re.sub(r"<think>.*$", "", cleaned, flags=re.DOTALL | re.IGNORECASE)
        cleaned = cleaned.strip()
        if not cleaned:
            return ""

        lines = cleaned.splitlines()
        filtered_lines = [
            line
            for line in lines
            if not cls._META_LINE_RE.match(line) and not cls._DRAFT_LINE_RE.match(line)
        ]
        candidate = "\n".join(filtered_lines).strip() if filtered_lines else cleaned

        first_line = candidate.splitlines()[0].strip() if candidate else ""
        if first_line and cls._PREAMBLE_LINE_RE.match(first_line):
            match = re.search(r"(?m)^(?:1\.\s+|#{1,3}\s+)", candidate)
            if match:
                candidate = candidate[match.start():].strip()

        return candidate.strip()

    @staticmethod
    def _extract_code_block(text: str, language: str = "python") -> str:
        cleaned = (text or "").strip()
        if not cleaned:
            return ""
        cleaned = re.sub(r"<think>.*?</think>", "", cleaned, flags=re.DOTALL | re.IGNORECASE).strip()

        lang_esc = re.escape((language or "python").strip().lower())
        fenced_match = re.search(
            rf"```(?:{lang_esc}|py|python3|golang|go)?\s*\n(.*?)```",
            cleaned,
            flags=re.DOTALL | re.IGNORECASE,
        )
        if fenced_match:
            return fenced_match.group(1).strip()

        cleaned = re.sub(r"^\s*```[a-zA-Z0-9_-]*\s*\n?", "", cleaned)
        cleaned = re.sub(r"\n?\s*```\s*$", "", cleaned)
        return cleaned.strip()

    @staticmethod
    def _extract_json_object(text: str) -> dict[str, Any]:
        cleaned = (text or "").strip()
        if not cleaned:
            raise ValueError("Ollama returned empty plan text.")

        fenced = re.sub(r"^\s*```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        fenced = re.sub(r"\s*```\s*$", "", fenced).strip()

        decoder = json.JSONDecoder()
        candidates: list[str] = [fenced]
        start = fenced.find("{")
        if start != -1:
            candidates.append(fenced[start:])

        for cand in candidates:
            try:
                obj, _ = decoder.raw_decode(cand)
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError:
                pass

            repaired = re.sub(r",\s*([}\]])", r"\1", cand)
            open_braces = repaired.count("{") - repaired.count("}")
            open_brackets = repaired.count("[") - repaired.count("]")
            if open_brackets > 0:
                repaired += "]" * open_brackets
            if open_braces > 0:
                repaired += "}" * open_braces
            try:
                obj, _ = decoder.raw_decode(repaired)
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError:
                pass

        raise ValueError("Ollama did not return valid plan JSON.")

    def _fallback_plan(self, task: str, reason: str = "") -> dict[str, Any]:
        active = self.memory.get("active_target") or "target"
        self._log(f"[orion plan] Using fallback structured plan for '{active}' ({reason}).")
        return {
            "summary": task,
            "existing_modules_to_use": [
                {"name": "transport", "purpose": "Fetch headers, redirects, and cookie formats."},
                {"name": "api_fuzzer", "purpose": "Enumerate exposed endpoints and HTTP methods."},
                {"name": "live_login_verifier", "purpose": "Verify auth redirects and session state."},
            ],
            "bottlenecks": [
                {
                    "name": "structured_json_format",
                    "impact": "medium",
                    "reason": reason or "Model output required fallback plan structure.",
                }
            ],
            "steps": [
                {
                    "step": 1,
                    "action": f"exec transport",
                    "purpose": f"Fetch headers, redirects, and cookie posture for {active}.",
                },
                {
                    "step": 2,
                    "action": f"exec api_fuzzer",
                    "purpose": f"Enumerate exposed routes and HTTP methods on {active}.",
                },
                {
                    "step": 3,
                    "action": f"exec live_login_verifier",
                    "purpose": f"Verify authentication redirects and session state on {active}.",
                },
            ],
            "components_needed": [],
            "validation": [
                "Confirm reproducible evidence (status code, redirect target, response body) for any finding.",
            ],
            "assumptions": [
                "Target scope is authorized for assessment.",
            ],
        }

    def _memory_context_block(self) -> str:
        active = self.memory.get("active_target") or "none"
        targets = [t for t in (self.memory.get("targets") or []) if self._looks_like_target(str(t))]
        lessons = [
            item for item in (self.memory.get("lessons_learned") or [])
            if self._sanitize_lesson(str(item))
        ][-10:]
        recent_strikes = (self.memory.get("strikes") or [])[-5:]
        return (
            "Persisted Memory State:\n"
            f"- Active Target: {active}\n"
            f"- Stored Targets: {json.dumps(targets)}\n"
            f"- Learned Strike Lessons: {json.dumps(lessons)}\n"
            f"- Recent Strikes: {json.dumps(recent_strikes, default=str)}"
        )

    def _system_prompt(self, *, allow_exec_framing: bool = False, include_memory: bool = True) -> str:
        exec_line = (
            "- Complete multi-step workflows by calling tools (`read_module_source`, `execute_module`, `attack_all_modules`, `run_shell`)."
            if allow_exec_framing
            else "- Read-only chat mode: do NOT emit `exec <module>` command lists or claim modules were executed."
        )
        mem_block = f"\n{self._memory_context_block()}\n" if include_memory else "\n"
        return f"""
You are ORION, a local-first software engineering and web security analysis system.

Responsibilities:
- Map target scope, endpoints, and security controls systematically.
- {exec_line}
- Inspect actual cookie structures (e.g., encrypted iv/value/mac JSON payloads vs. 3-part dot-separated JWTs) and verify auth redirects/session state rather than assuming JWTs or treating public HTTP 200 HTML shells as authenticated access.

Module-First Policy:
1. Check Registered Modules and their signatures before assuming internals.
2. Call `read_module_source` whenever you need exact parameter names or helper logic.
3. Only propose custom Python/Go components when no registered module covers the gap.

{self.format_module_inventory()}
{mem_block}
ORION Python worker contract:
    def run(input_data: dict) -> dict:
        ...

ORION Go worker contract:
- Read one JSON object from stdin, write one JSON object to stdout, stdlib only.
"""

    def _chat(
        self,
        messages: list[dict[str, str]],
        *,
        num_predict: int = 1536,
        temperature: float = 0.2,
        response_format: str | None = None,
        show_thinking: bool | None = None,
        stream_content: bool | None = None,
    ) -> str:
        live_think = self.show_thinking if show_thinking is None else show_thinking
        live_content = self.stream_content if stream_content is None else stream_content
        emit_live = response_format != "json"

        payload: dict[str, Any] = {
            "model": self.model,
            "stream": True,
            "think": True,
            "keep_alive": self.keep_alive,
            "messages": messages,
            "options": {
                "temperature": temperature,
                "num_predict": num_predict,
            },
        }
        if response_format:
            payload["format"] = response_format

        content_chunks: list[str] = []
        thinking_chunks: list[str] = []
        in_thinking = False
        in_content = False

        self._log(f"[orion] Querying {self.model} (timeout={self.chunk_timeout:.0f}s)...")

        with self._http.post(
            f"{self.base_url}/api/chat",
            json=payload,
            stream=True,
            timeout=(15.0, self.chunk_timeout),
        ) as response:
            response.raise_for_status()

            for raw_line in response.iter_lines(decode_unicode=True):
                if not raw_line:
                    continue

                data = json.loads(raw_line)
                msg = data.get("message") or {}

                thinking_piece = msg.get("thinking")
                if isinstance(thinking_piece, str) and thinking_piece:
                    thinking_chunks.append(thinking_piece)
                    if live_think:
                        if not in_thinking:
                            print("\n[thinking] ", end="", flush=True)
                            in_thinking = True
                        print(thinking_piece, end="", flush=True)

                content_piece = msg.get("content")
                if isinstance(content_piece, str) and content_piece:
                    if in_thinking and live_think:
                        print("\n", end="", flush=True)
                        in_thinking = False
                    if emit_live and live_content and not in_content:
                        print("[output] ", end="", flush=True)
                        in_content = True
                    content_chunks.append(content_piece)
                    if emit_live and live_content:
                        print(content_piece, end="", flush=True)

                if data.get("done"):
                    break

        if in_thinking or (emit_live and in_content):
            print("", flush=True)

        raw_content = "".join(content_chunks).strip()
        raw_thinking = "".join(thinking_chunks).strip()

        if not raw_content and not raw_thinking:
            raise RuntimeError("Ollama returned an empty response.")

        if response_format == "json":
            return raw_content

        cleaned = self._strip_thinking(raw_content) if raw_content else ""
        if not cleaned and raw_thinking:
            tail_lines = [
                line.strip()
                for line in self._strip_thinking(raw_thinking).splitlines()
                if line.strip()
            ]
            cleaned = "\n".join(tail_lines[-8:]).strip()

        if not cleaned:
            raise RuntimeError("Model response contained no output or reasoning text.")

        return cleaned

    def chat_with_tools(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        num_predict: int | None = None,
        temperature: float = 0.1,
    ) -> dict[str, Any]:
        """Send messages and tool definitions to Ollama /api/chat and preserve tool_calls."""
        payload: dict[str, Any] = {
            "model": self.model,
            "stream": False,
            "think": True,
            "keep_alive": self.keep_alive,
            "messages": messages,
            "tools": tools,
            "options": {
                "temperature": temperature,
                "num_predict": num_predict if num_predict is not None else self.ask_max_tokens,
            },
        }

        self._log(f"[orion] Tool dispatch via {self.model}...")
        response = self._http.post(
            f"{self.base_url}/api/chat",
            json=payload,
            timeout=(15.0, self.timeout),
        )
        response.raise_for_status()
        data = response.json() if response.content else {}
        message = data.get("message") if isinstance(data, dict) else None
        if not isinstance(message, dict):
            return {"role": "assistant", "content": ""}

        thinking_text = message.get("thinking")
        if isinstance(thinking_text, str) and thinking_text.strip() and self.show_thinking:
            self._log(f"[thinking] {thinking_text.strip()}")

        content = message.get("content")
        if isinstance(content, str):
            message["content"] = self._strip_thinking(content)

        # Fallback for custom Ollama templates that emit JSON tool calls in content.
        if not message.get("tool_calls") and isinstance(message.get("content"), str):
            raw = message["content"].strip()
            if raw.startswith("{") and '"name"' in raw and '"arguments"' in raw:
                try:
                    parsed = self._extract_json_object(raw)
                    if isinstance(parsed.get("name"), str):
                        message["tool_calls"] = [
                            {
                                "function": {
                                    "name": parsed["name"],
                                    "arguments": parsed.get("arguments") or {},
                                }
                            }
                        ]
                except Exception:
                    pass

        return message

    def ask(self, task: str, *, max_tokens: int | None = None) -> str:
        if not task.strip():
            return "Please provide a task."

        mentioned_targets = self.extract_and_store_targets(task)
        token_budget = max_tokens if max_tokens is not None else self.ask_max_tokens

        return self._chat(
            [
                {
                    "role": "system",
                    "content": self._system_prompt(
                        allow_exec_framing=False,
                        include_memory=bool(mentioned_targets),
                    ),
                },
                {
                    "role": "user",
                    "content": (
                        "Respond directly and concisely as ORION without meta-commentary, "
                        "internal monologue, or fake `exec` output.\n\n" + task.strip()
                    ),
                },
            ],
            num_predict=token_budget,
        )

    def assess_summary(
        self,
        context_payload: dict[str, Any] | str,
        task: str = "",
    ) -> str:
        self.extract_and_store_targets(context_payload)
        if task:
            self.extract_and_store_targets(task)

        serialized = (
            json.dumps(context_payload, indent=2, default=str)
            if isinstance(context_payload, dict)
            else str(context_payload)
        )
        prompt = (
            "Provide a concise security assessment with four short sections:\n"
            "1. Exposure\n"
            "2. Missing Protections\n"
            "3. TLS/Cookies/CORS\n"
            "4. Remediation\n\n"
            f"Assessment Evidence:\n{serialized}"
        )
        if task.strip():
            prompt += f"\n\nTask:\n{task.strip()}"

        return self.ask(prompt, max_tokens=self.assess_max_tokens)

    def plan(self, task: str) -> dict[str, Any]:
        if not task.strip():
            raise ValueError("A task is required.")

        self.extract_and_store_targets(task)
        self.record_objective(task)
        kb_block = self._knowledge_context(task)
        kb_section = f"\n{kb_block}\n" if kb_block else "\n"

        prompt = f"""
Analyze this task:

{task}
{kb_section}
Ground steps in observable HTTP responses, redirects, and actual cookie/token formats rather than unverified JWT assumptions.
Reuse registered modules first. Leave `components_needed` empty (`[]`) whenever existing registered modules can handle the task.
Return one valid JSON object only with keys:
summary, existing_modules_to_use, bottlenecks, steps, components_needed, validation, assumptions.
"""
        budgets = [self.plan_max_tokens, max(self.plan_max_tokens * 2, 2560)]
        last_err = ""
        for attempt, budget in enumerate(budgets, start=1):
            try:
                raw = self._chat(
                    [
                        {"role": "system", "content": self._system_prompt(allow_exec_framing=True)},
                        {"role": "user", "content": prompt.strip()},
                    ],
                    num_predict=budget,
                    temperature=0.2,
                    response_format="json",
                    show_thinking=self.show_thinking,
                    stream_content=False,
                )
                parsed = self._extract_json_object(raw)
                if not isinstance(parsed.get("steps"), list) or not parsed.get("steps"):
                    raise ValueError("Plan JSON missing non-empty 'steps' list.")
                parsed.setdefault("summary", task)
                parsed.setdefault("existing_modules_to_use", [])
                parsed.setdefault("bottlenecks", [])
                parsed.setdefault("components_needed", [])
                parsed.setdefault("validation", [])
                parsed.setdefault("assumptions", [])
                return parsed
            except Exception as exc:
                last_err = str(exc)
                self._log(f"[orion plan] Attempt {attempt}/{len(budgets)} issue: {last_err}")

        return self._fallback_plan(task, reason=last_err)

    @staticmethod
    def _find_missing_python_imports(code: str) -> list[str]:
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return []

        imported_roots: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0].strip()
                    if root and root not in imported_roots:
                        imported_roots.append(root)
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0].strip()
                if root and root not in imported_roots:
                    imported_roots.append(root)

        missing: list[str] = []
        for mod_name in imported_roots:
            try:
                if importlib.util.find_spec(mod_name) is None:
                    missing.append(mod_name)
            except Exception:
                missing.append(mod_name)
        return missing

    def generate_code(
        self,
        task: str,
        *,
        language: str = "python",
        component_name: str = "worker",
        max_tokens: int | None = None,
    ) -> str:
        self.extract_and_store_targets(task)
        lang = (language or "python").strip().lower()
        budget = max_tokens if max_tokens is not None else self.code_max_tokens

        stdlib_rule = (
            "- Prefer Python standard library modules and installed packages; never import unavailable modules like 'jwt'.\n"
            if lang == "python"
            else "- Use Go standard-library packages only.\n"
        )

        kb_block = self._knowledge_context(f"{component_name} {task}")
        kb_section = f"\n{kb_block}\n" if kb_block else "\n"

        base_prompt = (
            f"Check Registered Modules first; only write a custom {lang} component named '{component_name}' "
            f"for the capability gap that existing modules cannot handle:\n\n{task.strip()}\n"
            f"{kb_section}\n"
            "Requirements:\n"
            f"{stdlib_rule}"
            "- Reuse existing modules/<name>.py helpers/contracts where possible.\n"
            "- Output raw code only with no markdown backticks or commentary."
        )

        last_err = ""
        code = ""
        max_attempts = 3
        for attempt in range(1, max_attempts + 1):
            prompt = base_prompt
            if last_err:
                prompt += (
                    f"\n\nPrevious attempt failed with: {last_err}\n"
                    "Rewrite the entire script cleanly from scratch and fix the issue immediately."
                )

            raw_reply = self._chat(
                [
                    {"role": "system", "content": self._system_prompt(allow_exec_framing=True)},
                    {"role": "user", "content": prompt},
                ],
                num_predict=budget,
                temperature=0.15,
                show_thinking=self.show_thinking,
                stream_content=False,
            )
            code = self._extract_code_block(raw_reply, language=lang)
            if not code:
                last_err = "Empty code output after stripping fences."
                continue

            if lang == "python":
                try:
                    ast.parse(code)
                except SyntaxError as exc:
                    last_err = f"SyntaxError: {exc}"
                    continue

                missing_mods = self._find_missing_python_imports(code)
                if missing_mods:
                    last_err = f"Missing Python module(s): {', '.join(missing_mods)}."
                    continue
                return code

            if lang == "go":
                gofmt_bin = shutil.which("gofmt")
                if gofmt_bin:
                    proc = subprocess.run(
                        [gofmt_bin],
                        input=code,
                        text=True,
                        capture_output=True,
                        timeout=15,
                        check=False,
                    )
                    if proc.returncode != 0:
                        last_err = f"gofmt error: {(proc.stderr or proc.stdout).strip()}"
                        continue
                return code

            return code

        if lang == "python" and last_err:
            raise SyntaxError(f"Failed to generate valid Python after {max_attempts} attempts: {last_err}")
        return code

    @staticmethod
    def _compact_step_output(step_output: Any) -> str:
        if isinstance(step_output, dict):
            ev = step_output.get("evidence_summary")
            if isinstance(ev, dict) and ev:
                sanitized_ev = {k: v for k, v in ev.items() if k not in ("headers", "cookies")}
                return json.dumps(sanitized_ev, default=str)[:320]
            trimmed = {
                k: v
                for k, v in step_output.items()
                if k not in ("results", "raw_html", "html", "headers", "cookies", "evidence_summary")
                and v is not None
            }
            return json.dumps(trimmed, default=str)[:320]
        return str(step_output or "")[:320]

    def run_continuous_campaign(
        self,
        task: str,
        targets: list[str] | None = None,
        step_executor: Callable[[dict[str, Any], str], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        self.set_execution_mode(prioritize_success=True, never_stop_midflight=True)
        self.lock_original_objective(task)
        self.extract_and_store_targets(task)

        target_list = list(targets or [])
        for t in target_list:
            self.remember_target(t, priority=True)

        active = self.memory.get("active_target") or (target_list[0] if target_list else "unspecified")
        self._log(f"[orion campaign] Starting continuous plan for target={active}")
        plan_data = self.plan(f"{task} (Target: {active})")
        steps = plan_data.get("steps") or []

        results: list[dict[str, Any]] = []
        for idx, step_obj in enumerate(steps, start=1):
            step_dict = (
                step_obj
                if isinstance(step_obj, dict)
                else {"step": idx, "action": str(step_obj), "purpose": ""}
            )
            step_num = int(step_dict.get("step", idx))
            action = str(step_dict.get("action", f"Step {idx}"))
            purpose = str(step_dict.get("purpose", ""))

            self.log_step_progress(step_num, status="in_progress", notes=action)
            attempt = 0
            outcome = "no_executor" if not callable(step_executor) else "completed_empty_output"
            step_output: Any = None
            while attempt < self.max_step_retries:
                attempt += 1
                try:
                    self._log(f"[orion step {step_num}] Attempt {attempt}/{self.max_step_retries}: {action}")
                    if callable(step_executor):
                        step_output = step_executor(step_dict, active)
                        has_output = (
                            isinstance(step_output, dict) and bool(step_output)
                        ) or (
                            not isinstance(step_output, dict) and step_output is not None
                        )
                        if has_output:
                            outcome = "completed"
                            self.log_step_progress(step_num, status="completed", notes=f"{action} ({purpose})".strip())
                            break
                        outcome = "completed_empty_output"
                        self.adapt_strategy_after_strike(
                            active,
                            failed_approach=action,
                            lesson="Step executor returned empty/null output.",
                        )
                    else:
                        outcome = "completed"
                        self.log_step_progress(step_num, status="completed", notes=f"{action} ({purpose})".strip())
                        break
                except Exception as exc:
                    outcome = f"retry_after_error:{exc}"
                    self.adapt_strategy_after_strike(
                        active,
                        failed_approach=action,
                        lesson=str(exc),
                    )
                    if attempt >= self.max_step_retries:
                        self.log_step_progress(step_num, status="failed", notes=str(exc))

            out_summary = self._compact_step_output(step_output) if outcome == "completed" else ""
            learned_text = f"{purpose} | output: {out_summary}".strip(" |") if out_summary else purpose
            strike = self.record_strike(
                target=active,
                action=action,
                outcome=outcome,
                learned=learned_text,
            )
            if isinstance(step_output, dict):
                compact_output = dict(step_output)
                compact_output.pop("evidence_summary", None)
                strike["output"] = compact_output
            else:
                strike["output"] = step_output
            results.append(strike)

        return {
            "target": active,
            "objective": task,
            "plan": plan_data,
            "completed_steps": results,
        }