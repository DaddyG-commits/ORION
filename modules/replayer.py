#!/usr/bin/env python3
"""
ORION - REPLAYER.PY (WEAPONIZED OFFENSIVE REPLAY & EXPLOITATION ENGINE v1.0)
Module: REPLAYER
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import inspect
import json
import logging
from pathlib import Path
import time
from typing import Any
from urllib.parse import urljoin, urlparse

try:
    from modules.transport import SecureTransport
    from modules.loot_logger import save_session_loot
    from modules.telemetry import stream_proof
except ImportError:
    SecureTransport = None

    def save_session_loot(*args: Any, **kwargs: Any) -> None:
        return None

    def stream_proof(*args: Any, **kwargs: Any) -> None:
        return None

MODULE = "REPLAYER"
VERSION = "5.0"

SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "proxy-authorization",
}

SENSITIVE_FIELDS = {
    "password",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "private_key",
    "api_key",
    "authorization",
}

MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [NEXUS.REPLAYER] %(levelname)s: %(message)s",
)
logger = logging.getLogger("NEXUS.REPLAYER")


def _run_coro(coro: Any) -> Any:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def _evidence_dir() -> Path:
    path = Path("nexus_evidence")
    path.mkdir(parents=True, exist_ok=True)
    return path


def _replay_dir() -> Path:
    path = Path("nexus_replays")
    path.mkdir(parents=True, exist_ok=True)
    return path


class ReplayError(Exception):
    pass


class RequestSanitizer:
    @staticmethod
    def sanitize_headers(headers: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in (headers or {}).items()}

    @staticmethod
    def sanitize_json(data: Any) -> Any:
        if isinstance(data, dict):
            return {k: RequestSanitizer.sanitize_json(v) for k, v in data.items()}
        if isinstance(data, list):
            return [RequestSanitizer.sanitize_json(item) for item in data]
        return data


class RequestRecorder:
    def __init__(self, directory: str | Path | None = None) -> None:
        self.directory = Path(directory) if directory is not None else _replay_dir()
        self.directory.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        method: str,
        url: str,
        headers: dict[str, Any] | None = None,
        json_body: Any = None,
        expected_status: int | None = None,
        label: str | None = None,
    ) -> str:
        record_id = hashlib.sha256(
            f"{method}:{url}:{time.time_ns()}".encode()
        ).hexdigest()[:16]

        artifact = {
            "record_id": record_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "method": method.upper(),
            "url": url,
            "headers": RequestSanitizer.sanitize_headers(headers or {}),
            "json_body": RequestSanitizer.sanitize_json(json_body) if json_body is not None else None,
            "expected_status": expected_status,
            "label": label,
        }

        path = self.directory / f"{record_id}.json"
        path.write_text(json.dumps(artifact, indent=4), encoding="utf-8")
        return str(path)

    @staticmethod
    def load(path: str | Path) -> dict[str, Any]:
        artifact_path = Path(path)
        if not artifact_path.is_file():
            raise ReplayError(f"Replay artifact not found: {artifact_path}")
        return json.loads(artifact_path.read_text(encoding="utf-8"))


class HTTPReplayEngine:
    def __init__(
        self,
        base_url: str,
        concurrency: int = 5,
        timeout: float = 15.0,
        verify_ssl: bool = False,
        max_response_bytes: int = 1024000,
        shared_context: dict[str, Any] | None = None,
    ) -> None:
        parsed = urlparse(base_url if "://" in base_url else f"https://{base_url}")
        if parsed.scheme not in ("http", "https"):
            raise ValueError("HTTP or HTTPS target required.")
        if not parsed.hostname:
            raise ValueError("Invalid target hostname.")

        self.base_url = base_url.rstrip("/")
        self.origin = self._origin(base_url)
        self.concurrency = max(1, min(int(concurrency), 30))
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.max_response_bytes = max_response_bytes
        self.shared_context = shared_context or {}

        self.results: list[dict[str, Any]] = []
        self.findings: list[dict[str, Any]] = []
        self.semaphore = asyncio.Semaphore(self.concurrency)

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int]:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return (parsed.scheme.lower(), (parsed.hostname or "").lower(), port)

    def resolve_url(self, url: str) -> str:
        resolved = urljoin(self.base_url + "/", url)
        if self._origin(resolved) != self.origin:
            raise ReplayError("Cross-origin replay is prohibited.")
        return resolved

    @staticmethod
    def fingerprint(body: bytes) -> str:
        return hashlib.sha256(body).hexdigest()

    @staticmethod
    def extract_json_schema(body: bytes | str) -> Any:
        try:
            data = json.loads(body)
        except (ValueError, TypeError):
            return None

        def describe(value: Any) -> Any:
            if isinstance(value, dict):
                return {key: describe(item) for key, item in sorted(value.items())}
            if isinstance(value, list):
                return {"type": "array", "items": describe(value[0]) if value else None}
            if value is None:
                return "null"
            if isinstance(value, bool):
                return "boolean"
            if isinstance(value, int):
                return "integer"
            if isinstance(value, float):
                return "number"
            if isinstance(value, str):
                return "string"
            return "unknown"

        return describe(data)

    def _inject_live_credentials(self, headers: dict[str, Any]) -> dict[str, Any]:
        updated_headers = dict(headers)
        active_headers = self.shared_context.get("active_headers") or {}
        for key, value in active_headers.items():
            updated_headers[key] = value

        harvested_tokens = self.shared_context.get("harvested_tokens") or []
        if harvested_tokens and "Authorization" not in updated_headers:
            latest_token = str(harvested_tokens[-1])
            if not latest_token.startswith("Bearer "):
                latest_token = f"Bearer {latest_token}"
            updated_headers["Authorization"] = latest_token

        return updated_headers

    async def replay_one(self, transport: Any, artifact: dict[str, Any], index: int = 0) -> dict[str, Any]:
        async with self.semaphore:
            method = str(artifact.get("method") or "GET").upper()
            if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}:
                raise ReplayError(f"Unsupported method: {method}")

            url = self.resolve_url(str(artifact.get("url") or "/"))
            headers = self._inject_live_credentials(artifact.get("headers") or {})
            started = time.perf_counter()

            try:
                response = await transport.request(
                    method,
                    url,
                    headers=headers,
                    json=artifact.get("json_body"),
                    max_response_bytes=self.max_response_bytes,
                )
                elapsed = time.perf_counter() - started
                content = response.content if isinstance(response.content, (bytes, bytearray)) else str(response.text).encode("utf-8")

                return {
                    "record_id": artifact.get("record_id"),
                    "method": method,
                    "url": url,
                    "status": response.status_code,
                    "expected_status": artifact.get("expected_status"),
                    "elapsed_ms": round(elapsed * 1000, 3),
                    "fingerprint": self.fingerprint(bytes(content)),
                    "json_schema": self.extract_json_schema(content),
                    "body_size": len(content),
                    "truncated": len(content) >= self.max_response_bytes,
                    "response_snippet": str(response.text)[:1000],
                    "error": None,
                }
            except Exception as exc:
                return {
                    "record_id": artifact.get("record_id"),
                    "url": url,
                    "error": type(exc).__name__,
                    "details": str(exc),
                }

    async def compare(self, result: dict[str, Any]) -> None:
        expected = result.get("expected_status")
        actual = result.get("status")

        if expected is not None and actual != expected:
            self.findings.append({
                "severity": "MEDIUM",
                "type": "STATUS_REGRESSION",
                "url": result.get("url"),
                "expected": expected,
                "actual": actual,
            })

        if isinstance(actual, int) and actual >= 500:
            self.findings.append({
                "severity": "HIGH",
                "type": "SERVER_ERROR",
                "url": result.get("url"),
                "status": actual,
            })
            await _maybe_await(
                stream_proof(
                    "REPLAY_SERVER_ERROR",
                    result.get("url"),
                    {},
                    result.get("response_snippet", ""),
                    {"status": actual},
                )
            )

        if actual in (200, 201, 204) and result.get("method") in MUTATING_METHODS:
            self.findings.append({
                "severity": "CRITICAL",
                "type": "MUTATING_REPLAY_SUCCESS",
                "url": result.get("url"),
                "status": actual,
            })
            await _maybe_await(
                save_session_loot(
                    target=result.get("url"),
                    endpoint=result.get("url"),
                    finding_type="REPLAY_MUTATION_BREACH",
                    status=actual,
                    headers={},
                    body=result.get("response_snippet", ""),
                )
            )

    async def replay(self, artifacts: list[dict[str, Any]]) -> dict[str, Any]:
        if not artifacts:
            raise ReplayError("No replay artifacts supplied.")
        if SecureTransport is None:
            raise RuntimeError("SecureTransport module is required for zero-simulation red team execution.")

        async with SecureTransport(
            self.base_url,
            verify_ssl=self.verify_ssl,
            timeout=self.timeout,
            max_concurrency=self.concurrency,
            max_response_bytes=self.max_response_bytes,
        ) as transport:
            tasks = [
                self.replay_one(transport, artifact, index)
                for index, artifact in enumerate(artifacts)
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)

        for item in results:
            if isinstance(item, Exception):
                self.findings.append({
                    "severity": "MEDIUM",
                    "type": "REPLAY_EXECUTION_ERROR",
                    "error": type(item).__name__,
                })
                continue
            self.results.append(item)
            await self.compare(item)

        return self.export_report()

    def export_report(self) -> dict[str, Any]:
        report_file = _evidence_dir() / "replay_audit.json"
        report = {
            "module": MODULE,
            "version": VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "target": self.base_url,
            "configuration": {
                "concurrency": self.concurrency,
                "tls_verification": self.verify_ssl,
                "maximum_response_bytes": self.max_response_bytes,
            },
            "statistics": {
                "replayed_requests": len(self.results),
                "findings": len(self.findings),
            },
            "results": self.results,
            "findings": self.findings,
        }
        report_file.write_text(json.dumps(report, indent=4, ensure_ascii=False), encoding="utf-8")
        logger.info("Replay report saved: %s", report_file)
        return report


async def run_replay_audit(
    target_url: str,
    artifact_paths: list[str],
    concurrency: int = 5,
    shared_context: dict[str, Any] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    recorder = RequestRecorder()
    artifacts = [recorder.load(path) for path in artifact_paths]
    engine = HTTPReplayEngine(
        base_url=target_url,
        concurrency=concurrency,
        shared_context=shared_context,
    )
    return await engine.replay(artifacts)


def run(input_data: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = input_data if isinstance(input_data, dict) else {}
    target = str(
        payload.get("target")
        or payload.get("target_url")
        or payload.get("base_url")
        or ""
    ).strip()
    if not target:
        return {"status": "error", "module": MODULE, "error": "Missing target URL."}

    shared_context = payload.get("shared_context") if isinstance(payload.get("shared_context"), dict) else {}
    raw_artifacts = payload.get("artifacts") or shared_context.get("replay_artifacts") or []
    artifact_paths = payload.get("artifact_paths") or []
    concurrency = int(payload.get("concurrency") or 5)

    try:
        recorder = RequestRecorder()
        loaded: list[dict[str, Any]] = []
        for path in artifact_paths:
            loaded.append(recorder.load(path))
        for item in raw_artifacts:
            if isinstance(item, dict):
                loaded.append(item)
            elif isinstance(item, (str, Path)):
                loaded.append(recorder.load(item))

        if not loaded:
            loaded = [{
                "record_id": "baseline_get",
                "method": "GET",
                "url": "/",
                "headers": {},
                "expected_status": 200,
            }]

        engine = HTTPReplayEngine(
            base_url=target,
            concurrency=concurrency,
            shared_context=shared_context,
        )
        report = _run_coro(engine.replay(loaded))
        return {
            "status": "completed",
            "module": MODULE,
            "version": VERSION,
            "target": target,
            "statistics": report.get("statistics", {}),
            "findings": report.get("findings", []),
            "results": report.get("results", []),
        }
    except Exception as exc:
        return {
            "status": "error",
            "module": MODULE,
            "version": VERSION,
            "target": target,
            "error": str(exc),
        }
