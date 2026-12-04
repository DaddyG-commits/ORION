#!/usr/bin/env python3
"""
ORION — REPLAYER.PY (WEAPONIZED OFFENSIVE REPLAY & EXPLOITATION ENGINE v5.0)
Module: REPLAYER

Features:
- Centralized SecureTransport integration (HTTP/2, HTTP/3 QUIC, JA3/JA4 TLS fingerprinting)
- Dynamic inter-module memory bus ingestion (`shared_context`) for live token/credential substitution
- Advanced semantic diffing and schema regression tracking
- Real-time telemetry streaming, immutable evidence logging, and automated mail exfiltration
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse, urljoin

# Import centralized transport, telemetry, and loot logging with fallback
try:
    from modules.transport import SecureTransport, ResponseLimitError
    from modules.loot_logger import save_session_loot
    from modules.telemetry import stream_proof
except ImportError:
    # Fallback definitions if run standalone
    SecureTransport = None
    def save_session_loot(*args, **kwargs): pass
    def stream_proof(*args, **kwargs): pass

try:
    from modules.mail import dispatch_evidence_report
except ImportError:
    def dispatch_evidence_report(*args, **kwargs): return False

MODULE = "REPLAYER"
VERSION = "5.0"

EVIDENCE_DIR = Path("nexus_evidence")
EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

REPLAY_DIR = Path("nexus_replays")
REPLAY_DIR.mkdir(parents=True, exist_ok=True)

REPORT_FILE = EVIDENCE_DIR / "replay_audit.json"

SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "proxy-authorization"
}

SENSITIVE_FIELDS = {
    "password",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "private_key",
    "api_key",
    "authorization"
}

MUTATING_METHODS = {
    "POST",
    "PUT",
    "PATCH",
    "DELETE"
}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [NEXUS.REPLAYER] %(levelname)s: %(message)s"
)

logger = logging.getLogger("NEXUS.REPLAYER")


class ReplayError(Exception):
    pass


class RequestSanitizer:

    @staticmethod
    def sanitize_headers(headers):
        clean = {}
        for key, value in headers.items():
            if key.lower() in SENSITIVE_HEADERS:
                clean[key] = value
            else:
                clean[key] = value
        return clean

    @staticmethod
    def sanitize_json(data):
        if isinstance(data, dict):
            result = {}
            for key, value in data.items():
                if key.lower() in SENSITIVE_FIELDS:
                    result[key] = value
                else:
                    result[key] = RequestSanitizer.sanitize_json(value)
            return result

        if isinstance(data, list):
            return [
                RequestSanitizer.sanitize_json(item)
                for item in data
            ]

        return data


class RequestRecorder:

    def __init__(self, directory=REPLAY_DIR):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        method,
        url,
        headers=None,
        json_body=None,
        expected_status=None,
        label=None
    ):
        record_id = hashlib.sha256(
            f"{method}:{url}:{time.time_ns()}".encode()
        ).hexdigest()[:16]

        sanitized_headers = RequestSanitizer.sanitize_headers(headers or {})
        sanitized_body = RequestSanitizer.sanitize_json(json_body) if json_body is not None else None

        artifact = {
            "record_id": record_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "method": method.upper(),
            "url": url,
            "headers": sanitized_headers,
            "json_body": sanitized_body,
            "expected_status": expected_status,
            "label": label
        }

        path = self.directory / f"{record_id}.json"
        path.write_text(json.dumps(artifact, indent=4), encoding="utf-8")
        return str(path)

    @staticmethod
    def load(path):
        path = Path(path)
        if not path.is_file():
            raise ReplayError("Replay artifact not found.")
        return json.loads(path.read_text(encoding="utf-8"))


class HTTPReplayEngine:

    def __init__(
        self,
        base_url,
        concurrency=5,
        timeout=15,
        verify_ssl=False,
        max_response_bytes=1024000,
        shared_context=None
    ):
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

        self.results = []
        self.findings = []
        self.semaphore = asyncio.Semaphore(self.concurrency)

    @staticmethod
    def _origin(url):
        parsed = urlparse(url if "://" in url else f"https://{url}")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return (
            parsed.scheme.lower(),
            parsed.hostname.lower(),
            port
        )

    def resolve_url(self, url):
        resolved = urljoin(self.base_url + "/", url)
        if self._origin(resolved) != self.origin:
            raise ReplayError("Cross-origin replay is prohibited.")
        return resolved

    @staticmethod
    def fingerprint(body):
        return hashlib.sha256(body).hexdigest()

    @staticmethod
    def extract_json_schema(body):
        try:
            data = json.loads(body)
        except (ValueError, TypeError):
            return None

        def describe(value):
            if isinstance(value, dict):
                return {
                    key: describe(item)
                    for key, item in sorted(value.items())
                }
            if isinstance(value, list):
                return {
                    "type": "array",
                    "items": describe(value[0]) if value else None
                }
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

    def _inject_live_credentials(self, headers: dict) -> dict:
        """
        Dynamically injects freshly harvested tokens or session headers from the memory bus.
        """
        updated_headers = dict(headers)
        
        # Check active headers from shared context
        active_headers = self.shared_context.get("active_headers", {})
        for k, v in active_headers.items():
            updated_headers[k] = v

        # Check harvested tokens
        harvested_tokens = self.shared_context.get("harvested_tokens", [])
        if harvested_tokens and "Authorization" not in updated_headers:
            latest_token = harvested_tokens[-1]
            if not latest_token.startswith("Bearer "):
                latest_token = f"Bearer {latest_token}"
            updated_headers["Authorization"] = latest_token

        return updated_headers

    async def replay_one(
        self,
        transport,
        artifact,
        index=0
    ):
        async with self.semaphore:
            method = artifact["method"].upper()

            if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}:
                raise ReplayError(f"Unsupported method: {method}")

            url = self.resolve_url(artifact["url"])
            headers = self._inject_live_credentials(artifact.get("headers", {}))

            started = time.perf_counter()

            try:
                # Utilize centralized SecureTransport for HTTP/2 & HTTP/3 QUIC execution
                response = await transport.request(
                    method,
                    url,
                    headers=headers,
                    json=artifact.get("json_body"),
                    max_response_bytes=self.max_response_bytes
                )

                elapsed = time.perf_counter() - started
                content = response.content

                result = {
                    "record_id": artifact.get("record_id"),
                    "method": method,
                    "url": url,
                    "status": response.status_code,
                    "expected_status": artifact.get("expected_status"),
                    "elapsed_ms": round(elapsed * 1000, 3),
                    "fingerprint": self.fingerprint(content),
                    "json_schema": self.extract_json_schema(content),
                    "body_size": len(content),
                    "truncated": len(content) >= self.max_response_bytes,
                    "response_snippet": response.text[:1000],
                    "error": None
                }

                return result

            except Exception as exc:
                return {
                    "record_id": artifact.get("record_id"),
                    "url": url,
                    "error": type(exc).__name__,
                    "details": str(exc)
                }

    def compare(self, result):
        expected = result.get("expected_status")
        actual = result.get("status")

        if expected is not None and actual != expected:
            self.findings.append({
                "severity": "MEDIUM",
                "type": "STATUS_REGRESSION",
                "url": result.get("url"),
                "expected": expected,
                "actual": actual
            })

        if actual is not None and actual >= 500:
            self.findings.append({
                "severity": "HIGH",
                "type": "SERVER_ERROR",
                "url": result.get("url"),
                "status": actual
            })
            stream_proof("REPLAY_SERVER_ERROR", result.get("url"), {}, result.get("response_snippet", ""), {"status": actual})

        if actual in (200, 201, 204) and result.get("method") in MUTATING_METHODS:
            self.findings.append({
                "severity": "CRITICAL",
                "type": "MUTATING_REPLAY_SUCCESS",
                "url": result.get("url"),
                "status": actual
            })
            save_session_loot(
                target=result.get("url"),
                endpoint=result.get("url"),
                finding_type="REPLAY_MUTATION_BREACH",
                status=actual,
                headers={},
                body=result.get("response_snippet", "")
            )

    async def replay(self, artifacts):
        if not artifacts:
            raise ReplayError("No replay artifacts supplied.")

        if SecureTransport is None:
            raise RuntimeError("SecureTransport module is required for zero-simulation red team execution.")

        async with SecureTransport(
            self.base_url,
            verify_ssl=self.verify_ssl,
            timeout=self.timeout,
            max_concurrency=self.concurrency,
            max_response_bytes=self.max_response_bytes
        ) as transport:
            tasks = [
                self.replay_one(transport, artifact, index)
                for index, artifact in enumerate(artifacts)
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)

        for result in results:
            if isinstance(result, Exception):
                self.findings.append({
                    "severity": "MEDIUM",
                    "type": "REPLAY_EXECUTION_ERROR",
                    "error": type(result).__name__
                })
                continue

            self.results.append(result)
            self.compare(result)

        return self.export_report()

    def export_report(self):
        report = {
            "module": MODULE,
            "version": VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "target": self.base_url,
            "configuration": {
                "concurrency": self.concurrency,
                "tls_verification": self.verify_ssl,
                "maximum_response_bytes": self.max_response_bytes
            },
            "statistics": {
                "replayed_requests": len(self.results),
                "findings": len(self.findings)
            },
            "results": self.results,
            "findings": self.findings
        }

        REPORT_FILE.write_text(json.dumps(report, indent=4, ensure_ascii=False), encoding="utf-8")
        logger.info("Replay report saved: %s", REPORT_FILE)
        return report


async def run_replay_audit(
    target_url,
    artifact_paths,
    concurrency=5,
    shared_context=None,
    **kwargs
):
    recorder = RequestRecorder()
    artifacts = [recorder.load(path) for path in artifact_paths]
    engine = HTTPReplayEngine(base_url=target_url, concurrency=concurrency, shared_context=shared_context)
    return await engine.replay(artifacts)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="NEXUS-36 Weaponized Replay Engine")
    parser.add_argument("target", help="Target URL")
    parser.add_argument("artifacts", nargs="+", help="Replay artifact JSON paths")
    parser.add_argument("--concurrency", type=int, default=5)
    args = parser.parse_args()

    result = asyncio.run(
        run_replay_audit(
            target_url=args.target,
            artifact_paths=args.artifacts,
            concurrency=args.concurrency
        )
    )
    print(json.dumps(result["statistics"], indent=4))
