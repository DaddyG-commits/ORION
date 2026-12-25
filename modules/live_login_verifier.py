#!/usr/bin/env python3
"""
ORION - LIVE LOGIN VERIFIER v4.1
Module: LIVE_LOGIN_VERIFIER
"""

from __future__ import annotations

import asyncio
import concurrent.futures
from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
import inspect
import json
import os
from pathlib import Path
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

try:
    from modules.mail import dispatch_evidence_report
except ImportError:
    def dispatch_evidence_report(*args: Any, **kwargs: Any) -> bool:
        return False


MODULE = "LIVE_LOGIN_VERIFIER"
VERSION = "4.1"

TIMEOUT = 15
MAX_RESPONSE_SIZE = 1_024_000

SESSION_MARKERS = (
    "session",
    "auth",
    "token",
    "sid",
    "jwt",
)

CSRF_MARKERS = (
    "csrf",
    "_token",
    "authenticity",
    "xsrf",
)

LOCAL_HOSTS = {
    "localhost",
    "127.0.0.1",
    "::1",
}


def _env_or_legacy(primary: str, legacy: str, default: str | None = None) -> str | None:
    val = os.getenv(primary)
    if val is not None and val.strip() != "":
        return val
    legacy_val = os.getenv(legacy)
    if legacy_val is not None and legacy_val.strip() != "":
        return legacy_val
    return default


def _evidence_dir() -> Path:
    raw = _env_or_legacy("ORION_EVIDENCE_DIR", "NEXUS_EVIDENCE_DIR", "orion_evidence") or "orion_evidence"
    path = Path(raw)
    path.mkdir(parents=True, exist_ok=True)
    return path


def _run_coro(coro: Any) -> Any:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def fingerprint(value: str) -> str:
    return hashlib.sha256(
        value.encode("utf-8", errors="replace")
    ).hexdigest()[:24]


class LoginFormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self.current_form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k: (v or "") for k, v in attrs}

        if tag == "form":
            self.current_form = {
                "action": attr_map.get("action", ""),
                "method": attr_map.get("method", "GET").upper(),
                "inputs": [],
            }
        elif tag in ("input", "button") and self.current_form is not None:
            self.current_form["inputs"].append({
                "name": attr_map.get("name", ""),
                "type": attr_map.get("type", "text").lower(),
                "value": attr_map.get("value", ""),
                "autocomplete": attr_map.get("autocomplete", "").lower(),
            })

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self.current_form is not None:
            self.forms.append(self.current_form)
            self.current_form = None


class LiveLoginVerifier:
    def __init__(self, target_url: str, shared_context: dict[str, Any] | None = None) -> None:
        self.target_url = self._normalize_target(target_url)
        self.origin = self._origin(self.target_url)
        self.shared_context = shared_context or {}

        self.username = (
            self.shared_context.get("orion_user_id")
            or _env_or_legacy("ORION_USER_ID", "NEXUS_TEST_USERNAME")
            or self.shared_context.get("test_username")
        )
        self.password = (
            self.shared_context.get("orion_pass")
            or _env_or_legacy("ORION_PASS", "NEXUS_TEST_PASSWORD")
            or self.shared_context.get("test_password")
        )
        self.login_path = (
            _env_or_legacy("ORION_LOGIN_PATH", "NEXUS_LOGIN_PATH", "/login") or "/login"
        )
        self.identity_path = (
            _env_or_legacy("ORION_IDENTITY_PATH", "NEXUS_IDENTITY_PATH", "/api/me") or "/api/me"
        )
        self.logout_path = _env_or_legacy("ORION_LOGOUT_PATH", "NEXUS_TEST_LOGOUT_PATH")

        self.findings: list[dict[str, Any]] = []
        self.evidence: list[dict[str, Any]] = []
        self.transport: Any = None
        self._seen_findings: set[tuple[str, str]] = set()

        self.initial_session_fingerprints: set[tuple[str, str]] = set()
        self.authenticated_session_fingerprints: set[tuple[str, str]] = set()

        self.login_completed = False
        self.identity_verified = False
        self.logout_verified = False
        self.request_count = 0

    @staticmethod
    def _normalize_target(url: str) -> str:
        if not url:
            raise ValueError("Target URL is required.")
        if "://" not in url:
            url = "https://" + url
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS are supported.")
        if not parsed.hostname:
            raise ValueError("Invalid target hostname.")
        if parsed.username or parsed.password:
            raise ValueError("URL credentials are prohibited.")
        return url.rstrip("/")

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int]:
        parsed = urlparse(url)
        default_port = 443 if parsed.scheme == "https" else 80
        return (
            parsed.scheme.lower(),
            (parsed.hostname or "").lower(),
            parsed.port or default_port,
        )

    def _validate_https(self, url: str) -> None:
        parsed = urlparse(url)
        if parsed.scheme != "https" and parsed.hostname not in LOCAL_HOSTS:
            raise ValueError("HTTPS is required for non-local targets.")

    async def _record(
        self,
        severity: str,
        title: str,
        detail: str,
        confidence: str = "HIGH",
    ) -> None:
        dedup_key = (severity, title)
        if dedup_key in self._seen_findings:
            return
        self._seen_findings.add(dedup_key)

        finding = {
            "module": MODULE,
            "severity": severity,
            "confidence": confidence,
            "title": title,
            "detail": detail,
            "timestamp": timestamp(),
        }
        self.findings.append(finding)
        await _maybe_await(
            stream_proof("LIVE_LOGIN_FINDING", self.target_url, finding, title, {"severity": severity})
        )

    def _save_evidence(self, stage: str, status: Any, detail: dict[str, Any]) -> None:
        self.evidence.append({
            "stage": stage,
            "status": status,
            "detail": detail,
            "timestamp": timestamp(),
        })

    def _session_fingerprints(self, response: Any = None) -> set[tuple[str, str]]:
        result: set[tuple[str, str]] = set()
        cookies_map: dict[str, Any] = {}
        resp_cookies = getattr(response, "cookies", None)
        if isinstance(resp_cookies, dict):
            cookies_map.update(resp_cookies)
        client = getattr(self.transport, "_sync_client", None) or getattr(self.transport, "client", None)
        jar = getattr(getattr(client, "cookies", None), "jar", None)
        if jar is not None:
            for cookie in list(jar):
                cookies_map[str(getattr(cookie, "name", ""))] = str(getattr(cookie, "value", ""))

        for name_raw, val_raw in cookies_map.items():
            name = str(name_raw or "").lower()
            if any(marker in name for marker in SESSION_MARKERS):
                result.add((name, fingerprint(str(val_raw or ""))))
        return result

    async def _cookie_security(self, response: Any) -> None:
        headers = getattr(response, "headers", None)
        if not isinstance(headers, dict):
            return
        raw_cookie = headers.get("set-cookie", "")
        set_cookie_headers = [raw_cookie] if raw_cookie else []

        for raw_cookie_item in set_cookie_headers:
            if not raw_cookie_item:
                continue
            parts = [part.strip() for part in str(raw_cookie_item).split(";")]
            if not parts:
                continue

            cookie_name = parts[0].split("=", 1)[0].strip()
            name_lower = cookie_name.lower()
            sensitive = any(marker in name_lower for marker in SESSION_MARKERS)

            attributes: dict[str, Any] = {}
            for part in parts[1:]:
                if "=" in part:
                    key, value = part.split("=", 1)
                    attributes[key.strip().lower()] = value.strip()
                elif part:
                    attributes[part.lower()] = True

            if sensitive and "httponly" not in attributes:
                await self._record(
                    "HIGH",
                    "Session cookie missing HttpOnly",
                    f"Cookie '{cookie_name}' was issued without HttpOnly attribute.",
                )

            if "secure" not in attributes:
                await self._record(
                    "HIGH" if sensitive else "MEDIUM",
                    "Cookie missing Secure",
                    f"Cookie '{cookie_name}' was issued without Secure attribute.",
                )

            if "samesite" not in attributes:
                await self._record(
                    "LOW",
                    "Cookie missing SameSite",
                    f"Cookie '{cookie_name}' was issued without SameSite attribute.",
                )

    async def discover_login_form(self) -> dict[str, Any] | None:
        response = await self.transport.get(self.login_path)
        self.request_count += 1

        await self._cookie_security(response)
        parser = LoginFormParser()
        parser.feed(str(getattr(response, "text", "") or ""))

        for form in parser.forms:
            inputs = form["inputs"]
            if not any(item["type"] == "password" for item in inputs):
                continue

            action_url = urljoin(
                str(getattr(response, "url", self.target_url)),
                form["action"] or self.login_path,
            )

            if self._origin(action_url) != self.origin:
                await self._record(
                    "HIGH",
                    "Cross-origin login submission",
                    "The login form submits to an external origin.",
                    "HIGH",
                )
                continue

            self._validate_https(action_url)
            return {
                "action": action_url,
                "method": form["method"],
                "inputs": inputs,
            }

        await self._record(
            "INFO",
            "Login form not discovered",
            "No conventional password login form was found at the specified path.",
        )
        return None

    @staticmethod
    def _extract_csrf(inputs: list[dict[str, Any]]) -> tuple[str | None, str | None]:
        for item in inputs:
            name = str(item.get("name") or "")
            if any(marker in name.lower() for marker in CSRF_MARKERS):
                return name, str(item.get("value") or "")
        return None, None

    async def _identity_request(self) -> tuple[Any, Any]:
        response = await self.transport.request_async(
            "GET",
            self.identity_path,
            headers={"Accept": "application/json"},
        )
        self.request_count += 1

        raw_text = str(getattr(response, "text", "") or "")
        try:
            body = json.loads(raw_text) if raw_text.strip() else None
        except Exception:
            body = None

        return response, body

    @staticmethod
    def _extract_identity(body: Any) -> dict[str, Any] | None:
        if not isinstance(body, dict):
            return None

        identity = body.get("user") or body.get("data") or body
        if not isinstance(identity, dict):
            return None

        identifier = (
            identity.get("id")
            or identity.get("user_id")
            or identity.get("account_id")
            or identity.get("username")
            or identity.get("email")
        )
        if identifier is None:
            return None

        return {
            "identifier": str(identifier),
            "fields": sorted(str(key) for key in identity.keys()),
        }

    async def verify_login(self) -> bool:
        if not self.username or not self.password:
            await self._record(
                "INFO",
                "Synthetic credentials unavailable",
                "Configure ORION_USER_ID and ORION_PASS environment variables or shared context.",
            )
            return False

        try:
            baseline_response, baseline_body = await self._identity_request()
            baseline_identity = self._extract_identity(baseline_body)
            self._save_evidence(
                "pre_login_identity",
                getattr(baseline_response, "status_code", None),
                {"identity_present": baseline_identity is not None},
            )
        except Exception:
            baseline_identity = None
            await self._record(
                "INFO",
                "Unauthenticated identity baseline unavailable",
                "Could not establish a pre-login identity baseline.",
            )

        form = await self.discover_login_form()
        if not form:
            return False

        if form["method"] != "POST":
            await self._record(
                "HIGH",
                "Login form does not use POST",
                f"Discovered method: {form['method']}.",
                "HIGH",
            )
            return False

        username_field: str | None = None
        password_field: str | None = None
        fields: dict[str, str] = {}

        for item in form["inputs"]:
            name = item["name"]
            if not name:
                continue
            if item["type"] == "password":
                password_field = name
            elif item["type"] in ("text", "email"):
                username_field = name
            elif item["type"] == "hidden":
                fields[name] = item["value"]

        if not username_field or not password_field:
            await self._record(
                "INFO",
                "Login field mapping incomplete",
                "Could not reliably identify username and password fields.",
            )
            return False

        csrf_name, csrf_value = self._extract_csrf(form["inputs"])
        if not csrf_name:
            await self._record(
                "MEDIUM",
                "Conventional CSRF field not discovered",
                "No conventional hidden CSRF field was found on the login form.",
            )
        else:
            fields[csrf_name] = csrf_value or ""

        self.initial_session_fingerprints = self._session_fingerprints()
        fields[username_field] = str(self.username)
        fields[password_field] = str(self.password)

        response = await self.transport.post(form["action"], data=fields)
        self.request_count += 1
        await self._cookie_security(response)

        resp_headers = getattr(response, "headers", None)
        status_code = int(getattr(response, "status_code", 0) or 0)
        is_redirect = status_code in (301, 302, 303, 307, 308)
        if is_redirect and isinstance(resp_headers, dict):
            location = resp_headers.get("location", "")
            if location:
                redirect_url = urljoin(str(getattr(response, "url", self.target_url)), location)
                if self._origin(redirect_url) != self.origin:
                    await self._record(
                        "HIGH",
                        "Cross-origin post-login redirect",
                        "Login response redirected to an external origin.",
                    )
                    return False

        self.authenticated_session_fingerprints = self._session_fingerprints(response)
        rotated = bool(self.authenticated_session_fingerprints - self.initial_session_fingerprints)

        if self.initial_session_fingerprints and not rotated:
            await self._record(
                "MEDIUM",
                "Session rotation not observed",
                "No new recognized session cookie fingerprint was observed after login.",
            )
        elif rotated:
            await self._record(
                "INFO",
                "Session rotation observed",
                "A new recognized session cookie fingerprint was observed after successful login.",
            )

        self._save_evidence(
            "login_submission",
            status_code,
            {
                "redirect_status": is_redirect,
                "redirect_present": bool(resp_headers.get("location")) if isinstance(resp_headers, dict) else False,
                "session_rotation_observed": rotated,
                "csrf_field_discovered": bool(csrf_name),
                "response_hash": fingerprint(str(getattr(response, "text", "") or "")),
            },
        )

        try:
            identity_response, identity_body = await self._identity_request()
            authenticated_identity = self._extract_identity(identity_body)
            identity_status_ok = getattr(identity_response, "status_code", None) == 200
            identity_changed = (
                authenticated_identity is not None
                and (
                    baseline_identity is None
                    or authenticated_identity["identifier"] != baseline_identity["identifier"]
                )
            )

            self.identity_verified = bool(identity_status_ok and authenticated_identity and identity_changed)

            if self.identity_verified:
                await self._record(
                    "INFO",
                    "Authenticated identity verified",
                    "The identity endpoint confirmed active authenticated status.",
                    "HIGH",
                )
                resp_cookies = getattr(identity_response, "cookies", None)
                if isinstance(resp_cookies, dict):
                    for cookie_name in resp_cookies:
                        if any(marker in str(cookie_name).lower() for marker in SESSION_MARKERS):
                            self.shared_context.setdefault("session_cookie_names", []).append(str(cookie_name))
            else:
                await self._record(
                    "MEDIUM",
                    "Authentication not conclusively verified",
                    "The identity endpoint did not establish a distinct authenticated identity state.",
                )

            self._save_evidence(
                "post_login_identity",
                getattr(identity_response, "status_code", None),
                {
                    "identity_present": authenticated_identity is not None,
                    "identity_changed": identity_changed,
                    "identity_fields": authenticated_identity["fields"] if authenticated_identity else [],
                },
            )
        except Exception:
            await self._record(
                "MEDIUM",
                "Post-login identity verification failed",
                "The identity verification endpoint could not be reached.",
            )

        self.login_completed = self.identity_verified
        return self.login_completed

    async def verify_logout(self) -> None:
        if not self.logout_path:
            return

        if not self.identity_verified:
            await self._record(
                "INFO",
                "Logout test skipped",
                "Authentication was not independently verified.",
            )
            return

        response = await self.transport.post(self.logout_path)
        self.request_count += 1

        self._save_evidence(
            "logout_submission",
            getattr(response, "status_code", None),
            {"logout_requested": True},
        )

        followup, body = await self._identity_request()
        identity = self._extract_identity(body)

        if getattr(followup, "status_code", None) == 200 and identity is not None:
            await self._record(
                "HIGH",
                "Authenticated identity remained accessible after logout",
                "The identity endpoint still returned an active identity after logout execution.",
                "MEDIUM",
            )
        else:
            self.logout_verified = True
            await self._record(
                "INFO",
                "Logout invalidation observed",
                "The identity endpoint successfully invalidated the session after logout.",
            )

        self._save_evidence(
            "post_logout_identity",
            getattr(followup, "status_code", None),
            {
                "identity_present": identity is not None,
                "logout_invalidation_observed": self.logout_verified,
            },
        )

    def save_report(self) -> dict[str, Any]:
        ev_dir = _evidence_dir()

        report: dict[str, Any] = {
            "status": "completed",
            "module": MODULE,
            "version": VERSION,
            "target": self.target_url,
            "generated_at": timestamp(),
            "result": {
                "login_verified": self.login_completed,
                "identity_verified": self.identity_verified,
                "logout_invalidation_verified": self.logout_verified,
                "requests_made": self.request_count,
            },
            "findings_count": len(self.findings),
            "findings": self.findings,
            "evidence": self.evidence,
            "credential_handling": {
                "username_recorded": False,
                "password_recorded": False,
                "credential_fingerprints_recorded": False,
            },
            "summary": {
                "total": len(self.findings),
                "high": sum(1 for item in self.findings if item["severity"] == "HIGH"),
                "medium": sum(1 for item in self.findings if item["severity"] == "MEDIUM"),
                "low": sum(1 for item in self.findings if item["severity"] == "LOW"),
                "info": sum(1 for item in self.findings if item["severity"] == "INFO"),
            },
        }

        filename = (
            "live_login_verifier_"
            + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            + ".json"
        )
        filepath = ev_dir / filename
        filepath.write_text(json.dumps(report, indent=4), encoding="utf-8")
        report["report_path"] = str(filepath)
        return report

    async def run_async(self) -> dict[str, Any]:
        self._validate_https(self.target_url)
        if SecureTransport is None:
            raise RuntimeError("SecureTransport module is required for live login verification.")

        async with SecureTransport(self.target_url, timeout=TIMEOUT) as transport:
            self.transport = transport
            await self.verify_login()
            if self.logout_path and self.identity_verified:
                await self.verify_logout()

        return self.save_report()


async def run_live_login_verifier(
    cognitive_operator: Any = None,
    target_url: str | None = None,
    shared_context: dict[str, Any] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    resolved = target_url or kwargs.get("target") or (cognitive_operator if isinstance(cognitive_operator, str) else None)
    if not resolved:
        raise ValueError("target_url is required.")
    verifier = LiveLoginVerifier(resolved, shared_context=shared_context)
    return await verifier.run_async()


def run(input_data: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = input_data if isinstance(input_data, dict) else {}
    target = str(
        payload.get("target")
        or payload.get("target_url")
        or payload.get("base_url")
        or ""
    ).strip()
    if not target:
        return {"status": "error", "module": MODULE, "version": VERSION, "error": "Missing target URL."}

    shared_context = (
        payload.get("shared_context")
        if isinstance(payload.get("shared_context"), dict)
        else {}
    )
    for key in ("orion_user_id", "orion_pass", "test_username", "test_password", "endpoints"):
        if key not in shared_context and key in payload:
            shared_context = {**shared_context, key: payload[key]}

    try:
        return _run_coro(run_live_login_verifier(target_url=target, shared_context=shared_context))
    except Exception as exc:
        return {
            "status": "error",
            "module": MODULE,
            "version": VERSION,
            "target": target,
            "error": str(exc),
        }


async def main() -> None:
    target = _env_or_legacy("ORION_TARGET_URL", "NEXUS_TARGET_URL", "https://cryptobytes.online") or "https://cryptobytes.online"
    report = await run_live_login_verifier(target_url=target)
    print(json.dumps(report["summary"], indent=2))
    print("Login verified:", report["result"]["login_verified"])
    print("Evidence:", report["report_path"])


if __name__ == "__main__":
    asyncio.run(main())
