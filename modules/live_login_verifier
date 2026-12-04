#!/usr/bin/env python3
"""
ORION — LIVE LOGIN VERIFIER v1.0
Module: LIVE_LOGIN_VERIFIER (Offensive Red Team Live Authentication & Session Verification)

Capabilities:
- Centralized SecureTransport integration (HTTP/2, HTTP/3 QUIC, JA3/JA4 TLS fingerprinting)
- Inter-module memory bus (`shared_context`) integration for credential & session state sharing
- Synthetic test-account login & credential validation
- Login form discovery, hidden input field mapping, & anti-CSRF token inspection
- Session cookie rotation and cookie security analysis (Secure, HttpOnly, SameSite)
- Pre-login / post-login identity state comparison & logout invalidation checking
- Real-time telemetry streaming, immutable evidence persistence, and automated loot export
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re

from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

# Import centralized transport, telemetry, and loot logging with fallback
try:
    from modules.transport import SecureTransport
    from modules.loot_logger import save_session_loot
    from modules.telemetry import stream_proof
except ImportError:
    SecureTransport = None
    def save_session_loot(*args, **kwargs): pass
    def stream_proof(*args, **kwargs): pass

try:
    from modules.mail import dispatch_evidence_report
except ImportError:
    def dispatch_evidence_report(*args, **kwargs): return False


MODULE = "LIVE_LOGIN_VERIFIER"
VERSION = "4.0"

EVIDENCE_DIR = Path(
    os.getenv("NEXUS_EVIDENCE_DIR", "nexus_evidence")
)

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


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def fingerprint(value: str) -> str:
    return hashlib.sha256(
        value.encode("utf-8", errors="replace")
    ).hexdigest()[:24]


class LoginFormParser(HTMLParser):

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.current_form = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        if tag == "form":
            self.current_form = {
                "action": attrs.get("action", ""),
                "method": attrs.get("method", "GET").upper(),
                "inputs": [],
            }

        elif (
            tag in ("input", "button")
            and self.current_form is not None
        ):
            self.current_form["inputs"].append({
                "name": attrs.get("name", ""),
                "type": attrs.get("type", "text").lower(),
                "value": attrs.get("value", ""),
                "autocomplete": attrs.get(
                    "autocomplete", ""
                ).lower(),
            })

    def handle_endtag(self, tag):
        if tag == "form" and self.current_form:
            self.forms.append(self.current_form)
            self.current_form = None


class LiveLoginVerifier:

    def __init__(self, target_url: str, shared_context: dict | None = None):
        self.target_url = self._normalize_target(
            target_url
        )

        self.origin = self._origin(
            self.target_url
        )

        self.shared_context = shared_context or {}

        self.username = os.getenv(
            "NEXUS_TEST_USERNAME"
        ) or self.shared_context.get("test_username")

        self.password = os.getenv(
            "NEXUS_TEST_PASSWORD"
        ) or self.shared_context.get("test_password")

        self.login_path = os.getenv(
            "NEXUS_LOGIN_PATH",
            "/login"
        )

        self.identity_path = os.getenv(
            "NEXUS_IDENTITY_PATH",
            "/api/me"
        )

        self.logout_path = os.getenv(
            "NEXUS_TEST_LOGOUT_PATH"
        )

        self.findings = []
        self.evidence = []

        self.transport = None

        self.initial_session_fingerprints = set()
        self.authenticated_session_fingerprints = set()

        self.login_completed = False
        self.identity_verified = False
        self.logout_verified = False

        self.request_count = 0

    # ---------------------------------------------------------
    # URL VALIDATION
    # ---------------------------------------------------------

    @staticmethod
    def _normalize_target(url):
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
    def _origin(url):
        parsed = urlparse(url)
        default_port = (
            443 if parsed.scheme == "https" else 80
        )
        return (
            parsed.scheme.lower(),
            (parsed.hostname or "").lower(),
            parsed.port or default_port,
        )

    def _resolve(self, path):
        url = urljoin(
            self.target_url + "/",
            path.lstrip("/")
        )

        if self._origin(url) != self.origin:
            raise ValueError(
                "Cross-origin request rejected."
            )

        return url

    def _validate_https(self, url):
        parsed = urlparse(url)
        if (
            parsed.scheme != "https"
            and parsed.hostname not in LOCAL_HOSTS
        ):
            raise ValueError(
                "HTTPS is required for non-local targets."
            )

    # ---------------------------------------------------------
    # FINDINGS AND EVIDENCE
    # ---------------------------------------------------------

    def _record(
        self,
        severity,
        title,
        detail,
        confidence="HIGH",
    ):
        finding = {
            "module": MODULE,
            "severity": severity,
            "confidence": confidence,
            "title": title,
            "detail": detail,
            "timestamp": timestamp(),
        }
        self.findings.append(finding)
        stream_proof("LIVE_LOGIN_FINDING", self.target_url, finding, title, {"severity": severity})

    def _save_evidence(
        self,
        stage,
        status,
        detail
    ):
        self.evidence.append({
            "stage": stage,
            "status": status,
            "detail": detail,
            "timestamp": timestamp(),
        })

    # ---------------------------------------------------------
    # SESSION ANALYSIS
    # ---------------------------------------------------------

    def _session_fingerprints(self):
        result = set()
        if not self.transport or not hasattr(self.transport, "client"):
            return result
        for cookie in self.transport.client.cookies.jar:
            name = cookie.name.lower()
            if any(
                marker in name
                for marker in SESSION_MARKERS
            ):
                result.add((
                    name,
                    fingerprint(cookie.value)
                ))
        return result

    def _cookie_security(self, response):
        set_cookie_headers = response.headers.get_list("set-cookie") if hasattr(response.headers, "get_list") else [response.headers.get("set-cookie", "")]
        for raw_cookie in set_cookie_headers:
            if not raw_cookie:
                continue
            parts = [
                part.strip()
                for part in raw_cookie.split(";")
            ]

            if not parts:
                continue

            cookie_name = parts[0].split("=", 1)[0].strip()
            name_lower = cookie_name.lower()

            sensitive = any(
                marker in name_lower
                for marker in SESSION_MARKERS
            )

            attributes = {}

            for part in parts[1:]:
                if "=" in part:
                    key, value = part.split("=", 1)
                    attributes[key.strip().lower()] = value.strip()
                else:
                    attributes[part.lower()] = True

            if sensitive and "httponly" not in attributes:
                self._record(
                    "HIGH",
                    "Session cookie missing HttpOnly",
                    f"Cookie '{cookie_name}' was issued without HttpOnly attribute."
                )

            if "secure" not in attributes:
                self._record(
                    "HIGH" if sensitive else "MEDIUM",
                    "Cookie missing Secure",
                    f"Cookie '{cookie_name}' was issued without Secure attribute."
                )

            if "samesite" not in attributes:
                self._record(
                    "LOW",
                    "Cookie missing SameSite",
                    f"Cookie '{cookie_name}' was issued without SameSite attribute."
                )

    # ---------------------------------------------------------
    # FORM DISCOVERY
    # ---------------------------------------------------------

    async def discover_login_form(self):
        response = await self.transport.get(self.login_path)
        self.request_count += 1

        self._cookie_security(response)
        parser = LoginFormParser()
        parser.feed(response.text)

        for form in parser.forms:
            inputs = form["inputs"]
            has_password = any(
                item["type"] == "password"
                for item in inputs
            )

            if not has_password:
                continue

            action_url = urljoin(
                response.url,
                form["action"] or self.login_path
            )

            if self._origin(action_url) != self.origin:
                self._record(
                    "HIGH",
                    "Cross-origin login submission",
                    "The login form submits to an external origin.",
                    "HIGH"
                )
                continue

            self._validate_https(action_url)

            return {
                "action": action_url,
                "method": form["method"],
                "inputs": inputs,
            }

        self._record(
            "INFO",
            "Login form not discovered",
            "No conventional password login form was found at the specified path."
        )

        return None

    # ---------------------------------------------------------
    # CSRF FIELD DISCOVERY
    # ---------------------------------------------------------

    @staticmethod
    def _extract_csrf(inputs):
        for item in inputs:
            name = item["name"].lower()
            if any(
                marker in name
                for marker in CSRF_MARKERS
            ):
                return item["name"], item["value"]
        return None, None

    # ---------------------------------------------------------
    # IDENTITY BASELINE
    # ---------------------------------------------------------

    async def _identity_request(self):
        response = await self.transport.get(
            self.identity_path,
            headers={
                "Accept": "application/json"
            }
        )
        self.request_count += 1

        try:
            body = response.json()
        except ValueError:
            body = None

        return response, body

    @staticmethod
    def _extract_identity(body):
        if not isinstance(body, dict):
            return None

        identity = (
            body.get("user")
            or body.get("data")
            or body
        )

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
            "fields": sorted(
                str(key)
                for key in identity.keys()
            )
        }

    # ---------------------------------------------------------
    # LOGIN VERIFICATION
    # ---------------------------------------------------------

    async def verify_login(self):
        if not self.username or not self.password:
            self._record(
                "INFO",
                "Synthetic credentials unavailable",
                "Configure NEXUS_TEST_USERNAME and NEXUS_TEST_PASSWORD environment variables or shared context."
            )
            return False

        # Establish unauthenticated baseline.
        try:
            baseline_response, baseline_body = (
                await self._identity_request()
            )
            baseline_identity = self._extract_identity(
                baseline_body
            )

            self._save_evidence(
                "pre_login_identity",
                baseline_response.status_code,
                {
                    "identity_present": baseline_identity is not None
                }
            )
        except Exception:
            baseline_identity = None
            self._record(
                "INFO",
                "Unauthenticated identity baseline unavailable",
                "Could not establish a pre-login identity baseline."
            )

        # Discover login form.
        form = await self.discover_login_form()
        if not form:
            return False

        if form["method"] != "POST":
            self._record(
                "HIGH",
                "Login form does not use POST",
                f"Discovered method: {form['method']}.",
                "HIGH"
            )
            return False

        username_field = None
        password_field = None
        fields = {}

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
            self._record(
                "INFO",
                "Login field mapping incomplete",
                "Could not reliably identify username and password fields."
            )
            return False

        csrf_name, csrf_value = self._extract_csrf(
            form["inputs"]
        )

        if not csrf_name:
            self._record(
                "MEDIUM",
                "Conventional CSRF field not discovered",
                "No conventional hidden CSRF field was found on the login form."
            )
        else:
            fields[csrf_name] = csrf_value

        # Capture pre-authentication session state.
        self.initial_session_fingerprints = (
            self._session_fingerprints()
        )

        fields[username_field] = self.username
        fields[password_field] = self.password

        # Submit the dedicated synthetic test account once using SecureTransport.
        response = await self.transport.post(
            form["action"],
            data=fields
        )
        self.request_count += 1

        self._cookie_security(response)

        if response.is_redirect:
            location = response.headers.get("location", "")
            if location:
                redirect_url = urljoin(
                    response.url,
                    location
                )
                if self._origin(redirect_url) != self.origin:
                    self._record(
                        "HIGH",
                        "Cross-origin post-login redirect",
                        "Login response redirected to an external origin."
                    )
                    return False

        # Inspect session rotation.
        self.authenticated_session_fingerprints = (
            self._session_fingerprints()
        )

        rotated = bool(
            self.authenticated_session_fingerprints
            - self.initial_session_fingerprints
        )

        if self.initial_session_fingerprints and not rotated:
            self._record(
                "MEDIUM",
                "Session rotation not observed",
                "No new recognized session cookie fingerprint was observed after login."
            )
        elif rotated:
            self._record(
                "INFO",
                "Session rotation observed",
                "A new recognized session cookie fingerprint was observed after successful login."
            )

        self._save_evidence(
            "login_submission",
            response.status_code,
            {
                "redirect_status": response.is_redirect,
                "redirect_present": bool(response.headers.get("location")),
                "session_rotation_observed": rotated,
                "csrf_field_discovered": bool(csrf_name),
                "response_snippet": response.text[:300]
            }
        )

        # Verify identity using the authenticated session.
        try:
            identity_response, identity_body = (
                await self._identity_request()
            )
            authenticated_identity = (
                self._extract_identity(identity_body)
            )

            identity_status_ok = (
                identity_response.status_code == 200
            )

            identity_changed = (
                authenticated_identity is not None
                and (
                    baseline_identity is None
                    or authenticated_identity["identifier"]
                    != baseline_identity["identifier"]
                )
            )

            self.identity_verified = bool(
                identity_status_ok
                and authenticated_identity
                and identity_changed
            )

            if self.identity_verified:
                self._record(
                    "INFO",
                    "Authenticated identity verified",
                    "The identity endpoint confirmed active authenticated status.",
                    "HIGH"
                )
                # Feed authenticated cookies or tokens into the memory bus
                for cookie_name, cookie_val in self.transport.client.cookies.items():
                    if any(m in cookie_name.lower() for m in SESSION_MARKERS):
                        self.shared_context.setdefault("harvested_tokens", []).append(cookie_val)
            else:
                self._record(
                    "MEDIUM",
                    "Authentication not conclusively verified",
                    "The identity endpoint did not establish a distinct authenticated identity state."
                )

            self._save_evidence(
                "post_login_identity",
                identity_response.status_code,
                {
                    "identity_present": authenticated_identity is not None,
                    "identity_changed": identity_changed,
                    "identity_fields": (
                        authenticated_identity["fields"]
                        if authenticated_identity
                        else []
                    ),
                }
            )
        except Exception:
            self._record(
                "MEDIUM",
                "Post-login identity verification failed",
                "The identity verification endpoint could not be reached."
            )

        self.login_completed = self.identity_verified
        return self.login_completed

    # ---------------------------------------------------------
    # LOGOUT INVALIDATION
    # ---------------------------------------------------------

    async def verify_logout(self):
        if not self.logout_path:
            return

        if not self.identity_verified:
            self._record(
                "INFO",
                "Logout test skipped",
                "Authentication was not independently verified."
            )
            return

        response = await self.transport.post(self.logout_path)
        self.request_count += 1

        self._save_evidence(
            "logout_submission",
            response.status_code,
            {
                "logout_requested": True
            }
        )

        # Check session against identity endpoint.
        followup, body = await self._identity_request()
        identity = self._extract_identity(body)

        if followup.status_code == 200 and identity is not None:
            self._record(
                "HIGH",
                "Authenticated identity remained accessible after logout",
                "The identity endpoint still returned an active identity after logout execution.",
                "MEDIUM"
            )
        else:
            self.logout_verified = True
            self._record(
                "INFO",
                "Logout invalidation observed",
                "The identity endpoint successfully invalidated the session after logout."
            )

        self._save_evidence(
            "post_logout_identity",
            followup.status_code,
            {
                "identity_present": identity is not None,
                "logout_invalidation_observed": self.logout_verified
            }
        )

    # ---------------------------------------------------------
    # REPORT
    # ---------------------------------------------------------

    def save_report(self):
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

        report = {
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
            "findings": self.findings,
            "evidence": self.evidence,
            "credential_handling": {
                "username_recorded": False,
                "password_recorded": False,
                "credential_fingerprints_recorded": False,
            },
            "summary": {
                "total": len(self.findings),
                "high": sum(
                    item["severity"] == "HIGH"
                    for item in self.findings
                ),
                "medium": sum(
                    item["severity"] == "MEDIUM"
                    for item in self.findings
                ),
                "low": sum(
                    item["severity"] == "LOW"
                    for item in self.findings
                ),
                "info": sum(
                    item["severity"] == "INFO"
                    for item in self.findings
                ),
            }
        }

        filename = (
            "live_login_verifier_"
            + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            + ".json"
        )
        filepath = EVIDENCE_DIR / filename

        filepath.write_text(
            json.dumps(report, indent=4),
            encoding="utf-8"
        )

        report["report_path"] = str(filepath)
        return report

    # ---------------------------------------------------------
    # EXECUTION
    # ---------------------------------------------------------

    async def run(self):
        self._validate_https(self.target_url)

        if SecureTransport is None:
            raise RuntimeError("SecureTransport module is required for live login verification.")

        async with SecureTransport(self.target_url, timeout=TIMEOUT) as transport:
            self.transport = transport
            await self.verify_login()

            if self.logout_path and self.identity_verified:
                await self.verify_logout()

        return self.save_report()


# -------------------------------------------------------------
# CENTRAL ENGINE ENTRY POINT
# -------------------------------------------------------------

async def run_live_login_verifier(
    cognitive_operator=None,
    target_url=None,
    shared_context: dict | None = None,
    **kwargs
):
    if target_url is None:
        target_url = kwargs.get("target") or (isinstance(cognitive_operator, str) and cognitive_operator)
    if not target_url:
        raise ValueError("target_url is required.")

    verifier = LiveLoginVerifier(target_url, shared_context=shared_context)
    return await verifier.run()


# -------------------------------------------------------------
# STANDALONE EXECUTION
# -------------------------------------------------------------

async def main():
    target = os.getenv("NEXUS_TARGET_URL", "https://cryptobytes.online")
    report = await run_live_login_verifier(target_url=target)
    print(json.dumps(report["summary"], indent=2))
    print("Login verified:", report["result"]["login_verified"])
    print("Evidence:", report["report_path"])


if __name__ == "__main__":
    asyncio.run(main())
