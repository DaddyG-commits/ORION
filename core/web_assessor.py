from __future__ import annotations

import socket
import ssl
from typing import Any
from urllib.parse import urlparse

import requests

from core.permissions import ScopePolicy


class RedTeamWebAssessor:
    """Performs red-team HTTPS reconnaissance, exposure analysis, and active probing on an authorized host."""

    SECURITY_HEADERS = (
        "strict-transport-security",
        "content-security-policy",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "x-frame-options",
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
    )

    EXPOSURE_HEADERS = (
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-generator",
        "via",
        "x-backend-server",
    )

    def __init__(
        self,
        policy: ScopePolicy | None = None,
        *,
        user_agent: str = "ORION-RedTeam-Assessor/1.0",
        timeout: float = 12.0,
    ) -> None:
        self.policy = policy
        self.user_agent = user_agent
        self.timeout = timeout

    @staticmethod
    def _build_url(target: str) -> tuple[str, str]:
        if not isinstance(target, str) or not target.strip():
            raise ValueError("A valid target domain or HTTPS URL is required.")

        raw = target.strip()
        candidate = raw if "://" in raw else f"https://{raw}"
        parsed = urlparse(candidate)

        if parsed.scheme != "https":
            raise ValueError("Only HTTPS targets are supported.")

        if not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Invalid target URL.")

        if parsed.port not in (None, 443):
            raise ValueError("Only standard HTTPS port 443 is supported.")

        hostname = parsed.hostname.lower().rstrip(".")
        path = parsed.path or "/"
        url = f"https://{hostname}{path}"
        if parsed.query:
            url += f"?{parsed.query}"

        return url, hostname

    @staticmethod
    def _inspect_cookies(raw_cookies: list[str]) -> dict[str, Any]:
        if not raw_cookies:
            return {
                "cookies_seen": 0,
                "any_missing_secure": False,
                "any_missing_httponly": False,
                "samesite_none_without_secure": False,
            }

        missing_secure = False
        missing_httponly = False
        samesite_none_without_secure = False

        for header_val in raw_cookies:
            parts = [part.strip() for part in header_val.split(";")]
            attrs: dict[str, str | bool] = {}
            for attr in parts[1:]:
                if "=" in attr:
                    k, v = attr.split("=", 1)
                    attrs[k.strip().lower()] = v.strip().lower()
                elif attr:
                    attrs[attr.lower()] = True

            has_secure = bool(attrs.get("secure", False))
            has_httponly = bool(attrs.get("httponly", False))
            samesite = attrs.get("samesite")

            if not has_secure:
                missing_secure = True
            if not has_httponly:
                missing_httponly = True
            if samesite == "none" and not has_secure:
                samesite_none_without_secure = True

        return {
            "cookies_seen": len(raw_cookies),
            "any_missing_secure": missing_secure,
            "any_missing_httponly": missing_httponly,
            "samesite_none_without_secure": samesite_none_without_secure,
        }

    def _inspect_tls(self, hostname: str) -> dict[str, Any]:
        context = ssl.create_default_context()
        try:
            with socket.create_connection((hostname, 443), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                    cert = tls_sock.getpeercert() or {}
                    cipher = tls_sock.cipher()
                    return {
                        "protocol": tls_sock.version(),
                        "cipher": cipher[0] if cipher else None,
                        "not_after": cert.get("notAfter"),
                        "subject_common_names": [
                            val
                            for rdn in cert.get("subject", ())
                            for key, val in rdn
                            if key == "commonName"
                        ],
                    }
        except Exception as exc:
            return {"tls_inspection_error": str(exc)}

    def assess(self, target: str, client_id: str | None = None) -> dict[str, Any]:
        url, hostname = self._build_url(target)

        if self.policy is not None:
            if not client_id or not self.policy.authorize(client_id, hostname):
                raise PermissionError(
                    f"Client '{client_id or ''}' is not authorized for domain '{hostname}'."
                )

        try:
            response = requests.get(
                url,
                headers={
                    "User-Agent": self.user_agent,
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                },
                timeout=self.timeout,
                allow_redirects=False,
                verify=True,
                stream=True,
            )
        except requests.RequestException as exc:
            raise RuntimeError(f"HTTPS assessment request failed: {exc}") from exc

        try:
            headers = {k.lower(): v for k, v in response.headers.items()}

            present_security = [h for h in self.SECURITY_HEADERS if h in headers]
            missing_security = [h for h in self.SECURITY_HEADERS if h not in headers]

            disclosed_headers = {
                h: headers[h] for h in self.EXPOSURE_HEADERS if h in headers
            }

            raw_set_cookie: list[str] = []
            if hasattr(response.raw, "headers") and hasattr(response.raw.headers, "getlist"):
                raw_set_cookie = response.raw.headers.getlist("Set-Cookie")
            elif "set-cookie" in headers:
                raw_set_cookie = [headers["set-cookie"]]

            cors_acao = headers.get("access-control-allow-origin")
            cors_acac = headers.get("access-control-allow-credentials", "").lower() == "true"
            wildcard_with_creds = cors_acao == "*" and cors_acac

            return {
                "client_id": client_id,
                "target": hostname,
                "requested_url": url,
                "method": "GET",
                "status_code": response.status_code,
                "redirect_location": headers.get("location") if 300 <= response.status_code < 400 else None,
                "tls_verified": True,
                "tls_details": self._inspect_tls(hostname),
                "security_headers_present": present_security,
                "security_headers_missing": missing_security,
                "disclosed_headers": disclosed_headers,
                "cors": {
                    "access_control_allow_origin": cors_acao,
                    "access_control_allow_credentials": cors_acac,
                    "wildcard_with_credentials": wildcard_with_creds,
                },
                "cookie_posture": self._inspect_cookies(raw_set_cookie),
                "elapsed_seconds": response.elapsed.total_seconds(),
                "mode": "red-team",
            }
        finally:
            response.close()
