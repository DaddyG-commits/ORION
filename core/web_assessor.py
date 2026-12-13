from __future__ import annotations

from datetime import datetime, timezone
from http.cookiejar import CookieJar
import json
from pathlib import Path
import ssl
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPCookieProcessor, HTTPSHandler, Request, build_opener


SECURITY_HEADERS = (
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "strict-transport-security",
    "referrer-policy",
    "permissions-policy",
)

DISCLOSED_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-generator",
    "via",
)


class RedTeamWebAssessor:
    """HTTP baseline web assessor for ORION scope-authorized targets."""

    def __init__(
        self,
        policy: Any = None,
        *,
        timeout: float = 10.0,
        verify_ssl: bool = True,
        user_agent: str = "ORION-WebAssessor/1.0",
        reports_dir: Path | str | None = None,
    ) -> None:
        self.policy = policy
        self.timeout = float(timeout)
        self.verify_ssl = bool(verify_ssl)
        self.user_agent = user_agent
        self.reports_dir = Path(reports_dir) if reports_dir is not None else None

    @staticmethod
    def _normalize_url(target: str) -> str:
        cleaned = (target or "").strip()
        if not cleaned:
            raise ValueError("Target URL or domain is required.")
        if "://" not in cleaned:
            cleaned = f"https://{cleaned}"
        parsed = urlsplit(cleaned)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Invalid HTTP/HTTPS target: {target}")
        return cleaned

    def _build_opener(self, cookie_jar: CookieJar) -> Any:
        ctx = ssl.create_default_context()
        if not self.verify_ssl:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return build_opener(
            HTTPSHandler(context=ctx),
            HTTPCookieProcessor(cookie_jar),
        )

    @staticmethod
    def _analyze_cookies(
        headers_map: dict[str, str],
        cookie_jar: CookieJar,
    ) -> dict[str, Any]:
        cookies_seen = len(cookie_jar)
        any_missing_httponly = False
        any_missing_secure = False
        cookies_info: list[dict[str, Any]] = []

        for cookie in cookie_jar:
            has_httponly = bool(
                cookie.has_nonstandard_attr("HttpOnly")
                or cookie.has_nonstandard_attr("httponly")
            )
            has_secure = bool(cookie.secure)
            if not has_httponly:
                any_missing_httponly = True
            if not has_secure:
                any_missing_secure = True
            cookies_info.append({
                "name": cookie.name,
                "domain": cookie.domain,
                "path": cookie.path,
                "secure": has_secure,
                "httponly": has_httponly,
            })

        set_cookie_raw = headers_map.get("set-cookie", "")
        if set_cookie_raw and cookies_seen == 0:
            cookies_seen = 1
            lower_sc = set_cookie_raw.lower()
            if "httponly" not in lower_sc:
                any_missing_httponly = True
            if "secure" not in lower_sc:
                any_missing_secure = True

        return {
            "cookies_seen": cookies_seen,
            "any_missing_httponly": any_missing_httponly,
            "any_missing_secure": any_missing_secure,
            "cookies": cookies_info,
        }

    def assess(self, target: str, client_id: str | None = None) -> dict[str, Any]:
        if self.policy is not None and client_id is not None:
            if not self.policy.authorize(client_id, target):
                raise PermissionError(
                    f"Client '{client_id}' is not authorized for domain '{target}'."
                )

        requested_url = self._normalize_url(target)
        parsed = urlsplit(requested_url)
        jar = CookieJar()
        opener = self._build_opener(jar)

        req = Request(
            requested_url,
            headers={
                "User-Agent": self.user_agent,
                "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            },
            method="GET",
        )

        status_code: int | None = None
        final_url = requested_url
        headers_map: dict[str, str] = {}
        error_message: str | None = None

        try:
            with opener.open(req, timeout=self.timeout) as resp:
                status_code = getattr(resp, "status", None) or resp.getcode()
                final_url = resp.geturl() or requested_url
                for k, v in resp.headers.items():
                    key_lower = k.lower()
                    if key_lower in headers_map:
                        headers_map[key_lower] = f"{headers_map[key_lower]}; {v}"
                    else:
                        headers_map[key_lower] = v
        except HTTPError as exc:
            status_code = exc.code
            final_url = exc.geturl() or requested_url
            if exc.headers is not None:
                for k, v in exc.headers.items():
                    key_lower = k.lower()
                    if key_lower in headers_map:
                        headers_map[key_lower] = f"{headers_map[key_lower]}; {v}"
                    else:
                        headers_map[key_lower] = v
            error_message = f"HTTP {exc.code}: {exc.reason}"
        except (URLError, TimeoutError, OSError) as exc:
            error_message = str(exc)

        missing_headers = [
            hdr for hdr in SECURITY_HEADERS if hdr not in headers_map
        ]
        disclosed = {
            hdr: headers_map[hdr]
            for hdr in DISCLOSED_HEADERS
            if hdr in headers_map
        }
        cookie_posture = self._analyze_cookies(headers_map, jar)

        report: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "client_id": client_id,
            "requested_url": requested_url,
            "target": parsed.netloc,
            "final_url": final_url,
            "status_code": status_code,
            "error": error_message,
            "security_headers_missing": missing_headers,
            "disclosed_headers": disclosed,
            "cookie_posture": cookie_posture,
            "response_headers": headers_map,
        }

        if self.reports_dir is not None:
            self.reports_dir.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            out_file = self.reports_dir / f"web_assessor_{stamp}.json"
            out_file.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
            report["report_path"] = str(out_file)

        return report
