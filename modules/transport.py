#!/usr/bin/env python3
"""
ORION Transport Layer — Unified Sync & Async HTTP Transport for Modules and Probes.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import hashlib
import time
from typing import Any

import httpx

_STACK_TRACE_MARKERS = (
    "fatal error:",
    "uncaught runtimeexception",
    "stack trace:",
    "illuminate\\support\\facades",
    "traceback (most recent call last)",
)


def _normalize_headers(raw_headers: dict[str, str] | None) -> dict[str, str]:
    if not raw_headers:
        return {}
    normalized: dict[str, str] = {}
    for k, v in raw_headers.items():
        key = str(k).lower()
        val = str(v)
        if key in normalized:
            normalized[key] = f"{normalized[key]}, {val}"
        else:
            normalized[key] = val
    return normalized


def _serialize_cookie_jar(cookies: httpx.Cookies | dict[str, str] | None) -> dict[str, str]:
    """Extracts cookie name->value pairs without raising httpx CookieConflict."""
    if cookies is None:
        return {}
    if isinstance(cookies, dict):
        return {str(k): str(v) for k, v in cookies.items()}
    merged: dict[str, str] = {}
    jar = getattr(cookies, "jar", None)
    if jar is not None:
        for cookie in list(jar):
            merged[str(cookie.name)] = str(cookie.value)
        return merged
    try:
        for key, value in cookies.items():
            merged[str(key)] = str(value)
    except Exception:
        pass
    return merged


def _detect_error_markers(text: str) -> list[str]:
    lower = (text or "").lower()
    return [marker for marker in _STACK_TRACE_MARKERS if marker in lower]


@dataclass
class TransportResponse:
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    content: bytes = b""
    url: str = ""
    cookies: dict[str, str] = field(default_factory=dict)
    elapsed_ms: float = 0.0
    error: str | None = None
    body_hash: str = ""
    body_bytes: int = 0

    def getheaders(self) -> list[tuple[str, str]]:
        """Compatibility shim for urllib-style callers expecting `.getheaders()`."""
        return list(self.headers.items())

    def getheader(self, name: str, default: str | None = None) -> str | None:
        return self.headers.get(str(name).lower(), default)


class SecureTransport:
    """Unified transport exposing sync/async requests and safe cleanup helpers."""

    def __init__(
        self,
        base_url: str = "",
        *,
        proxy_url: str | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
        verify: bool | None = None,
        verify_ssl: bool | None = None,
        max_concurrency: int = 10,
        max_response_bytes: int = 1_024_000,
        max_retries: int = 1,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
    ) -> None:
        raw = (base_url or "").strip()
        if raw and "://" not in raw:
            raw = f"https://{raw}"
        self.base_url = raw.rstrip("/")
        self.proxy_url = (proxy_url or "").strip() or None
        self.timeout = float(timeout)
        self.follow_redirects = bool(follow_redirects)

        if verify_ssl is not None:
            resolved_verify = bool(verify_ssl)
        elif verify is not None:
            resolved_verify = bool(verify)
        else:
            resolved_verify = True

        self.verify = resolved_verify
        self.verify_ssl = resolved_verify
        self.max_concurrency = max(1, min(int(max_concurrency), 64))
        self.max_response_bytes = max(1024, int(max_response_bytes))
        self.max_retries = max(0, min(int(max_retries), 3))

        self.default_headers: dict[str, str] = {
            "User-Agent": (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
            ),
            **({str(k): str(v) for k, v in (headers or {}).items() if k is not None and v is not None}),
        }
        self.initial_cookies: dict[str, str] = {
            str(k): str(v) for k, v in (cookies or {}).items() if k is not None and v is not None
        }

        self.last_error: str | None = None
        self._sync_client: httpx.Client | None = None
        self._async_client: httpx.AsyncClient | None = None
        self._async_semaphore: asyncio.Semaphore | None = None

    def _resolve_url(self, path_or_url: str) -> str:
        target = str(path_or_url or "/").strip()
        if target.startswith("http://") or target.startswith("https://"):
            return target
        clean_path = target if target.startswith("/") else f"/{target}"
        if not self.base_url:
            return clean_path
        return f"{self.base_url}{clean_path}"

    def _client_kwargs(self) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "verify": self.verify,
            "follow_redirects": self.follow_redirects,
            "timeout": self.timeout,
            "headers": dict(self.default_headers),
            "cookies": dict(self.initial_cookies),
        }
        if self.proxy_url:
            kwargs["proxy"] = self.proxy_url
        return kwargs

    def _get_sync_client(self) -> httpx.Client:
        if self._sync_client is None or self._sync_client.is_closed:
            self._sync_client = httpx.Client(**self._client_kwargs())
        return self._sync_client

    def _get_async_client(self) -> httpx.AsyncClient:
        if self._async_client is None or self._async_client.is_closed:
            self._async_client = httpx.AsyncClient(**self._client_kwargs())
        if self._async_semaphore is None:
            self._async_semaphore = asyncio.Semaphore(self.max_concurrency)
        return self._async_client

    def _wrap_response(
        self,
        resp: httpx.Response,
        jar_cookies: dict[str, str],
        elapsed_ms: float,
        max_bytes: int,
    ) -> TransportResponse:
        merged_cookies = dict(jar_cookies)
        merged_cookies.update(_serialize_cookie_jar(resp.cookies))
        header_map = _normalize_headers({str(k): str(v) for k, v in resp.headers.items()})

        raw_bytes = bytes(resp.content or b"")
        total_bytes = len(raw_bytes)
        if total_bytes > max_bytes:
            raw_bytes = raw_bytes[:max_bytes]
        text_body = raw_bytes.decode(resp.encoding or "utf-8", errors="replace")
        body_hash = hashlib.sha256(raw_bytes).hexdigest() if raw_bytes else ""

        return TransportResponse(
            status_code=int(resp.status_code),
            headers=header_map,
            text=text_body,
            content=raw_bytes,
            url=str(resp.url),
            cookies=merged_cookies,
            elapsed_ms=round(elapsed_ms, 2),
            error=None,
            body_hash=body_hash,
            body_bytes=total_bytes,
        )

    @staticmethod
    def _split_body_args(
        payload: Any,
        json_data: Any,
        data: Any,
    ) -> tuple[Any, Any, Any]:
        body_json = json_data if json_data is not None else payload
        if isinstance(body_json, (dict, list)):
            return body_json, None, data
        if isinstance(body_json, (str, bytes)):
            return None, body_json, data
        return None, None, data

    def request_sync(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        payload: Any = None,
        json_data: Any = None,
        data: Any = None,
        json: Any = None,
        max_response_bytes: int | None = None,
    ) -> TransportResponse:
        limit = self.max_response_bytes if max_response_bytes is None else max(1024, int(max_response_bytes))
        url = self._resolve_url(path)
        req_headers = {str(k): str(v) for k, v in (headers or {}).items() if k is not None and v is not None}
        effective_json = json if json is not None else json_data
        json_body, content_body, form_data = self._split_body_args(payload, effective_json, data)
        started = time.monotonic()

        last_err = ""
        for attempt in range(self.max_retries + 1):
            try:
                client = self._get_sync_client()
                resp = client.request(
                    (method or "GET").upper(),
                    url,
                    headers=req_headers or None,
                    cookies=cookies or None,
                    json=json_body,
                    content=content_body,
                    data=form_data,
                )
                jar_map = _serialize_cookie_jar(client.cookies)
                self.last_error = None
                return self._wrap_response(resp, jar_map, (time.monotonic() - started) * 1000.0, limit)
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
                if attempt < self.max_retries:
                    time.sleep(0.2 * (attempt + 1))
                    continue

        self.last_error = last_err
        return TransportResponse(
            status_code=0,
            headers={},
            text="",
            content=b"",
            url=url,
            cookies={},
            elapsed_ms=round((time.monotonic() - started) * 1000.0, 2),
            error=last_err,
            body_hash="",
            body_bytes=0,
        )

    def request(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        json: Any = None,
        max_response_bytes: int | None = None,
    ) -> tuple[int, dict[str, str], str]:
        """Legacy tuple interface `(status_code, headers_dict, body_text)` used by sync callers."""
        effective_payload = json if json is not None else payload
        wrapped = self.request_sync(
            method,
            path,
            headers=headers,
            cookies=cookies,
            payload=effective_payload,
            max_response_bytes=max_response_bytes,
        )
        return wrapped.status_code, wrapped.headers, wrapped.text

    async def request_async(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        payload: Any = None,
        json_data: Any = None,
        data: Any = None,
        json: Any = None,
        max_response_bytes: int | None = None,
    ) -> TransportResponse:
        limit = self.max_response_bytes if max_response_bytes is None else max(1024, int(max_response_bytes))
        url = self._resolve_url(path)
        req_headers = {str(k): str(v) for k, v in (headers or {}).items() if k is not None and v is not None}
        effective_json = json if json is not None else json_data
        json_body, content_body, form_data = self._split_body_args(payload, effective_json, data)
        started = time.monotonic()

        last_err = ""
        for attempt in range(self.max_retries + 1):
            try:
                client = self._get_async_client()
                sem = self._async_semaphore
                if sem is not None:
                    async with sem:
                        resp = await client.request(
                            (method or "GET").upper(),
                            url,
                            headers=req_headers or None,
                            cookies=cookies or None,
                            json=json_body,
                            content=content_body,
                            data=form_data,
                        )
                else:
                    resp = await client.request(
                        (method or "GET").upper(),
                        url,
                        headers=req_headers or None,
                        cookies=cookies or None,
                        json=json_body,
                        content=content_body,
                        data=form_data,
                    )
                jar_map = _serialize_cookie_jar(client.cookies)
                self.last_error = None
                return self._wrap_response(resp, jar_map, (time.monotonic() - started) * 1000.0, limit)
            except Exception as exc:
                last_err = f"{type(exc).__name__}: {exc}"
                if attempt < self.max_retries:
                    await asyncio.sleep(0.2 * (attempt + 1))
                    continue

        self.last_error = last_err
        return TransportResponse(
            status_code=0,
            headers={},
            text="",
            content=b"",
            url=url,
            cookies={},
            elapsed_ms=round((time.monotonic() - started) * 1000.0, 2),
            error=last_err,
            body_hash="",
            body_bytes=0,
        )

    async def get(
        self,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
    ) -> TransportResponse:
        return await self.request_async("GET", path, headers=headers, cookies=cookies)

    async def post(
        self,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        payload: Any = None,
        json_data: Any = None,
        data: Any = None,
    ) -> TransportResponse:
        return await self.request_async(
            "POST",
            path,
            headers=headers,
            cookies=cookies,
            payload=payload,
            json_data=json_data,
            data=data,
        )

    def close_sync(self) -> None:
        if self._sync_client is not None and not self._sync_client.is_closed:
            self._sync_client.close()

    async def close(self) -> None:
        self.close_sync()
        if self._async_client is not None and not self._async_client.is_closed:
            await self._async_client.aclose()

    def __enter__(self) -> "SecureTransport":
        self._get_sync_client()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close_sync()

    async def __aenter__(self) -> "SecureTransport":
        self._get_async_client()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()


def run(input_data: dict[str, Any] | None = None) -> dict[str, Any]:
    """ORION worker entry point for transport probes."""
    payload = input_data if isinstance(input_data, dict) else {}
    target = str(
        payload.get("target")
        or payload.get("base_url")
        or payload.get("target_url")
        or payload.get("url")
        or ""
    ).strip()
    if not target:
        return {
            "status": "skipped",
            "module": "transport",
            "reason": "No target URL provided in input_data.",
        }

    method = str(payload.get("method") or "GET").upper()
    path = str(payload.get("path") or "/")
    verify_ssl = bool(payload.get("verify_ssl", payload.get("verify", False)))
    timeout = float(payload.get("timeout") or 15.0)
    proxy_url = payload.get("proxy_url")

    transport = SecureTransport(
        target,
        proxy_url=proxy_url,
        timeout=timeout,
        verify_ssl=verify_ssl,
        headers=payload.get("headers") if isinstance(payload.get("headers"), dict) else None,
        cookies=payload.get("cookies") if isinstance(payload.get("cookies"), dict) else None,
    )
    try:
        effective_json = payload.get("json_data")
        if effective_json is None:
            effective_json = payload.get("json")
        resp = transport.request_sync(
            method,
            path,
            payload=payload.get("payload"),
            json_data=effective_json,
            data=payload.get("data"),
        )
        markers = _detect_error_markers(resp.text)
        result: dict[str, Any] = {
            "status": "error" if resp.error else "completed",
            "module": "transport",
            "target": target,
            "path": path,
            "http_status": resp.status_code,
            "url": resp.url,
            "elapsed_ms": resp.elapsed_ms,
            "body_bytes": resp.body_bytes,
            "body_hash": resp.body_hash,
            "cookies": resp.cookies,
            "body_sample": resp.text[:500],
        }
        if markers:
            result["error_leak_detected"] = True
            result["error_markers"] = markers
        if resp.error:
            result["error"] = resp.error
        return result
    finally:
        transport.close_sync()
