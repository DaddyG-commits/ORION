#!/usr/bin/env python3
"""
ORION Transport Layer — Unified Sync & Async HTTP Transport for Modules and Probes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx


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


@dataclass
class TransportResponse:
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    url: str = ""
    cookies: dict[str, str] = field(default_factory=dict)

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
        verify: bool = True,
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
        self.verify = bool(verify)
        self.default_headers: dict[str, str] = {
            "User-Agent": (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
            ),
            **({str(k): str(v) for k, v in (headers or {}).items()}),
        }
        self.initial_cookies: dict[str, str] = {
            str(k): str(v) for k, v in (cookies or {}).items()
        }

        self._sync_client: httpx.Client | None = None
        self._async_client: httpx.AsyncClient | None = None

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
            "headers": self.default_headers,
            "cookies": self.initial_cookies,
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
        return self._async_client

    @staticmethod
    def _wrap_response(resp: httpx.Response, jar_cookies: dict[str, str]) -> TransportResponse:
        merged_cookies = dict(jar_cookies)
        for name, val in resp.cookies.items():
            merged_cookies[str(name)] = str(val)
        header_map = _normalize_headers({str(k): str(v) for k, v in resp.headers.items()})
        return TransportResponse(
            status_code=int(resp.status_code),
            headers=header_map,
            text=resp.text,
            url=str(resp.url),
            cookies=merged_cookies,
        )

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
    ) -> TransportResponse:
        client = self._get_sync_client()
        url = self._resolve_url(path)
        req_headers = {str(k): str(v) for k, v in (headers or {}).items()}
        body_json = json_data if json_data is not None else payload
        resp = client.request(
            method.upper(),
            url,
            headers=req_headers or None,
            cookies=cookies or None,
            json=body_json if isinstance(body_json, (dict, list)) else None,
            content=body_json if isinstance(body_json, (str, bytes)) else None,
            data=data,
        )
        jar_map = {str(k): str(v) for k, v in client.cookies.items()}
        return self._wrap_response(resp, jar_map)

    def request(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], str]:
        """Legacy tuple interface `(status_code, headers_dict, body_text)` used by sync callers."""
        wrapped = self.request_sync(
            method,
            path,
            headers=headers,
            cookies=cookies,
            payload=payload,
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
    ) -> TransportResponse:
        client = self._get_async_client()
        url = self._resolve_url(path)
        req_headers = {str(k): str(v) for k, v in (headers or {}).items()}
        body_json = json_data if json_data is not None else payload
        resp = await client.request(
            method.upper(),
            url,
            headers=req_headers or None,
            cookies=cookies or None,
            json=body_json if isinstance(body_json, (dict, list)) else None,
            content=body_json if isinstance(body_json, (str, bytes)) else None,
            data=data,
        )
        jar_map = {str(k): str(v) for k, v in client.cookies.items()}
        return self._wrap_response(resp, jar_map)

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
