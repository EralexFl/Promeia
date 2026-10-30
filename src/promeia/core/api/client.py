from __future__ import annotations
import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_USER_AGENT = "promeia/0.1.0 (+https://github.com/EralexFl/promeia)"
DEFAULT_TIMEOUT = 60.0

class ApiClient:
    def build_url(self, path: str, params: dict[str, Any] | None = None) -> str:
        if params:
            query = urllib.parse.urlencode(params)
            path = f"{path}?{query}"
        return path
    
    def get(self, path: str, params: dict[str, Any] | None = None, timeout: float | None = None) -> Any | None:
        url = self.build_url(path, params)
        
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept": "application/json",
            },
            method="GET",
        )

        return self._send_request(request, timeout=timeout)
    
    def post(self, path: str, params: dict[str, Any] | None = None, payload: dict[str, Any] | None = None, timeout: float | None = None) -> Any | None:
        url = self.build_url(path, params)
        
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            method="POST",
            data=json.dumps(payload).encode("utf-8"),
        )

        return self._send_request(request, timeout=timeout)
    
    def _send_request(self, request: urllib.request.Request, timeout: float | None = None) -> Any | None:
        logger.debug("API Request: %s", request.full_url)
        req_timeout = timeout or DEFAULT_TIMEOUT
        for attempt in range(2):
            try:
                with urllib.request.urlopen(request, timeout=req_timeout) as response:
                    raw_data = response.read().decode("utf-8")
                    return json.loads(raw_data) if raw_data else None
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    logger.error(f"API 404 Error {request.full_url}: Not Found")
                    return None
                logger.error(f"API Error {request.full_url} - {e.code}]: {e.reason}")
                return None
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                if attempt == 0:
                    logger.warning("Retrying API Request %s due to transient error: %s", request.full_url, e)
                    continue
                logger.error(f"API Response Error {request.full_url} - {e}")
                return None
            except Exception as e:
                logger.error(f"API Response Error {request.full_url} - {e}")
                return None
    