"""Network access, only with consent (SPEC §16.2).

Spokeshave makes no request unless `network.enabled = true` or `--network` allows it. It then
contacts only the hosts below, sends only package identifiers (ecosystem, name, version), never for
packages matching `open_source.blocklist`, and caches responses in the user cache directory for 24
hours. The User-Agent names Spokeshave only.
"""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from spokeshave import __version__
from spokeshave.cache import cache_dir

HOSTS = frozenset({"api.osv.dev", "api.deps.dev", "repo.packagist.org", "pub.dev", "hex.pm"})
CACHE_SECONDS = 24 * 60 * 60
TIMEOUT_SECONDS = 20
USER_AGENT = f"spokeshave/{__version__} (+https://github.com/WouterStemgee/spokeshave)"
NEEDS_NETWORK = "not run: needs network (allow it with --network or network.enabled = true)"

# (method, url, body) -> parsed JSON, or None when the resource does not exist.
Fetch = Callable[[str, str, bytes | None], Any]


class NetworkError(RuntimeError):
    """A request failed (other than a missing resource)."""


def _urllib_fetch(method: str, url: str, body: bytes | None) -> Any:
    request = urllib.request.Request(  # noqa: S310 - https URLs on the allowlist only
        url,
        data=body,
        method=method,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"}
        | ({"Content-Type": "application/json"} if body is not None else {}),
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        if error.code == 404:  # noqa: PLR2004
            return None
        raise NetworkError(f"{urlparse(url).hostname}: HTTP {error.code}") from error
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
        raise NetworkError(f"{urlparse(url).hostname}: {type(error).__name__}") from error


@dataclass
class Client:
    """Fetches JSON from the allowed hosts, through a 24-hour cache. Disabled, it fetches
    nothing; every caller then reports its data as not measured."""

    enabled: bool
    fetch: Fetch | None = None  # the default sends real requests
    cache: Path | None = None
    clock: Callable[[], float] = time.time
    requests: int = field(default=0, init=False)

    def get(self, url: str) -> Any:
        return self._request("GET", url, None)

    def post(self, url: str, payload: Any) -> Any:
        return self._request("POST", url, json.dumps(payload, sort_keys=True).encode("utf-8"))

    def _request(self, method: str, url: str, body: bytes | None) -> Any:
        if not self.enabled:
            raise NetworkError("network access is off")
        parsed = urlparse(url)
        if parsed.scheme != "https" or parsed.hostname not in HOSTS:
            raise NetworkError(f"not an allowed host: {parsed.hostname}")
        entry = self._entry(method, url, body)
        if entry is not None and entry.is_file():
            try:
                cached = json.loads(entry.read_text(encoding="utf-8"))
                if self.clock() - cached["at"] < CACHE_SECONDS:
                    return cached["body"]
            except (OSError, ValueError, KeyError, TypeError):
                pass
        self.requests += 1
        result = (self.fetch or _urllib_fetch)(method, url, body)
        if entry is not None:
            try:
                entry.parent.mkdir(parents=True, exist_ok=True)
                entry.write_text(json.dumps({"at": self.clock(), "body": result}), encoding="utf-8")
            except OSError:
                pass
        return result

    def _entry(self, method: str, url: str, body: bytes | None) -> Path | None:
        root = self.cache if self.cache is not None else cache_dir() / "network"
        key = hashlib.sha256(f"{method} {url}\n".encode() + (body or b"")).hexdigest()
        return root / key[:2] / f"{key}.json"
