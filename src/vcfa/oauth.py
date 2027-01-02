"""VCF Automation refresh-token exchange."""

from dataclasses import dataclass, field
from time import perf_counter
from urllib.parse import quote, urlsplit

import requests

from instance.core.api_call_stats import record_api_call
from instance.core.runtime_mode import check_mock_request, is_allowed_mock_server, is_loopback_server


class VcfaAuthenticationError(RuntimeError):
    pass


@dataclass(frozen=True)
class OAuthTokens:
    access_token: str = field(repr=False)
    refresh_token: str | None = field(default=None, repr=False)
    expires_in: int | None = None


def validate_organization(organization: str) -> None:
    if (not isinstance(organization, str) or not organization or organization != organization.strip()
            or organization in {".", ".."} or "/" in organization or "\\" in organization):
        raise ValueError("Invalid VCFA organization")


def _token_url(server: str, organization: str) -> str:
    if not isinstance(server, str) or not server or server != server.strip():
        raise ValueError("Invalid VCFA server")
    try:
        parsed = urlsplit(server)
        port = parsed.port
    except ValueError as error:
        raise ValueError("Invalid VCFA server") from error
    if (
        parsed.scheme not in {"https", "http"} or not parsed.hostname
        or parsed.username is not None or parsed.password is not None
        or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise ValueError("Invalid VCFA server")
    base = server.rstrip("/")
    if parsed.scheme == "http" and not (is_allowed_mock_server(base) or is_loopback_server(base)):
        raise ValueError("VCFA requires HTTPS outside the configured mock or a loopback server")
    validate_organization(organization)
    url = f"{base}/oauth/tenant/{quote(organization, safe='')}/token"
    check_mock_request(url)
    return url


def exchange_refresh_token(
    server: str, organization: str, refresh_token: str
) -> OAuthTokens:
    if not isinstance(refresh_token, str) or not refresh_token.strip():
        raise ValueError("A VCFA refresh token is required")
    url = _token_url(server, organization)
    started = perf_counter()
    try:
        response = requests.post(
            url,
            data={"grant_type": "refresh_token", "refresh_token": refresh_token},
            headers={"Accept": "application/json"},
            timeout=(5, 15),
            allow_redirects=False,
        )
    except requests.RequestException as error:
        record_api_call("POST", url, None, round((perf_counter() - started) * 1000), 0)
        raise VcfaAuthenticationError("VCFA token endpoint unreachable") from error
    content = getattr(response, "content", b"")
    record_api_call("POST", url, response.status_code, round((perf_counter() - started) * 1000),
                    len(content) if isinstance(content, (bytes, bytearray)) else 0)
    if response.status_code != 200:
        raise VcfaAuthenticationError(f"VCFA token endpoint returned HTTP {response.status_code}")
    try:
        payload = response.json()
    except ValueError as error:
        raise VcfaAuthenticationError("VCFA token endpoint returned invalid JSON") from error
    if not isinstance(payload, dict):
        raise VcfaAuthenticationError("VCFA token response must be an object")
    access = payload.get("access_token")
    rotated = payload.get("refresh_token")
    token_type = payload.get("token_type")
    expires = payload.get("expires_in")
    if (not isinstance(access, str) or not access.strip()
            or not isinstance(token_type, str) or token_type.lower() != "bearer"
            or ("refresh_token" in payload and (not isinstance(rotated, str) or not rotated.strip()))
            or (expires is not None and (isinstance(expires, bool) or not isinstance(expires, int) or expires <= 0))):
        raise VcfaAuthenticationError("VCFA token response is invalid")
    return OAuthTokens(access_token=access, refresh_token=rotated, expires_in=expires)
