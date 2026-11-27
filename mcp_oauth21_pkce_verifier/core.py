"""Core OAuth 2.1 PKCE S256 and RFC 8707 Resource Indicator verifier for MCP."""
import base64
import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set
from urllib.parse import urlparse, urlunparse


_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9\-_]{43}$")
_UNRESERVED_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"


class OAuthValidationError(ValueError):
    """Raised when OAuth 2.1, PKCE, RFC 8707, or scope checks fail."""

    def __init__(self, error_code: str, description: str):
        super().__init__(f"{error_code}: {description}")
        self.error_code = error_code
        self.description = description


def generate_code_verifier(length: int = 64) -> str:
    """Generates a cryptographically random RFC 7636 PKCE code_verifier."""
    if not 43 <= length <= 128:
        raise OAuthValidationError("invalid_request", "code_verifier length must be between 43 and 128")
    return "".join(secrets.choice(_UNRESERVED_CHARS) for _ in range(length))


def compute_s256_challenge(code_verifier: str) -> str:
    """Computes the RFC 7636 S256 code_challenge for a valid code_verifier."""
    if not _VERIFIER_RE.match(code_verifier):
        raise OAuthValidationError("invalid_request", "code_verifier violates RFC 7636 character or length rules")
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def verify_pkce_s256(code_verifier: str, code_challenge: str) -> bool:
    """Verifies a PKCE S256 code_verifier against code_challenge in constant time."""
    if not _VERIFIER_RE.match(code_verifier) or not _CHALLENGE_RE.match(code_challenge):
        return False
    expected = compute_s256_challenge(code_verifier)
    return hmac.compare_digest(expected.encode("ascii"), code_challenge.encode("ascii"))


def canonicalize_resource_uri(uri: str) -> str:
    """Validates and normalizes an RFC 8707 Resource Indicator URI."""
    if not uri or not isinstance(uri, str):
        raise OAuthValidationError("invalid_target", "Resource indicator URI must be a non-empty string")
    parsed = urlparse(uri)
    if parsed.fragment:
        raise OAuthValidationError("invalid_target", "RFC 8707 forbids fragments in resource indicator URIs")
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise OAuthValidationError("invalid_target", "Resource indicator scheme must be https or http")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise OAuthValidationError("invalid_target", "Resource indicator URI must include a host")
    if scheme == "http" and hostname not in ("localhost", "127.0.0.1", "::1"):
        raise OAuthValidationError("invalid_target", "Plain http resource indicators are restricted to loopback")
    netloc = hostname
    if parsed.port is not None:
        default_port = (scheme == "https" and parsed.port == 443) or (scheme == "http" and parsed.port == 80)
        if not default_port:
            netloc = f"{hostname}:{parsed.port}"
    path = parsed.path or ""
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return urlunparse((scheme, netloc, path, "", parsed.query, ""))


@dataclass
class AuthorizationCodeRecord:
    code: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    resource: str
    scopes: Set[str]
    expires_at: float
    used: bool = False


@dataclass
class VerifiedGrant:
    client_id: str
    resource: str
    scopes: List[str]
    issued_at: float


class AuthorizationServerValidator:
    """Stateful MCP OAuth 2.1 authorization code, PKCE S256, and RFC 8707 validator."""

    def __init__(self, server_resource: str, default_ttl_seconds: float = 300.0):
        self.server_resource = canonicalize_resource_uri(server_resource)
        self.default_ttl_seconds = default_ttl_seconds
        self._codes: Dict[str, AuthorizationCodeRecord] = {}

    def issue_auth_code(
        self,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        resource: str,
        scopes: Iterable[str],
        code_challenge_method: str = "S256",
        ttl_seconds: Optional[float] = None,
        now: Optional[float] = None,
    ) -> AuthorizationCodeRecord:
        if code_challenge_method != "S256":
            raise OAuthValidationError("invalid_request", "OAuth 2.1 requires code_challenge_method=S256")
        if not _CHALLENGE_RE.match(code_challenge):
            raise OAuthValidationError("invalid_request", "Invalid S256 code_challenge format")
        if not client_id or not redirect_uri:
            raise OAuthValidationError("invalid_request", "client_id and redirect_uri are required")
        canonical_res = canonicalize_resource_uri(resource)
        if canonical_res != self.server_resource:
            raise OAuthValidationError(
                "invalid_target",
                f"Resource indicator {canonical_res} does not match server {self.server_resource}",
            )
        scope_set = {s.strip() for s in scopes if s and s.strip()}
        if "*" in scope_set:
            raise OAuthValidationError("invalid_scope", "Wildcard '*' scopes are prohibited")
        current = time.time() if now is None else now
        ttl = self.default_ttl_seconds if ttl_seconds is None else ttl_seconds
        record = AuthorizationCodeRecord(
            code=code,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            resource=canonical_res,
            scopes=scope_set,
            expires_at=current + ttl,
        )
        self._codes[code] = record
        return record

    def exchange_code(
        self,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_verifier: str,
        resource: str,
        required_scopes: Optional[Iterable[str]] = None,
        now: Optional[float] = None,
    ) -> VerifiedGrant:
        record = self._codes.get(code)
        if record is None:
            raise OAuthValidationError("invalid_grant", "Unknown authorization code")
        if record.used:
            raise OAuthValidationError("invalid_grant", "Authorization code has already been redeemed")
        current = time.time() if now is None else now
        if current > record.expires_at:
            record.used = True
            raise OAuthValidationError("invalid_grant", "Authorization code has expired")
        if record.client_id != client_id:
            raise OAuthValidationError("invalid_grant", "client_id mismatch")
        if record.redirect_uri != redirect_uri:
            raise OAuthValidationError("invalid_grant", "redirect_uri mismatch")
        canonical_res = canonicalize_resource_uri(resource)
        if canonical_res != record.resource or canonical_res != self.server_resource:
            raise OAuthValidationError("invalid_target", "RFC 8707 resource mismatch on token exchange")
        if not verify_pkce_s256(code_verifier, record.code_challenge):
            raise OAuthValidationError("invalid_grant", "PKCE S256 verification failed")
        if required_scopes:
            missing = sorted(set(required_scopes) - record.scopes)
            if missing:
                raise OAuthValidationError("insufficient_scope", f"Missing required scopes: {', '.join(missing)}")
        record.used = True
        return VerifiedGrant(
            client_id=record.client_id,
            resource=record.resource,
            scopes=sorted(record.scopes),
            issued_at=current,
        )
