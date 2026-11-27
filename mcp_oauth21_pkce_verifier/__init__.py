"""MCP OAuth 2.1 PKCE and RFC 8707 Resource Indicator Verifier."""
from .core import (
    AuthorizationCodeRecord,
    AuthorizationServerValidator,
    OAuthValidationError,
    VerifiedGrant,
    canonicalize_resource_uri,
    compute_s256_challenge,
    generate_code_verifier,
    verify_pkce_s256,
)
__version__ = "0.1.0"
