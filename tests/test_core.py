"""Tests for MCP OAuth 2.1 PKCE Verifier."""
import unittest
from mcp_oauth21_pkce_verifier.core import (
    AuthorizationServerValidator,
    OAuthValidationError,
    canonicalize_resource_uri,
    compute_s256_challenge,
    generate_code_verifier,
    verify_pkce_s256,
)


class TestMCPOAuth21PKCE(unittest.TestCase):
    def test_pkce_generation_and_verification(self):
        verifier = generate_code_verifier(64)
        challenge = compute_s256_challenge(verifier)
        self.assertEqual(len(verifier), 64)
        self.assertTrue(verify_pkce_s256(verifier, challenge))
        self.assertFalse(verify_pkce_s256(verifier + "x", challenge))

    def test_rfc8707_resource_canonicalization_and_rejection(self):
        self.assertEqual(
            canonicalize_resource_uri("HTTPS://MCP.Example.COM:443/api/"),
            "https://mcp.example.com/api",
        )
        self.assertEqual(
            canonicalize_resource_uri("http://localhost:8080/mcp"),
            "http://localhost:8080/mcp",
        )
        with self.assertRaises(OAuthValidationError):
            canonicalize_resource_uri("https://mcp.example.com/api#frag")
        with self.assertRaises(OAuthValidationError):
            canonicalize_resource_uri("http://remote.example.com/mcp")

    def test_full_exchange_and_replay_block(self):
        validator = AuthorizationServerValidator("https://mcp.example.com/mcp")
        verifier = generate_code_verifier()
        challenge = compute_s256_challenge(verifier)
        validator.issue_auth_code(
            code="code-1",
            client_id="client-a",
            redirect_uri="http://127.0.0.1:5000/cb",
            code_challenge=challenge,
            resource="https://mcp.example.com/mcp/",
            scopes=["mcp:tools:read", "mcp:resources:read"],
            now=1000.0,
        )
        grant = validator.exchange_code(
            code="code-1",
            client_id="client-a",
            redirect_uri="http://127.0.0.1:5000/cb",
            code_verifier=verifier,
            resource="https://mcp.example.com/mcp",
            required_scopes=["mcp:tools:read"],
            now=1010.0,
        )
        self.assertEqual(grant.scopes, ["mcp:resources:read", "mcp:tools:read"])
        with self.assertRaises(OAuthValidationError) as ctx:
            validator.exchange_code(
                code="code-1",
                client_id="client-a",
                redirect_uri="http://127.0.0.1:5000/cb",
                code_verifier=verifier,
                resource="https://mcp.example.com/mcp",
                now=1015.0,
            )
        self.assertEqual(ctx.exception.error_code, "invalid_grant")

    def test_expired_code_and_insufficient_scope_and_plain_method(self):
        validator = AuthorizationServerValidator("https://mcp.example.com/mcp")
        verifier = generate_code_verifier()
        challenge = compute_s256_challenge(verifier)
        with self.assertRaises(OAuthValidationError):
            validator.issue_auth_code(
                code="bad-method",
                client_id="c",
                redirect_uri="http://localhost/cb",
                code_challenge=challenge,
                resource="https://mcp.example.com/mcp",
                scopes=["mcp:read"],
                code_challenge_method="plain",
            )
        validator.issue_auth_code(
            code="c-scope",
            client_id="c",
            redirect_uri="http://localhost/cb",
            code_challenge=challenge,
            resource="https://mcp.example.com/mcp",
            scopes=["mcp:read"],
            ttl_seconds=30.0,
            now=100.0,
        )
        with self.assertRaises(OAuthValidationError) as ctx_scope:
            validator.exchange_code(
                code="c-scope",
                client_id="c",
                redirect_uri="http://localhost/cb",
                code_verifier=verifier,
                resource="https://mcp.example.com/mcp",
                required_scopes=["mcp:write"],
                now=110.0,
            )
        self.assertEqual(ctx_scope.exception.error_code, "insufficient_scope")
        with self.assertRaises(OAuthValidationError) as ctx_exp:
            validator.exchange_code(
                code="c-scope",
                client_id="c",
                redirect_uri="http://localhost/cb",
                code_verifier=verifier,
                resource="https://mcp.example.com/mcp",
                now=150.0,
            )
        self.assertEqual(ctx_exp.exception.error_code, "invalid_grant")
