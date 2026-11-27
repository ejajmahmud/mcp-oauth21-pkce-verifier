"""CLI for MCP OAuth 2.1 PKCE Verifier."""
import argparse
import json
from .core import AuthorizationServerValidator, compute_s256_challenge, generate_code_verifier


def main():
    parser = argparse.ArgumentParser(description="MCP OAuth 2.1 PKCE + RFC 8707 Verifier CLI")
    parser.add_argument("--resource", default="https://mcp.example.com/mcp", help="MCP server resource URI")
    parser.add_argument("--scope", action="append", default=["mcp:tools:read"], help="Granted scope")
    args = parser.parse_args()

    verifier = generate_code_verifier()
    challenge = compute_s256_challenge(verifier)
    validator = AuthorizationServerValidator(server_resource=args.resource)
    validator.issue_auth_code(
        code="demo-code-01",
        client_id="mcp-cli",
        redirect_uri="http://127.0.0.1:9000/callback",
        code_challenge=challenge,
        resource=args.resource,
        scopes=args.scope,
    )
    grant = validator.exchange_code(
        code="demo-code-01",
        client_id="mcp-cli",
        redirect_uri="http://127.0.0.1:9000/callback",
        code_verifier=verifier,
        resource=args.resource,
        required_scopes=args.scope,
    )
    print(json.dumps({"resource": grant.resource, "scopes": grant.scopes, "challenge": challenge}, indent=2))


if __name__ == "__main__":
    main()
