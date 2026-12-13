#!/usr/bin/env python3
"""Generate a bearer token for pfSense MCP Server HTTP transport mode.

Without arguments: a token for MCP_API_KEY (full access).
With --name: a scoped token for a fleet-inventory principal; prints the
token (give it to the client) and the principals entry with its SHA-256
(put that in the inventory — the server never needs the token itself).
"""

import argparse
import hashlib
import secrets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", help="principal name, for a fleet-inventory token")
    args = parser.parse_args()

    token = secrets.token_urlsafe(32)

    if args.name:
        digest = hashlib.sha256(token.encode()).hexdigest()
        print(f"\n=== Scoped token for principal '{args.name}' ===")
        print(f"\nToken (give to the MCP client, shown once):\n{token}")
        print("\nInventory entry (fill in the scope):")
        print("principals:")
        print(f"  - name: {args.name}")
        print(f"    token_sha256: \"{digest}\"")
        print("    tenants: [CHANGE-ME]      # and/or firewalls: [...], tags: [...]")
        print("    read_only: true")
        return

    print("\n=== pfSense MCP Server Bearer Token ===")
    print(f"\nToken:\n{token}")
    print("\n=== Usage ===")
    print("Add to your .env file:")
    print(f"MCP_API_KEY={token}")
    print("\nOr set as environment variable:")
    print(f"export MCP_API_KEY={token}")
    print("\nThis token is used for bearer authentication when running")
    print("the MCP server in streamable-http transport mode.")


if __name__ == "__main__":
    main()
