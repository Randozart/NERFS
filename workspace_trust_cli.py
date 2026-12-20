#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Operate enrolled Ed25519 launcher trust stores."""

import argparse
import json
import sys
import time
from pathlib import Path

import workspace_origin as origin
import workspace_trust as trust


def _build_parser():
    """Build the installed nerfs-trust command-line interface."""
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)

    keygen = subcommands.add_parser("keygen", help="create one Ed25519 keypair")
    keygen.add_argument("private_key", type=Path)
    keygen.add_argument("public_key", type=Path)

    enroll = subcommands.add_parser("enroll", help="enroll one public key")
    enroll.add_argument("store", type=Path)
    enroll.add_argument("public_key", type=Path)
    enroll.add_argument("--replace", action="store_true")

    revoke = subcommands.add_parser("revoke", help="revoke one launcher key")
    revoke.add_argument("store", type=Path)
    revoke.add_argument("launcher_id")

    listing = subcommands.add_parser("list", help="list enrolled launcher keys")
    listing.add_argument("store", type=Path)
    listing.add_argument("--json", action="store_true")

    verify = subcommands.add_parser("verify-grant", help="verify one signed grant")
    verify.add_argument("store", type=Path)
    verify.add_argument("grant", type=Path)
    verify.add_argument("--nonce")
    verify.add_argument("--client-uid", type=int)
    return parser


def _command_keygen(args):
    """Create one keypair and print its launcher ID."""
    launcher_id = origin.generate_keypair(args.private_key, args.public_key)
    print(launcher_id)


def _command_enroll(args):
    """Enroll or explicitly replace one public key."""
    launcher_id = trust.enroll_public_key(
        args.store, args.public_key, replace=args.replace,
    )
    print(launcher_id)


def _command_revoke(args):
    """Mark one enrolled launcher key revoked."""
    trust.revoke_trusted_key(args.store, args.launcher_id)
    print(f"{args.launcher_id}\trevoked")


def _command_list(args):
    """List launcher identifiers and status without printing key material by default."""
    store = trust.load_trust_store(args.store)
    if args.json:
        print(json.dumps(store, sort_keys=True, separators=(",", ":")))
        return
    for entry in store["keys"]:
        print(f"{entry['launcher_id']}\t{entry['status']}")


def _command_verify_grant(args):
    """Verify one grant against the active enrolled key store."""
    record = origin.load_signed_grant(args.grant)
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    grant = trust.verify_grant_against_store(
        record, args.store, now_ns,
        expected_nonce=args.nonce,
        expected_client_uid=args.client_uid,
    )
    print(
        f"verified {grant.launcher_id} workspace={grant.workspace} "
        f"session={grant.session_id}"
    )


def main(argv=None):
    """Run one trust-store operation with concise diagnostics."""
    args = _build_parser().parse_args(argv)
    handlers = {
        "keygen": _command_keygen,
        "enroll": _command_enroll,
        "revoke": _command_revoke,
        "list": _command_list,
        "verify-grant": _command_verify_grant,
    }
    try:
        handlers[args.command](args)
    except (OSError, TypeError, ValueError) as error:
        print(f"nerfs-trust: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
