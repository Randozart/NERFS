#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inspect audit chains and manage signed external audit checkpoints."""

import argparse
import json
import os
import sys
from pathlib import Path

import workspace_audit as audit
import workspace_trust as trust


def _build_parser():
    """Build the installed nerfs-audit command-line interface."""
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)

    head = subcommands.add_parser("head", help="print the verified chain head")
    head.add_argument("log", type=Path)

    init = subcommands.add_parser("init", help="create an empty genesis checkpoint")
    _add_signer_options(init)
    init.add_argument("--checkpoint", type=Path, required=True)

    checkpoint = subcommands.add_parser(
        "checkpoint", help="sign and publish the current verified log head",
    )
    _add_signer_options(checkpoint)
    checkpoint.add_argument("--checkpoint", type=Path, required=True)
    checkpoint.add_argument("--previous-public-key", type=Path)
    checkpoint.add_argument("--trust-store", type=Path)

    verify = subcommands.add_parser(
        "verify", help="verify a signed checkpoint and its prefix in the log",
    )
    verify.add_argument("log", type=Path)
    verify.add_argument("--checkpoint", type=Path, required=True)
    verify.add_argument("--public-key", type=Path)
    verify.add_argument("--trust-store", type=Path)
    verify.add_argument("--log-id")

    verify_chain = subcommands.add_parser(
        "verify-chain", help="verify the complete log and optional pinned head",
    )
    verify_chain.add_argument("log", type=Path)
    verify_chain.add_argument("--expected-head")
    return parser


def _add_signer_options(parser):
    """Add log-label and Ed25519 signer arguments to a checkpoint subcommand."""
    parser.add_argument("log", type=Path)
    parser.add_argument("--log-id", required=True)
    parser.add_argument("--signing-key", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)


def _summary(checkpoint, records_count):
    """Return the non-secret JSON summary printed by checkpoint commands."""
    return {
        "entry_count": checkpoint.entry_count,
        "chain_head": checkpoint.chain_head,
        "issued_ns": checkpoint.issued_ns,
        "log_id": checkpoint.log_id,
        "signer_id": checkpoint.signer_id,
        "log_records": records_count,
        "verified": True,
    }


def _print_summary(checkpoint, records_count=0):
    """Print one stable JSON summary line."""
    print(json.dumps(_summary(checkpoint, records_count), sort_keys=True))


def _command_head(args):
    """Verify the log and print its current entry count and head."""
    records = audit.AuditLog(args.log).read_records()
    head = records[-1]["record_hash"] if records else audit.GENESIS_HASH
    print(json.dumps({"entry_count": len(records), "chain_head": head}, sort_keys=True))


def _signer(args):
    """Build one checkpoint signer descriptor from parsed arguments."""
    return audit.CheckpointSigner(args.log_id, args.signing_key, args.public_key)


def _command_init(args):
    """Create one signed genesis checkpoint for an absent empty log."""
    checkpoint = audit.initialize_checkpoint(args.log, args.checkpoint, _signer(args))
    _print_summary(checkpoint)


def _update_with_trust_store(args, signer):
    """Verify any existing checkpoint using a trust-store key before updating."""
    if not os.path.lexists(args.checkpoint) or args.trust_store is None:
        return None
    previous = audit.load_checkpoint(args.checkpoint)
    with trust.materialized_trusted_key(
        args.trust_store, previous.signer_id, allow_revoked=True,
    ) as key_path:
        return audit.update_checkpoint(
            args.log, args.checkpoint, signer, previous_public_key_path=key_path,
        )


def _command_checkpoint(args):
    """Verify prior checkpoint continuity, sign the current head and save it."""
    signer = _signer(args)
    result = _update_with_trust_store(args, signer)
    if result is None:
        result = audit.update_checkpoint(
            args.log, args.checkpoint, signer,
            previous_public_key_path=args.previous_public_key,
        )
    _print_summary(result, audit.verify_log_prefix(args.log, result))


def _verify_with_trust_store(args):
    """Verify a checkpoint using the enrolled signer key from a trust store."""
    checkpoint = audit.load_checkpoint(args.checkpoint)
    with trust.materialized_trusted_key(
        args.trust_store, checkpoint.signer_id, allow_revoked=True,
    ) as key_path:
        audit.verify_checkpoint(checkpoint, key_path, args.log_id)
    count = audit.verify_log_prefix(args.log, checkpoint)
    return checkpoint, count


def _command_verify(args):
    """Verify checkpoint signature, label and prefix inside the full log."""
    if (args.public_key is None) == (args.trust_store is None):
        raise ValueError("choose exactly one of --public-key or --trust-store")
    if args.trust_store is not None:
        checkpoint, count = _verify_with_trust_store(args)
    else:
        checkpoint = audit.verify_log_against_checkpoint(
            args.log, args.checkpoint, args.public_key, args.log_id,
        )
        count = audit.verify_log_prefix(args.log, checkpoint)
    _print_summary(checkpoint, count)


def _command_verify_chain(args):
    """Verify the full hash chain and optional externally pinned head."""
    records = audit.AuditLog(args.log).read_records()
    head = records[-1]["record_hash"] if records else audit.GENESIS_HASH
    audit.verify_chain(records, expected_head=args.expected_head)
    print(json.dumps({"entry_count": len(records), "chain_head": head}, sort_keys=True))


def main(argv=None):
    """Run one audit operation with concise diagnostics."""
    args = _build_parser().parse_args(argv)
    handlers = {
        "head": _command_head,
        "init": _command_init,
        "checkpoint": _command_checkpoint,
        "verify": _command_verify,
        "verify-chain": _command_verify_chain,
    }
    try:
        handlers[args.command](args)
    except (OSError, TypeError, ValueError) as error:
        print(f"nerfs-audit: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
