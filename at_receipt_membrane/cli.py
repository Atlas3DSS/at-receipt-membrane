"""Stdlib CLI for at-receipt-membrane: emit, append, verify, and verify-receipt."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .membrane import (
    append_ledger,
    emit_receipt,
    load_cartridge,
    loads_strict_json,
    read_bounded_stdin,
    read_safe_regular_bytes,
    serialize_receipt,
    verify_ledger,
    verify_receipt,
)


def _read_input_bytes(input_path: str) -> bytes:
    if input_path == "-":
        return read_bounded_stdin(sys.stdin.buffer)
    return read_safe_regular_bytes(input_path)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="at-receipt-membrane",
        description="Zero-data-dump single-item ATProto/MCP quarantine and <400 B receipt membrane.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_emit = sub.add_parser("emit", help="Quarantine one JSON record and emit a <400 B receipt")
    p_emit.add_argument("--cartridge", required=True, help="Path to pke-cartridge-v1 JSON")
    p_emit.add_argument("--input", default="-", help="Path to single record JSON, or '-' for stdin")

    p_app = sub.add_parser("append", help="Emit a receipt and append it to an append-only JSONL ledger")
    p_app.add_argument("--cartridge", required=True, help="Path to pke-cartridge-v1 JSON")
    p_app.add_argument("--input", default="-", help="Path to single record JSON, or '-' for stdin")
    p_app.add_argument("--ledger", required=True, help="Path to append-only JSONL ledger")

    p_ver = sub.add_parser("verify", help="Verify an append-only JSONL receipt ledger")
    p_ver.add_argument("--ledger", required=True, help="Path to JSONL ledger")
    p_ver.add_argument("--base-ledger", default="", help="Optional prior ledger snapshot for append-only prefix check")
    p_ver.add_argument("--base-git-ref", default="", help="Optional git ref for append-only prefix check")

    p_vr = sub.add_parser("verify-receipt", help="Verify one receipt JSON from file or stdin")
    p_vr.add_argument("--receipt", default="-", help="Path to receipt JSON, or '-' for stdin")

    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.cmd == "emit":
            cart = load_cartridge(Path(args.cartridge))
            receipt = emit_receipt(_read_input_bytes(args.input), cart)
            print(serialize_receipt(receipt))
            return 0
        if args.cmd == "append":
            cart = load_cartridge(Path(args.cartridge))
            receipt = emit_receipt(_read_input_bytes(args.input), cart)
            append_ledger(Path(args.ledger), receipt)
            print(serialize_receipt(receipt))
            return 0
        if args.cmd == "verify":
            res = verify_ledger(
                Path(args.ledger),
                base_ledger=Path(args.base_ledger) if args.base_ledger else None,
                base_git_ref=args.base_git_ref,
            )
            print(json.dumps(res, separators=(",", ":"), ensure_ascii=True))
            return 0
        if args.cmd == "verify-receipt":
            raw = _read_input_bytes(args.receipt)
            rec = verify_receipt(loads_strict_json(raw))
            print(serialize_receipt(rec))
            return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 2
