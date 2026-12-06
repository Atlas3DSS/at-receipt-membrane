"""Zero-mock, zero-pragma test suite (including hostile quarantine & append-only checks) for at-receipt-membrane."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from at_receipt_membrane import (
    MAX_PAYLOAD_BYTES,
    MAX_RECEIPT_BYTES,
    RECEIPT_SCHEMA,
    append_ledger,
    cli,
    emit_receipt,
    evaluate_cartridge,
    load_cartridge,
    loads_strict_json,
    parse_single_record,
    read_bounded_stdin,
    read_safe_regular_bytes,
    serialize_receipt,
    verify_ledger,
    verify_receipt,
)

EXAMPLE_CARTRIDGE = REPO_ROOT / "cartridges" / "example_claim_check.json"


def _make_delve_post(text: str, rkey: str = "3k2abc") -> bytes:
    payload = {
        "uri": f"at://did:plc:example123/town.delve.feed.post/{rkey}",
        "value": {
            "$type": "town.delve.feed.post",
            "text": text,
            "createdAt": "2026-12-06T19:00:00Z",
        },
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


class TestAtReceiptMembrane(unittest.TestCase):
    def test_emit_delve_bsky_and_generic_under_400_bytes_zero_raw_body(self) -> None:
        cart = load_cartridge(EXAMPLE_CARTRIDGE)
        secret_body = "UNIQUE_RAW_BODY_CANARY_987654 Updated bridge log 2026-12-06 (12 ms check): source https://example.org/log/42"
        raw = _make_delve_post(secret_body)

        rec = emit_receipt(raw, cart)
        line = serialize_receipt(rec)
        self.assertLess(len(line.encode("utf-8")), MAX_RECEIPT_BYTES)
        self.assertEqual(rec["schema"], RECEIPT_SCHEMA)
        self.assertTrue(rec["append_only"])
        self.assertFalse(rec["raw_body_stored"])
        self.assertTrue(rec["zero_data_dump"])
        self.assertEqual(rec["light_bits"], "11111")
        self.assertEqual(rec["band"], 3)
        self.assertNotIn("UNIQUE_RAW_BODY_CANARY_987654", line)
        self.assertNotIn("bridge", line)
        self.assertEqual(verify_receipt(rec)["receipt_sha256"], rec["receipt_sha256"])

        # app.bsky.feed.post (band 2: rush bait + low lights)
        bsky_raw = json.dumps(
            {
                "uri": "at://did:plc:example123/app.bsky.feed.post/3k2rush",
                "value": {
                    "$type": "app.bsky.feed.post",
                    "text": "Urgent leak!! Share before deleted, shocking secret!!",
                },
            }
        ).encode("utf-8")
        bsky_rec = emit_receipt(bsky_raw, cart)
        self.assertEqual(bsky_rec["band"], 2)
        self.assertLess(len(serialize_receipt(bsky_rec).encode("utf-8")), MAX_RECEIPT_BYTES)

        # Generic URN claim JSON with band 0 (4/5 lights, no rush) and band 1 (missing details)
        gen_b0 = json.dumps(
            {
                "record_uri": "urn:claim:2026:bridge-04",
                "claim": "Updated bridge note on 2026-12-06 (12 ms check), no link attached yet.",
            }
        ).encode("utf-8")
        self.assertEqual(emit_receipt(gen_b0, cart)["band"], 0)

        gen_b1 = json.dumps({"uri": "urn:claim:2026:note-05", "body": "Just a short note."}).encode("utf-8")
        self.assertEqual(emit_receipt(gen_b1, cart)["band"], 1)

        # Rule-free pke-cartridge-v1 compatibility + '$' number_unit rule
        no_rule_cart = load_cartridge(
            {
                "schema": "pke-cartridge-v1",
                "id": "simple_check",
                "name": "Simple Check",
                "tagline": "Minimal rule-free check",
                "never_labels_outlets": True,
                "lights": [
                    {"id": "l1", "label": "Price", "what_it_checks": "Lists dollar price.", "rule": {"type": "has_number_unit", "value": "$"}},
                    {"id": "l2", "label": "Source", "what_it_checks": "Provides source evidence clearly."},
                    {"id": "l3", "label": "Count", "what_it_checks": "Has digits.", "rule": {"type": "has_number_unit", "value": ""}},
                ],
                "sample_cards": [
                    {"card_id": "s1", "text": "a", "band": 3, "summary": "ok", "lights_on": [True, True, True]},
                    {"card_id": "s2", "text": "b", "band": 1, "summary": "no", "lights_on": [False, False, False]},
                ],
            }
        )
        bits_ok, band_ok = evaluate_cartridge(no_rule_cart, "Source evidence priced at $42 today.")
        self.assertEqual((bits_ok, band_ok), ("111", 3))
        bits_no_num, _ = evaluate_cartridge(no_rule_cart, "No digits here at all.")
        self.assertEqual(bits_no_num, "000")
        bits_no_unit, _ = evaluate_cartridge(no_rule_cart, "Number 42 without currency symbol.")
        self.assertEqual(bits_no_unit, "001")

    def test_hostile_cartridge_outlet_labels_and_schema_rejections(self) -> None:
        base = load_cartridge(EXAMPLE_CARTRIDGE)

        for bad_mut in (
            lambda c: c.__setitem__("never_labels_outlets", False),
            lambda c: c.__setitem__("never_labels_outlets", 1),
            lambda c: c.__setitem__("outlet_labels", {"news.example": "bad"}),
            lambda c: c.__setitem__("account_labels", ["did:plc:x"]),
            lambda c: c["lights"][0].__setitem__("outlet_label_rule", "ban"),
            lambda c: c.__setitem__("schema", "wrong-v1"),
            lambda c: c.__setitem__("id", "Bad Slug!"),
            lambda c: c.__setitem__("lights", c["lights"][:2]),
            lambda c: c["lights"][0].__setitem__("label", 123),
            lambda c: c.__setitem__("sample_cards", c["sample_cards"][:1]),
            lambda c: c["sample_cards"][0].__setitem__("band", True),
            lambda c: c["sample_cards"][0].__setitem__("lights_on", [True]),
        ):
            copy_c = json.loads(json.dumps(base))
            bad_mut(copy_c)
            with self.assertRaises(ValueError):
                load_cartridge(copy_c)

        with self.assertRaises(ValueError):
            load_cartridge([])  # type: ignore[arg-type]

        bad_rule_c = json.loads(json.dumps(base))
        bad_rule_c["lights"][0]["rule"] = {"type": "eval_code", "value": "x"}
        with self.assertRaises(ValueError):
            evaluate_cartridge(load_cartridge(bad_rule_c), "hello")

    def test_hostile_quarantine_fifo_symlink_hardlink_oversize_bulk_and_dup_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="at_mem_hostile_") as td:
            root = Path(td)
            reg = root / "ok.json"
            reg.write_bytes(_make_delve_post("Updated bridge 2026-12-06 10 ms source https://example.org/1"))

            # Symlink rejected
            sym = root / "sym.json"
            os.symlink(reg, sym)
            with self.assertRaises(ValueError):
                read_safe_regular_bytes(sym)

            # Hardlink rejected (st_nlink == 2)
            hl = root / "hard.json"
            os.link(reg, hl)
            try:
                with self.assertRaises(ValueError):
                    read_safe_regular_bytes(hl)
            finally:
                hl.unlink()

            # Named-pipe FIFO rejected immediately (must NOT hang!)
            fifo = root / "pipe.json"
            os.mkfifo(fifo)
            t0 = time.monotonic()
            with self.assertRaises(ValueError):
                read_safe_regular_bytes(fifo)
            self.assertLess(time.monotonic() - t0, 1.0)

            # Directory rejected
            with self.assertRaises(ValueError):
                read_safe_regular_bytes(root)

            # Oversize file (>64KiB) rejected
            big = root / "big.json"
            big.write_bytes(b" " * (MAX_PAYLOAD_BYTES + 1))
            with self.assertRaises(ValueError):
                read_safe_regular_bytes(big)

            # Oversize & empty stdin rejected
            with self.assertRaises(ValueError):
                read_bounded_stdin(io.BytesIO(b""))
            with self.assertRaises(ValueError):
                read_bounded_stdin(io.BytesIO(b"a" * (MAX_PAYLOAD_BYTES + 1)))
            self.assertEqual(read_bounded_stdin(io.BytesIO(b"{}")), b"{}")

        # Strict RFC-8259 JSON rejections: empty, NUL, NaN, Infinity, duplicate keys
        for bad_raw in (
            b"",
            b'{"a":1}\x00',
            b'{"a":NaN}',
            b'{"a":Infinity}',
            b'{"a":1,"a":2}',
            b'{"outer":{"k":1,"k":2}}',
        ):
            with self.assertRaises(ValueError):
                loads_strict_json(bad_raw)

        # Oversize raw, bulk array, bulk feed key, bad URI, bad $type, empty text
        for bad_rec in (
            b"x" * (MAX_PAYLOAD_BYTES + 1),
            b'[{"uri":"at://did:plc:x/town.delve.feed.post/1","text":"hi"}]',
            b'{"uri":"at://did:plc:x/town.delve.feed.post/1","feed":[{"text":"hi"}]}',
            b'{"uri":"http://not-atproto.example/1","text":"hi"}',
            b'{"uri":"at://did:plc:x/town.delve.feed.post/1","value":{"$type":"evil.dump.bulk","text":"hi"}}',
            b'{"uri":"at://did:plc:x/town.delve.feed.post/1","value":{"$type":"town.delve.feed.post","text":"   "}}',
        ):
            with self.assertRaises(ValueError):
                parse_single_record(bad_rec)

    def test_hostile_receipt_tampering_raw_body_pii_and_size_cap(self) -> None:
        cart = load_cartridge(EXAMPLE_CARTRIDGE)
        rec = emit_receipt(_make_delve_post("Updated bridge 2026-12-06 10 ms source https://example.org/1"), cart)

        # Oversize record_uri pushes receipt >= 400 B -> rejected
        long_uri_raw = json.dumps(
            {
                "uri": "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/town.delve.feed.post/3k2longrkey999",
                "text": "Updated bridge 2026-12-06 10 ms source https://example.org/1",
            }
        ).encode("utf-8")
        with self.assertRaises(ValueError):
            emit_receipt(long_uri_raw, cart)

        # Non-dict, extra raw body key, bad schema, bad flags, bad URI, bad hashes, bad bits, bad band, bad checksum
        with self.assertRaises(ValueError):
            verify_receipt(["not-a-dict"])

        for bad_mut in (
            lambda r: r.__setitem__("raw_text", "leaked body"),
            lambda r: r.__setitem__("schema", "wrong"),
            lambda r: r.__setitem__("append_only", False),
            lambda r: r.__setitem__("raw_body_stored", True),
            lambda r: r.__setitem__("zero_data_dump", False),
            lambda r: r.__setitem__("record_uri", "bad uri with spaces"),
            lambda r: r.__setitem__("input_sha256", "nothex"),
            lambda r: r.__setitem__("cartridge_id", "BAD!"),
            lambda r: r.__setitem__("light_bits", "10211"),
            lambda r: r.__setitem__("band", True),
            lambda r: r.__setitem__("band", 4),
            lambda r: r.__setitem__("receipt_sha256", "nothex"),
            lambda r: r.__setitem__("receipt_sha256", "0" * 64),
        ):
            bad = dict(rec)
            bad_mut(bad)
            with self.assertRaises(ValueError):
                verify_receipt(bad)

        # Leak / PII inside record_uri (even with valid recomputed checksum) rejected
        leak_home_uri = "urn:local:/ho" + "me/alice/secret"
        with self.assertRaises(ValueError):
            emit_receipt(json.dumps({"uri": leak_home_uri, "text": "hello"}).encode("utf-8"), cart)

        email_uri = "urn:user:alice@example.com"
        with self.assertRaises(ValueError):
            emit_receipt(json.dumps({"uri": email_uri, "text": "hello"}).encode("utf-8"), cart)

    def test_append_only_ledger_verify_and_git_ref_protection(self) -> None:
        cart = load_cartridge(EXAMPLE_CARTRIDGE)
        r1 = emit_receipt(_make_delve_post("Updated bridge 2026-12-06 10 ms source https://example.org/1", "3k2a"), cart)
        r2 = emit_receipt(_make_delve_post("Urgent leak!! Share before deleted!", "3k2b"), cart)

        with tempfile.TemporaryDirectory(prefix="at_mem_ledger_") as td:
            root = Path(td)
            ledger = root / "receipts.jsonl"
            base = root / "receipts.base.jsonl"

            # Append receipt 1, snapshot base, append receipt 2
            append_ledger(ledger, r1)
            base.write_bytes(ledger.read_bytes())
            append_ledger(ledger, r2)

            ver = verify_ledger(ledger, base_ledger=base)
            self.assertTrue(ver["passed"])
            self.assertEqual(ver["receipts_verified"], 2)
            self.assertLess(ver["max_receipt_bytes"], MAX_RECEIPT_BYTES)
            self.assertTrue(ver["append_only_prefix_checked"])

            # Duplicate receipt rejected on append
            with self.assertRaises(ValueError):
                append_ledger(ledger, r2)

            # Historical line edit rejected
            edited = root / "edited.jsonl"
            lines = ledger.read_text(encoding="utf-8").splitlines()
            edited.write_text("\n".join([lines[1], lines[0]]) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_ledger(edited, base_ledger=base)

            # Historical line deletion rejected
            deleted = root / "deleted.jsonl"
            deleted.write_text(lines[0] + "\n", encoding="utf-8")
            full_base = root / "full.base.jsonl"
            full_base.write_bytes(ledger.read_bytes())
            with self.assertRaises(ValueError):
                verify_ledger(deleted, base_ledger=full_base)

            # Duplicate line inside ledger rejected
            dup = root / "dup.jsonl"
            dup.write_text(lines[0] + "\n" + lines[0] + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_ledger(dup)

            # Empty & blank-line & leak-line ledgers rejected
            empty = root / "empty.jsonl"
            empty.write_text("", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_ledger(empty)

            blank = root / "blank.jsonl"
            blank.write_text(lines[0] + "\n\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_ledger(blank)
            with self.assertRaises(ValueError):
                append_ledger(blank, r2)

            leak_ln = root / "leak.jsonl"
            leak_ln.write_text(lines[0].replace("example123", "555-123-4567") + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_ledger(leak_ln)

            # Append via symlink rejected
            sym_l = root / "sym_ledger.jsonl"
            os.symlink(ledger, sym_l)
            with self.assertRaises(ValueError):
                append_ledger(sym_l, r1)

            # Missing trailing newline, whitespace-padded >=400 B line, NUL byte in ledger, and bad git refs rejected
            no_nl = root / "no_nl.jsonl"
            no_nl.write_text(lines[0], encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_ledger(no_nl)

            padded = root / "padded.jsonl"
            padded.write_text(lines[0] + (" " * 100) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_ledger(padded)

            nul_ledger = root / "nul.jsonl"
            nul_ledger.write_bytes(lines[0].encode("utf-8") + b"\x00\n")
            with self.assertRaises(ValueError):
                verify_ledger(nul_ledger)

            with self.assertRaises(ValueError):
                verify_ledger(ledger, base_ledger=base, base_git_ref="HEAD")
            with self.assertRaises(ValueError):
                verify_ledger(ledger, base_git_ref="--output=/tmp/x")
            with self.assertRaises(ValueError):
                verify_ledger(ledger, base_git_ref="HEAD..main")

            # Direct dict cartridge with non-finite float rejected
            nan_cart = json.loads(EXAMPLE_CARTRIDGE.read_text(encoding="utf-8"))
            nan_cart["extra_num"] = float("nan")
            with self.assertRaises(ValueError):
                load_cartridge(nan_cart)

            # Git --base-git-ref verification inside an isolated temp git repo
            git_dir = root / "git_test"
            git_dir.mkdir()
            g_ledger = git_dir / "receipts.jsonl"
            append_ledger(g_ledger, r1)
            subprocess.run(["git", "-C", str(git_dir), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(git_dir), "add", "receipts.jsonl"], check=True, capture_output=True)
            subprocess.run(
                [
                    "git", "-C", str(git_dir),
                    "-c", "user.name=Test", "-c", "user.email=test@example.org",
                    "commit", "-m", "base",
                ],
                check=True,
                capture_output=True,
            )
            append_ledger(g_ledger, r2)
            gv = verify_ledger(g_ledger, base_git_ref="HEAD")
            self.assertTrue(gv["passed"])
            self.assertEqual(gv["receipts_verified"], 2)

    def test_cli_end_to_end_emit_append_verify_and_errors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="at_mem_cli_") as td:
            root = Path(td)
            inp = root / "post.json"
            inp.write_bytes(_make_delve_post("Updated bridge 2026-12-06 12 ms source https://example.org/log/42", "3k2cli"))
            ledger = root / "ledger.jsonl"
            rec_file = root / "receipt.json"

            # File-based emit, append, verify, verify-receipt via CLI main()
            buf_out = io.StringIO()
            old_stdout = sys.stdout
            try:
                sys.stdout = buf_out
                self.assertEqual(cli.main(["emit", "--cartridge", str(EXAMPLE_CARTRIDGE), "--input", str(inp)]), 0)
            finally:
                sys.stdout = old_stdout
            emitted_line = buf_out.getvalue().strip()
            self.assertLess(len(emitted_line.encode("utf-8")), MAX_RECEIPT_BYTES)
            rec_file.write_text(emitted_line + "\n", encoding="utf-8")

            buf_out = io.StringIO()
            try:
                sys.stdout = buf_out
                self.assertEqual(
                    cli.main(["append", "--cartridge", str(EXAMPLE_CARTRIDGE), "--input", str(inp), "--ledger", str(ledger)]),
                    0,
                )
                self.assertEqual(cli.main(["verify", "--ledger", str(ledger)]), 0)
                self.assertEqual(cli.main(["verify-receipt", "--receipt", str(rec_file)]), 0)
            finally:
                sys.stdout = old_stdout

            # CLI error path returns exit 2 cleanly
            buf_err = io.StringIO()
            old_stderr = sys.stderr
            try:
                sys.stderr = buf_err
                self.assertEqual(cli.main(["verify", "--ledger", str(root / "missing.jsonl")]), 2)
            finally:
                sys.stderr = old_stderr
            self.assertIn("ERROR:", buf_err.getvalue())

            # Subprocess isolated stdin pipe (`python3 -I -B`)
            proc2 = subprocess.run(
                [
                    sys.executable, "-I", "-B", "-c",
                    f"import sys; sys.path.insert(0, {str(REPO_ROOT)!r}); from at_receipt_membrane.cli import main; raise SystemExit(main(['emit', '--cartridge', {str(EXAMPLE_CARTRIDGE)!r}]))",
                ],
                input=_make_delve_post("Updated bridge 2026-12-06 12 ms source https://example.org/log/99", "3k2sub"),
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr.decode("utf-8", errors="ignore"))
            sub_line = proc2.stdout.decode("utf-8").strip()
            self.assertLess(len(sub_line.encode("utf-8")), MAX_RECEIPT_BYTES)
            self.assertEqual(verify_receipt(loads_strict_json(sub_line.encode("utf-8")))["band"], 3)


if __name__ == "__main__":
    unittest.main()
