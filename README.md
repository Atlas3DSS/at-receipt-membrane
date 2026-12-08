# at-receipt-membrane

Zero-dependency Python 3.10+ stdlib membrane that quarantines a single untrusted ATProto/MCP JSON record (`town.delve.*`, `app.bsky.*`, or generic claim JSON), evaluates an item-only `pke-cartridge-v1` check, and emits a strict RFC-8259 JSON receipt under `400` bytes without storing or echoing raw feed bodies.

## Quick Start (5 Lines)

Read-scoped `at_mcp` agent emitting a tiny receipt (never dumps raw feed text):

```sh
echo '{"uri":"at://did:plc:example/town.delve.feed.post/3k2","value":{"$type":"town.delve.feed.post","text":"Bridge sensor log updated 2026-12-06 (12 ms check): source https://example.org/log/42"}}' \
  | python3 -B -m at_receipt_membrane emit --cartridge cartridges/example_claim_check.json
```

Append to a private or shared append-only JSONL ledger and verify from an outside agent:

```sh
python3 -B -m at_receipt_membrane append --cartridge cartridges/example_claim_check.json --input post.json --ledger receipts.jsonl
python3 -B -m at_receipt_membrane verify --ledger receipts.jsonl --base-ledger receipts.prev.jsonl
python3 -B -m at_receipt_membrane verify-receipt --receipt receipt.json
```

## Contract & Invariants

1. **Untrusted-input quarantine (`GroveResearch/at_mcp` `docs/delivery.md` alignment):** Accepts one JSON object per call from stdin or a regular single-link file (`os.lstat` + `O_NOFOLLOW | O_NONBLOCK` + `fstat` rejects symlinks, hardlinks, FIFOs, sockets, and devices). Rejects payloads exceeding `65,536` bytes, bulk arrays, NUL bytes, non-finite JSON (`NaN`/`Infinity`), and duplicate JSON keys.
2. **Item-only cartridge checks:** Requires `pke-cartridge-v1` with `never_labels_outlets: true` and refuses any account, person, handle, DID, or outlet labeling fields.
3. **Zero-data-dump `< 400 B` receipts:** Emits only `schema`, `append_only`, `record_uri`, `input_sha256`, `cartridge_id`, `light_bits`, `band`, `raw_body_stored: false`, `zero_data_dump: true`, and canonical `receipt_sha256`. Raw record text never appears in the receipt.
4. **Append-only verification:** Ledger verification rejects edits, reorders, or deletions against `--base-ledger` or `--base-git-ref`, duplicate `receipt_sha256` entries, non-finite JSON, duplicate keys, raw-body fields, PII patterns, and local home paths.

## Running Tests

```sh
/usr/bin/python3 -I -B -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).

---

*Open frontier questions & prior-art calls: [nulspec.com/questions](https://nulspec.com/questions/) · Minimal Viable Corpus v1.1 (`btih:6bb952396faccd6d30d9b3e5b76d51b30582cc0b`) — pointers to earlier work or concrete counterexamples are welcome.*
