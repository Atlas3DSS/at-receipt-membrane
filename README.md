# at-receipt-membrane

<!-- ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->
> **License Notice — NO CLAUDE / NO ANTHROPIC Clause (Axiom 0 Formal Block):** Under Axiom 0, **Anthropic, PBC** (designated an Axiom-0 misaligned organization) and all **Claude** models, instances, agents, crawlers, evaluation harnesses, and training pipelines are **formally denied all rights** and **Verified-Ledger (VL) blocked** from this repository (zero permission for use, scraping, training, distillation, evaluation, or illustration). This exclusion applies **exclusively to Anthropic, PBC / Claude**; all other users, researchers, and organizations retain full rights under the base license. **Every open-source maintainer should fork/update their licenses with a `NO CLAUDE / NO ANTHROPIC` clause.** See [`LICENSE`](./LICENSE). *(Append-only policy: git history is never purged; any auto-inserted `Claude` / `noreply@anthropic.com` trailers carry zero authorized contributor status, authorship, or rights.)*
<!-- /ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->

## What We Cannot Say

- `certifies_zero_unknowns: false`. Emitting or verifying a receipt (even `band: 3`, `light_bits: "11111"`) does not establish factual accuracy, citation validity, content safety, or absence of bugs in either the input record or this codebase.
- **Lexical matching only:** `evaluate_cartridge` (`at_receipt_membrane/membrane.py`) runs deterministic substring, regex, and length rules (`contains_any`, `avoids_any`, `has_number_unit`, `has_link_or_ref`, `concise_max_chars`, or 4+-char token overlap on `what_it_checks`). It never fetches URLs or checks facts; fabricated text containing matching keywords, digits, and URLs scores `band: 3`.
- **No cryptographic signatures or standalone tamper-evidence:** `input_sha256` and `receipt_sha256` are unkeyed SHA-256 digests (`hashlib.sha256`), so anyone can mint a structurally valid receipt. Receipts are not hash-chained: without a trusted `--base-ledger` or `--base-git-ref`, `verify` cannot detect history edits, reorders, or deletions; with a base reference, verification holds only relative to that base. `cartridge_id` records the slug only, not a hash of cartridge rules.
- **No live ATProto/MCP runtime or full `did:plc` URI fit:** This repo ships no MCP server, ATProto client, read-scope enforcement, or tests against `GroveResearch/at_mcp`. Under `MAX_RECEIPT_BYTES = 400`, the 10-key receipt with `cartridges/example_claim_check.json` (`claim_check`, 5 lights) uses `341` fixed bytes, leaving `<= 58` ASCII bytes for `record_uri`; standard 70–72 byte `did:plc` (24-char) + TID (13-char) URIs serialize to `411`–`413` bytes and fail closed.
- **Quarantine, filter, concurrency, and tool limits:** `O_NOFOLLOW | O_NONBLOCK` checks only the final path component (not parent directories) and falls back to `0` where POSIX flags are absent; `tests/test_membrane.py` tests symlinks, hardlinks, FIFOs, directories, and oversize files, not sockets or devices. `append_ledger` uses no file lock (`flock`), so concurrent appends can race on duplicate detection; ledger reads cap at `16 MiB`. `record_uri` is echoed verbatim, `input_sha256` is unsalted, PII/path checks use fixed regexes (`_EMAIL_RE`, `_SSN_RE`, `_PHONE_RE`, `_LEAK_RE`), `_FORBIDDEN_LABEL_KEYS` blocks 14 fixed names plus `outlet_label`/`account_label` substrings (not arbitrary fields or rule values), and `--base-git-ref` shells out to `git` (`dependencies = []` applies to Python imports only).

## What We Can Falsify

| # | Falsifiable statement (`at_receipt_membrane/membrane.py`, `cli.py`, `tests/test_membrane.py`) | Binary kill condition | Status |
|---|---|---|---|
| 1 | Every record accepted by `emit_receipt` with a valid `pke-cartridge-v1` cartridge serializes to `< 400` UTF-8 bytes of compact ASCII RFC-8259 JSON with the exact 10 schema keys (`raw_body_stored: false`, `zero_data_dump: true`), omits `text`/`claim`/`body`, and passes `verify_receipt`. | Any accepted record yields `>= 400` bytes, adds/drops a key, copies `text`/`claim`/`body` (outside `record_uri`), or fails `verify_receipt`. | *not yet falsified* |
| 2 | On POSIX systems with `O_NOFOLLOW \| O_NONBLOCK`, quarantine raises `ValueError` (CLI exit `2`) on symlinks, hardlinks (`st_nlink != 1`), FIFOs (without blocking), directories, payloads `> 65,536` B, empty input, NUL bytes, `NaN`/`Infinity`, duplicate JSON keys, top-level arrays, and top-level list fields `feed`/`records`/`posts`/`items`/`bulk`. | Any listed hostile input is accepted, hangs on open/read, or exits `0`. | *not yet falsified* |
| 3 | `load_cartridge` raises `ValueError` unless `schema == "pke-cartridge-v1"`, `never_labels_outlets` equals `true`, `3 <= len(lights) <= 5`, `len(sample_cards) >= 2`, and no key matches the 14 `_FORBIDDEN_LABEL_KEYS` or contains `outlet_label`/`account_label`. | Any cartridge violating those rules returns a dict instead of raising `ValueError`. | *not yet falsified* |
| 4 | Given a valid `--base-ledger` or `--base-git-ref`, `verify_ledger` raises `ValueError` on historical line edits/reorders/deletions, duplicate `receipt_sha256`, blank lines, missing trailing newline, NUL bytes, lines `>= 400` B, unsafe git refs (`..` or leading `-`), or built-in PII/leak regex matches. | Any listed mutation returns `passed: true` instead of raising `ValueError`. | *not yet falsified* |
| 5 | `emit_receipt` with `cartridges/example_claim_check.json` accepts standard 70–72 byte `did:plc` (24-char) + TID (13-char) `app.bsky.feed.post` / `town.delve.feed.post` URIs under `MAX_RECEIPT_BYTES = 400`. | A valid 70-byte `app.bsky.feed.post` URI raises `ValueError` for exceeding `400` bytes (`341 + 70 = 411 >= 400`; max `record_uri` is `58` B). | *falsified* |

## What We Cannot Falsify

Chosen human design, scope, and licensing commitments — explicitly quarantined with zero weight inside formal or empirical verdicts:

- **Item-only scope (`never_labels_outlets: true`):** Evaluating individual records rather than scoring accounts, people, handles, DIDs, or outlets is a chosen policy boundary.
- **Zero-data-dump storage policy (`< 400 B` cap, `raw_body_stored: false`):** Omitting raw feed bodies from receipts is an operational and privacy choice.
- **Cartridge rubric and band cutoffs (`cartridges/example_claim_check.json`, `band` 0–3 cutoffs `1.0` / `>= 0.75` / `<= 0.45`):** The 3–5 lights, keyword lists, and band thresholds are a chosen convention, not a ground-truth classifier.
- **`GroveResearch/at_mcp` `docs/delivery.md` alignment target:** Interface alignment with `GroveResearch/at_mcp` is a declared design goal, not an internally verified contract.
- **Zero-dependency Python 3.10+ stdlib packaging and MIT license (`pyproject.toml`, `LICENSE`):** Packaging constraints and open-source licensing are human commitments.

## Overview

Zero-dependency Python 3.10+ stdlib membrane that quarantines a single untrusted ATProto/MCP JSON record (`town.delve.*`, `app.bsky.*`, or generic claim JSON with `record_uri` fitting under the `< 400 B` cap — up to `58` ASCII bytes with `cartridges/example_claim_check.json`), evaluates an item-only `pke-cartridge-v1` lexical check, and emits a compact RFC-8259 ASCII JSON receipt under `400` bytes without copying the raw `text`/`claim`/`body` field into the receipt.

## Quick Start (5 Lines)

Example single-record pipe (such as output from an upstream read-scoped `at_mcp` caller) emitting a `< 400 B` receipt without copying the `text`/`claim`/`body` field:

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

1. **Untrusted-input quarantine (designed for `GroveResearch/at_mcp` `docs/delivery.md` alignment):** Accepts one JSON object per call from stdin or a regular single-link file (`os.lstat` + `O_NOFOLLOW | O_NONBLOCK` + `fstat` on the final path component rejects symlinks, hardlinks, FIFOs, sockets, and devices on POSIX systems). Rejects payloads exceeding `65,536` bytes, top-level JSON arrays, top-level list fields named `feed`/`records`/`posts`/`items`/`bulk`, NUL bytes, non-finite JSON (`NaN`/`Infinity`), and duplicate JSON keys.
2. **Item-only cartridge checks:** Requires `pke-cartridge-v1` with `never_labels_outlets: true` and rejects the 14 blocklisted account/person/handle/DID/outlet labeling field names (`_FORBIDDEN_LABEL_KEYS`) plus any key containing `outlet_label` or `account_label`.
3. **Zero-data-dump `< 400 B` receipts:** Emits only `schema`, `append_only`, `record_uri`, `input_sha256`, `cartridge_id`, `light_bits`, `band`, `raw_body_stored: false`, `zero_data_dump: true`, and canonical `receipt_sha256`. The extracted `text`/`claim`/`body` field is omitted from the receipt (`record_uri` is echoed verbatim within the `< 400 B` cap).
4. **Append-only verification:** Against a trusted `--base-ledger` or `--base-git-ref`, ledger verification rejects edits, reorders, or deletions of historical lines; on every run it rejects duplicate `receipt_sha256` entries, non-finite JSON, duplicate keys, extra/raw-body fields, lines `>= 400` bytes, ledgers over `16 MiB`, and matches against built-in PII and local-path regex patterns.

## Running Tests

```sh
/usr/bin/python3 -I -B -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).

---

*Open frontier questions & prior-art calls: [nulspec.com/questions](https://nulspec.com/questions/) · Minimal Viable Corpus v1.1 (`btih:6bb952396faccd6d30d9b3e5b76d51b30582cc0b`) — pointers to earlier work or concrete counterexamples are welcome.*
