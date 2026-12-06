"""Zero-data-dump single-item ATProto/MCP quarantine, item-only PKE evaluator, and append-only receipt ledger.

Pure Python 3.10+ standard library. Zero raw feed text is stored or echoed in output receipts.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import subprocess
from pathlib import Path
from typing import Any, BinaryIO

RECEIPT_SCHEMA = "at-receipt-membrane-v1"
CARTRIDGE_SCHEMA = "pke-cartridge-v1"
MAX_PAYLOAD_BYTES = 65536
MAX_RECEIPT_BYTES = 400

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_LIGHT_BITS_RE = re.compile(r"^[01]{3,5}$")
_RECORD_URI_RE = re.compile(
    r"^(?:at://[A-Za-z0-9._:%-]+/[A-Za-z0-9._-]+/[A-Za-z0-9._~-]+|urn:[a-z0-9][a-z0-9-]{0,31}:[A-Za-z0-9._:/-]+)$"
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")
_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/^~@{}-]{0,127}$")
_LEAK_RE = re.compile(
    r"(?:/ho" + r"me/|/mn" + r"t/|/Us" + r"ers/|GPU-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-)"
)

_RECEIPT_KEYS = frozenset(
    {
        "schema",
        "append_only",
        "record_uri",
        "input_sha256",
        "cartridge_id",
        "light_bits",
        "band",
        "raw_body_stored",
        "zero_data_dump",
        "receipt_sha256",
    }
)
_FORBIDDEN_LABEL_KEYS = frozenset(
    {
        "account_labels",
        "outlet_labels",
        "author_labels",
        "person_labels",
        "did_labels",
        "handle_labels",
        "domain_labels",
        "outlet_scores",
        "account_scores",
        "label_outlets",
        "label_accounts",
        "target_accounts",
        "blocklist",
        "allowlist",
    }
)
_BULK_KEYS = frozenset({"feed", "records", "posts", "items", "bulk"})


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _reject_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token!r}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key rejected: {k!r}")
        out[k] = v
    return out


def _assert_finite(obj: Any) -> None:
    if isinstance(obj, float) and not math.isfinite(obj):
        raise ValueError(f"Non-finite float rejected: {obj!r}")
    if isinstance(obj, dict):
        for v in obj.values():
            _assert_finite(v)
    elif isinstance(obj, list):
        for v in obj:
            _assert_finite(v)


def loads_strict_json(raw: bytes) -> Any:
    """Parse strict RFC-8259 UTF-8 JSON, rejecting NUL bytes, NaN/Inf, and duplicate keys."""
    if not raw:
        raise ValueError("Empty JSON payload rejected")
    if b"\x00" in raw:
        raise ValueError("NUL byte in JSON payload rejected")
    text = raw.decode("utf-8", errors="strict")
    obj = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_reject_duplicate_keys)
    _assert_finite(obj)
    return obj


def read_safe_regular_bytes(path: str | Path, *, max_bytes: int = MAX_PAYLOAD_BYTES) -> bytes:
    """Quarantined file read: lstat + O_NOFOLLOW|O_NONBLOCK + fstat S_ISREG & st_nlink==1 + size bound."""
    p = Path(path)
    st_l = os.lstat(p)
    if not stat.S_ISREG(st_l.st_mode):
        raise ValueError(f"Non-regular file or symlink rejected: {p.name}")
    if st_l.st_nlink != 1:
        raise ValueError(f"Hard-linked file rejected (st_nlink={st_l.st_nlink}): {p.name}")
    if st_l.st_size > max_bytes:
        raise ValueError(f"Payload exceeds {max_bytes}-byte quarantine limit: {st_l.st_size}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(p), flags)
    try:
        st_f = os.fstat(fd)
        if not stat.S_ISREG(st_f.st_mode) or st_f.st_nlink != 1 or (st_f.st_dev, st_f.st_ino) != (st_l.st_dev, st_l.st_ino):
            raise ValueError(f"Unsafe descriptor rejected by fstat: {p.name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(16384, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Payload exceeds {max_bytes}-byte quarantine limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_bounded_stdin(stream: BinaryIO, *, max_bytes: int = MAX_PAYLOAD_BYTES) -> bytes:
    """Read at most max_bytes from a binary stream, failing closed on empty or oversized dumps."""
    raw = stream.read(max_bytes + 1)
    if not raw:
        raise ValueError("Empty stdin payload rejected")
    if len(raw) > max_bytes:
        raise ValueError(f"Stdin payload exceeds {max_bytes}-byte quarantine limit")
    return raw


def _reject_forbidden_label_keys(obj: Any) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in _FORBIDDEN_LABEL_KEYS or "outlet_label" in kl or "account_label" in kl:
                raise ValueError(f"Forbidden account/outlet labeling field rejected: {k!r}")
            _reject_forbidden_label_keys(v)
    elif isinstance(obj, list):
        for item in obj:
            _reject_forbidden_label_keys(item)


def load_cartridge(path_or_obj: str | Path | dict[str, Any]) -> dict[str, Any]:
    """Load and validate a pke-cartridge-v1 JSON cartridge (item-only, never_labels_outlets==true)."""
    if isinstance(path_or_obj, (str, Path)):
        raw = read_safe_regular_bytes(path_or_obj, max_bytes=MAX_PAYLOAD_BYTES)
        data = loads_strict_json(raw)
    else:
        data = path_or_obj
    if not isinstance(data, dict):
        raise ValueError("Cartridge must be a JSON object")
    _assert_finite(data)
    _reject_forbidden_label_keys(data)
    if data.get("schema") != CARTRIDGE_SCHEMA:
        raise ValueError(f"Unsupported cartridge schema: {data.get('schema')!r}")
    if data.get("never_labels_outlets") is not True:
        raise ValueError("Cartridge invariant failed: never_labels_outlets must be true")
    cid = data.get("id")
    if not isinstance(cid, str) or _SLUG_RE.fullmatch(cid) is None:
        raise ValueError(f"Invalid cartridge id: {cid!r}")
    lights = data.get("lights")
    if not isinstance(lights, list) or not (3 <= len(lights) <= 5):
        raise ValueError("Cartridge lights must contain 3 to 5 entries")
    for lt in lights:
        if not isinstance(lt, dict) or not isinstance(lt.get("label"), str) or not isinstance(lt.get("what_it_checks"), str):
            raise ValueError("Each cartridge light must define string label and what_it_checks")
    cards = data.get("sample_cards")
    if not isinstance(cards, list) or len(cards) < 2:
        raise ValueError("Cartridge must define at least 2 sample_cards")
    for card in cards:
        if not isinstance(card, dict) or not _is_strict_int(card.get("band")) or not (0 <= card["band"] <= 3):
            raise ValueError("Cartridge sample_card band must be strict integer 0..3")
        lon = card.get("lights_on")
        if not isinstance(lon, list) or len(lon) != len(lights) or not all(isinstance(x, bool) for x in lon):
            raise ValueError("Cartridge sample_card lights_on must be booleans matching lights length")
    return data


def parse_single_record(raw: bytes) -> tuple[str, str, str]:
    """Quarantine one ATProto/MCP JSON record -> (record_uri, item_text, input_sha256)."""
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise ValueError(f"Payload exceeds {MAX_PAYLOAD_BYTES}-byte quarantine limit")
    obj = loads_strict_json(raw)
    if not isinstance(obj, dict):
        raise ValueError("Bulk array or non-object payload rejected; expected one JSON record")
    for bk in _BULK_KEYS:
        if bk in obj and isinstance(obj[bk], list):
            raise ValueError(f"Bulk feed array field rejected: {bk!r}")

    uri = obj.get("uri") or obj.get("record_uri")
    if not isinstance(uri, str) or _RECORD_URI_RE.fullmatch(uri) is None:
        raise ValueError(f"Invalid or missing ATProto/URN record_uri: {uri!r}")

    val = obj.get("value")
    if isinstance(val, dict):
        rec_type = val.get("$type", "")
        if rec_type and not (rec_type.startswith("town.delve.") or rec_type.startswith("app.bsky.")):
            raise ValueError(f"Unsupported ATProto record $type: {rec_type!r}")
        text = val.get("text")
    else:
        text = obj.get("text") if "text" in obj else (obj.get("claim") if "claim" in obj else obj.get("body"))

    if not isinstance(text, str) or not text.strip():
        raise ValueError("Record must contain non-empty string text/claim/body")
    input_sha256 = hashlib.sha256(raw).hexdigest()
    return uri, text, input_sha256


def _eval_light(light: dict[str, Any], text: str) -> tuple[bool, bool]:
    low = text.lower()
    rule = light.get("rule")
    if not isinstance(rule, dict):
        tokens = [w for w in re.findall(r"[a-z0-9]{4,}", light["what_it_checks"].lower())]
        return (any(t in low for t in tokens) if tokens else bool(text.strip())), False

    rtype = rule.get("type", "")
    rval = str(rule.get("value", ""))
    terms = [t.strip() for t in rval.split(",") if t.strip()]

    if rtype == "contains_any":
        return any(t.lower() in low for t in terms), False
    if rtype == "avoids_any":
        hit = any(t.lower() in low for t in terms)
        return (not hit), hit
    if rtype == "has_number_unit":
        if not re.search(r"\d", text):
            return False, False
        for u in terms:
            ul = u.lower()
            if ul == "$" and re.search(r"\$\s?\d", text):
                return True, False
            if re.search(rf"\d[\d.,\-\s]{{0,6}}{re.escape(ul)}", text, flags=re.IGNORECASE) or ul in low:
                return True, False
        return (not terms), False
    if rtype == "has_link_or_ref":
        if re.search(r"https?://\S+|www\.\S+", text, flags=re.IGNORECASE):
            return True, False
        return any(t.lower() in low for t in terms), False
    if rtype == "concise_max_chars":
        limit = max(40, int(rval)) if rval.isdigit() else 280
        return (0 < len(text.strip()) <= limit), False
    raise ValueError(f"Unsupported light rule type: {rtype!r}")


def evaluate_cartridge(cartridge: dict[str, Any], text: str) -> tuple[str, int]:
    """Evaluate an item-only cartridge on a single record text -> (light_bits, band 0..3)."""
    bits: list[str] = []
    avoid_tripped = False
    for light in cartridge["lights"]:
        passed, flagged = _eval_light(light, text)
        bits.append("1" if passed else "0")
        avoid_tripped = avoid_tripped or flagged

    on_count = bits.count("1")
    total = len(bits)
    if on_count == total:
        band = 3
    elif on_count / total >= 0.75 and not avoid_tripped:
        band = 0
    elif avoid_tripped and on_count / total <= 0.45:
        band = 2
    else:
        band = 1
    return "".join(bits), band


def _compute_receipt_sha256(receipt_body: dict[str, Any]) -> str:
    canonical = json.dumps(receipt_body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def serialize_receipt(receipt: dict[str, Any]) -> str:
    """Serialize a verified receipt as compact RFC-8259 ASCII JSON."""
    return json.dumps(receipt, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def verify_receipt(receipt: Any) -> dict[str, Any]:
    """Validate strict <400 B receipt schema, checksum, zero-data-dump invariants, and zero PII/leaks."""
    if not isinstance(receipt, dict):
        raise ValueError("Receipt must be a JSON object")
    if set(receipt.keys()) != _RECEIPT_KEYS:
        extra = sorted(set(receipt.keys()) - _RECEIPT_KEYS)
        missing = sorted(_RECEIPT_KEYS - set(receipt.keys()))
        raise ValueError(f"Receipt key set mismatch (extra={extra}, missing={missing})")
    if receipt["schema"] != RECEIPT_SCHEMA:
        raise ValueError(f"Bad receipt schema: {receipt['schema']!r}")
    if receipt["append_only"] is not True:
        raise ValueError("Receipt append_only must be true")
    if receipt["raw_body_stored"] is not False or receipt["zero_data_dump"] is not True:
        raise ValueError("Receipt violates zero-data-dump flags")
    if not isinstance(receipt["record_uri"], str) or _RECORD_URI_RE.fullmatch(receipt["record_uri"]) is None:
        raise ValueError(f"Invalid record_uri in receipt: {receipt['record_uri']!r}")
    if not isinstance(receipt["input_sha256"], str) or _HEX64_RE.fullmatch(receipt["input_sha256"]) is None:
        raise ValueError("Invalid input_sha256")
    if not isinstance(receipt["cartridge_id"], str) or _SLUG_RE.fullmatch(receipt["cartridge_id"]) is None:
        raise ValueError("Invalid cartridge_id")
    if not isinstance(receipt["light_bits"], str) or _LIGHT_BITS_RE.fullmatch(receipt["light_bits"]) is None:
        raise ValueError("Invalid light_bits")
    if not _is_strict_int(receipt["band"]) or not (0 <= receipt["band"] <= 3):
        raise ValueError("Invalid band (must be strict integer 0..3)")
    if not isinstance(receipt["receipt_sha256"], str) or _HEX64_RE.fullmatch(receipt["receipt_sha256"]) is None:
        raise ValueError("Invalid receipt_sha256")

    body = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    expected_sha = _compute_receipt_sha256(body)
    if receipt["receipt_sha256"] != expected_sha:
        raise ValueError("Receipt receipt_sha256 checksum mismatch")

    line = serialize_receipt(receipt)
    if len(line.encode("utf-8")) >= MAX_RECEIPT_BYTES:
        raise ValueError(f"Receipt exceeds {MAX_RECEIPT_BYTES}-byte zero-data-dump cap ({len(line)} B)")
    if _LEAK_RE.search(line) or _EMAIL_RE.search(line) or _SSN_RE.search(line) or _PHONE_RE.search(line):
        raise ValueError("Receipt contains forbidden PII or local path leak pattern")
    return receipt


def emit_receipt(raw_record: bytes, cartridge: dict[str, Any]) -> dict[str, Any]:
    """Quarantine one untrusted ATProto/MCP record, run item-only PKE check, and emit verified <400 B receipt."""
    validated_cart = load_cartridge(cartridge)
    record_uri, item_text, input_sha256 = parse_single_record(raw_record)
    light_bits, band = evaluate_cartridge(validated_cart, item_text)
    body = {
        "schema": RECEIPT_SCHEMA,
        "append_only": True,
        "record_uri": record_uri,
        "input_sha256": input_sha256,
        "cartridge_id": validated_cart["id"],
        "light_bits": light_bits,
        "band": band,
        "raw_body_stored": False,
        "zero_data_dump": True,
    }
    receipt = {**body, "receipt_sha256": _compute_receipt_sha256(body)}
    return verify_receipt(receipt)


def _read_ledger_lines(path: Path) -> list[str]:
    raw = read_safe_regular_bytes(path, max_bytes=16 * 1024 * 1024)
    if b"\x00" in raw:
        raise ValueError("NUL byte in ledger rejected")
    if raw and not raw.endswith(b"\n"):
        raise ValueError("Ledger must end with a trailing newline")
    return raw.decode("utf-8", errors="strict").splitlines()


def append_ledger(ledger_path: str | Path, receipt: dict[str, Any]) -> dict[str, Any]:
    """Append one verified <400 B receipt to an append-only JSONL ledger without touching prior lines."""
    verified = verify_receipt(receipt)
    line = serialize_receipt(verified)
    lp = Path(ledger_path)
    seen_shas: set[str] = set()
    if lp.exists() or lp.is_symlink():
        for raw_ln in _read_ledger_lines(lp):
            if not raw_ln.strip():
                raise ValueError("Blank line in append-only ledger rejected")
            prev = verify_receipt(loads_strict_json(raw_ln.encode("utf-8")))
            seen_shas.add(prev["receipt_sha256"])
        if verified["receipt_sha256"] in seen_shas:
            raise ValueError("Duplicate receipt_sha256 already present in ledger")
        flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(str(lp), flags)
    else:
        lp.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(lp), flags, 0o644)
    try:
        st_f = os.fstat(fd)
        if not stat.S_ISREG(st_f.st_mode) or st_f.st_nlink != 1:
            raise ValueError("Refused to append to non-regular or hard-linked ledger")
        payload = (line + "\n").encode("utf-8")
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            view = view[written:]
    finally:
        os.close(fd)
    return verified


def verify_ledger(
    ledger_path: str | Path,
    *,
    base_ledger: str | Path | None = None,
    base_git_ref: str = "",
) -> dict[str, Any]:
    """Verify every line of an append-only JSONL ledger plus strict byte-identical prefix against base."""
    lp = Path(ledger_path)
    lines = _read_ledger_lines(lp)
    if not lines:
        raise ValueError("Ledger is empty")

    seen_shas: set[str] = set()
    max_bytes = 0
    for idx, ln in enumerate(lines, 1):
        if not ln.strip():
            raise ValueError(f"Ledger line {idx} is blank")
        ln_bytes = ln.encode("utf-8")
        if len(ln_bytes) >= MAX_RECEIPT_BYTES:
            raise ValueError(f"Ledger line {idx} exceeds {MAX_RECEIPT_BYTES}-byte zero-data-dump cap ({len(ln_bytes)} B)")
        if _LEAK_RE.search(ln) or _EMAIL_RE.search(ln) or _SSN_RE.search(ln) or _PHONE_RE.search(ln):
            raise ValueError(f"Ledger line {idx} matched PII or local path leak pattern")
        rec = verify_receipt(loads_strict_json(ln_bytes))
        sha = rec["receipt_sha256"]
        if sha in seen_shas:
            raise ValueError(f"Ledger line {idx} duplicates receipt_sha256 {sha}")
        seen_shas.add(sha)
        max_bytes = max(max_bytes, len(ln_bytes))

    if base_ledger is not None and base_git_ref:
        raise ValueError("Specify at most one of base_ledger or base_git_ref")

    base_lines: list[str] | None = None
    if base_ledger is not None:
        base_lines = _read_ledger_lines(Path(base_ledger))
    elif base_git_ref:
        if _GIT_REF_RE.fullmatch(base_git_ref) is None or ".." in base_git_ref:
            raise ValueError(f"Unsafe git ref rejected: {base_git_ref!r}")
        repo_root = subprocess.run(
            ["git", "-C", str(lp.resolve().parent), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        rel = lp.resolve().relative_to(Path(repo_root).resolve()).as_posix()
        proc = subprocess.run(
            ["git", "-C", repo_root, "show", f"{base_git_ref}:{rel}"],
            capture_output=True,
            text=True,
            check=True,
        )
        base_lines = proc.stdout.splitlines()

    if base_lines is not None:
        if len(lines) < len(base_lines):
            raise ValueError(f"Append-only violation: line deletion detected ({len(lines)} < {len(base_lines)})")
        for i, old in enumerate(base_lines):
            if lines[i] != old:
                raise ValueError(f"Append-only violation: historical line {i + 1} modified")

    return {
        "passed": True,
        "receipts_verified": len(lines),
        "max_receipt_bytes": max_bytes,
        "append_only_prefix_checked": base_lines is not None,
    }
