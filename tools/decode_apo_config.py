#!/usr/bin/env python3
"""Clean-room ESIF apo.config LZMA_ALONE segment scanner, decompressor (IpfDecompress), and JSON policy summarizer.

Usage:
    PYTHONPATH=src python3 tools/decode_apo_config.py --help
    PYTHONPATH=src python3 tools/decode_apo_config.py /path/to/apo.config --dump-dir /tmp/apo_segments --out summary.json
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Sequence
import hashlib
import json
import lzma
from pathlib import Path
import re
import struct
from typing import NamedTuple

CANONICAL_APO_CONFIG_SHA256 = "5775fc9e150983e812bfd895d1efba3a6363bef49ab80ce63a14fe43bf268757"
CANONICAL_APO_CONFIG_SIZE = 25_735
CANONICAL_APO_CONFIG_SEGMENT_COUNT = 21
CANCELED_SKU_PATTERNS: tuple[str, ...] = ("290K Plus",)

# Valid LZMA dictionary sizes commonly emitted by Intel ESIF / ipf_cmp.dll!IpfDecompress (4 KiB .. 64 MiB)
_VALID_DICT_SIZES = frozenset(1 << shift for shift in range(12, 27)) | frozenset(
    (3 << shift) for shift in range(11, 26)
)
_MAX_UNCOMPRESSED_SEGMENT_BYTES = 16 * 1024 * 1024  # 16 MiB safety cap per config segment
_EXE_NAME_RE = re.compile(r"\b[A-Za-z0-9_.-]+\.exe\b", re.IGNORECASE)
_BRAND_SKU_RE = re.compile(r"Core(?:\(TM\))?\s+Ultra\s+[3579]\s+[0-9]{3}[A-Z]{0,3}(?:\s+Plus)?", re.IGNORECASE)


class ApoDecodedSegment(NamedTuple):
    index: int
    offset: int
    compressed_size: int
    uncompressed_size: int
    header_props: int
    dictionary_size: int
    raw_text: str
    payload: object


def compress_lzma_alone_segment(
    json_payload: object | str | bytes,
    *,
    explicit_uncompressed_size: bool = True,
    preset: int = 6,
) -> bytes:
    """Serialize a JSON object/string into a 13-byte-header LZMA_ALONE stream like ESIF / ipf_cmp.dll."""
    if isinstance(json_payload, bytes):
        raw = json_payload
    elif isinstance(json_payload, str):
        raw = json_payload.encode("utf-8")
    else:
        raw = json.dumps(json_payload, indent=2).encode("utf-8")

    stream = bytearray(lzma.compress(raw, format=lzma.FORMAT_ALONE, preset=preset))
    if explicit_uncompressed_size and len(stream) >= 13:
        struct.pack_into("<Q", stream, 5, len(raw))
    return bytes(stream)


def _try_decompress_lzma_alone_at(blob: memoryview, offset: int) -> tuple[bytes, int, int, int] | None:
    """Attempt to decompress an LZMA_ALONE stream starting at `offset`.

    Returns `(uncompressed_bytes, consumed_compressed_bytes, props_byte, dict_size)` on valid UTF-8 JSON,
    or `None` if `offset` is not a valid JSON-bearing LZMA_ALONE header.
    """
    if offset + 14 > len(blob):
        return None
    props = blob[offset]
    # Standard LZMA properties byte: pb*45 + lp*9 + lc < 225 (most ESIF streams use 0x5d: lc=3, lp=0, pb=2)
    if props >= 225:
        return None
    dict_size, declared_uncomp = struct.unpack_from("<IQ", blob, offset + 1)
    if dict_size not in _VALID_DICT_SIZES:
        return None
    if declared_uncomp != 0xFFFFFFFFFFFFFFFF and (
        declared_uncomp == 0 or declared_uncomp > _MAX_UNCOMPRESSED_SEGMENT_BYTES
    ):
        return None

    decomp = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    try:
        raw = decomp.decompress(blob[offset:], max_length=_MAX_UNCOMPRESSED_SEGMENT_BYTES)
    except lzma.LZMAError:
        return None

    if not decomp.eof or not raw:
        return None
    if declared_uncomp != 0xFFFFFFFFFFFFFFFF and len(raw) != declared_uncomp:
        return None

    consumed = len(blob) - offset - len(decomp.unused_data)
    if consumed <= 13:
        return None
    return raw, consumed, props, dict_size


def scan_apo_config_segments(blob: bytes) -> tuple[ApoDecodedSegment, ...]:
    """Scan an ESIF `apo.config` binary container and decompress all embedded LZMA_ALONE JSON segments."""
    view = memoryview(blob)
    n = len(view)
    cursor = 0
    segments: list[ApoDecodedSegment] = []

    while cursor + 14 <= n:
        hit = _try_decompress_lzma_alone_at(view, cursor)
        if hit is None:
            cursor += 1
            continue

        raw_bytes, consumed, props, dict_size = hit
        clean_bytes = raw_bytes.rstrip(b"\x00").lstrip(b"\xef\xbb\xbf").strip()
        try:
            text = clean_bytes.decode("utf-8")
            parsed = json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError):
            cursor += 1
            continue

        segments.append(
            ApoDecodedSegment(
                index=len(segments) + 1,
                offset=cursor,
                compressed_size=consumed,
                uncompressed_size=len(raw_bytes),
                header_props=props,
                dictionary_size=dict_size,
                raw_text=text,
                payload=parsed,
            )
        )
        cursor += consumed

    return tuple(segments)


def _walk_json(
    node: object,
    *,
    ibt_supported: list[bool],
    ibt_default_enabled: list[bool],
    processors: set[str],
    executables: set[str],
    prefetch_indices: set[int],
    rdt_cat_entries: list[object],
) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            kl = k.lower()
            if kl == "ibtsupported" and isinstance(v, bool):
                ibt_supported.append(v)
            elif kl == "ibtdefaultenabled" and isinstance(v, bool):
                ibt_default_enabled.append(v)
            elif kl == "registerindex" and isinstance(v, int):
                prefetch_indices.add(v)
            elif "rdtcat" in kl:
                rdt_cat_entries.append(v)
            elif kl in ("processor", "processors", "brandstring", "brandstrings", "cpuname", "sku", "skus"):
                if isinstance(v, str):
                    processors.add(v.strip())
                elif isinstance(v, list):
                    for item in v:
                        if isinstance(item, str):
                            processors.add(item.strip())
            elif kl in ("executable", "executables", "processname", "appname", "binary", "exe"):
                if isinstance(v, str):
                    executables.add(v.strip())
                elif isinstance(v, list):
                    for item in v:
                        if isinstance(item, str):
                            executables.add(item.strip())

            if isinstance(v, str):
                for m in _EXE_NAME_RE.finditer(v):
                    executables.add(m.group(0))
                for m in _BRAND_SKU_RE.finditer(v):
                    processors.add(" ".join(m.group(0).split()))
            else:
                _walk_json(
                    v,
                    ibt_supported=ibt_supported,
                    ibt_default_enabled=ibt_default_enabled,
                    processors=processors,
                    executables=executables,
                    prefetch_indices=prefetch_indices,
                    rdt_cat_entries=rdt_cat_entries,
                )
    elif isinstance(node, list):
        for elem in node:
            if isinstance(elem, str):
                for m in _EXE_NAME_RE.finditer(elem):
                    executables.add(m.group(0))
                for m in _BRAND_SKU_RE.finditer(elem):
                    processors.add(" ".join(m.group(0).split()))
            else:
                _walk_json(
                    elem,
                    ibt_supported=ibt_supported,
                    ibt_default_enabled=ibt_default_enabled,
                    processors=processors,
                    executables=executables,
                    prefetch_indices=prefetch_indices,
                    rdt_cat_entries=rdt_cat_entries,
                )


def summarize_apo_segments(
    segments: Sequence[ApoDecodedSegment],
    *,
    source_bytes: bytes | None = None,
) -> dict[str, object]:
    """Summarize SKU brand strings, canceled SKU fossils, IBT flags, games, prefetchers, and RDT L3 CAT policies."""
    seg_summaries = []
    ibt_enabled_segments: list[int] = []
    canceled_sku_hits: list[dict[str, object]] = []
    all_games: set[str] = set()

    for seg in segments:
        ibt_sup: list[bool] = []
        ibt_def: list[bool] = []
        procs: set[str] = set()
        exes: set[str] = set()
        pref_idx: set[int] = set()
        rdt_cat: list[object] = []

        _walk_json(
            seg.payload,
            ibt_supported=ibt_sup,
            ibt_default_enabled=ibt_def,
            processors=procs,
            executables=exes,
            prefetch_indices=pref_idx,
            rdt_cat_entries=rdt_cat,
        )

        sup_flag = any(ibt_sup) if ibt_sup else False
        def_flag = any(ibt_def) if ibt_def else False
        if sup_flag:
            ibt_enabled_segments.append(seg.index)
        all_games.update(exes)

        matched_canceled = sorted({
            p for p in procs
            if any(pat.lower() in p.lower() for pat in CANCELED_SKU_PATTERNS)
        })
        if matched_canceled:
            canceled_sku_hits.append({
                "segment_index": seg.index,
                "ibt_supported": sup_flag,
                "matched_skus": matched_canceled,
            })

        seg_summaries.append({
            "segment_index": seg.index,
            "offset": seg.offset,
            "compressed_size": seg.compressed_size,
            "uncompressed_size": seg.uncompressed_size,
            "header_props": hex(seg.header_props),
            "dictionary_size": seg.dictionary_size,
            "ibt_supported": sup_flag,
            "ibt_default_enabled": def_flag,
            "processors": sorted(procs),
            "canceled_skus_present": matched_canceled,
            "game_count": len(exes),
            "games": sorted(exes),
            "prefetcher_register_indices": sorted(pref_idx),
            "has_rdt_l3_cat_policy": bool(rdt_cat),
            "rdt_cat_tuning_parameters": rdt_cat,
        })

    out: dict[str, object] = {
        "segment_count": len(segments),
        "ibt_supported_segments": ibt_enabled_segments,
        "unique_game_executables": sorted(all_games),
        "canceled_sku_forensic_hits": canceled_sku_hits,
        "segments": seg_summaries,
    }
    if source_bytes is not None:
        digest = hashlib.sha256(source_bytes).hexdigest()
        out["file_size_bytes"] = len(source_bytes)
        out["file_sha256"] = digest
        out["matches_canonical_ippp_26_08_100_3"] = (
            len(source_bytes) == CANONICAL_APO_CONFIG_SIZE and digest == CANONICAL_APO_CONFIG_SHA256
        )
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path, help="Path to ESIF apo.config binary container")
    parser.add_argument("--out", type=Path, help="Optional JSON policy summary output path")
    parser.add_argument("--dump-dir", type=Path, help="Optional directory to write decoded segment_XX.json files")
    args = parser.parse_args()

    raw = args.config.read_bytes()
    segments = scan_apo_config_segments(raw)
    if args.dump_dir:
        args.dump_dir.mkdir(parents=True, exist_ok=True)
        for seg in segments:
            seg_file = args.dump_dir / f"segment_{seg.index:02d}.json"
            seg_file.write_text(json.dumps(seg.payload, indent=2) + "\n", encoding="utf-8")

    summary = summarize_apo_segments(segments, source_bytes=raw)
    rendered = json.dumps(summary, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    print(rendered, end="")


if __name__ == "__main__":
    main()
