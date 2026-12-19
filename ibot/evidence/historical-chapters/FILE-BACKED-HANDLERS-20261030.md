# Original file-backed handler production — 30 October 2026

Checkpoint 260 connects the actual source-file object to Intel's original
runtime-record iterator, record copy constructor and handler producer. Ten
selected PE entries complete production and destruction through two original
file lifetimes. Independent checks match nine copied chained fragments, all
five cleanup entries and ten IP-state entries in the selected C++ records.

The ordinary caller's `0xffff` producer flags enable fragment grouping as
well as handler parsing. That grouping changes the source extent before later
translation. The earlier supplied-record experiments used flags `2` and did
not exercise this directory-backed grouping step. Product source 298/build
241 and r37 remain unchanged; optimizer releases remain paused until RE is
complete.

## Original objects and observed paths

The internal research executable invokes complete original routines for:

- Source-file construction/destruction: `0xf6840` / `0xf8b80`.
- Directory-iterator construction/advance: `0xf8010` / `0xf5d50`.
- Runtime-record copy/destruction: `0xf55d0` / `0xf58f0`.
- Raw grouping and handler production: `0xf3f20`.

The iterator is `0x68` bytes: current directory pointer at zero, an embedded
`0x58`-byte runtime record at `+8`, and a borrowed source-file pointer at
`+0x60`. The record itself ends at `+0x58`; the older raw fixtures' larger
allocation is not its class size.

Input records come directly from the loaded observer's or pinned original
DLL's exception directory. The fixture supplies directory indices and checks
the discovered unwind version/flags. It supplies no source bounds, handler
tag, expanded data, parser implementation, synthetic file map or API adapter.
The original file reader and Windows mapping APIs execute under workspace
Wine. The executable is research instrumentation, not an optimizer release.

## Fragment grouping before handler parsing

Flag bit zero enters the directory grouping loop; bit one enables metadata
production. The producer copies/advances a temporary iterator, inspects the
following record's chain flag and compares its beginning with the previous
end. For each accepted adjacent fragment it advances the caller's iterator
and appends an original record copy. It then extends the primary record's end
to the final appended record's end.

The independent model reads the PE directory and unwind bytes from disk.
It checks the exact copied record bytes, final iterator and extended extent:

| Original DLL directory index | Initial range | Appended indices | Resulting end |
| --- | --- | --- | --- |
| 11,315 | `0x1edfb0..0x1edfd3` | 11,316–11,320 | `0x1ee429` |
| 11,316 | `0x1edfd3..0x1ee162` | 11,317–11,320 | `0x1ee429` |

These are separate selected calls, so the nine copied fragments overlap
between the two observations. They are not nine distinct directory entries.
Both caller iterators finish at index 11,320. The chain-leading selected
record receives no-handler data after grouping; its source unwind pointer
still identifies its original directory record.

## Handler outcomes and independent table checks

| Observed tag | Meaning in these observations | Records |
| ---: | --- | ---: |
| 0 | SEH | 1 |
| 1 | FH3 | 2 |
| 2 | FH4 | 1 |
| 3 | Standalone GS | 1 |
| 7 | No handler, including one chained and one version-two entry | 4 |
| 8 | Descriptor with no expanded data | 1 |

For FH3/FH4, independent source-format readers check all expanded cleanup,
try, catch and IP-state vectors present in these inputs, along with FuncInfo
fields, source unwind pointers, null runtime-symbol fields and class vtables.
The selected C++ records have five cleanup entries and ten IP entries; their
try/catch vectors are empty. Optional absent FH4 fields and padding are not
assigned invented values. This chapter does not add real-file catch coverage
or a universal handler-recognition implementation.

The original producer legally returns tag eight with a descriptor and null
expanded-data pair for the observer's first record. Four caught C++ parser
rejections occur during that call. Across all ten records, fourteen caught
C++ exceptions and zero other exceptions are observed. Record and file
destruction complete; the original DLL's executable bytes remain unchanged.

The no-handler path also processes a real version-two unwind header. Its
handler-word-derived descriptor pointer is an opaque producer result here;
bytes following no-handler or chained unwind data are not described as a
valid executable handler address.

The actual file's expanded-metadata map and secondary descriptor set remain
empty and its complete `0xe8` bytes remain unchanged throughout raw production.
The enclosing frontend's later association/interning is a separate operation
and remains the next integration boundary. This checkpoint does not execute
the whole frontend, optimizer, installer or an application workload.

## Evidence

Evidence is `evidence/20261030-file-backed-handlers/`. Canonical `original-02/`
and the first independent `audit-01/` pass. Thirteen complete canonical
intervals, 21,217 bytes and 5,061 instructions, are retained before filtering.
The audit binds exact generated C, executable, binary selections, captured
events and the complete local source closure to their recorded hashes.

The initial `original-01/` observer incorrectly requires expanded data for
every record and exits after the first descriptor-only result. Its exact
source, executable and observations remain preserved. The corrected observer
records nullable results; no original producer code or behavior changes.

Native aggregate:
`29cf7382cdc2692a48d801aab0391b2c535e8c504f08f7e7c80801915f09f823`.
Independent comparisons:
`63782bf5388709f131353df9648dff6006e4a4424622fefd01b7070a27720859`.
