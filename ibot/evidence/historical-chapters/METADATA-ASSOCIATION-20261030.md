# Original frontend metadata association — 30 October 2026

Checkpoint 261 executes the original frontend's descriptor interning and
function-metadata association on 81 owned records across fourteen controls.
Independent checks match 73 metadata insertions, 67 handler entries, twelve
descriptor reuses, eight conflicting-tag observations and five hash expansions.
The original container initialization, balancing, growth and destruction code
executes in Unicorn. Product source 298/build 241 and r37 remain unchanged;
optimizer releases remain paused until RE is complete.

## Recovered association rules

The enclosing original caller implements two distinct containers and keys:

| Container | Key | Stored value |
| --- | --- | --- |
| Source file's ordered map at `+0` | Full function beginning address | Expanded-data shared pair |
| Source file's hash container at `+0xa8` | Full handler address | Canonical descriptor shared pair |

The caller first looks for existing function metadata. If it finds an entry,
it skips the association step: the incoming descriptor does not modify the
handler container, and the existing expanded data remains selected.

Otherwise it looks up the handler address. A new handler retains the incoming
descriptor. An existing handler reuses its first descriptor. Equal tags keep
that classification; different tags set the existing descriptor's tag to
eight, the original unknown classification. Subsequent matching regular
observations do not restore an earlier tag:

| Incoming tags for one handler | Canonical tags after each association |
| --- | --- |
| `1, 1, 1` | `1, 1, 1` |
| `1, 5, 1` | `1, 8, 8` |
| `5, 1, 5` | `5, 8, 8` |
| `8, 1, 8, 1` | `8, 8, 8, 8` |

These rules come from original instructions, including the comparison at
`0x17a29c` and unknown-tag store at `0x17a2a2`. They are not added application
policy. The descriptor change does not rewrite the opaque expanded-data
header or its class tag in these controls. This checkpoint does not infer
that every unknown descriptor disables every later optimization.

Non-null expanded data is then inserted under the function address. Null
data creates no function-map entry, while its descriptor can still enter or
update the handler container. Consequently a later observation of that same
function can still associate data. Once function metadata exists, the earlier
lookup prevents replacement. Two duplicate-function observations verify this
first-value behavior, including an incoming conflicting descriptor.

## Original code and input boundary

The selected association entry is `0x17a0ee`. Execution stops before record
destruction at `0x17aac8`, after observing the completed association, then
invokes the complete original record destructor. All reachable original
red-black fixups through `0x17acbc` remain available and execute as needed.
No descriptor lookup, conflict decision, insertion, rotation, rehash or bucket
dispatch is replaced by a host implementation.

The original file-constructor prefix `0xf6840..0xf6a11` initializes the actual
empty containers and string. It stops before source-image mapping. Each
control finishes with the complete original file destructor. This is selected
caller execution in emulation, not a complete native frontend invocation.

The host supplies a caller frame, function/handler addresses, borrowed
descriptor pairs and opaque expanded-data pointers with null shared-control
blocks. That boundary permits direct observation of association independently
of parsing and reference-count ownership. Non-null shared-control destruction
is not exercised. CRT allocation, free, copy and fill services use disclosed
owned-memory adapters; the original bucket-rounding helper executes without
a mathematical adapter. DLL data begins with file values, without native
CPU-feature initialization.

One control forwards ten actual handler headers from checkpoint 260 through
an explicit host bridge. Their complete function/handler addresses, tags,
null-data outcome and first 24 data bytes are bound to the sealed native
observations. Association treats that data as opaque. The bridge does not
claim a single uninterrupted native file-reader-to-frontend execution.

## Independent verification

The model maintains separate handler and function dictionaries and predicts
every resulting descriptor pointer, tag, selected data pointer and record
byte. Original data bytes remain unchanged. All 81 intermediate map/hash
states are independently checked:

- Ordered keys, parent links, sentinel/extreme links, root color, red-child
  restrictions and equal black heights.
- Forward/reverse hash links, unique keys, independent FNV hash membership,
  inclusive bucket bounds, masks and bucket counts.
- Full unsigned 64-bit keys, including zero, the high bit and maximum value.
- Ascending, descending and alternating insertion orders, collisions and
  five expansions from eight to 64 buckets.
- Eight defined descriptor tags plus unknown; null data, shared descriptors,
  conflicting tags and duplicate function keys.

All 229 CRT allocations are accounted for: 215 original free calls and
fourteen explicit caller-storage frees. There are no duplicate frees. All
81 original record destructors and fourteen file destructors complete.

The run executes 43,517 original instructions. The audit retains fifteen
complete exception-directory intervals, 53,828 bytes and 12,243 instructions,
before filtering. The bucket-rounding entry has no exception-directory interval;
its complete closed normal-flow graph contains 44 instructions. Independent
GNU decoding matches 1,182 executed boundaries and three selected exits.
The 31 selected code/data ranges total 5,725 bytes. No static-analysis whole-project
identity or native instruction trace is claimed by those byte checks.

## Evidence and remaining integration

Evidence is `evidence/20261030-metadata-association/`. Canonical `original-02/`
and the first independent `audit-01/` pass. The initial flow loader rejects
the record destructor's virtual tail branch before executing destruction.
Its exact tool and failure context remain preserved. Loading complete original
intervals resolves that setup limitation; null controls never execute the
virtual branch, and no original code is modified.

This closes the selected frontend association component. Whole native
frontend inputs, uninterrupted producer/association ownership and later
consumption of canonical descriptor classifications remain further work.
No optimizer pass, installer, application workload or new optimizer executable
is built or executed in this checkpoint.

Original execution aggregate:
`e72fa5aba8477573e581726c448ca017a6537610310c313ea2dfd95522c341b4`.
Independent comparisons:
`551e3fdab03cf5ecae2444e7c7062ef90c06663a21b666b67866cf74797cc601`.
