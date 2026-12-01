# Original source-file construction and PE discovery — 30 October 2026

Checkpoint 259 executes the complete original source-file constructor and
destructor on two already-loaded research modules. Independent PE reading
matches **90,797 runtime-function records**, all **1,089,564 directory bytes**
and **71,054 distinct unwind-record addresses**. The original DLL's executable
section remains unchanged; both lifetimes complete without an observed C++
or other exception.

The constructor indexes unwind-record addresses. Its expanded handler-data
map remains empty. This distinguishes directory discovery from the later
producer/association stage and supplies a real source-file object for further
integration. Product source 298/build 241 and r37 are unchanged; optimizer
releases remain paused until reverse engineering is complete.

## Actual original object and Windows path

The ordinary frontend allocates `0xe8` bytes and invokes `0xf6840` with a
borrowed MSVC string containing the source filename. The new research fixture
does the same for its own executable and the already-loaded pinned Intel DLL.
It calls the complete original constructor and `0xf8b80` destructor directly.
The object storage is allocated/released through the original CRT.

The constructor executes its actual container initialization, image mapper
`0xfa400`, PE-header reader `0x582f0`, runtime-record iterator and address-set
population. Windows module/file/mapping APIs execute under workspace Wine;
there are no host implementations of those APIs or of the original parser.
The loaded-image branch returns the actual module base for both inputs.

Canonical constructor stores and independent observations establish these
fields in this input domain:

| Object field | Observed role |
| --- | --- |
| `+0/+8` | Constructed expanded-metadata map header/count; count remains zero |
| `+0x18/+0x20` | Unordered set header/count for distinct unwind-record addresses |
| `+0x50` | Section-name string, `.pdata` for both inputs |
| `+0x70/+0x78/+0x80` | Containing section's mapped address, virtual size and PE characteristics |
| `+0x88/+0xa0` | Source image base and image size |
| `+0x90/+0x98` | Runtime-function directory address and byte size |

The observer's generic JSON label `source_address_set` refers to unwind-record
addresses, not function entry addresses. Each key equals source base plus a
runtime record's unwind RVA. Shared references produce one set entry; no
content-based merging of separate addresses is inferred.

## Independent whole-directory checks

| Loaded research module | Runtime records | Directory bytes | Distinct unwind addresses |
| --- | ---: | ---: | ---: |
| Observer executable | 23 | 276 | 23 |
| Pinned Intel DLL | 90,774 | 1,089,288 | 71,031 |
| Total | 90,797 | 1,089,564 | 71,054 |

The audit reads each PE independently from disk. It checks the source base,
image size, exception-directory RVA/size, every directory byte, containing
section name/range/characteristics and the complete deduplicated address set.
There are **19,743 repeated unwind references** in the Intel directory.
Native linked-list iteration order is not treated as a required set ordering.

The real metadata map is empty after construction, while the unwind-address
set is populated. The audit also checks both hash-container layouts, bucket
mask/count relationships and the untouched secondary empty container. This
does not claim that original handler parsing or metadata association has
already executed for all 90,797 records.

Both modules are already loaded, and every supplied unwind RVA has its low
bit clear. Unloaded-file mapping and indirect/flagged runtime records remain
distinct input domains. No generated handler or application workload executes.

## Evidence and retained observer correction

Evidence is `evidence/20261030-source-file-reader/`. Canonical `original-02/`
and independent `audit-01/` pass. The first attempt completes the executable's
constructor/destructor and the Intel constructor, then its observer rejects
the vendor directory because the dump was capped at 1 MiB. That is a fixture
limit, not an original reader failure. The corrected observer bounds the dump
by the actual PE image size and checks the full directory. The first attempt
and exact source remain preserved.

Complete canonical intervals for construction, destruction, mapping, header
reading, runtime iteration and runtime-record construction are retained before
interpretation. The actual module bytes and original DLL SHA are pinned; no
optimizer source, compiled core or release archive changes.

The source-file object is now recovered independently of the earlier supplied
map/header view. Joining it to selected raw handler production, association
and the complete native frontend remains further work. No optimizer app is
released in this checkpoint.

Native aggregate:
`12675ca0c504f49ea4e99c79b46496801f3573e67a71f4f0fdd0e97bec0f805f`.
Independent comparisons:
`33f8c992aaaf18186a513693dbc26f10f3f13caedc403f99e2474f71382efd6e`.
