# Original user-order file reader — 31 October 2026

Checkpoint 280 recovers the registered filename option, exact byte-level
order-file reading rules, missing-file error and original string ownership.

**All 29 original controls and the first auditor pass unchanged predictions
saved before execution.** The original returns 103 names across 131 getline
calls, including blank lines, binary content and long names. Every filename
option is restored byte for byte using original string methods, and the
original missing-file error is destroyed through its actual deleting destructor.

Product source 298/build 241 and r37 remain unchanged. Optimizer application
and package releases remain paused until reverse engineering is complete.

## Registered filename and original methods

The LoadLibrary-constructed `function-order` option is at `0x215f608`.
Its original filename string is at `+0x80`, or `0x215f688`. The initializer
`0x1f82a0` binds that object, its exact name and description, primary vtable
`0x18cc890`, parser and callback. The default filename is empty.

The primary virtual occurrence method at slot `+0x48` is `0x2eda10`; it calls
the string occurrence handler at `0x2cc350`. The native controls supply actual
StringRef argument/value inputs through that original interface. Each shows
one occurrence, the supplied position and the exact path bytes in the original
filename string. The registered callback is the original no-op `0x252610`.

The filename's static address is in unbacked on-disk PE storage initialized
at runtime. An early read-only inspection correctly rejected an attempt to
read that address as raw file-backed data. Registration is bound through the
initializer and the actual loaded object instead; no bytes are invented for it.

The reader itself is `0x3579e0`, with 172 normal instructions and three
covering unwind intervals. It receives an Error return slot and a vector of
32-byte original strings. Its ifstream constructor receives the original
registered filename, input mode one and protection argument `0x40`.

It calls original getline `0x16ee00`, tests fail/bad mask six and appends
each successful result directly. There is no trim, comment filter, BOM
removal, duplicate suppression or name lookup in this wrapper.

## Exact file-content rules

The controls confirm Windows narrow-text processing before line splitting:

| Input property | Original result |
| --- | --- |
| CRLF | Converted to LF; the LF delimiter is removed |
| Bare CR | Preserved in the name |
| Ctrl-Z | Ends text input; later bytes are ignored |
| Final line without LF | Returned as a name |
| Final LF | Does not create an extra trailing name |
| Blank lines | Returned as empty names |
| Spaces, tabs, `#` and `;` comments | Preserved as ordinary bytes |
| Duplicate lines | Returned independently |
| Embedded NUL | Preserved using the string's explicit length |
| UTF-8/UTF-16 BOM and encoded content | Preserved as raw bytes; no encoding decode |

The input-only model truncates at Ctrl-Z, translates CRLF pairs and splits
the resulting byte stream at LF. It preserves a final unterminated line and
does not append the extra empty result after a final delimiter. These rules
were fixed before native execution and match every successful getline result
and final output name.

The suite includes empty files, one/two blank lines, mixed newline forms,
whitespace/comments, duplicate names, embedded NUL, UTF-8 content/BOM and
UTF-16 bytes. Explicit lengths 15, 16, 31, 32, 4095, 4096 and 8192 cross
small-string, heap and large-allocation boundaries. Two 33-name controls
exercise repeated vector growth, ending with capacity 42.

Terminal failed-getline string contents are observed but are not specified
by the model. The audit checks the failure mask and call count separately;
it compares every successful line and returned name exactly.

## Error and allocation ownership

A missing-file control returns the original fatal error with exact message:

`Ordered functions file "<supplied path>" can't be opened.`

The original creator `0x2d4500` allocates a 48-byte payload, stores fatal byte
one, constructs the message at `+0x10` and returns its raw pointer. Its vtable
is `0x171ddf0`. The original deleting destructor `0x26f4f0` destroys the
message and releases the payload when supplied deletion flag one. The fixture
uses that actual virtual destructor, without guessing pointer tags or freeing
an LLVM error as a host allocation.

Original string copy construction `0x43480` and destruction `0x252650` handle
the filename backup/restoration and string allocations. All 29 complete
filename-option snapshots are identical after restoration, including the
original empty value, occurrence/position fields and callback storage.

For returned names, the fixture mirrors the actual mode-seven caller's
cleanup: original string destruction for each record, then original vector
storage deallocation `0x2ccf70`. The caller sequence at `0x356380..0x3563c6`
is independently bound. Large string alignment/header rules remain in the
original methods. No foreign allocator owns or frees these buffers.

Complete additional normal bodies are retained for string occurrence,
copy/destruction, vector growth/deallocation, getline and error creation/
deletion, along with the reader and filename initializer. The standard file
and stream runtime remains the actual original implementation; this is a
recovered wrapper/format contract, not an independent C++ I/O library port.

## Evidence and native scope

All 29 native controls complete on their first executions. Their source files
are checked before and after reading; exact packet/file/model identities and
predictions are saved before build/run. The original DLL text remains unchanged,
with zero C++ or other exceptions. There are 29 successful registered filename
assignments, 103 returned names and one original fatal error lifetime.

PAGE_GUARD/TF observes the original reader page and records actual stream
states and getline strings. All 6,895 guarded instructions have paired single
steps. The observer is removed, TF is clear and the page protection is restored.
No instruction, RIP, argument, arithmetic flag or reader decision is substituted.

Native coverage is 161 distinct guarded boundaries. GNU decoding corroborates
859 selected original boundaries across 21 ranges and 3,571 bytes. Initializer,
parser/helper and cleanup bindings are static evidence, not a claim of tracing
every C++ stream callee.

Canonical evidence is `evidence/20261031-user-order-read/`:

- `original-01/`: original source/executable closure, all exact-byte files,
  packet, pre-native predictions/identities, actual observations and cleanup.
- `audit-01/`: first auditor, comparisons and complete static bindings.
- `pre-native/`: preliminary reader, registration and ownership inspections.
  A preliminary neighboring option-destructor address and “names destructor”
  label are superseded by the correct string/caller cleanup bindings above.

Model SHA-256:
`688c5df229ab98ebbd798496dc33f4719c7ff74647542321d9235710b94436ac`.
Comparison SHA-256:
`7a638e27e9b23cb9ff52c11749c7ce1c35f00f1b1de45733fb526ab287315661`.

This closes the bounded reader/filename/cleanup contract. Mode-seven symbol
and alias/LTO-name resolution, actual source placement/fallback/publication,
broader frontend composition and production integration remain open. No
application execution or optimizer app/package is issued.
