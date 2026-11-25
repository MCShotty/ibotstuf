# Native sampled-Miss integration — checkpoint 376

The isolated candidate now retains the processor evidence needed to interpret
architectural Intel LBR INFO, and carries known misprediction counts through
the generic learner, offline profile builder and compatible IPC. Captured
Count survives missing or ambiguous metadata. This composes the recovered
Miss/numeric rules from checkpoint 369 and the prologue-prefetch port from
374. Source 298, compiled core 241, r37 and 46 protected files remain unchanged.
No optimizer was packaged or issued.

## Input and interpretation

The file header remains 32 bytes; version 3 extends each record envelope from
24 to 32 bytes. The extra words retain the callback's actual four-byte
`EVENT_RECORD.BufferContext` and outer event PID. Original flags and the
payload's authoritative sampled PID remain separate. Versions 1 and 2 retain
their existing interpretation, including UNKNOWN Miss even when INFO bit 63
is set.

A 40-byte bootstrap binds the capture's private nonce and producer PID.
The 112-byte CPU record carries that identity, a measured kernel-file SHA-256,
group/number, query status, vendor and selected CPUID leaves. The collector
enumerates actual active group masks, pins its own thread to each CPU, checks
its processor identity before and after CPUID, emits metadata through the same
owned ETW session and restores affinity. It does not infer a global processor
index from group/number.

The callback recognizes its metadata by bounded payload scanning for the full
magic/version/size/nonce/PID contract. It does not assume a particular WPP
prefix length or unverified high-level provider/opcode projection. It retains
the actual context of that event. Metadata and LBR records join by logger ID
and the SDK-selected processor index: low WORD with flag 0x0200, low byte
otherwise. Conflicting metadata under the same key makes that key ambiguous;
an exact repeated record remains usable.

Known Miss requires the pinned kernel-file identity, an affirmed CPU
measurement, GenuineIntel, architectural LBR capability in CPUID 7 EDX bit 19
and misprediction support in CPUID 1C ECX bit 0. INFO bit 63 then contributes
zero or one. This is an on-disk kernel-file measurement, not a hash of executing
kernel memory. Unmeasured legacy formats retain UNKNOWN because their format
depends on `IA32_PERF_CAPABILITIES`, which this user-mode collector does not read.

Miss is folded on exactly the slots used by each consumer's Count loop.
The original semantics remain: UNKNOWN adopts a subsequent known value,
incoming UNKNOWN preserves an earlier known value, and known sums wrap at
64 bits. Partial known evidence is accepted; no invented Miss<=Count rule is
added. The new offline bundle schema v2 permits the full uint64 Miss domain;
legacy schema v1 remains unchanged. The existing 40-byte branch IPC row
already has the required fields and needs no wire change.

## Verification

Sixteen independent owned EVENT_RECORD cases were modeled before native
callback execution. Each contains 8,000 newest-first LBR windows and 216,000
branch slots, with an owned PE containing a caller and conditional assignment.
Cases cover architectural capability, metadata absence, kernel/vendor mismatch,
byte/WORD context decoding, ambiguous processor identity, exact metadata
repetition, both partial-known orders, nonce and logger mismatch, zero Miss,
other INFO bits and a 40-byte trace-message prefix.

Both frozen callback revisions produce all 16 capture files byte for byte as
predicted: 128,000 samples and 3,456,000 slots per revision. The final revision
also compiles through the real package builder's collector command with
`-Wall -Wextra -Werror`, zero warnings and BCrypt linkage. The GUI/package
builder was not run. The final candidate has 18 source edits, including
inherited core changes and the executable callback regression.

The offline builder, generic native learner and compatible IPC preserve every
predicted conditional Count/Miss pair. Six cases admit the recovered integer
assignment conversion; ten controls retain their branch. The two partial-known
cases each retain Count 24,000 and known Miss 12,000 and convert. Complete
Windows/Linux core responses agree in all 16 cases. The final revision changes
only an explicit zero initializer in the production footer, the package link
command and the callback regression relative to the first measured revision;
all profile and code-generation sources are byte-identical. Its callback files
are also identical, so it inherits those exact core inputs and responses.

The generated functions execute under Wine through whole-function entry and
two mapped source-PC origins. All 768 source/generated calls, 384 complete
64-byte volatile-register/arithmetic-flag comparisons and 48 actual
`RtlVirtualUnwind` checks pass. Source/generated arenas remain unchanged and
no Intel DLL is loaded.

Actual BCrypt hashing matches the uploaded pinned kernel. Actual public
group-affinity/processor/CPUID APIs report five CPUs, with no enumeration,
measurement, emission-observer or restoration error. Affinity is restored.
The workspace CPUs identify as AuthenticAMD; their measurements retain UNKNOWN
Miss. Architectural Intel capability inputs in the 16 model cases are declared
synthetic inputs, not a hardware LBR capture.

The frozen legacy suite passes 120 of 121 tests. Its native foreign/malformed/
target callback regression now executes; only the optional real-upload test is
skipped. Complete version-1 and version-2 report, offline bundle, learned
profile and prepared-function outputs match the active implementation. Their
set INFO bit 63 remains UNKNOWN.

## Retained corrections and scope

The first native runner requested the wrong postprocessing filename after its
target had exited successfully. The untouched run was audited at the actual
output path without replay. An initial legacy-v1 fixture lacked the matching
image record required by that format; its failure is retained, and a versioned
fixture supplies the original requirement. Build inspection found omitted
BCrypt linkage and a missing-field initializer warning; a separately frozen
candidate fixes those and enables the existing native callback regression.
Neither measured candidate nor the independent model was edited in place.

Live Microsoft TraceMessage/ProcessTrace projection and the actual Intel
hardware metadata-to-LBR join remain unexercised. Callback inputs here are
owned synthetic records. This checkpoint establishes the collector callback,
profile transport and generic transformation path, not a hardware benchmark
or installed optimizer.

Original automatic whole Vect, nonuniform private list scheduling and other
substantive optimization RE/ports remain open.

## Evidence

Chapter: `evidence/20261108-native-lbr-v3/`.

| Artifact | SHA-256 |
| --- | --- |
| Final candidate identity | `f0032248982583fbeb6b3d8e41d907ad3224aa2f8bb6aab2d0ce64cfed173d81` |
| Final build receipt | `a64e1223e0997c64b207c144be8acf2c648e21857bc618fe8eb30209f854f519` |
| Final callback audit | `138f5960bf5c920d0440f6c8e420bc1c26e7c39c8cc994d31eca66828268e67d` |
| Capture-derived native core | `dc43e2a95c474ab5e866288253b98fb6d552ffa5e1842dac130945f94fd7962d` |
| Strict build and executable legacy suite | `3b2b72eaf38b9b6e46070bebc84229b84c8d2d367daedae54932e529645e3ffc` |
| Canonical audit | `23b451fb0ecd16c149978bca7dbcc601227d430a78286b929f45b3dc23e102f5` |
