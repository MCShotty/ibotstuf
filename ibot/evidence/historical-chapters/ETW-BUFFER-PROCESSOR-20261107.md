# ETW buffer processor identity and metadata route

Checkpoint 371 binds the CPU index in an ETW buffer to the kernel's separate
global processor-index field. Original trace-message and LBR writers call the
same reservation function. This supplies a source-grounded route for future
per-CPU capability metadata: an affinity-bound worker can emit a metadata
event and let ETW identify its processor.

All 950 fresh frozen cases match: 350 standalone CPU-stamping controls and
600 complete existing-buffer reservations, each preceded by the original
stamping fragment. Evidence is `evidence/20261107-etw-buffer-processor/`.
Canonical saved-output audit SHA-256:
`4661b3e782aa2496f1f6028cbb435e8d768e0cd153a11f28ae4955d297d5a2b7`.
Source 298/core 241/r37/protected 46 remain unchanged. No optimizer is issued.
User-mode metadata emission, live ETW validation and collector/learner
integration remain open.

## Common kernel path

The input remains the exact uploaded 10.0.26100.9711 x64 kernel, SHA-256
`4a6af9a3dbbeb440c4a9fbe8a4d6832eae751ac3a85860d860b8313a737a2e3a`.
All addresses are RVAs relative to preferred base `0x140000000`.

| Source | Bound call sites into reservation function 0x2fc8c0 |
| --- | --- |
| LBR event writer 0x25cc00 | 0x25cd3a, 0x25d075, 0x25d4f0 |
| Trace-message writer 0x2fb2b0 | 0x2fb6d2 |

Exported `NtTraceEvent` at `0x2fa6c0` selects the trace-message class with the
actual comparison to `0x200` at `0x2faa5e`, then calls `0x2fb2b0` at
`0x2fabde`. The retained public `ntwmi.h` independently names class `0x200`
as `ETW_NT_FLAGS_TRACE_MESSAGE`. Class `0x100` is the old trace-header route,
which is a distinct path. The trace-message writer's unresolved indirect
jump at `0x6df823` remains explicit; no complete message writer or system-call
dispatcher execution is claimed.

## CPU stamping and buffer reuse

Reservation loads the current PRCB through `GS:20`, then its DWORD at `+24`
into EBP at `0x2fc927`. That is the separate global index recovered in
checkpoint 370. It selects the per-CPU PRCB table through `0xfc8c40`, then
the per-CPU ETW state. Group/number bytes `PRCB+d0/+d1` are not read on the
executed reservation path.

The allocation path's original fragment `0x2fca0b..0x2fca19` tests bit 28
of the private logging context DWORD `+c`. When clear, it writes BP to the
buffer's WORD at `+28`. This preserves the following LoggerId WORD and
adjacent bytes. Public `WMI_BUFFER_HEADER.ClientContext` names that four-byte
location, and checkpoint 370 separately verified the SDK's raw context ABI.
The low 16 bits are copied literally, including the declared DWORD boundary
controls; the experiment does not claim machines with that many processors.

When bit 28 is set, the fragment leaves the processor word unchanged and
reservation uses a context-owned buffer slot. The public SDK calls flag
`0x10000000` `EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING`. This mode cannot supply
the same per-CPU stamping claim. Normal reservation instead chooses a slot
from the current CPU's ETW state using the logger ID.

The full-function experiment starts with an existing borrowed buffer, after
the separately executed CPU-stamping fragment. It verifies the original
atomic slot/reference handling, aligned byte reservation, buffer cursor,
per-logger counter, timestamp output, returned record pointer and reservation
descriptor. Raw context remains unchanged while reserving an event from the
buffer. Only the actual global-index slot in the owned PRCB table is
populated. Independent group/number inputs prevent packed group/number from
passing as a substitute index.

The 600 cases span ten indices through 1023, three logger IDs, five request
sizes, two starting offsets and normal/shared modes. The actual timestamp
function `0x37e690` runs on the explicitly declared clock-type-3 path. Its
single RDTSC input is modeled per case; its return value is calculated by
the original instructions. This is not a claim about the active collector's
QPC clock path. New-buffer allocation, complete writer execution and bad-
pointer exception paths are outside the experiment.

## Resulting metadata design

The source supports using ETW itself as the index bridge. A collector-owned
worker can bind its own thread to a processor group/number, read CPUID
capabilities and emit a metadata event. The event's raw buffer context then
supplies the same kernel index namespace as sampled LBR events. This avoids
using NtEx's status return, guessing a packed-index formula, or depending on
CPU-set IDs having an undocumented relationship to an index.

This is a design backed by the bound shared kernel routine. It is not a live
Windows marker/consumer result. Future integration still needs the actual
affinity/emission/consumer connection, original event flags and four raw
context bytes, and format-aware interpretation of the capability payload.
Checkpoint 370's 8-/16-bit SDK selection remains relevant. No old capture is
rewritten or supplied with missing CPU metadata.

## Retained failures and independent checks

The initial harness reached an uninitialized external return-stop page and
raised an invalid instruction-fetch error before its stop hook ran. It had
not durably saved completed cases, so none are credited. A single fresh,
disjoint diagnostic case retained the last original instruction (`RET` at
`0x2fcc4b`), RIP at the intended `0x5007ff00` sentinel and the predicted
returned buffer pointer. Its complete results are also not credited.

The corrected harness adds an INT3 marker outside the kernel image and stops
before executing it. A new 950-case input packet, disjoint from both failed
attempts, was frozen before execution. Predictions use the unchanged source
rules. No original opcode, return, branch or arithmetic flag is forced.
Every successful visited instruction is checked against the pinned bytes.

After all 950 successful outputs were saved, the subsequent byte-auditor call
failed because a reconstructed Python FunctionType did not inherit a default
argument. The offline saved-output auditor passes that argument explicitly;
it does not rerun the emulator, models or failed packets. Both failures and
all frozen source versions remain in the chapter.

GNU agrees on all 2,729 selected source boundaries. The existing read-only
static-analysis kernel project matches eight ranges totaling 12,746 bytes and the
pinned executable hash. These are all selected static boundaries, a superset
of the executed paths. Per-case trace digests survive, but the successful
runner did not save its final unique-PC union before its later audit error;
no numerical unique-visited-PC claim is made. No kernel or driver is loaded
by an operating system, and no application is run or changed.
