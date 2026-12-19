# Windows LBR producer and Intel INFO mapping

Checkpoint 364 recovers the LBR format selector, register gatherer and ETW
payload connection in the uploaded Windows kernel. On the identified Intel
INFO paths, the third event word is the hardware INFO register, copied
unchanged. This closes the missing-binary/producer-code question for this
build and supplies the format-aware input contract for misprediction learning.

Evidence: `evidence/20261107-windows-lbr-producer/`. Canonical checkpoint
audit SHA-256:
`d49457bc81e1f6f89e551312183f219c193a52a7da9abcca2ef34c75c7dae506`.
Source 298/core 241/r37 and the prior 45 protected files remain unchanged. The
kernel is one additional protected input. No optimizer is issued.

## Uploaded input identity

The supplied `.blob` is the exact requested x64 kernel candidate:

| Field | Value |
| --- | --- |
| Local input | `inputs/windows/ntoskrnl-10.0.26100.9711.exe` |
| Version | 10.0.26100.9711 |
| File bytes | 13,131,136 |
| PE timestamp | `0xaff6531f` |
| SizeOfImage | `0x1450000` |
| SHA-256 | `4a6af9a3dbbeb440c4a9fbe8a4d6832eae751ac3a85860d860b8313a737a2e3a` |

The hash, size, machine, timestamp and virtual image size match the candidate
metadata preserved at checkpoint360. These bytes came from the user upload;
the earlier failed workspace download is retained as historical evidence.
All addresses below are RVAs relative to preferred base `0x140000000`.

## Format selection and record production

Intel initialization at `0xb610ec` selects architectural mode 2 when
`CPUID.7.0:EDX[19]` is set. Its depth is eight times the bit length of
`CPUID.1c.0:EAX & 0xff`; all 255 nonzero masks are covered. The zero-mask BSR
case is excluded because its destination is architecturally undefined.
The function retains leaf 1c EBX but does not retain its ECX capability word.

Without architectural support, family 6 uses mode 1 and compiled model lists
select 16 or 32 entries. All 256 model-byte values are covered. Unsupported
depth and zero architectural-perfmon version reject initialization.
`CPUID.1:ECX[15]` (PDCM) gates the `IA32_PERF_CAPABILITIES` MSR read. Its low
six format bits select the legacy INFO flag for formats 5/7; formats 3/4/6
instead alter the address sign-extension widths. Initialization can still
succeed when PDCM is absent.

The frozen research model calls its PDCM input `debug_store`. That descriptive
name is inaccurate; the actual modeled leaf/register/bit and original
instruction gate were correct throughout. The model, predictions and first
instruction-emulation results are preserved unchanged. The supplementary
`cpuid-gate-semantic-name.json` binds the correction to the actual BT at
`0xb6127a` and the public CPUID feature definition.

The gatherer at `0x3fdb90` writes triples in this order:

| Mode | FROM MSR | TO MSR | Third word | Entry order |
| --- | --- | --- | --- | --- |
| Intel architectural, 2 | `0x1500+j` | `0x1600+j` | Raw `0x1200+j` INFO | Increasing index |
| Intel legacy, 1, INFO enabled | `0x680+slot` | `0x6c0+slot` | Raw `0xdc0+slot` INFO | TOS backwards |
| Intel legacy, 1, INFO absent | `0x680+slot` | `0x6c0+slot` | Zero | TOS backwards |
| AMD, 3 | `0xc0010300+2j` | `0xc0010301+2j` | Zero | Increasing index |

Legacy TOS comes from MSR 1c9, masked with depth-1. Subsequent indices follow
the original unsigned 32-bit subtraction/modulo sequence. FROM and TO are
sign-extended using the selected width globals. The third word is untouched.
All register reads for an entry precede its raw-FROM-zero termination test.

The function first clears the written-byte count. Disabled collection returns
`0xc00000bb`; capacity below the DWORD depth*24 requirement returns
`0xc0000004`. Neither path reads MSRs. Successful entries advance the output
by 24 bytes. Buffer canaries, short capacity, zero termination and widths
including 47/60/62/63 are checked against the original instructions.

## Connection to the ETW event

Outer boot initialization installs the gather function in
`HalPrivateDispatchTable+0x3f8` (RVA `0xe00be8`) at `0xb61070`.
The event caller `0x2f7b00` loads that slot at `0x2f7be0` and calls through
the CFG dispatcher with capacity, raw output and byte-count pointers.

Its successful, nonempty path builds a 24-byte header, followed by the
unchanged gather buffer:

| Header offset | Field |
| ---: | --- |
| 0 | Timestamp, uint64 |
| 8 | PID, uint32 |
| 12 | TID, uint32 |
| 16 | LBR filters, uint32 |
| 20 | Zero padding, uint32 |

The caller passes two data descriptors to writer `0x25cc00`: header length 24,
then the exact gather pointer and its returned byte length. Hook ID `0x0c20`
is classic kernel group SPARE1 plus opcode 32. The existing public group GUID
definition and Microsoft's parser connect this to
`99134383-5248-43fc-834b-529454e75df3`, the same provider/opcode already used
by our collector. Microsoft's parser confirms the 24-byte header and three
qwords per branch, while naming the third word Reserved.

The writer's descriptor-copy loop calls exported `RtlCopyMemory` at
`0x25d181` with each source pointer/length. No INFO-word transformation occurs
between the gathered triples and the event payload on this bound path.
This caller/writer connection is static source/byte evidence; the complete
event writer and native kernel were not executed.

## Misprediction input contract

For the identified Intel INFO-register paths, hardware bit 63
(`0x8000000000000000`) is the misprediction indicator. Architectural LBR
requires `CPUID.1c.0:ECX[0]` to advertise support for that bit. Legacy formats 5/7
supply the separate INFO register. The preserved public hardware definitions
and Linux INFO reader bind both the bit position and architectural capability.

An identified supported slot can therefore contribute one Count and its
bit 63 value to Miss, using exactly the same accepted slots. An unavailable
INFO path supplies no measured miss value; the zero-filled third word is not
evidence of zero mispredictions. Reconstructed execution intervals and
ordinary indirect-call annotations retain their separately recovered rules.

This is the missing source contract for a future generic collector/learner
integration. Capture-v2 lacks the per-event processor identity and relevant
CPU/kernel format metadata. This upload cannot retroactively supply those
facts to the older capture, and the existing capture is not rewritten. Other
Windows builds require an identified equivalent producer contract.

## Validation and retained limitations

An independent model and predictions were frozen before original instruction
emulation. All 131 gather cases and 663 Intel initialization cases match,
including MSR read order, raw triples, status, widths, depth and output size.
The original code performs 1,683 gather MSR reads and 433 initialization reads
across these cases. Only CPUID/RDMSR hardware inputs are supplied explicitly;
function returns, branches, arithmetic flags and original opcodes are not
forced. No native kernel or driver is loaded.

GNU disassembly independently matches 1,276 selected instruction boundaries,
including 301 actually visited boundaries. The existing static-analysis installation
confirms nine cached byte ranges totaling 5,429 bytes and supplies decompilation
of the gather, initialization and event connection. Its CPUID unreachable-code
and type-propagation warnings are retained; decoded bytes and instruction
emulation carry the relevant claims. No tooling is reinstalled.

The first joined offline auditor assumed every public-source receipt had an
HTTP-status field. The MSR-header receipt records URL/time/size/hash instead;
the retained failure precedes a versioned parser correction. Audit 02 checks
all content sizes/hashes and explicitly records the missing status field.
No model or original instruction-emulation case is replayed for that fix.

The missing kernel/third-word source question is closed for this build.
Metadata capture, collector/learner integration and the other tracked RE and
independent-port work remain open; this checkpoint does not claim full parity.
