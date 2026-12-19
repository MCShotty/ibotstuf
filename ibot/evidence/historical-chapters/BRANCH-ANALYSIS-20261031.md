# Original decoded branch analysis — 31 October 2026

Checkpoint 285 closes the selected raw-versus-symbolic target and rejected
instruction contracts of the original branch analyzer. One first original
source-owner process completes 43 component calls; the first auditor matches
all predictions saved before native execution. Results include 31 successful
analyses, twelve rejected analyses and two failures retaining partial outputs.

Workspace execution recovered without reinstalling tools. The preceding
checkpoint's entire 175,505-entry root manifest reverified with its original
SHA-256 before this work. Existing Python, Wine, compiler and Wine prefix work.
Product source 298, compiled core 241 and release r37 remain unchanged.

## Actual decoder and source ownership

The existing three-function source fixture constructs and lifts its original
source objects, translation context, X86 builder and basic blocks. The ordinary
decoder at context `+0x3f8`, through its real virtual method `0x2fef20`, produces
all 56 supplied MC instructions from raw bytes. No opcode or raw operand is
assigned by the host. Independent public LLVM 19 decoding agrees on every
status, consumed length, opcode and all 71 typed raw operands.

Thirty instructions receive explicit symbolic target inputs through the
original builder's target setter, using existing source-block labels and its
real MCContext. Thirteen original annotation setter calls supply the listed
tail, conditional-tail, size and dynamic inputs. These are deliberately
prepared component inputs, not claims of automatic frontend symbolization or
annotation production.

Each case borrows an instruction span on one real source-created basic block,
then calls its actual `analyzeBranch` wrapper `0x2a25a0`. That wrapper constructs
both real iterator objects and invokes the real X86 analyzer `0x7a0a20` through
builder slot `+0x6d0`. The observer records backward instruction visits without
replacing registers, arguments, return values or instruction pointers.

Every input MC header and operand array remains byte for byte unchanged by
analysis. The original block header restores exactly before the next case.
The complete before/after views of all three source functions are equal.
Original operand allocations are released, all 86 iterator objects destroy
(including every rejection), and the original source/translation owners
destroy normally. Source bytes and DLL text remain unchanged; no C++ or other
exceptions occur.

## Recovered behavior

| Supplied component input | Original result |
| --- | --- |
| Empty span, ordinary MOV, RET or CALL | Successful scan, no branch outputs |
| Raw short/near JMP with immediate displacement | Successful; unconditional instruction is returned, target is null |
| Symbolized short/near JMP | Successful; original symbolic target and instruction are returned |
| Raw short/near Jcc | Rejected because its target is not a symbol |
| Symbolized short/near Jcc | Successful; conditional instruction and target are returned |
| Jcc followed by JMP | Backward scan returns both instructions and their respective targets |
| JRCXZ, JECXZ, LOOP, LOOPE or LOOPNE | Rejected by the ordinary conditional-form contract |
| Register or memory indirect JMP | Rejected without a tail marker |
| Tail or conditional-tail annotation, value zero or one | Presence excludes the instruction from ordinary branch analysis; scan stops successfully |
| Dynamic tag nine or neighbouring size tag eight | Ordinary branch analysis remains active |
| Unsupported prefix before a symbolized JMP | Rejected, retaining the already found JMP pointer and target |
| Trailing ordinary instruction, machine NOP or RET | Stops the backward scan before earlier branches |

The raw-JMP result reflects the compiled original: it does not contain the
public source's target-null assertion. This is a component observation, not
permission to treat a null destination as a valid canonical CFG edge.
Likewise failure is not an instruction to discard partial output pointers:
both explicit failure-prefix controls preserve the JMP already visited.

Two unconditional jumps and JMP-before-Jcc controls bind the compiled
backward update order, including clearing the conditional pointer when an
earlier JMP is processed. They are explicit spans, not claims that the normal
frontend emits every such sequence.

## Pseudo classification correction

Builder slot `+0x68`, method `0x799780`, tests bit three of the full
`MCInstrDesc::Flags` word: **isPseudo**, rather than a CFI-only opcode test.
The earlier checkpoint 284 table's CFI label was too narrow. Its original
bytes and results remain preserved; this checkpoint corrects their meaning.
The public decoder traits match all original descriptor flags for the fifteen
opcodes in this corpus. None of these raw-decoded instructions is pseudo, so
this checkpoint does not claim native execution of the pseudo-skip outcome.

The terminator query also includes the original optional terminal-trap rule.
The corpus contains no traps and every decoded branch is already a terminator;
that option therefore cannot affect these predictions. Tail classification
uses annotation **presence** for either tag four or five, including zero.

## Code binding and evidence

| Original method | Normal instructions | Covering intervals |
| --- | ---: | ---: |
| Basic-block wrapper `0x2a25a0` | 55 | 1 |
| X86 analyzer `0x7a0a20` | 166 | 1 |
| Target-symbol query `0x7a09a0` | 38 | leaf, no PDATA |
| Target input setter `0x7aaa40` | 17 | 1 |
| Pseudo query `0x799780` | 9 | leaf, no PDATA |
| Branch query `0x79afc0` | 25 | 1 |
| Terminator query `0x2e94a0` | 30 | 1 |
| Condition query `0x79bca0` | 32 | 1 |
| Ordinary Jcc predicate `0x2e4a40` | 10 | leaf, no PDATA |
| Tail-marker presence `0x2e9620` | 68 | 1 |
| Shared annotation setter `0x163320` | 189 | 1 |
| Ordinary raw decoder `0x2fef20` | 141 | 1 |
| Iterator decrement/dereference/equality | 2 / 2 / 4 | leaf, no PDATA |
| Iterator deleting destructor `0x3bc10` | 18 | 1 |

All 10,355 guarded instructions have paired single steps; 285 distinct native
boundaries are covered by the selected complete bodies. GNU independently
corroborates 806 selected boundaries across fourteen ranges / 2,804 bytes.
All page protections, observer registrations and trap flags restore.

Canonical evidence is `evidence/20261031-branch-analysis/`:

- `original-01/`: first original process, independent public decoder output,
  pre-native predictions/identities, exact inputs and executed source closure.
- `audit-01/`: first auditor, exact comparisons, full selected bodies,
  descriptor flags, iterator slots and independent original-byte checks.
- `pre-native/`: retained method/ABI inspections made before execution.
- `analysis-source-snapshot/`: current tools/docs, preceding verification
  records and workspace reconnection evidence after sealing.

Model SHA-256:
`2ea04f3de29ddc46975e44e2e2c14dc2b4e7ff01cae37afce459ff6cf63d9987`.
Comparison SHA-256:
`0220a4f0afd2175e8172ce91567ecdd34b39b8469c97f79993f1a49e19f806de`.

The checkpoint 283 JRCXZ whole-source lifting failure is neither retried nor
overturned by this component result. Jump tables/multiple successors, native
pseudo-skip/trap controls, broader EH, automatic metadata production, enclosing
pass/frontend composition and production ports remain open. No generated
application, whole optimizer or optimizer package is built or issued.
