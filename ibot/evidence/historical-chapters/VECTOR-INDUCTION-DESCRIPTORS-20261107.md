# Original induction descriptor bridge — checkpoint 344

The original recurrence analysis, descriptor publication, planner lookup and
class-31 recipe now have a verified identity chain. A fresh composed caller
completes both workers and all enclosing cleanup. Fourteen read-only records
show that the descriptor created for the physical RBX phi is the same object
returned to the planner and stored in the induction recipe.

This also corrects terminology in checkpoint 343: `804290` queries previously
computed descriptors. The actual recurrence-recognition wrapper is
`1128de0`, which calls `7fbd60` and then `1128990`. The checkpoint-343 null
query result and header-only failure classification remain valid.

Evidence is `evidence/20261107-vector-induction-descriptor/`. The frozen
prediction SHA-256 is
`e73216d271012dadc171bc63bf44c42513bbeb1d525cb3d2d5a9bef7287d1f42`.
The canonical audit is `audit-03/contract.json`, SHA-256
`641074039185ab7ba4485b46dac7e59721734e562f8ed1177870fe72ed3ca32f`.
The owner uses returns 1451/1453, constants `10.8125+j/128`, and profile
`472*3637=1716664` with 1713027 backedges. No earlier owner was replayed.

## Recognition and publication

`803be0` visits phi-marked abstract instructions in the loop. Its recognition
wrapper first requires SCEV class 8, an AddRec. The inner routine requires
the AddRec's loop pointer to equal the input loop and exactly two collected
leaf definitions. It classifies those definitions using the loop's block
membership set. The step is either the AddRec's second operand or an AddRec
formed from its remaining operands for a higher-order recurrence. It requires
that step to be a constant or loop invariant before producing kind 1.

In this owner the producer examines three phis, in order: ZMM0/register 247,
RBX/register 53, and EFLAGS/register 28. Its returns are `[0,1,0]`. Only RBX
publishes a descriptor. The later planner queries only that RBX phi.

The analysis object stores a dense map at `18` and an ordered descriptor table
at `30`. Each 16-byte map bucket contains a phi pointer and a 32-bit table
index at offset 8. Each table row is 56 bytes: an eight-byte phi key followed
by its 48-byte descriptor. The actual RBX maps to row zero.

| Descriptor offset | Bound meaning |
| --- | --- |
| `00..0f` | Value-handle linkage/tag state |
| `10` | Tracked outside-loop initial value |
| `18` | Kind DWORD; observed value 1 |
| `20` | Step SCEV pointer |
| `28` | Inside-loop update instruction pointer |

The handle's first 16 bytes change while later phis are analyzed. Its tracked
value, kind, step and update fields remain identical from publication through
the planner query. A separate before/after comparison at the query confirms
that the complete descriptor is unchanged by the query itself.

## Lookup and recipe

`804290` contains no calls and performs no recurrence recognition. For a valid
class-29 instruction with its phi marker set, it probes the map, obtains the
stored index and returns `table + index*56 + 8` only when the descriptor kind
is 1 or 3. Absent keys, an unset marker and other stored kinds return null.
The actual native positive here is kind 1; kind 3 acceptance is source-bound.
Invalid object pointers or other value classes are outside this query's
supported input domain; its initial null cast is subsequently dereferenced.

The planner passes the returned descriptor as `311a60`'s fifth argument. The
constructor stores the source phi at recipe `a8`, the descriptor pointer at
`b0`, and class byte 31 at `08`. Its two operand values exactly equal the
first-value and mapped-step arguments supplied by the planner. The recipe's
actual planner-map publication matches the same object among all sixteen
published recipes. This establishes production and construction; downstream
class-31 execution and additional induction forms remain separate work.

## Prediction and audit history

Thirty-eight of 39 frozen fields match. The model predicted one recognition
call; the producer actually examines three candidates. That one semantic gap
is retained without changing the model. Audit 1 stopped at its corresponding
ten-record assumption. Audit 2 selected the successful candidate correctly
but compared the handle-list links across publication and later query phases.
Audit 3 checks stable semantic fields across those phases and all bytes at
the actual query boundary. All three audit sources and failures are retained;
the native owner ran once.

Static-pass-02's two high-RVA addresses were formed by string concatenation and
reported `MISSING`; Static-pass-03 uses image-base addition and retains the actual
recognizer bodies. A pre-native derivation check also rejected a redundant
replacement before an owner existed. The inherited preparation console label
still prints 1061/1063; the frozen packet bytes, controls and derivation all
contain 1451/1453 and were checked before invocation.

The audit binds 2,608 original instruction boundaries, eight cached ranges
totaling 10,548 bytes, and matching read-only static-analysis identities. It also checks
1,024 offline kind/marker/presence cases against the independent semantic
lookup model; these are not additional original calls. The observer restores
80,404 episodes with five additional page faults and no dropped records.
Original TEXT/payload preservation and owner/output/module/context/pass
cleanup all complete.

The fixture retains the explicit original SSA use replacement established in
checkpoint 310. It does not establish automatic whole-entry success. Product
source 298, core 241, release r37 and protected source 45 remain unchanged.
No optimizer application is issued.
