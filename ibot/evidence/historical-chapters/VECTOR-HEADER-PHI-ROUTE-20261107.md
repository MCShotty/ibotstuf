# Original header-only phi route

Checkpoint 343 closes the producer question left by checkpoint 318. The
missing `(46,46)` edge mask is original planner behavior for this input. It
was not a `31fb60` call hidden by the earlier observer.

The confirmatory model was frozen before the new owner existed. Its model
note SHA-256 is `1ff54431812ea34c48eb657209fc93189235c5e173eac2f53987cdd9e3d8fd39`;
the prediction SHA-256 is
`d217238a5787123ec78d1aafbc77d559fd6c09a259ea5f443d084372c6d8beff`.
The fresh owner uses returns 1421/1429, constants `10.5625+j/128`, and profile
`464*3623=1681072` with 1677449 backedges. It is a new source/input identity;
the checkpoint-318 owner was not replayed.

The live source loop object contains exactly one member, header block 46, and
no child loops. The source function blocks are `[0,46,122]`. In planner
`313390`, `313710 cmp r13,r12` is true once and branches to the header path at
`313835`. The non-header predecessor loop containing the only planner call to
`31fb60` at `31379d` is never entered. Both the callsite and the producer
entry have zero records. The header path inserts one null block-mask entry
and calls condition preparation once at `31386a`.

The first plan instruction observed at `313ec8` is the physical ZMM0 phi,
class 29, flag byte 1, register 247, in source block 46. Its sole `804290`
recognizer call returns null. Control takes the generic fallback through
`313f51`, calls `320190` once at `313f69`, and never reaches `311a60`,
`313fea`, or `314003` before the failure. At generic entry:

- the edge-mask map has zero entries and zero buckets;
- the block-mask map has one entry and 64 buckets;
- the recipe map still has zero entries and zero buckets;
- the phi inputs come from blocks `[46,0]`;
- its first requested edge is `(46,46)`;
- lookup returns `AL=0` and a null output row.

The original then reaches `320613`, reads through that null row, and the
process exits 81. The exception handler publishes read-only state and returns
`EXCEPTION_CONTINUE_SEARCH`; it does not redirect RIP, supply a result, resume
the worker, or manufacture exit 81. The source instruction hash is identical
immediately before the worker and at the fault. The owned payload constants
and pinned original file identity also remain unchanged.

The frozen model got the central producer prediction right but got the phi
order wrong. It predicted that RBX/register 53 would first publish a class-31
induction recipe, followed by the ZMM0 generic route. Native execution reaches
ZMM0 first and faults before any later plan instruction can be visited. Seven
fields are therefore retained as failed predictions: recognizer count, phi
order, descriptor sequence, induction-constructor count, induction-publication
count, induction recipe class, and induction register. Thirty-five of 42
fields match. The failed auditor that required two recognizer calls is also
retained; audit v2 accepts the observed route without changing the model or
replaying the owner.

This result does not show that the source contains no later RBX induction phi,
or that the original lacks its class-31 induction route. Checkpoint 336
already verifies that route on a successful owner. Here, later plan
instruction order is unobserved because the first generic phi terminates the
worker. The classification is limited to this header-only physical ZMM
recurrence, and it does not claim unrestricted automatic vector admission.

Audit v2 binds 1,629 closed original operations, 1,633 selected instruction
and exit-byte matches, seven cached ranges totaling 7,113 bytes, and matching
read-only static-analysis identities. The canonical audit contract SHA-256 is
`fbc6d476b1438eb3f48767dc466d7c95e3a7da2612e7949545ec0ba98ceaf111`.
Product source 298, compiled core 241, release r37, and protected source 45 are
unchanged. No application was run and no optimizer was issued.

