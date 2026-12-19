# Original LEAVE admission and copied prefix chains

Checkpoint 237 continues the reverse engineering from the released r35 package.
The original iBOT inliner accepts fixed-frame bodies ending in `LEAVE; RET` at
eligible source tail sites. A CALL copied inside such a frame can inline an
ordinary stack-independent prefix and continue through its tail-prefix chain.
The nested operations keep ordinary CALL semantics.

Thirty-six original-runtime controls cover 181 decoded functions. An independent
replay checks all 610 decisions, including 590 acceptances and 20 rejections,
465 introduced queries, complete updated instruction traits, visit-time counts
and final pass fields. Explicit SP-tail-off, cascade-off, zero-count and ordinary
CALL controls bind the relevant restrictions. The ordinary CALL controls retain
the original nonleaf restriction.

The active build 232 matches 168 complete function selections and differs in 13.
Those differences are the implementation target, rather than a new optimizer
policy. The controls include nested saves, explicit RBP restoration, LEAVE
with an ordinary leaf CALL, and prefix chains through 16 tested descendants.
The tested depth is evidence, not an implementation limit.

The original DLL's complete canonical function extents for candidate analysis
at RVA `33ae00` and the worker at `339d50` are retained. Source bytes, DLL text,
the original builder vtable and object destruction are checked. This campaign
executes the original inliner component; it does not execute a public installer
or a generated application.

| Evidence | SHA-256 |
| --- | --- |
| Original-runtime receipt | `bde3fbdefd38e720187bf0d18678407fa0740be412fb712e1e5fe2623c098f78` |
| Independent replay | `e564b809855c52c19a5ff1831e425a9b68a09ffcc8d7b7f016e271f0df37db3d` |
| Baseline function comparisons | `1f42fd08a45ee8b63867e72b16f5882c0537e4050a1d910cf9c0762bf0a66525` |
| Complete original function extents | `5a96cca6a1883b91e6fe5a166fd158c498f4f8b859159e9b306e683002ca1b5e` |

Evidence is in `evidence/20261030-leave-tail-admission`. The active 298 product
sources, build 232 and released r35 remain unchanged. A port recipe has been
written but has not been built or verified. The next delivery must connect
these recovered decisions through source discovery, scheduling, generated
code and Win64 metadata, then execute the result and package the tested core.

Identical immutable archived sources now share storage by verified content,
size, permissions and owner. All paths and bytes are retained. The sharing
receipt records 43,673 relinked files and restores workspace capacity without
discarding earlier evidence or releases. Archived sources must be treated as
immutable; changes require independent files or atomic replacement.
