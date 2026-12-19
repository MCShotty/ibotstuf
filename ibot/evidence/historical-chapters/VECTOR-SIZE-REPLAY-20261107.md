# Independent reconstruction of the twelve ExtTSP block sizes

Checkpoint 363 independently reproduces every block-size input captured from
the original ExtTSP wrapper in checkpoint361. Public LLVM encodes139 real
MC records, while the recovered pseudo rule skips two opcode0 records. All
twelve totals match, summing to505bytes. The comparison reuses saved data;
no original owner or generated application is replayed.

Evidence: `evidence/20261107-vector-size-replay/`. Canonical audit SHA-256:
`e832555c3d38c4e44de1f3f3b2bad8b150cb08d9181e6f4f2c759df874d4fdee`.
Source298/core241/r37/protected45 remain unchanged. No optimizer is issued.

## Exact independent inputs

The new reference receives checkpoint361's actual pre-order MC opcodes,
architectural operands and stored-size annotations. The observed original
size totals are excluded from its input. Symbol expressions are reconstructed
as references for length computation; relocation values and application
semantics remain outside this comparison.

The reference uses the already installed, unmodified public LLVM19 backend
and the previously matched opcode/register numbering. Its policy follows
checkpoint362: skip pseudo instructions, prefer a present stored size,
otherwise encode, sum the byte lengths and clamp a zero total to one.
The executable, source, library, header and input identities are frozen
before the public comparison runs.

This is explicitly a post-capture conditional comparison. It is not described
as a blind prediction frozen before checkpoint361's original run. No original
size is supplied as an encoder answer, correction or lookup table.

## Skip-bit identity and complete descriptor coverage

The public headers establish, through compiled assertions:

```text
sizeof(MCInstrDesc) = 32
offsetof(MCInstrDesc, Flags) = 16
MCID::Pseudo = 3
```

Those facts match original `0x799780`'s reverse32-byte descriptor lookup and
bit3 read at descriptor+0x10. All19,817 public generic Flags words match the
pinned PE's original descriptor table; all pseudo classifications agree.
The eight previously recorded TSFlags differences remain separate fields.
This resolves checkpoint362's deliberately unnamed numeric skip predicate.

The actual vector body has two opcode0/PHI descriptors, at MC indexes4 and11.
Both take the pseudo route and contribute zero, regardless of their different
operand arities. The other139 records take real public encoding; none of
these141 captured records uses the stored-size override.

## Results and limits

| Block index | Original size | Independent size |
| ---: | ---: | ---: |
| 0 | 55 | 55 |
| 1 | 80 | 80 |
| 2 | 6 | 6 |
| 3 | 6 | 6 |
| 4 | 4 | 4 |
| 5 | 14 | 14 |
| 6 | 8 | 8 |
| 7 | 20 | 20 |
| 8 | 20 | 20 |
| 9 | 38 | 38 |
| 10 | 97 | 97 |
| 11 | 157 | 157 |

There are no size or generic-flag mismatches. This closes the independent
size-input boundary left explicit by checkpoint362 for this actual graph.
It establishes lengths, not complete native/private encoder equivalence,
every possible operand form, relocation semantics or the unsupported records'
application behavior. Full automatic entry and remaining independent ports
are still separate work.
