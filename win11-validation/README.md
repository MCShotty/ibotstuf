# Intel iBOT — Windows 11 & Core 0 Lion Cove Validation Update (`IPPP 26.08.100.3`)

This archive packages all non-article reverse-engineering scripts, native Windows 11 re-tests, Core 0 Lion Cove P-core benchmark harnesses and raw CSVs, regenerated JSON receipts, and independent verification reports produced against **Intel Platform Performance Package `26.08.100.3`** (`ibtpgo64.dll` string `1.0.10072.1125` / fixed `1.1.0.0`, SHA-256 `a76bf4c8f8bdce1cf114e2fcbe969cbad22f8f61abfd4eb13971bea1b737d8d1`).

**No proprietary Intel binaries, installers, MSIs, CABs, compiled EXEs/DLLs, or article drafts/SVGs are bundled.** Every script expects local paths to your own extracted Intel IPPP `26.08.100.3` files and `MCShotty/ibotstuf` checkout (validated against commit `3325857e3912612acb6aaf807daf47a974d94ada`).

## Key Findings Included in This Update

1. **Native Windows 11 `C:\Windows\System32\ntdll.dll` Unwind Validation (Replaces Wine 10 Checks)** (`win11_retests/`):
   - Linked directly to Windows 11 `ntdll.dll` (`RtlAddFunctionTable`, `RtlLookupFunctionEntry`, `RtlVirtualUnwind`).
   - Walked **`21,916`** instruction-boundary checks across all 20 Win64 integer and XMM registers (`10,252` on Intel-translated `zlib1.dll` 11,910 + `10,256` on 11,911 covering 68 registered hot and chained `0x21 UNW_FLAG_CHAININFO` `.cold` fragments after stepping real emitted prologues, plus `1,408` checks and `12` direct `UNW_FLAG_EHANDLER` co-translated handler dispatches across two distinct OS virtual bases): **`0` register discrepancies**.
2. **Native Windows 11 AngelFire Pass Re-Tests** (`win11_retests/`):
   - `AngelFireDeVector`: Compiled `late_vector_siblings.S` with Windows 11 GCC 14.2, traced natively via Windows 11 VEH single-stepping, translated with real `ibtpgo64.dll` (`DoDeVector=1`), and executed natively on Core 0 (`24.0` → `12.0` divergence under scalar-only training; `24.0` preserved when 1 vector call is present).
   - `AngelFireVect`: Compiled all 6 `vectorizer_kernels.c` variants with Windows 11 GCC 14.2 (`-O2` and `-O3`), VEH-traced natively, and ran through real `ibtpgo64.dll` (`DoVect=1`); `saxpy` (`-O2`/`-O3`) and `three_calls` rejected across all variants, `signature_control` enters the filter only at 16 constants with `vdivss` present.
   - `AngelFireTPause`: Replayed directly on Windows 11 against extracted `ibtpgo64.dll` (`1,896` rewrites, `3,792` bytes removed, `3,246` retained; exact `4 B TPAUSE → 2 B PAUSE`).
   - `AngelFireFalseDepBreaker`: Verified `10,000`-backedge threshold and `XMM15` merge redirection directly on Windows 11.
3. **Root Cause of `IBTMispredictOpt` 43-Byte `setb; add [rsp+9], 0; sete` Codegen** (`static_re/`):
   - Disassembled `lower_predicate_formula` (`0x1161890`) and `X86MCPlusBuilder` vtable (`0x1ba4d90`): unary `NOT(captured_flag)` emits `X86::ADD8mi` (`0x27f`, imm `0`) via `+0x898` and `X86::SETCCm` (`0x103e`, `X86::COND_E = 4`) via `+0x8c0` instead of inverting `COND_B` to `COND_AE`.
4. **`APO_PROCS64.dll` `HookMask` 4-Bit Topology Hook Bitmask** (`static_re/apo_hookmask_disasm.py`):
   - Verified directly in `ApoInit` (`0x1ff0`): `0` hooks all four APIs; bit 0 (`1`) = `GetSystemInfo`, bit 1 (`2`) = `GetNativeSystemInfo`, bit 2 (`4`) = `GetLogicalProcessorInformation`, bit 3 (`8`) = `GetLogicalProcessorInformationEx`.
5. **Core 0 Lion Cove P-Core Benchmarks (`Intel Core Ultra 7 258V`, Lunar Lake, Windows 11)** (`benchmarks/`):
   - **`13,536`** timed CSV rows across `core0_benchmarks.csv` (`11,520`), `core0_zlib_benchmarks.csv` (`1,152`), and `core0_real_intel_zlib.csv` (`864`), **`0` core migrations** (pinned strictly to LP 0 P-core).
   - Native execution of real `ibtpgo64.dll`-translated `zlib1.dll` (`11,910` 6 B `jae` vs `11,911` 43 B shift): `11,910` beats `11,911` `90/144` at Level 6 (`55.588` vs `56.187 µs`) and `74/144` at Level 9 (`58.919` vs `59.237 µs`), with 12/12 byte-identical compressed streams.
   - Independent crossover sits between `10%` and `12%` requested shifts on Lion Cove (`0.929` vs `1.057 ns` at `10%`; `1.120` vs `1.044 ns` at `12%`); dependent `R8` pointer-chase blows Intel 43 B up by `+3.283 ns` (`1.681 → 4.964 ns`), SETAE 33 B recovers `1.638 ns`, and Branch beats Intel 43 B `144/144` even on 50% random bits.
6. **Documented Repo Discrepancies & Independent Verification Sign-Off** (`reports/`, `audit/`, `verify/`):
   - Full `VERIFICATION_SIGNOFF.md` (7/7 canonical evidence JSONs matched bit-for-bit LF SHA-256; `apo.config` 21/21 segments decoded; 32/32 `BTF0` profiles verified; `pytest` `264 passed / 2 failed` due to synthetic EOS-marker bug in `test_decode_apo_config.py`; `audit_ibtpgo_binary_anatomy.py` 4-page Unicorn map bug; PE timestamp `2026-07-13T11:06:03Z` vs `04:05:48`; `DISC-01`–`DISC-10`).

## Directory Layout

- `reports/` — Top-level Markdown reports & installer manifest (no binaries)
- `audit/` — Complete 2,021-file repo inventory & validation matrix
- `static_re/` — Static RE scripts, `lower_predicate_formula` proofs, and `APO_PROCS64.dll` `HookMask` verifier
- `win11_retests/` — Native Windows 11 `ntdll.dll` unwind, VEH tracer, `AngelFireDeVector`, `AngelFireVect`, `AngelFireTPause`, and `AngelFireFalseDepBreaker` scripts & receipts
- `benchmarks/` — Core 0 Lion Cove P-core MASM/C harnesses, modified `deflate.c` sources, `dumpbin`/objdump disassembly verifications, synthetic inputs, and all 13,536 raw CSV rows
- `regenerated_evidence/` — Clean JSON receipts regenerated directly from IPPP `26.08.100.3` (including all 21 decoded `apo.config` segments)
- `verify/` — Independent verification scripts (`verify_static_independent.py`, `verify_runtime_independent.py`, `verify_diffs_and_csv.py`)
- `MANIFEST.sha256` — SHA-256 checksums of every file in this archive
