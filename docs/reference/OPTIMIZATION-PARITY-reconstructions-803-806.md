## Reconstruction 803 · Full binary anatomy, RTTI and IPC wire schemas

Intel's `ibtpgo64.dll` (`36,988,664` bytes) contains `91,464` `.pdata`
exception-directory entries (`62,781` root functions and `28,683`
`UNW_FLAG_CHAININFO` chained cold fragments) spanning 13 contiguous
link-order `.text` zones (`0x1000..0x1753000`). Every single entry below
the CRT initializer boundary `0x2089f0` (`11,709` root functions across
the five Intel IPC, cache, translator SDK, EH writer, and XED zones) has
zero chained fragments, whereas all `28,683` chained cold fragments sit at
or above `0x2089f0` (`51,072` root functions across the eight CRT,
Detours/DbgHelp, BOLT/Angelfire, MSVC EH/RTTI, LLVM 19, and UCRT zones).

| Link-order `.text` span | Zones | `.pdata` entries | Root functions | `UNW_FLAG_CHAININFO` fragments |
| --- | ---: | ---: | ---: | ---: |
| `0x0001000..0x02089f0` | 5 | 11,709 | 11,709 | 0 |
| `0x02089f0..0x1753000` | 8 | 79,755 | 51,072 | 28,683 |
| Complete `.text` | 13 | 91,464 | 62,781 | 28,683 |

Scanning `.data` and `.rdata` recovers all `592` MSVC x64 RTTI
`TypeDescriptor`s, `207` `CompleteObjectLocator`s, and `207` RTTI-backed
vtables (`791` virtual method slots), including `WinCompressor`
(`vt = 0x1ec2a28`, four methods `0x53800`, `0x53870`, `0x539e0`, `0x53ae0`
wrapping `Cabinet.dll` `<compressapi.h>` ordinals `30, 31, 33, 35, 40, 43,
45` with an 8-byte `<2I` `[compressed_size, uncompressed_size]` frame inside
`AGLF\x04\0\0\0`). Clean-room builders and readers reproduce the 16-byte
`<BBHIQ` `BtMessageHeader` (`major_version = 1`, `minor_version = 0`,
`message_type` in `1..8` matching the nine-entry table at `0x1bf6fa8`,
`total_size >= 16`, `correlation_id`), the FlatBuffers payloads `GTQ0`
(`0x20a20`), `GTR0` (`0x210b0`), `UCQ0` (`0x21510`), `UCR0` (`0x21650`),
and `GBQ0` (`0x21780`), and `%LOCALAPPDATA%\ibt` (`.fd`, `.bt`, `.btmc`,
`.omc`) cache paths. Unicorn execution of `ibtpgo64.dll`'s native `0x34000`
header validator verified all `57` acceptance and rejection cases (`major in
(0, 1)`, `1 <= message_type <= 8`, `total_size >= 16`), `DllMain` (`0x569d0`)
returned `1`, and the `0x1fd8ae..0x1fd8dd` CPUID check accepted only
`"GenuineIntel"` (receipt `ibtpgo-full-binary-anatomy.json`, SHA-256
`89f974c23e54234e34061e377562167e8aa02c2f7259896a3ca9700b4eba1402`).

## Reconstruction 804 · Dispatch and unwind through a translated SEH handler

A MinGW-w64 x64 DLL paired a protected numerical caller (`bridge` ->
`invoke`) declaring `.seh_handler custom_handler, @except` with a custom
AMD64 SEH language handler `custom_handler` that saves `RBX`, `RSI`, and
`RDI`, allocates 32 bytes of stack space, inspects `EXCEPTION_RECORD` and
`DISPATCHER_CONTEXT` across even and odd branches, and returns
`ExceptionContinueSearch = 1`. When `custom_handler` is co-translated in the
same module, `GSWriter` (`0x11f180` and `0x11d7e0`) elides the untranslated
handler stub (`ff 25 [rip+disp]` / `e9 <rel32> 90`) and binds `bridge`'s
translated `UNWIND_INFO` handler RVA directly to `custom_handler`'s
translated hot entry while `0xdc456` emits a 5-byte `e9 <rel32>` entry thunk
at source `custom_handler`.

| Handler training profile | Hot range | Cold range | Chained cold (`0x21`) | Decoded boundaries | Boundary differences |
| --- | --- | --- | --- | ---: | ---: |
| Mixed | `[96, 176)` | None | No | 28 | 0 |
| Even only | `[96, 160)` | `[251, 273)` | Yes | 28 | 0 |
| Odd only | `[96, 160)` | `[250, 272)` | Yes | 28 | 0 |

Across all three profiles, both runtime (`RtlAddFunctionTable`) and
`StaticBT` modes, and two load addresses (`0x1800000` and `0x2800000`), all
`96` end-to-end dispatches and all `2,124` `RtlVirtualUnwind` checks under
Wine 10's `ntdll.dll` restored all 20 Win64 registers (`RSP`, `RIP`,
`RBX..R15`, `XMM6..XMM15`) with zero differences (receipt
`wine-translated-handler-unwind.json`, SHA-256
`9e5fc1d1334887a32921e85f25b8ed01b174ea1c6e8ac23a7ea20128afd9a893`).

## Reconstruction 805 · Native whole-module writer parity on miss-selected Mono switches

Executing Unity's `mono-2.0-bdwgc.dll` (`601` selected functions, `47,353`
blocks, `331,067` `MCInst` instructions) under branch-misprediction switch
promotion (`use_mispredicts = True`, `minimum_miss_percent = 1`, rewriting
`18` switch sites with `43` comparisons) through Intel's unbroken 13-pass
pipeline (`0x175ef0..0x18ac01`), whole-module writer (`0x14f410`), and
relocator (`0xe1ba0`) verified every fragment range, `46,082` layout
relocations (`2632bc571561af55b0f98cf8334ed2ea31122cee326984b3aa76fb41849d1231`),
`11,976` source relocations (`b0d6d2da68122841fc469a5fecfe7a004d7cb7c68b32dcaa4c46b76775d9c6b1`),
and all `1,503,640` output bytes (`unlinked_sha256`
`7be3dc9d984afb17051f314ff4dd4beca8f3b625a9b1cfbb5e1fca16bbfe2c41`) at both
64-bit load placements (receipt `package-mono-miss-promotion.json`, SHA-256
`af1391d62f05ae8376a105170764845b47aba1b8536da407f2b90feedd1b8558`):

| Load address | Linked bytes | `original_linked_sha256` / `independent_linked_sha256` |
| --- | ---: | --- |
| `0x140000000` | 1,503,640 | `453c1e1f148c08345030bca96b4af53f34a4ff68057fa4bf2610354675aaa023` |
| `0x7f0000000000` | 1,503,640 | `e16ef3f86246f3f22b59199916478594d32cba9678b03296345ef91fb8c6d31c` |

## Reconstruction 806 · Production switch-table relocation handoff and .pdata UNWIND_INFO symbol index

Across the initialized production `Translator` (`0xa3e91 -> 0xd98d0`) and all
13 default passes (`DISPATCH_RETURN` at `0x18ac01`), `TranslationImageMetadata`
leaves `meta + 0x58 == 0` entering `0x14f410`. Relative 32-bit PIC switch
tables emit `kind = 6` rows into `meta + 0xf0` and pass `0xe1ba0`
(`apply_runtime_relocations`, which accepts layout kinds `{1, 3, 4, 5, 6}`)
in both live (`0xc3947 -> 0xc3966`) and `StaticBT` (`0xc370a -> 0xd87a0`)
drivers, whereas surviving 64-bit absolute switch tables emit `kind = 0`
layout rows and return `0` at `0xe1ba0`, rejecting module emission in both
drivers (`0xc394e -> 0xc3ed9` and `fixups_rejected`). `pdata_unwind_index.py`
decodes AMD64 `UNWIND_INFO` (versions 1 and 2) frame metrics, chained
parents, exports, and RTTI vtable bindings across all `91,464` `.pdata`
records.
