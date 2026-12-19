"""Execute original and reconstructed code after inlining, HFSort and static PE relocation."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import platform
import subprocess
from tempfile import TemporaryDirectory

import capstone

from ibot.reference.direct_call_image import DirectCallImage, emit_direct_call_image
from ibot.reference.x86_shortening import prime_operand_count
from .audit_intel_block_alignment import BlockAlignmentProbe
from .audit_intel_dispatched_inlining import ADDRESSES, COUNTS, LAYOUTS, SYMBOLS, Case, prepare_dispatcher
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_index_vector import REGISTER, SYMBOL
from .audit_intel_inlined_function_placement import (
    ENTRIES, FunctionEmissionOrderProbe, OrderedDispatcher, OrderedModuleProbe, compare_case, summarize,
)
from .audit_intel_module_static_execution import ModuleCallFixupProbe, place_functions
from .audit_intel_optimized_static_execution import write_and_read
from .audit_intel_static_image_emission import StaticEmissionProbe
from .audit_intel_x86_emission import BranchFixup, EmissionProbe


GPRS = {0x33: "%rax", 0x36: "%rcx", 0x38: "%rdx"}


def rows_in_layout(function):
    blocks = {b.label: b for b in function.blocks}
    return (row for label in function.layout for row in blocks[label].code)


def gas_instruction(row, target_label=None):
    operands = row.operands[:prime_operand_count(row.operands)]
    if row.opcode == "CALL64pcrel32":
        (kind, symbol), = operands
        assert kind == SYMBOL and target_label is not None
        return "call " + target_label(SYMBOLS[symbol].function)
    if row.opcode in ("NOOP", "RET64"):
        assert not operands
        return "nop" if row.opcode == "NOOP" else "ret"
    assert all(kind == REGISTER for kind, _ in operands)
    args = [GPRS[value] for _, value in operands]
    if row.opcode == "MOV64rr":
        dst, src = args
        return f"movq {src}, {dst}"
    assert row.opcode == "ADD64rr"
    dst, tied, src = args
    assert tied == dst
    return f"addq {src}, {dst}"


def assemble(directory, name, lines):
    source, obj, raw = (directory / (name + ext) for ext in (".S", ".o", ".text"))
    source.write_text("\n".join(lines) + '\n.section .note.GNU-stack,"",@progbits\n')
    subprocess.run(["cc", "-c", source, "-o", obj], check=True)
    subprocess.run(["objcopy", "-O", "binary", "--only-section=.text", obj, raw], check=True)
    names = {}
    for line in subprocess.check_output(["nm", "-n", "--defined-only", obj], text=True).splitlines():
        address, kind, label = line.split()
        if kind in ("t", "T"):
            names[label] = int(address, 16)
    return raw.read_bytes(), names, obj


def fixed_encodings(directory, functions):
    assembly = sorted({gas_instruction(r) for f in functions.values() for r in rows_in_layout(f) if r.opcode != "CALL64pcrel32"})
    lines = [".text"]
    for i, op in enumerate(assembly):
        lines.extend((f"enc_{i}:", op, f"end_{i}:"))
    binary, labels, _ = assemble(directory, "fixed", lines)
    return {op: binary[labels[f"enc_{i}"]:labels[f"end_{i}"]] for i, op in enumerate(assembly)}


def native_image(module, functions, order, encoder, resolver, padding):
    bodies, pending = {}, []
    for owner in order:
        body = bytearray()
        for row in rows_in_layout(functions[owner]):
            operands = row.operands[:prime_operand_count(row.operands)]
            opcode = module.opcodes[row.opcode]
            encoder.set_instruction(opcode, tuple((k, EXPRESSION if k == SYMBOL else v) for k, v in operands))
            raw, fixup = encoder.encode()
            if fixup is not None:
                assert row.opcode == "CALL64pcrel32" and fixup == BranchFixup(136, 1, -4)
                (kind, address), = operands
                assert kind == SYMBOL and address in functions
                pending.append((owner, len(body), address, opcode, raw, fixup))
            body.extend(raw)
        bodies[owner] = body
    body, starts = place_functions(order, bodies, padding)
    original, relocations = bytes(body), []
    for owner, offset, target, opcode, raw, fixup in pending:
        source = starts[owner] + offset
        patched, record = resolver.resolve_call(opcode, raw, fixup, source, starts[target])
        body[source:source + len(patched)] = patched
        relocations.append(record)
    extents = {a: (starts[a], starts[a] + len(bodies[a])) for a in order}
    return DirectCallImage(original, bytes(body), extents, tuple(relocations))


def inputs():
    for i, (layout, counts, entries, (nested, leaf, top)) in enumerate(product(
        LAYOUTS, (COUNTS[0], COUNTS[2]), ENTRIES, ((False, True, False), (True, False, False), (True, True, True)),
    )):
        case = Case(layout, counts, ("nops", "add", "anchor", "preserve")[i % 4], nested, leaf, top)
        for inline in (0, 1):
            yield case, entries, {"DoInline": inline}


def host_rows(lines, idx, source, output, portable, functions, order, *, block_symbols=None, local_widths=None):
    prefix = f"image_{idx}"
    for tag, body in (("source", source.code), ("intel", output), ("portable", portable.code)):
        lines.extend((".balign 16", f"{prefix}_{tag}:", ".byte " + ",".join(map(str, body))))
    lines.extend((".balign 16", f"{prefix}_gas:"))

    def label(address):
        return f"{prefix}_fn_{address:x}"

    for owner in order:
        lines.extend((".balign 16", label(owner) + ":"))
        function = functions[owner]
        blocks = {b.label: b for b in function.blocks}
        for key in function.layout:
            if block_symbols is not None:
                lines.append(f".L{prefix}_bb_{block_symbols[owner][key]}:")
            for row in blocks[key].code:
                if local_widths is None or row.opcode not in ("JMP_1", "JMP_4"):
                    lines.append(gas_instruction(row, label))
                    continue
                (kind, target), = row.operands
                assert kind == SYMBOL
                width = local_widths[owner, key]
                op, field = ("0xeb", ".byte") if width == 1 else ("0xe9", ".long")
                lines.extend((f".byte {op}", f"{field} .L{prefix}_bb_{target} - . - {width}"))
        lines.append(label(owner) + "_end:")
    for entry, owner in enumerate(ADDRESSES):
        destinations = (f"{prefix}_source+{source.extents[owner][0]}", f"{prefix}_intel+{portable.extents[owner][0]}",
                        f"{prefix}_portable+{portable.extents[owner][0]}", label(owner))
        for j, dest in enumerate(destinations):
            name = f"call_{idx}_{entry}_{j}"
            lines.extend((f".globl {name}", f".type {name},@function", name + ":", "pushq %rbx", "movq %rcx,%rbx",
                          "movq %rsi,%rcx", "movq %rdi,%rax", "subq $32,%rsp", "movq %rsp,24(%rbx)",
                          "testq %rcx,%rcx", f"call {dest}", "pushfq", "popq %r8", "movq %rax,0(%rbx)",
                          "movq %rcx,8(%rbx)", "movq %rdx,16(%rbx)", "movq %rsp,%rax", "subq 24(%rbx),%rax",
                          "movq %rax,24(%rbx)", "andl $0x8c5,%r8d", "movq %r8,32(%rbx)", "addq $32,%rsp",
                          "popq %rbx", "ret"))


DRIVER = """
#include <stdint.h>
#include <stdio.h>
#include <string.h>
struct observation { uint64_t rax, rcx, rdx, stack_delta, flags; };
typedef void call_fn(uint64_t, uint64_t, uint64_t, struct observation *);
DECLARATIONS
static const struct {
    call_fn *code[4];
    unsigned from_rcx, additions;
} entries[] = { ENTRIES };
static uint64_t next(uint64_t *x) {
    *x ^= *x << 13; *x ^= *x >> 7; *x ^= *x << 17; return *x;
}
int main(void) {
    const uint64_t edge[] = {0, 1, UINT64_MAX, UINT64_C(1) << 63, (UINT64_C(1) << 63) - 1, 0x55, 0xaa};
    uint64_t checks = 0;
    for (unsigned i = 0; i < sizeof(entries) / sizeof(entries[0]); ++i) {
        uint64_t seed = UINT64_C(0x9e3779b97f4a7c15);
        for (unsigned k = 0; k < 96; ++k) {
            uint64_t acc = next(&seed), left = next(&seed), step = next(&seed);
            if (k < 49) { acc = edge[(k / 7 + k % 7) % 7]; left = edge[k / 7]; step = edge[k % 7]; }
            uint64_t expected = (entries[i].from_rcx ? left : acc) + entries[i].additions * step;
            struct observation state[4];
            for (unsigned v = 0; v < 4; ++v) {
                entries[i].code[v](acc, left, step, &state[v]);
                if (state[v].rax != expected || state[v].rcx != left || state[v].rdx != step ||
                    state[v].stack_delta || memcmp(&state[v], &state[0], sizeof(state[0]))) {
                    fprintf(stderr, "entry %u pattern %u version %u\\n", i, k, v); return 1;
                }
            }
            ++checks;
        }
    }
    printf("%llu\\n", (unsigned long long)checks);
    return 0;
}
"""


def execute_host(directory, lines, images, *, extra_root_adds=None):
    text, symbols, obj = assemble(directory, "closed", lines)
    declarations, entries, gas_bodies = [], [], 0
    for idx, (case, image) in enumerate(images):
        base = symbols[f"image_{idx}_gas"]
        extra = extra_root_adds[idx] if extra_root_adds is not None else 0
        factors = (int(case.padding == "add") + 2 + (2 * case.nested + 1) * case.leaf_add + extra,
                   1 + case.nested * case.leaf_add, int(case.leaf_add))
        for entry, address in enumerate(ADDRESSES):
            label = f"image_{idx}_fn_{address:x}"
            start, end = symbols[label], symbols[label + "_end"]
            assert (start - base, end - base) == image.extents[address]
            assert text[start:end] == image.code[start - base:end - base]
            gas_bodies += 1
            names = [f"call_{idx}_{entry}_{i}" for i in range(4)]
            declarations.extend(f"extern call_fn {name};" for name in names)
            entries.append("{{" + ",".join(names) + "}," + f"{int(entry == 0)},{factors[entry]}" + "}")
    driver, binary = directory / "host.c", directory / "check"
    driver.write_text(DRIVER.replace("DECLARATIONS", "\n".join(declarations)).replace("ENTRIES", ",\n".join(entries)))
    subprocess.run(["cc", "-std=c11", "-O2", "-o", binary, driver, obj], check=True)
    states = int(subprocess.check_output([binary], text=True))
    assert states == len(entries) * 96
    return dict(platform="Linux x86-64", independent_assembly_function_bodies=gas_bodies,
                entries=len(entries), patterns_per_entry=96, four_way_state_comparisons=states, executions=4 * states,
                checks=["RAX modulo 2^64 against the source arithmetic", "RCX and RDX", "stack pointer after return",
                        "carry, parity, zero, sign and overflow flags across all four versions"])


def audit(dll):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise RuntimeError("This hardware comparison uses the Linux x86-64 host")
    sha, dispatcher = prepare_dispatcher(dll, dispatcher_type=OrderedDispatcher, module_type=OrderedModuleProbe)
    module = dispatcher.module
    pe = module.image
    writer, encoder = FunctionEmissionOrderProbe(pe), EmissionProbe(pe)
    resolver, padding, pe_writer = ModuleCallFixupProbe(pe), BlockAlignmentProbe(pe), StaticEmissionProbe(pe)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    totals, orders, witnesses, digest = Counter(), set(), {}, hashlib.sha256()
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        module.prepare(Case())
        fixed = fixed_encodings(directory, module.snapshot())
        lines, images = [".text"], []
        for idx, (case, entries, settings) in enumerate(inputs()):
            source, run = compare_case(dispatcher, writer, case, entries, (2, 2, 2), settings)
            before = native_image(module, source, ADDRESSES, encoder, resolver, padding)
            native = native_image(module, module.snapshot(), run.emit_order, encoder, resolver, padding)
            portable = emit_direct_call_image(run.module.functions, run.emit_order, SYMBOLS,
                                              lambda row: fixed[gas_instruction(row)])
            assert portable == native, (idx, native, portable)
            sections, virtual_align, file_align = (8, 0x1000, 0x200) if idx & 2 else (7, 0x2000, 0x400)
            static, entry_rva, static_rva, pe_hash = write_and_read(
                pe_writer, native.unrelocated, native.relocations, before.code, before.extents.values(),
                sections, virtual_align, file_align, entry_offset=before.extents[ADDRESSES[0]][0],
            )
            assert static == portable.code and entry_rva == virtual_align + before.extents[ADDRESSES[0]][0]
            backward = 0
            for _, _, _, target, start, _, _ in native.relocations:
                call, = decoder.disasm(static[start:start + 5], static_rva + start)
                assert call.mnemonic == "call" and call.operands[0].imm == static_rva + target
                backward += int(target <= start)
            orders.add(run.emit_order)
            totals.update(static_images=1, surviving_calls=len(native.relocations), backward_calls=backward,
                          forward_calls=len(native.relocations) - backward, call_free_images=not native.relocations)
            host_rows(lines, idx, before, static, portable, run.module.functions, run.emit_order)
            images.append((case, portable))
            digest.update(json.dumps((case, entries, settings, pe_hash, static.hex(), portable.relocations),
                                     separators=(",", ":")).encode() + b"\n")
            tag = "both call directions" if 0 < backward < len(native.relocations) else "all calls removed" if not native.relocations else None
            if tag and tag not in witnesses:
                witnesses[tag] = dict(case=case._asdict(), profile=entries, settings=settings, emitted=summarize(run),
                                      extents=portable.extents, original=before.code.hex(), static=static.hex(),
                                      section_rva=static_rva, relocations=portable.relocations, pe_sha256=pe_hash)
        host = execute_host(directory, lines, images)
    assert len(orders) == 6 and len(witnesses) == 2
    return dict(sha256=sha, comparison=dict(totals), function_orders=len(orders), host=host,
                fixtures=["three functions with register arithmetic, ordinary direct calls and physical fallthrough",
                          "native encoder, function padding, call descriptor binding, resolver and static PE section writer",
                          "portable module uses independently assembled fixed instructions and its own rel32 layout records"],
                result_sha256=digest.hexdigest(), witnesses=witnesses)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
