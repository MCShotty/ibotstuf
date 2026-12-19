"""Emit a profiled three-call caller, compare both Intel writers and execute real pointer choices."""

import argparse
from collections import Counter
from functools import cache
import hashlib
from itertools import product
import json
from pathlib import Path
import platform
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn import x86_const as reg

from ibot.reference.direct_call_image import emit_guarded_call_image
from ibot.reference.inline_traversal import InlineInstruction
from ibot.reference.translation_metadata import apply_runtime_relocations
from ibot.reference.x86_shortening import Instruction, prime_operand_count
from .audit_intel_default_guard_execution import DefaultGuardExecution
from .audit_intel_dispatched_call_promotion import ICP, LATE, compare_setting, prepare_dispatcher
from .audit_intel_guard_address_annotation import TAG as WRITER_ADDRESS_TAG
from .audit_intel_guarded_block_layout import LayoutDispatcher, NativeGuardedLayout
from .audit_intel_icp_index_vector import IMMEDIATE, MARKER, REGISTER, SYMBOL
from .audit_intel_inlined_call_image import assemble
from .audit_intel_optimized_static_execution import source_image, write_and_read
from .audit_intel_pass_sequence import FIXUP
from .audit_intel_promotion_guard_execution import MODULE_RVA, STATIC_RVA
from .audit_intel_selected_call_rewrites import ADDRESS_TAG, TARGETS
from .audit_intel_static_image_emission import NT, SECTION_TABLE


RAX, RBX, RCX, RIP, RSP, R10, R11 = 0x33, 0x35, 0x36, 0x3a, 0x3d, 0x79, 0x7a
GPRS = {RAX: "%rax", RBX: "%rbx", RCX: "%rcx", RIP: "%rip", RSP: "%rsp", R10: "%r10", R11: "%r11"}
RVA = tuple(MODULE_RVA + 0x300 + i * 0x100 for i in range(4))
IDENTITY_RVA = MODULE_RVA + 0x680
SYMBOL_RVAS = dict(zip(TARGETS, RVA[:3], strict=True))
MASK = (1 << 64) - 1


def memory(base, displacement, *, scale=1, index=0):
    return ((REGISTER, base), (IMMEDIATE, scale), (REGISTER, index), (IMMEDIATE, displacement), (REGISTER, 0))


def lea(marker, loc=0):
    return Instruction("LEA64r", 0, loc, ((REGISTER, RAX), *memory(RAX, marker, scale=4, index=RAX)))


class ArithmeticCaller(NativeGuardedLayout):
    padding = 0

    def fixture(self, pattern, permuted):
        super().fixture(pattern, permuted)
        for i, site in enumerate(self.every):
            block = self.blocks[site]
            source = self.read_row(site.instruction, False)
            tail = source.operands[prime_operand_count(source.operands):]
            self.write_row(site.instruction, source._replace(opcode="CALL64m", operands=(*memory(RCX, 8 * i), *tail)))
            self.write_row(site.instruction + 32, Instruction("NOOP", 0, source.location + 2, ()))
        for i, owner in enumerate(self.owners[2:]):
            block, = self.vector(owner + 0x3e0)
            contents = [lea(i + 1, 0x5000 + i * 16)]
            if not i:
                identity = Instruction("LEA64r", 0, 0x5080, ((REGISTER, RAX), *memory(RAX, 0)))
                contents.extend([identity] * self.padding)
            contents.append(Instruction("RET64", 0, 0x5005 + i * 16, ()))
            code = self.reserve(32 * len(contents))
            self.put(block, "3Q", code, code + 32 * len(contents), code + 32 * len(contents))
            for j, row in enumerate(contents):
                self.write_row(code + 32 * j, row)
        self.source = self.snapshot()

    def join_calls(self):
        super().join_calls()
        self.source = self.snapshot()

    def keep_target_call(self):
        # This target still computes the same result, but delegates to a
        # returning helper first. Intel sees a real indirect call in its body.
        block, = self.vector(self.owners[2] + 0x3e0)
        start, end = self.get(block, "2Q")
        size = end - start
        code = self.reserve(32 + size)
        self.vm.mem_write(code + 32, bytes(self.vm.mem_read(start, size)))
        self.write_row(code, Instruction("CALL64m", 0, 0x5090, memory(RCX, 24)))
        self.put(block, "3Q", code, code + 32 + size, code + 32 + size)
        self.source = self.snapshot()

    def writer_blocks(self, owner=None):
        owner = self.owners[0] if owner is None else owner
        result = []
        for b in self.vector(owner + 0x410):
            label, = self.get(b + 0x70, "Q")
            start, end = self.get(b, "2Q")
            rows = []
            for ptr in range(start, end, 32):
                row = self.read_row(ptr, False)
                n = prime_operand_count(row.operands)
                operands = row.operands[:n]
                # The writer probe has its own annotation registry and arena. Carry
                # across the native boolean object by its registered semantic name.
                if row.opcode == "MOV64ri" and operands[1][0] == SYMBOL:
                    tag, = (v for k, v in row.operands[n:] if k == IMMEDIATE and v >> 56 == ADDRESS_TAG)
                    operands += ((MARKER, 0), (IMMEDIATE, WRITER_ADDRESS_TAG << 56 | (tag & ((1 << 56) - 1))))
                rows.append((self.opcodes[row.opcode], row.location, operands))
            result.append((label, tuple(rows)))
        return result


def gas(row):
    ops = row.operands[:prime_operand_count(row.operands)]

    def mem(arg):
        (k, base), (s, scale), (i, index), (d, disp), seg = arg
        assert (k, s, i, d, seg) == (REGISTER, IMMEDIATE, REGISTER, IMMEDIATE, (REGISTER, 0))
        parts = GPRS[base] + (f",{GPRS[index]},{scale}" if index else "")
        return f"{disp}({parts})"

    if row.opcode in ("RET64", "NOOP"):
        return "ret" if row.opcode == "RET64" else "nop"
    if row.opcode in ("SUB64ri8", "ADD64ri8"):
        assert ops[0] == ops[1] and ops[2][0] == IMMEDIATE
        mnemonic = "subq" if row.opcode == "SUB64ri8" else "addq"
        return f"{mnemonic} ${ops[2][1]},{GPRS[ops[0][1]]}"
    if row.opcode in ("PUSH64r", "POP64r"):
        mnemonic = "pushq" if row.opcode == "PUSH64r" else "popq"
        return f"{mnemonic} {GPRS[ops[0][1]]}"
    if row.opcode == "CALL64m":
        return "call *" + mem(ops)
    if row.opcode == "CMP64rm":
        return f"cmpq {mem(ops[1:])},{GPRS[ops[0][1]]}"
    if row.opcode == "BT64ri8":
        return f"btq ${ops[1][1]},{GPRS[ops[0][1]]}"
    if row.opcode == "MOV64ri" and ops[1][0] == IMMEDIATE:
        return f"movabsq ${ops[1][1]},{GPRS[ops[0][1]]}"
    assert row.opcode == "LEA64r", row
    return f"leaq {mem(ops[1:])},{GPRS[ops[0][1]]}"


def encodings(directory):
    @cache
    def binary(instruction):
        data, _, _ = assemble(directory, "one", [".text", "instruction:", instruction])
        return data

    def encode(row):
        return binary(gas(row))

    def describe(row):
        if row.opcode in ("JCC_1", "JMP_1", "CALL64pcrel32"):
            size = 5 if row.opcode.startswith("CALL") else 2
        elif any(k == SYMBOL for k, _ in row.operands):
            assert row.opcode in ("LEA64r", "MOV64ri")
            size = 7 if row.opcode == "LEA64r" else 10
        else:
            size = len(encode(row))
        call = row.opcode.startswith("CALL")
        push_or_pop = row.opcode in ("PUSH64r", "POP64r")
        stack = call or push_or_pop or (REGISTER, RSP) in row.operands[:prime_operand_count(row.operands)]
        return InlineInstruction(size, returns=row.opcode == "RET64", calls=call, push_or_pop=push_or_pop, accesses_stack_pointer=stack)

    return encode, describe


def source_section(vm, encode):
    source = bytearray(b"\xcc" * 0x700)
    extents = []
    for owner, offset in zip((vm.owners[0], *vm.owners[2:]), (0, *(r - MODULE_RVA for r in RVA[:3])), strict=True):
        f = vm.source[owner]
        blocks = {b.label: b for b in f.blocks}
        rows = [row for label in f.layout for row in blocks[label].code]
        if not offset:
            order = [r.operands[3][1] // 8 for r in rows if r.opcode == "CALL64m"]
            assert sorted(order) == [0, 1, 2]
        data = b"".join(encode(row) for row in rows)
        assert len(data) < 0x100
        source[offset:offset + len(data)] = data
        extents.append((offset, offset + len(data)))
    offset = RVA[-1] - MODULE_RVA
    extra = encode(lea(4)) + b"\xc3"
    source[offset:offset + len(extra)] = extra
    extents.append((offset, offset + len(extra)))
    identity = IDENTITY_RVA - MODULE_RVA
    source[identity] = 0xc3
    extents.append((identity, identity + 1))
    return bytes(source), extents, order


def run_image(dispatch, writer, encode, describe, case):
    pct, settings, permuted, joined, padding, nonleaf = case
    vm = dispatch.module
    vm.padding = padding
    stats, _, final = compare_setting(dispatch, "balanced", pct, False, settings, permuted, joined, nonleaf, False,
                                      with_block_layout=True, describe=describe)
    f = vm.owners[0]
    placed = {b.label: b for b in dispatch.boundaries[FIXUP][f].blocks}
    stats["retargeted_late_branches"] = sum(
        old.operands[0] != new.operands[0]
        for b in dispatch.boundaries[LATE][f].blocks
        for old, new in zip(placed[b.label].code, b.code)
        if new.opcode in ("JMP_1", "JCC_1") and new.opcode == old.opcode)
    source, extents, order = source_section(vm, encode)
    results = write_caller_image(vm, writer, encode, final[f], source, extents)
    return source, order, *results, stats


def write_caller_image(vm, writer, encode, caller, source, extents):
    """Compare a complete translated caller with Intel's local, original and static image records."""
    f = vm.owners[0]
    portable = emit_guarded_call_image({f: caller}, [f], {}, encode,
                                       block_symbols={f: {b.label: b.label for b in caller.blocks}},
                                       source_rvas=SYMBOL_RVAS, original_address_tag=ADDRESS_TAG)
    native = writer.write_blocks(vm, vm.writer_blocks(), SYMBOL_RVAS)
    assert native.code == portable.image.unrelocated, (native.code.hex(), portable.image.unrelocated.hex())
    assert native.fixups == portable.image.relocations, (native.fixups, portable.image.relocations)
    assert native.original_fixups == portable.original_relocations, (native.original_fixups, portable.original_relocations)
    static, pe_hash = write_static_section(writer, native, portable, source, extents)
    return native, portable, static, pe_hash


def write_static_section(writer, native, portable, source, extents):
    pe, _, raw, overlay = source_image(source, 1, 0x1000, 0x1000)
    struct.pack_into("<I", pe, NT + 0x28, MODULE_RVA)
    struct.pack_into("<I", pe, NT + 0x50, STATIC_RVA)
    struct.pack_into("<I", pe, SECTION_TABLE + 12, MODULE_RVA)
    static, _, rva, pe_hash = write_and_read(writer.pe_writer, native.code, native.fixups, source, extents, 1, 0x1000, 0x1000,
                                              source_layout=(pe, STATIC_RVA, raw, overlay), original_fixups=native.original_fixups)
    expected_static = bytearray(portable.image.code)
    assert apply_runtime_relocations(expected_static, (), portable.original_relocations, 0, rva, static=True)
    assert rva == STATIC_RVA and static == expected_static
    return static, pe_hash


def runtime_copies(writer, native, portable, base):
    """Relocate Intel and portable output at both independently executed placements."""
    linked = []
    for offset in (0x2000, 0x3000):
        destination = base + MODULE_RVA + offset
        ok, actual = writer.relocator.apply(native.fixups, native.original_fixups, base, destination, body=native.code)
        expected = bytearray(portable.image.code)
        assert apply_runtime_relocations(expected, (), portable.original_relocations, base, destination)
        assert ok and actual == expected
        linked.append(bytes(expected) if offset == 0x3000 else actual)
    return linked


def expected_paths(dispatch):
    vm, hot = dispatch.module, {}
    root = vm.owners[0]
    calls = {row.location: row.operands[3][1] // 8 for b in vm.source[root].blocks for row in b.code if row.opcode == "CALL64m"}
    cloned = {(loc, target) for owner, _, loc, target in vm.clones if owner == root}
    if ICP in dispatch.boundaries:
        for b in dispatch.boundaries[ICP][root].blocks:
            for row in b.code:
                if row.location not in calls or row.opcode not in ("MOV64ri", "LEA64r"):
                    continue
                symbol, = (v for k, v in row.operands if k == SYMBOL)
                target = vm.symbols[symbol].function
                hot[calls[row.location], TARGETS.index(symbol)] = "inline" if (row.location, target) in cloned else "direct"
    return hot


def trace_calls(source, translated, base, entry, order, predicted, encode):
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    stack, pointers, stop = 0x61000000, 0x61002000, 0x61004000
    machine.mem_map(stack, 0x5000)
    for offset, data in ((MODULE_RVA, source), (entry, translated)):
        machine.mem_map(base + offset, 0x1000)
        machine.mem_write(base + offset, data)
    sp = stack + 0xf98
    machine.mem_write(sp, struct.pack("<Q", stop))
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    events, targets = {}, {base + r: i for i, r in enumerate(RVA)}
    markers = {encode(lea(i + 1)): i for i in range(4)}
    for ins in decoder.disasm(translated, base + entry):
        raw = bytes(ins.bytes)
        if raw in markers:
            events[ins.address] = ("inline", markers[raw])
        elif ins.mnemonic == "call":
            events[ins.address] = ("direct" if raw[0] == 0xe8 else "indirect", None)
    classes, seen = [], []

    def on_instruction(vm, address, size, user):
        if address in events:
            kind, marker = events[address]
            classes.append(kind)
            if marker is not None:
                seen.append(marker)
        elif address in targets:
            seen.append(targets[address])

    machine.hook_add(UC_HOOK_CODE, on_instruction)
    totals, examples = Counter(), {}
    for choices in product(range(4), repeat=3):
        classes.clear()
        seen.clear()
        table = struct.pack("<4Q", *(base + RVA[i] for i in choices), base + IDENTITY_RVA)
        machine.mem_write(pointers, table)
        machine.reg_write(reg.UC_X86_REG_RSP, sp)
        machine.reg_write(reg.UC_X86_REG_RCX, pointers)
        seed = 0x910000000000bbcc
        machine.reg_write(reg.UC_X86_REG_RAX, seed)
        machine.emu_start(base + entry, stop, count=1024)
        expected, accum = [], seed
        for site in order:
            marker = choices[site]
            expected.append(predicted.get((site, marker), "indirect"))
            accum = (5 * accum + marker + 1) & MASK
        assert machine.reg_read(reg.UC_X86_REG_RIP) == stop and machine.reg_read(reg.UC_X86_REG_RSP) == sp + 8
        assert machine.reg_read(reg.UC_X86_REG_RAX) == accum and machine.mem_read(pointers, len(table)) == table
        assert classes == expected and seen == [choices[i] for i in order], (choices, order, classes, seen, expected)
        totals.update(classes)
        if len(set(classes)) >= 2:
            examples.setdefault("/".join(classes), list(choices))
    return totals, examples


HOST_SECTION = 0x160000000
HOST_STRIDE = 0x5000


class HostRuns:
    def __init__(self, directory):
        self.directory = directory
        self.lines = ['.section .guard_test,"ax",@progbits']
        self.rows = []
        self.calls = 0

    def add(self, index, source, native, portable, static, order, *, branching=False, backedge=False, nested=False,
            caller_offset=0):
        start = HOST_SECTION + HOST_STRIDE * index
        payloads = [(0, source), (0x2000, native), (0x3000, portable)]
        if static is not None:
            payloads.append((0x1000, static))
        for offset, code in sorted(payloads):
            path = self.directory / f"payload-{index}-{offset}.bin"
            path.write_bytes(code)
            self.lines.extend((f".org {index * HOST_STRIDE + offset}", f'.incbin "{path}"'))
        modes = (static is not None, branching, backedge, nested)
        self.rows.append("{" + f"{start}ULL, " + "{" + ",".join(map(str, order)) + "}, " +
                         ",".join(str(int(flag)) for flag in (*modes, caller_offset)) + "}")
        self.calls += 64 * 4 * len(payloads)

    def run(self):
        self.lines.extend((".text", ".globl invoke", "invoke:", "movq %rdx,%rax", "movq %rsi,%rcx", "subq $40,%rsp",
                           "call *%rdi", "addq $40,%rsp", "ret", '.section .note.GNU-stack,"",@progbits'))
        assembly = self.directory / "hardware.S"
        driver = self.directory / "hardware.c"
        exe = self.directory / "test-guarded-calls"
        assembly.write_text("\n".join(self.lines) + "\n")
        source = r"""
#include <stdint.h>
#include <stdio.h>
extern uint64_t invoke(uintptr_t, uintptr_t *, uint64_t);
struct test_case { uintptr_t image; unsigned order[3]; unsigned has_static, branching, backedge, nested, caller_offset; };
static const struct test_case cases[] = { CASES };
static const uint64_t seeds[] = { 0, 1, UINT64_C(0xef80faceff335577), UINT64_MAX };
int main(void) {
    unsigned long calls = 0;
    for (unsigned n = 0; n < sizeof(cases) / sizeof(cases[0]); ++n) {
        const struct test_case *c = &cases[n];
        for (unsigned k = 0; k < 64; ++k) {
            unsigned indices[] = {k & 3, (k >> 2) & 3, (k >> 4) & 3};
            uintptr_t table[4];
            for (unsigned j = 0; j < 3; ++j) table[j] = c->image + 0x300 + 0x100 * indices[j];
            table[3] = c->image + 0x680;
            for (unsigned s = 0; s < 4; ++s) {
                uint64_t want = seeds[s];
                for (unsigned j = 0; j < 3; ++j) {
                    unsigned target = indices[c->order[j]];
                    if (target == 0 && c->branching) {
                        unsigned high = want & 1;
                        want = 5 * want + (high ? 5 : 1);
                        if (high && c->nested) want = 5 * want + 2;
                        if (high && c->backedge) want = 5 * want + 1;
                    } else {
                        want = 5 * want + target + 1;
                    }
                }
                const unsigned offsets[] = {0, 0x2000, 0x3000, 0x1000};
                for (unsigned v = 0; v < 3 + c->has_static; ++v) {
                    uintptr_t entry = c->image + offsets[v] + (v ? c->caller_offset : 0);
                    if (invoke(entry, table, seeds[s]) != want) {
                        fprintf(stderr, "case %u choice %u seed %u version %u\n", n, k, s, v);
                        return 1;
                    }
                    ++calls;
                }
            }
        }
    }
    printf("%lu\n", calls);
    return 0;
}
""".replace("CASES", ",\n".join(self.rows))
        driver.write_text(source)
        subprocess.run(["cc", "-std=c11", "-O2", "-no-pie", f"-Wl,--section-start=.guard_test={HOST_SECTION:#x}",
                        assembly, driver, "-o", exe], check=True)
        assert int(subprocess.check_output([exe], text=True)) == self.calls
        return self.calls


def cases():
    for mode, inline, joined in product((0, 1), (0, 1), (False, True)):
        settings = {"StaticBT": mode, "DoInline": inline}
        yield 99, settings, False, joined, 0, False
        yield 99, settings, True, joined, 43, False
    for pct, mode in product((0, 60, 100), (0, 1)):
        yield pct, {"StaticBT": mode}, True, True, 0, False
    yield 99, {"DoICP": 0}, False, False, 0, False
    yield 99, {"DoReorder": 0}, True, False, 43, False
    for mode, joined in product((0, 1), (False, True)):
        yield 99, {"StaticBT": mode}, True, joined, 0, True


def audit(dll):
    import pefile

    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise RuntimeError("The hardware checks require a Linux x86-64 host")
    sha, dispatch = prepare_dispatcher(dll, dispatcher_type=LayoutDispatcher, module_type=ArithmeticCaller)
    writer = DefaultGuardExecution(pefile.PE(str(dll), fast_load=True))
    totals, paths, examples, digest = Counter(), Counter(), {}, hashlib.sha256()
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        encode, describe = encodings(directory)
        host = HostRuns(directory)
        for i, case in enumerate(cases()):
            source, order, native, portable, static, pe_hash, stats = run_image(dispatch, writer, encode, describe, case)
            base = HOST_SECTION + i * HOST_STRIDE - MODULE_RVA
            linked = runtime_copies(writer, native, portable, base)
            absolute = sum(row[0] == 0 for row in native.original_fixups)
            hot = expected_paths(dispatch)
            route_counts, witness = trace_calls(source, linked[0], base, MODULE_RVA + 0x2000, order, hot, encode)
            paths.update(route_counts)
            if not absolute:
                static_counts, _ = trace_calls(source, static, base, STATIC_RVA, order, hot, encode)
                assert static_counts == route_counts
                totals["static_paths_traced"] += 64
            host.add(i, source, *linked, None if absolute else static, order)
            totals.update(images=1, pass_boundaries=stats["compared_boundaries"], pe_sections_compared=1,
                          retargeted_late_branches=stats["retargeted_late_branches"],
                          runtime_bindings=2, local_fixups=len(native.fixups), original_absolute_guards=absolute,
                          original_relative_references=len(native.original_fixups) - absolute,
                          short_conditional=sum(native.code[r[4]] in (0x74, 0x75) for r in native.fixups),
                          near_conditional=sum(native.code[r[4]] == 0x0f for r in native.fixups),
                          runtime_paths_traced=64, hardware_input_cases=64 * 4)
            name = ("three distinct paths in one invocation" if any(len(set(k.split("/"))) == 3 for k in witness) else
                    "inline with a fallback" if route_counts["inline"] and route_counts["indirect"] else
                    "direct with a fallback" if route_counts["direct"] and route_counts["indirect"] else "indirect only")
            if name not in examples:
                examples[name] = dict(configuration=case, source_call_order=order, counts=route_counts, paths=witness,
                                      source_sha256=hashlib.sha256(source).hexdigest(), pe_sha256=pe_hash,
                                      section_bytes=static.hex(), local_relocations=native.fixups,
                                      original_relocations=native.original_fixups)
            digest.update(repr((case, order, pe_hash, native.fixups, native.original_fixups, route_counts, witness)).encode("ascii"))
        totals["hardware_entry_executions"] = host.run()
    assert "three distinct paths in one invocation" in examples and totals["near_conditional"] and totals["short_conditional"]
    return dict(sha256=sha, totals=totals, runtime_site_visits=paths, results_sha256=digest.hexdigest(), examples=examples,
                scope=["complete promotion, inliner, block placement and branch repair on a five-function synthetic module",
                       "three memory-indirect calls in the emitted caller, four original target bodies with distinct arithmetic",
                       "Intel's encoder, branch layout, local and original fixup queues, static PE writer and runtime relocator",
                       "Linux x86-64 executes original and relocated caller bytes at linked addresses; static sections execute when every reference is PC-relative"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
