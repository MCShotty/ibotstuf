"""Replay ordered functions and direct calls in an isolated static PE section."""

import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import capstone
import pefile
from unicorn.x86_const import UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RDX

from ibot.reference.alignment import AlignmentOptions
from ibot.reference.function_order import ProfiledFunction
from .audit_intel_block_alignment import DEFAULT_THRESHOLD, DESCRIPTOR, BlockAlignmentProbe
from .audit_intel_branch_fixup import ASSEMBLER, BIND, BOUND, FRAGMENT, BranchFixupProbe
from .audit_intel_function_data import CONTROLLER
from .audit_intel_function_data_emission import FIRST_SYMBOL_MAP, LAYOUT_BASE, RESOLVE, RESOLVED, SECOND_SYMBOL_MAP, WRITER
from .audit_intel_function_emission_order import FunctionEmissionOrderProbe
from .audit_intel_icp_builders import EXPRESSION
from .audit_intel_icp_call_candidates import HEAP
from .audit_intel_icp_index_vector import SYMBOL
from .audit_intel_icp_method_pairing import NODE_SIZE, put_address_tree
from .audit_intel_icp_profile_attachment import FRAME
from .audit_intel_module_layout import ModuleLayoutProbe, finish_caller
from .audit_intel_optimized_static_execution import BASES, clear_branches, execute, original_program, write_and_read
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_static_image_emission import StaticEmissionProbe, align
from .audit_intel_x86_emission import EmissionProbe


SOURCE_OFFSETS = (0, 0x40, 0x60)
FUNCTION_ALIGNMENT = AlignmentOptions().boundary


class ModuleCallFixupProbe(BranchFixupProbe):
    def resolve_call(self, opcode, code, fixup, source, destination):
        self.cursor, self.allocations = HEAP, {}
        self.diagnostics, self.local_resolutions = [], 0
        self.machine.mem_write(WRITER, bytes(0x1A0))
        self.put(CONTROLLER + 0x2B0, "2Q", LAYOUT_BASE, LAYOUT_BASE)
        self.put(CONTROLLER + 0x328, "4Q", FIRST_SYMBOL_MAP, 0, SECOND_SYMBOL_MAP, 1)
        self.put(FRAGMENT + 0x10, "Q", 0)
        self.put(FRAME + 0x280, "Q", ASSEMBLER)
        target = self.reserve(32)
        instruction, descriptor = self.prepare_relative_instruction(
            opcode, target, code, fixup.offset, fixup.kind, fixup.addend,
        )
        self.put(target, "QI12xQ", FRAGMENT, 0x1000, LAYOUT_BASE + destination)
        put_address_tree(self, FIRST_SYMBOL_MAP, ())
        put_address_tree(self, SECOND_SYMBOL_MAP, ((target, 0),))
        index = self.reserve(2 * NODE_SIZE)
        put_address_tree(self, index, ((instruction, descriptor),))
        self.put(CONTROLLER + 0x358, "2Q", index, 1)
        self.put(FRAME + 0x3A8, "Q", CONTROLLER + 0x358)
        queue = self.reserve(8)
        self.put(queue, "Q", instruction)
        self.put(CONTROLLER + 0x300, "3Q", queue, queue + 8, queue + 8)
        self.run_span(BIND, BOUND, ((UC_X86_REG_R12, descriptor), (UC_X86_REG_R13, source)))
        self.run_span(RESOLVE, RESOLVED,
                      ((UC_X86_REG_RAX, queue), (UC_X86_REG_RDX, 0), (UC_X86_REG_RBX, FRAME + 0x2A0)))
        assert self.local_resolutions == 1 and not self.diagnostics
        assert not self.data_rows(WRITER + 0xD8)
        relocation, = self.data_rows(WRITER + 0xF0)
        assert relocation == (1, 1, 1, destination, source, source + fixup.offset, -fixup.addend)
        output, size = self.get(descriptor + 0x10, "2Q")
        resolved = bytes(self.machine.mem_read(output, size))
        assert resolved == b"\xe8" + struct.pack("<i", destination - source - len(code))
        return resolved, relocation


def original_module(prefix, padding):
    program, caller_size = original_program(prefix)
    body = bytearray(program)
    caller, source, leaf = SOURCE_OFFSETS
    call_end = source + padding + 5
    body[source:call_end + 1] = b"\x90" * padding + b"\xe8" + struct.pack("<i", caller - call_end) + b"\xc3"
    body[leaf] = 0xC3
    return bytes(body), ((caller, caller + caller_size), (source, call_end + 1), (leaf, leaf + 1))


def encode_companions(probe, encoder):
    addresses = dict(zip(probe.function_symbols, probe.addresses, strict=True))
    outputs, calls = {}, []
    for address, function in zip(probe.addresses[1:], probe.functions[1:], strict=True):
        block, = probe.pointer_vector(function + 0x410)
        binary = bytearray()
        for row in probe.read_block_code(block):
            opcode = probe.opcodes[row.opcode]
            operands = tuple((kind, EXPRESSION if kind == SYMBOL else value) for kind, value in row.operands)
            encoder.set_instruction(opcode, operands)
            code, fixup = encoder.encode()
            if fixup:
                (kind, expression), = row.operands
                assert kind == SYMBOL and row.opcode == "CALL64pcrel32"
                symbol, = probe.get(expression + 0x10, "Q")
                calls.append((address, len(binary), addresses[symbol], opcode, code, fixup))
            binary.extend(code)
        outputs[address] = binary
    assert len(calls) == 1
    return outputs, calls[0]


def place_functions(order, code, padding):
    offsets, body = {}, bytearray()
    assert len(order) == len(code) and set(order) == code.keys()
    for address in order:
        start = align(len(body), FUNCTION_ALIGNMENT)
        gap = start - len(body)
        padding.put(DESCRIPTOR + 4, "2I", FUNCTION_ALIGNMENT, gap)
        body.extend(padding.pad(len(body), threshold=DEFAULT_THRESHOLD, reserved=0))
        assert start == len(body)
        offsets[address] = start
        body.extend(code[address])
    return body, offsets


def compare(image):
    optimizer, writer = ModuleLayoutProbe(image), FunctionEmissionOrderProbe(image)
    encoder, fixups = EmissionProbe(image), BranchFixupProbe(image)
    calls, padding, pe_writer = ModuleCallFixupProbe(image), BlockAlignmentProbe(image), StaticEmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    function_orders = set()
    pe_layouts = ((8, 0x1000, 0x200), (7, 0x2000, 0x400))
    for profile, prefix, count, weight, prefix_nops, (sections, section_alignment, file_alignment) in product(
        ((30, 4), (4, 30)), (1, 9, 16), (100, 1500), (0, 300), (1, 7), pe_layouts,
    ):
        addresses = tuple(BASES[0] + section_alignment + offset for offset in SOURCE_OFFSETS)
        optimizer.addresses = addresses
        rows = tuple(ProfiledFunction(address, None, samples, 1.0)
                     for address, samples in zip(addresses, (count, 300, 1), strict=True))
        inlined = optimizer.inline_caller(9000, prefix, profile)
        block_order, _ = optimizer.reorder(inlined)
        _, _, _, emission = optimizer.order_module(inlined, encoder, writer, rows, weight, prefix_nops)
        code, branches, _, _, _ = finish_caller(
            optimizer, inlined, encoder, fixups, padding, decoder, function_count=count, image_base=LAYOUT_BASE,
        )
        local_layout = tuple(fixups.data_rows(WRITER + 0xF0))
        bodies, call = encode_companions(optimizer, encoder)
        bodies[addresses[0]] = clear_branches(code, branches, local_layout)
        order = emission.emitted
        body, offsets = place_functions(order, bodies, padding)
        function_orders.add(tuple(addresses.index(address) for address in order))
        caller = offsets[addresses[0]]
        source_fn, call_offset, target_fn, opcode, instruction, operand = call
        source, target = offsets[source_fn] + call_offset, offsets[target_fn]
        fixed_call, call_fixup = calls.resolve_call(opcode, instruction, operand, source, target)
        assert operand.offset == 1 and operand.addend == -4 and target == caller and prefix_nops == call_offset
        module_fixups = tuple((kind, region, mapped, dst + caller, inst + caller, field + caller, addend)
                              for kind, region, mapped, dst, inst, field, addend in local_layout) + (call_fixup,)
        expected = bytearray(body)
        expected[caller:caller + len(code)] = code
        expected[source:source + len(fixed_call)] = fixed_call
        baseline, extents = original_module(prefix, prefix_nops)
        relocated, entry_rva, static_rva, image_hash = write_and_read(
            pe_writer, body, module_fixups, baseline, extents, sections, section_alignment, file_alignment,
            entry_offset=SOURCE_OFFSETS[1],
        )
        assert relocated == expected and entry_rva == section_alignment + SOURCE_OFFSETS[1]
        transfer, = decoder.disasm(relocated[source:source + 5], static_rva + source)
        assert transfer.mnemonic == "call" and int(transfer.op_str, 16) == static_rva + target
        for entry, zero, base, (acc, arg) in product(range(3), (False, True), BASES, ((0x123456789ABCDEF, 19), (0, 1 << 63))):
            inputs = dict(zero_flag=zero, accumulator=acc, argument=arg)
            original = execute(baseline, base + section_alignment, entry_offset=SOURCE_OFFSETS[entry], **inputs)
            actual = execute(relocated, base + static_rva, entry_offset=offsets[addresses[entry]], **inputs)
            assert actual == original == (acc, arg if zero or entry == 2 else acc)
            totals["paired_executions"] += 1
        totals.update(images=1, emitted_functions=len(order), internal_fixups=len(local_layout),
                      forward_calls=target > source, backward_calls=target < source)
        digest.update(bytes.fromhex(image_hash))
        if prefix == 9 and prefix_nops == 7 and sections == 7:
            witnesses.append(dict(block_order=block_order, count=count, weight=weight, function_rvas=[addr - BASES[0] for addr in order],
                                  section_rva=static_rva, function_offsets=list(offsets.values()),
                                  call_site=source, call_target=target, native_fixups=module_fixups, file_sha256=image_hash))
    assert len(function_orders) > 1 and totals["forward_calls"] and totals["backward_calls"]
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, components=["module-layout.json", "branch-fixup.json", "optimized-static-execution.json"],
                  fixtures=["synthetic three-function layout and baseline PE",
                            "writer function order with fixture-selected 16-byte function starts",
                            "local symbol maps and same-section assembler callback",
                            "execution of each entry at two emulated base addresses"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
