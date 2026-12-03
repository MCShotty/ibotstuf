"""Send separately compiled numerical PE functions through Intel's original vectorizer collector."""

import argparse
from collections import Counter
import ctypes
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile

from ibot.reference.llvm_x86_decode import decode_source
from ibot.reference.rip_relative import rip_displacement_operand
from ibot.reference.vector_callee_selection import CALL, screen_callee
from ibot.reference.vectorization import CandidateInstruction, SIGNATURE_OPCODES, select_loop_candidates
from .audit_intel_icp_index_vector import IMMEDIATE, SYMBOL
from .audit_intel_inline_clone_worker import Row
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_callee import Body
from .audit_intel_vectorizer_candidates import Call
from .audit_intel_vectorizer_native_groups import VectorizerNativeGroupsProbe
from .audit_intel_x86_native_decode import NativeX86Decoder
from .audit_intel_x86_register_aliases import decode_aliases
from .check_profiled_scalar_image import require_avx_host
from .llvm19_mc import build_encoder, instruction_flags


SOURCE = Path(__file__).with_name("fixtures") / "vectorizer_kernels.c"
CALLERS = ("saxpy", "three_calls", "signature_control")
COUNTS = (0, 1, 7, 8, 9, 16, 17, 33)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compile_image(work, loads, omit_divide, auto, *, source=SOURCE):
    options = ["-O3"] if auto else ["-O2", "-fno-tree-vectorize"]
    subprocess.run(["gcc", *options, "-mabi=ms", "-mavx2", "-mfma", "-fno-asynchronous-unwind-tables",
                    "-fno-stack-protector", "-fno-ident", f"-DHELPER_LOADS={loads}", f"-DOMIT_DIVIDE={int(omit_divide)}",
                    "-c", source, "-o", "kernels.o"], cwd=work, check=True)
    subprocess.run(["ld", "-m", "i386pep", "--no-insert-timestamp", "--image-base=0x140000000", "--subsystem", "console",
                    "-e", "saxpy", "-o", "kernels.exe", "kernels.o"], cwd=work, check=True)
    raw = (work / "kernels.exe").read_bytes()
    image = pefile.PE(data=raw, fast_load=True)
    assert image.FILE_HEADER.Machine == 0x8664 and image.FILE_HEADER.TimeDateStamp == 0
    sizes, rvas = {}, {}
    for line in subprocess.check_output(["nm", "-S", "--defined-only", "kernels.o"], cwd=work, text=True).splitlines():
        _, size, _, name = line.split()
        sizes[name] = int(size, 16)
    for line in subprocess.check_output(["nm", "--defined-only", "kernels.exe"], cwd=work, text=True).splitlines():
        address, _, name = line.split()
        if name in sizes:
            rvas[name] = int(address, 16) - image.OPTIONAL_HEADER.ImageBase
    assert rvas.keys() == sizes.keys() and set(CALLERS) | {"twice"} <= rvas.keys()
    return raw, image, rvas, sizes


@dataclass
class Graph:
    blocks: tuple
    successors: tuple
    predecessors: tuple
    loads: dict
    decoded_count: int
    rip_references: dict

    def bind_data(self, source, resolve):
        operands = list(source.instruction.operands)
        if source.address in self.rip_references:
            field = rip_displacement_operand(source.instruction.operands)
            operands[field] = (SYMBOL, resolve(self.rip_references[source.address]))
        return operands

    def screen_callee(self, flags, *, previous=()):
        rows = tuple(tuple(source.instruction for source in group) for group in self.blocks)
        return screen_callee(rows, self.successors, self.predecessors, flags, self.rip_references, previous=previous)

    def select_loops(self, flags, opcodes, eligible):
        candidates = []
        for block in self.blocks:
            rows = []
            for source in block:
                opcode = source.instruction.opcode
                call = bool(flags[opcode] & CALL)
                rows.append(CandidateInstruction(opcodes[opcode], call, source.direct_target() if call else None))
            candidates.append(rows)
        return select_loop_candidates(candidates, self.predecessors, range(len(candidates)), eligible, eligible)


def decode_graph(tool, intel, cs, image, rva, size):
    code = image.get_data(rva, size)
    intel.load(code)
    source = decode_source(tool, code, rva)
    heads, terminators, loads, references = {rva}, {}, {}, {}
    for row, ins in zip(source, cs.disasm(code, rva), strict=True):
        offset = row.address - rva
        status, native = intel.decode(offset, size - offset, rva)
        assert status == 0 and (native.address, native.size) == (ins.address, ins.size) == (row.address, row.size)
        following = row.address + row.size
        target = row.direct_target()
        if target is not None:
            assert native.target == ins.operands[0].imm == target
        if ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_RET):
            edges = ()
            if ins.group(capstone.CS_GRP_JUMP):
                assert target is not None and rva <= target < rva + size
                edges = (target,) if ins.mnemonic == "jmp" else (target, following)
            terminators[row.address] = edges
            heads.update(edges)
            if following < rva + size:
                heads.add(following)
        for operand in ins.operands:
            if operand.type == capstone.x86.X86_OP_MEM and operand.mem.base == capstone.x86.X86_REG_RIP:
                field = rip_displacement_operand(row.instruction.operands)
                assert field is not None and row.instruction.operands[field] == (IMMEDIATE, operand.mem.disp)
                references[ins.address] = following + operand.mem.disp
                if ins.id != capstone.x86.X86_INS_LEA and operand.access & capstone.CS_AC_READ:
                    loads[ins.address] = references[ins.address]
    grouped = {}
    for row in source:
        if row.address in heads:
            current = grouped[row.address] = []
        current.append(row)
    assert grouped.keys() == heads
    outgoing = {start: terminators.get(body[-1].address, (body[-1].address + body[-1].size,))
                for start, body in grouped.items()}
    reached, pending = set(), [rva]
    while pending:
        head = pending.pop()
        if head not in reached:
            reached.add(head)
            pending.extend(outgoing[head])
    order = [start for start in grouped if start in reached]
    indexes = {start: i for i, start in enumerate(order)}
    successors = tuple(tuple(indexes[s] for s in outgoing[start]) for start in order)
    predecessors = tuple(tuple(i for i, edges in enumerate(successors) for target in edges if target == j)
                         for j in range(len(order)))
    return Graph(tuple(tuple(grouped[start]) for start in order), successors, predecessors, loads, len(source), references)


class CompiledCollector(VectorizerNativeGroupsProbe):
    def put_data_symbols(self):
        return super().put_data_symbols(self.data_rvas)

    def prepare_bodies(self, bodies, predecessors, order, profile):
        super().prepare_bodies(bodies, predecessors, order, profile)
        for block, rows, successors in zip(self.blocks, self.caller.blocks, self.caller.successors, strict=True):
            storage, count = self.get(block + 0x28, "QI")
            assert count == len(successors)
            self.put(storage, f"{count}Q", *(self.blocks[i] for i in successors))
            existing = self.read_block_code(block)
            code = []
            for source, native in zip(rows, existing, strict=True):
                row = source.instruction
                assert native.opcode == row.opcode
                operands = native.operands if row.opcode == "CALL64pcrel32" else row.operands
                code.append(Row(row.opcode, source.address, operands, row.flags))
            self.write_block_code(block, code, 0)

    def write_callee(self, function, bodies, regions, symbols):
        super().write_callee(function, bodies, regions, symbols)
        if function != self.functions[1]:
            return
        for block, rows in zip(self.owned_blocks[function], self.helper.blocks, strict=True):
            code = []
            for source in rows:
                row = source.instruction
                operands = self.helper.bind_data(source, lambda target: self.symbolic_reference(
                    symbols["offsets"], target - self.data_rvas["offsets"]))
                code.append(Row(row.opcode, source.address, tuple(operands), row.flags))
            self.write_block_code(block, code, 0)

    def check(self, caller, helper, rvas, flags):
        self.caller, self.helper = caller, helper
        self.data_rvas = {"offsets": rvas["offsets"]} if "offsets" in rvas else {}
        bodies, interpreted = [], []
        for block in caller.blocks:
            instructions, candidates = [], []
            for source in block:
                name = source.instruction.opcode
                if name == "CALL64pcrel32":
                    assert source.direct_target() == rvas["twice"]
                    entry = Call(1)
                    instructions.append(entry)
                    candidates.append(entry.as_instruction())
                else:
                    instructions.append(self.opcodes[name])
                    candidates.append(CandidateInstruction(self.opcodes[name]))
            bodies.append(tuple(instructions))
            interpreted.append(tuple(candidates))
        callee = tuple(Body(tuple(row.instruction.opcode for row in block), targets)
                       for block, targets in zip(helper.blocks, helper.successors, strict=True))
        order = tuple(range(len(bodies)))
        scan = helper.screen_callee(flags)
        eligible = {1} if scan.admitted else set()
        predicted = select_loop_candidates(interpreted, caller.predecessors, order, eligible, eligible)
        actual = self.replay_integrated(bodies, caller.predecessors, order, 40_000, ((callee, ()), ((Body(("RET64",), ()),), ())), 0)
        assert actual == predicted and self.pending_groups is None
        assert all((verdict, values) == (scan.admitted, scan.constants) for verdict, values in self.verdicts)
        loops = []
        for i, block in enumerate(caller.blocks):
            if i not in caller.predecessors[i]:
                continue
            opcodes = {self.opcodes[r.instruction.opcode] for r in block}
            missing = [self.opcode_name(op) for op in SIGNATURE_OPCODES if op not in opcodes and op - 1 not in opcodes]
            loops.append(dict(rva=block[0].address, instructions=len(block), static_calls=sum(isinstance(x, Call) for x in bodies[i]),
                              missing_groups=missing, selected=i in actual.blocks))
        return dict(decoded_instructions=caller.decoded_count, reachable_blocks=len(bodies), loops=loops,
                    callee_checks=len(self.verdicts), rechecks=sum(late for late, _ in actual.callee_checks),
                    opcode_histograms=len(actual.histograms), selected=[caller.blocks[i][0].address for i in actual.blocks])


def expected_value(x, loads, fmaf, *, arithmetic, omit_divide=False):
    def f32(value):
        return ctypes.c_float(value).value

    x = f32(x)
    value = x
    for _ in range(3):
        # The compiled helper performs every volatile load and rounds the sum after each addition.
        for j in range(loads):
            value = f32(value + (0.03125 if j % 2 == 0 else -0.03125))
        value = f32(value + value)
    if arithmetic:
        multiple = f32(value * x)
        addition = fmaf(multiple, x, multiple)
        term = fmaf(f32(addition - value), addition, multiple)
        numerator = f32(f32(term * addition) + term)
        value = f32(numerator * multiple if omit_divide else numerator / multiple)
    return value


def expected_byte(x, loads, fmaf, *, arithmetic, omit_divide=False):
    return int(expected_value(x, loads, fmaf, arithmetic=arithmetic, omit_divide=omit_divide)) & 255


def host(work, image, rvas, loads, omit, *, functions=CALLERS, counts=COUNTS):
    # Bind each Windows entry to its original position relative to the PE code and data.
    (work / "mapped.bin").write_bytes(image.get_memory_mapped_image())
    lines = [".text", ".balign 4096", ".Limage:", '.incbin "mapped.bin"']
    for name in functions:
        lines.extend((f".globl pe_{name}", f".hidden pe_{name}", f".set pe_{name}, .Limage+{rvas[name]}"))
    (work / "image.S").write_text("\n".join([*lines, '.section .note.GNU-stack,"",@progbits', ""]))
    wrapper = []
    for name in functions:
        first = "float" if name == "saxpy" else "unsigned char"
        extra, scale = (", float scale", ", scale") if name == "saxpy" else ("", "")
        args = f"{first} *out, const float *in, unsigned n{extra}"
        wrapper.extend((f"extern void __attribute__((ms_abi)) pe_{name}({args});",
                        f"void run_{name}({args}) {{ pe_{name}(out, in, n{scale}); }}"))
    (work / "abi.c").write_text("\n".join(wrapper) + "\n")
    subprocess.run(["gcc", "-O2", "-shared", "-fPIC", "image.S", "abi.c", "-o", "run.so"], cwd=work, check=True)
    lib = ctypes.CDLL(str(work / "run.so"))
    fmaf = ctypes.CDLL("libm.so.6").fmaf
    fmaf.argtypes, fmaf.restype = (ctypes.c_float,) * 3, ctypes.c_float
    values = tuple((1 + i % 4) * 0.25 for i in range(40))
    source = (ctypes.c_float * len(values))(*values)
    for name in functions:
        fn = getattr(lib, f"run_{name}")
        fn.restype = None
        scalar = name == "saxpy"
        fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint] + ([ctypes.c_float] if scalar else [])
        for n in counts:
            initial = [-0.5 if scalar else 0xa5] * len(values)
            output = ((ctypes.c_float if scalar else ctypes.c_ubyte) * len(values))(*initial)
            fn(output, source, n, *([1.5] if scalar else []))
            want = initial.copy()
            for i, x in enumerate(values[:n]):
                if scalar:
                    want[i] = fmaf(x, 1.5, initial[i])
                    continue
                want[i] = expected_byte(x, loads, fmaf, arithmetic=name == "signature_control", omit_divide=omit)
            assert list(output) == want and tuple(source) == values
    return len(counts) * len(functions)


def audit(dll, root, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    require_avx_host()
    assert {"avx2", "fma"} <= set(Path("/proc/cpuinfo").read_text().split())
    vendor = pefile.PE(data=data, fast_load=True)
    intel, collector = NativeX86Decoder(vendor), CompiledCollector(vendor)
    names = decode_aliases(vendor)[0]
    register_file = subprocess.check_output([tool, "--registers"], text=True).splitlines()
    assert register_file == [f"{i} {name}" for i, name in enumerate(names) if i]
    flags = instruction_flags(tool)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    variants = [(n, False, False) for n in (0, 15, 16, 17)] + [(16, True, False), (16, False, True)]
    reports, totals, controls = [], Counter(), []
    for i, (loads, omit, auto) in enumerate(variants):
        work = root / str(i)
        work.mkdir()
        raw, image, rvas, sizes = compile_image(work, loads, omit, auto)
        graphs = {name: decode_graph(tool, intel, cs, image, rvas[name], sizes[name]) for name in ("twice", *CALLERS)}
        helper = graphs["twice"]
        if loads:
            assert tuple(helper.loads.values()) == tuple(rvas["offsets"] + 4 * j for j in range(loads))
            table = struct.unpack("<17f", image.get_data(rvas["offsets"], sizes["offsets"]))
            assert table == tuple((-1) ** j / 32 for j in range(17))
        calls = {name: collector.check(graphs[name], helper, rvas, flags) for name in CALLERS}
        assert not calls["saxpy"]["selected"] and not calls["three_calls"]["selected"]
        assert len(calls["signature_control"]["selected"]) == int(loads == 16 and not omit)
        checks = host(work, image, rvas, loads, omit)
        if loads == 16 and not auto:
            controls.append((raw, image, graphs["signature_control"]))
        reports.append(dict(helper_loads=loads, omit_divide=omit, compiler_vectorization=auto,
                            pe_sha256=digest(raw), source_rvas=rvas, source_sizes=sizes, read_constant_rvas=list(helper.loads.values()),
                            callers=calls, source_hardware_calls=checks))
        totals.update(images=1, caller_graphs=len(calls), source_hardware_calls=checks,
                      callee_checks=sum(r["callee_checks"] for r in calls.values()),
                      selected_blocks=sum(len(r["selected"]) for r in calls.values()))
    (full, original_pe, original_graph), (near, near_pe, near_graph) = controls
    checksum = original_pe.OPTIONAL_HEADER.get_field_absolute_offset("CheckSum")
    changed = [i for i, (a, b) in enumerate(zip(full, near, strict=True)) if a != b]
    field, = (i for i in changed if not checksum <= i < checksum + 4)
    assert all(img.OPTIONAL_HEADER.CheckSum == img.generate_checksum() for img in (original_pe, near_pe))
    rva = original_pe.get_rva_from_offset(field)
    def changed_instruction(graph):
        return next(row for block in graph.blocks for row in block if row.address <= rva < row.address + row.size)
    old, new = changed_instruction(original_graph), changed_instruction(near_graph)
    assert full[field] == 0x5e and near[field] == 0x59
    assert old.address == new.address and old.instruction.opcode.startswith("VDIVSSrr") and new.instruction.opcode.startswith("VMULSSrr")
    difference = dict(rva=rva, old=full[field], new=near[field], original=old.instruction.opcode,
                      replacement=new.instruction.opcode, other_differences_in_checksum=len(changed) - 1)
    return dict(sha256=REFERENCE_SHA256, fixture_sha256=digest(SOURCE.read_bytes()), divide_control=difference,
                gcc=subprocess.check_output(["gcc", "-dumpfullversion"], text=True).strip(),
                llvm=subprocess.check_output([tool, "--version"], text=True).strip(), totals=dict(totals), images=reports)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as directory:
        root = Path(directory)
        result = audit(args.dll, root, build_encoder(root))
    args.out.write_text(json.dumps(result, indent=2) + "\n")
