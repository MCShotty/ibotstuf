"""Compare pointer increment and invariant-base indexing in matched, separately linked Windows loops."""

import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

from .audit_intel_compiled_vectorizer_admission import SOURCE as KERNEL_SOURCE, compile_image, decode_graph, digest, host
from .audit_intel_compiled_vectorizer_filter import CompiledFilter, check_source_definitions
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_x86_native_decode import NativeX86Decoder
from .llvm19_mc import build_encoder


SOURCE = Path(__file__).with_name("fixtures") / "vectorizer_address_forms.S"
MODES = ("advancing_base", "indexed_base")
RETURNS = {0x347a4a: "memory_bases", 0x347ac1: "counter_uses", 0x347ad8: "loop_outputs", 0x347aef: "carried_phis"}


def link(work, *, source=SOURCE, modes=MODES, kernel_source=KERNEL_SOURCE, loads=16):
    _, original, rvas, sizes = compile_image(work, loads, False, False, source=kernel_source)
    original_data = {name: original.get_data(rvas[name], sizes[name]) for name in ("twice", "offsets") if name in rvas}
    subprocess.run(["gcc", "-c", source, "-o", "loops.o"], cwd=work, check=True)
    subprocess.run(["objcopy", "--globalize-symbol=twice", "kernels.o", "leaf.o"], cwd=work, check=True)
    subprocess.run(["ld", "-m", "i386pep", "--no-insert-timestamp", "--image-base=0x140000000", "--subsystem", "console",
                    "-e", "saxpy", "-o", "loops.exe", "leaf.o", "loops.o"], cwd=work, check=True)
    raw = (work / "loops.exe").read_bytes()
    image = pefile.PE(data=raw, fast_load=True)
    for line in subprocess.check_output(["nm", "-S", "--defined-only", "loops.o"], cwd=work, text=True).splitlines():
        _, size, _, name = line.split()
        sizes[name] = int(size, 16)
    for line in subprocess.check_output(["nm", "--defined-only", "loops.exe"], cwd=work, text=True).splitlines():
        address, _, name = line.split()
        if name in sizes:
            rvas[name] = int(address, 16) - image.OPTIONAL_HEADER.ImageBase
    assert rvas.keys() == sizes.keys() and set(modes) <= rvas.keys()
    assert all(value == image.get_data(rvas[name], sizes[name]) for name, value in original_data.items())
    return raw, image, rvas, sizes


class GateResults(CompiledFilter):
    def __init__(self, image):
        super().__init__(image)
        self.results = []
        for pc in RETURNS:
            self.machine.hook_add(UC_HOOK_CODE, self.returned_gate, begin=pc, end=pc)

    def returned_gate(self, machine, ip, size, data):
        self.results.append((RETURNS[ip], machine.reg_read(reg.UC_X86_REG_AL)))


def audit(dll, work, tool):
    data = dll.read_bytes()
    if digest(data) != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    vendor = pefile.PE(data=data, fast_load=True)
    probe, intel = GateResults(vendor), NativeX86Decoder(vendor)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    raw, image, rvas, sizes = link(work)
    helper = decode_graph(tool, intel, cs, image, rvas["twice"], sizes["twice"])
    assert tuple(helper.loads.values()) == tuple(rvas["offsets"] + 4 * j for j in range(16))
    cases = []
    for name in MODES:
        caller = decode_graph(tool, intel, cs, image, rvas[name], sizes[name])
        probe.results.clear()
        trace = probe.inspect(caller, helper, rvas)
        assert trace["selected"] and trace["lifted_functions"] == 2
        check_source_definitions(trace, caller, image, cs)
        assert trace["gates"] == [gate for gate, _ in probe.results]
        assert trace["filter_exit"] == ("surviving_loops" if name == "indexed_base" else "no_remaining_loops")
        assert list(trace["gates"]) == (list(RETURNS.values()) if name == "indexed_base" else ["memory_bases"])
        addresses = []
        for row in trace["memory_accesses"]:
            ins = next(cs.disasm(image.get_data(row["rva"], 15), row["rva"]))
            mem, = [op.mem for op in ins.operands if op.type == capstone.x86.X86_OP_MEM]
            addresses.append(dict(rva=ins.address, instruction=f"{ins.mnemonic} {ins.op_str}", base=ins.reg_name(mem.base),
                                  index=ins.reg_name(mem.index) if mem.index else None, scale=mem.scale))
        counts = tuple(range(41))
        folder = work / name
        folder.mkdir()
        checks = host(folder, image, {**rvas, "signature_control": rvas[name]}, 16, False,
                      functions=("signature_control",), counts=counts)
        cases.append(dict(function=name, function_rva=rvas[name], function_bytes=image.get_data(rvas[name], sizes[name]).hex(),
                          helper_calls=sum(r.direct_target() == rvas["twice"] for group in caller.blocks for r in group),
                          checked_addresses=addresses, gate_return_bytes=list(probe.results), source_hardware_calls=checks, **trace))
    assert [c["helper_calls"] for c in cases] == [3, 3]
    return dict(sha256=REFERENCE_SHA256, pe_sha256=digest(raw), assembly_sha256=digest(SOURCE.read_bytes()),
                helper_rva=rvas["twice"], helper_sha256=digest(image.get_data(rvas["twice"], sizes["twice"])),
                source_counts=[0, 40], cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        report = audit(args.dll, directory, build_encoder(directory))
    args.out.write_text(json.dumps(report, indent=2) + "\n")
