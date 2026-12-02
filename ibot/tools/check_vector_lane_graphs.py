"""Verify the archived Intel SSA graphs with LLVM 19 and execute their fixed-width outputs on x86-64."""

import argparse
import base64
from collections import Counter
import ctypes as ct
from ctypes.util import find_library
import hashlib
import json
from pathlib import Path
import platform
import zlib


RECEIPT = Path(__file__).resolve().parents[1] / "evidence/intel-1.0.10072.1125/vectorizer-lane-packing.json"
BITS = {"i1": 1, "i8": 8, "i16": 16, "i32": 32, "i64": 64, "float": 32, "double": 64}
HOST_INTS = {1: ct.c_uint8, 8: ct.c_uint8, 16: ct.c_uint16, 32: ct.c_uint32, 64: ct.c_uint64}
P = ct.c_void_p
PP = ct.POINTER(P)
CALL = ct.CFUNCTYPE(None, P, P)


class LLVM:
    def __init__(self):
        library = find_library("LLVM-19")
        if not library:
            raise RuntimeError("LLVM 19's shared library is required for this replay")
        self.lib = lib = ct.CDLL(library)

        def bind(name, result, *params):
            function = getattr(lib, "LLVM" + name)
            function.restype = result
            function.argtypes = params

        bind("ContextCreate", P)
        bind("ContextDispose", None, P)
        bind("DisposeModule", None, P)
        bind("CreateMemoryBufferWithMemoryRangeCopy", P, ct.c_char_p, ct.c_size_t, ct.c_char_p)
        bind("ParseIRInContext", ct.c_int, P, P, PP, PP)
        bind("VerifyModule", ct.c_int, P, ct.c_int, PP)
        bind("DisposeMessage", None, P)
        bind("CreateJITCompilerForModule", ct.c_int, PP, P, ct.c_uint, PP)
        bind("GetFunctionAddress", ct.c_uint64, P, ct.c_char_p)
        bind("DisposeExecutionEngine", None, P)
        bind("GetVersion", None, *(ct.POINTER(ct.c_uint),) * 3)
        for name in ("LinkInMCJIT", "InitializeX86TargetInfo", "InitializeX86Target",
                     "InitializeX86TargetMC", "InitializeX86AsmPrinter"):
            bind(name, None)
            getattr(lib, "LLVM" + name)()
        parts = [ct.c_uint() for _ in range(3)]
        lib.LLVMGetVersion(*(ct.byref(x) for x in parts))
        self.version = [x.value for x in parts]

    def checked(self, function, *args):
        message = P()
        error = function(*args, ct.byref(message))
        try:
            if error:
                raise RuntimeError(ct.string_at(message).decode() if message else function.__name__)
        finally:
            if message:
                self.lib.LLVMDisposeMessage(message)

    def module(self, context, ir):
        lib = self.lib
        buf = lib.LLVMCreateMemoryBufferWithMemoryRangeCopy(ir, len(ir), b"ibot-lane-graphs")
        module = P()
        self.checked(lib.LLVMParseIRInContext, context, buf, ct.byref(module))
        try:
            self.checked(lib.LLVMVerifyModule, module, 2)
        except BaseException:
            lib.LLVMDisposeModule(module)
            raise
        return module


def llvm_function(number, row):
    kind, width = row["type"], row["width"]
    count = ("vscale x " if row["scalable"] else "") + str(width)
    vt, mt = f"<{count} x {kind}>", f"<{count} x i32>"
    storage = "i8" if kind == "i1" else kind
    lines = [f"define void @lanes_{number}(ptr %in, ptr %out) {{", "preheader:"]
    for i in range(2 * width + 1):
        lines += [f"%p{i} = getelementptr {storage}, ptr %in, i64 {i}", f"%a{i} = load {kind}, ptr %p{i}, align 1"]
    lines += ["br label %body", "body:"]
    for i, (op, *args) in enumerate(row["graph"]):
        if op == "phi":
            expression = f"phi {kind} [ %a{args[0]}, %preheader ]"
        elif op == "freeze":
            expression = f"freeze {kind} %a{args[0]}"
        elif op == "insert":
            previous, scalar, index, bits = args
            vector = "poison" if previous == -1 else f"%v{previous}"
            expression = f"insertelement {vt} {vector}, {kind} %v{scalar}, i{bits} {index}"
        elif op == "shuffle":
            source, mask = args
            assert len(mask) == width
            values = "zeroinitializer" if not any(mask) else "<" + ", ".join(f"i32 {v}" for v in mask) + ">"
            expression = f"shufflevector {vt} %v{source}, {vt} poison, {mt} {values}"
        else:
            raise ValueError(f"Unknown archived operation {op}")
        lines.append(f"%v{i} = {expression}")
    for part, value in enumerate(row["outputs"]):
        scalar = row["graph"][value][0] in ("phi", "freeze")
        assert not scalar or (width == 1 and not row["scalable"])
        for lane in range(width):
            n = part * width + lane
            operand = f"%v{value}"
            if not scalar:
                lines.append(f"%r{n} = extractelement {vt} {operand}, i32 {lane}")
                operand = f"%r{n}"
            lines += [f"%q{n} = getelementptr {storage}, ptr %out, i64 {n}",
                      f"store {kind} {operand}, ptr %q{n}, align 1"]
    return "\n".join((*lines, "ret void", "}")) + "\n"


def input_bits(kind, width, sample):
    bits = BITS[kind]
    limit = (1 << bits) - 1
    interesting = [0, limit, 1 << (bits - 1), 1]
    if kind == "float":
        interesting += [0x7fc12345, 0xffc98765, 0x7f800000, 0xff800000, 0x00800000]
    if kind == "double":
        interesting += [0x7ff8000000001234, 0xfff8000000005678, 0x7ff0000000000000, 0xfff0000000000000,
                        0x0010000000000000]
    if sample < 6:
        return [interesting[(sample + i) % len(interesting)] for i in range(2 * width + 1)]
    return [int.from_bytes(hashlib.sha256(f"{kind}/{width}/{sample}/{i}".encode()).digest()[:8], "little") & limit
            for i in range(2 * width + 1)]


def execute(llvm, engine, number, row, digest):
    address = llvm.lib.LLVMGetFunctionAddress(engine, f"lanes_{number}".encode())
    assert address
    function = CALL(address)
    kind, width = row["type"], row["width"]
    word = HOST_INTS[BITS[kind]]
    executions = 12
    for sample in range(executions):
        values = input_bits(kind, width, sample)
        first = values[1:width] + values[:1]
        second = values[width:2 * width][::-1]
        if row["mode"] in ("uniform", "first_only"):
            first, second = first[:1] * width, second[:1] * width
        incoming = (word * len(values))(*values)
        output = (word * (2 * width + 2))(*([0xa5] * (2 * width + 2)))
        function(incoming, ct.byref(output, ct.sizeof(word)))
        assert list(incoming) == values
        assert output[0] == output[-1] == 0xa5
        assert list(output[1:-1]) == first + second, (number, kind, width, sample)
        digest.update(bytes(output))
    return executions


def check(receipt):
    evidence = json.loads(receipt.read_bytes())
    graphs = zlib.decompress(base64.b64decode(evidence["graphs_zlib_base64"], validate=True))
    assert hashlib.sha256(graphs).hexdigest() == evidence["graphs_sha256"]
    programs = json.loads(graphs)
    if platform.machine().lower() not in ("x86_64", "amd64"):
        raise RuntimeError("This hardware replay uses LLVM's x86-64 target")
    llvm, totals, by_type = LLVM(), Counter(), Counter()
    for scalable in (False, True):
        selected = [(i, r) for i, r in enumerate(programs) if r["scalable"] == scalable]
        ir = "".join(llvm_function(i, row) for i, row in selected).encode()
        context, module, engine = llvm.lib.LLVMContextCreate(), None, P()
        try:
            module = llvm.module(context, ir)
            totals["verified_scalable_graphs" if scalable else "verified_fixed_graphs"] += len(selected)
            if not scalable:
                jit_module, module = module, None  # LLVM takes ownership when creating the engine.
                llvm.checked(llvm.lib.LLVMCreateJITCompilerForModule, ct.byref(engine), jit_module, 0)
                digest = hashlib.sha256()
                for i, row in selected:
                    n = execute(llvm, engine, i, row, digest)
                    totals.update(hardware_executions=n, checked_output_lanes=2 * row["width"] * n)
                    by_type[row["type"]] += n
                output_hash = digest.hexdigest()
        finally:
            if engine:
                llvm.lib.LLVMDisposeExecutionEngine(engine)
            if module:
                llvm.lib.LLVMDisposeModule(module)
            llvm.lib.LLVMContextDispose(context)
    return dict(input_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest(), llvm_version=llvm.version,
                totals=dict(totals), hardware_executions_by_type=dict(by_type), output_sha256=output_hash,
                scope="Original Intel IR operand graphs transcribed to LLVM IR. Input loads and output stores expose "
                      "both parts to the host. The x86-64 JIT executes fixed vectors. LLVM verifies scalable IR.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, default=RECEIPT)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(check(args.receipt), indent=2) + "\n")
