"""Build the upstream LLVM x86 MC bridge used by the native comparisons."""

from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess


INTEL_X86_MEMORY_FOLD_SHA256 = "a8bbe699506fdd525577669bb009ef373271c8cdee7bbf01b5833b915758f010"


def wide_register_opcodes(tool):
    return set(subprocess.check_output([tool, "--wide-register-opcodes"], text=True).splitlines())


def instruction_flags(tool):
    lines = subprocess.check_output([tool, "--instruction-flags"], text=True).splitlines()
    return {name: int(flags) for name, flags in (line.split() for line in lines)}


def memory_operand_indices(tool):
    lines = subprocess.check_output([tool, "--memory-operands"], text=True).splitlines()
    return {name: int(index) for name, index in (line.split() for line in lines)}


def memory_fold_metadata(tool):
    """Read each folded opcode's register form, operand index and memory effects."""
    rows = subprocess.check_output([tool, "--memory-folds"], input="", text=True).splitlines()
    metadata = {}
    for name, register, index, load, store in (row.split() for row in rows):
        if name in metadata:
            raise ValueError("Duplicate LLVM x86 memory fold opcode")
        metadata[name] = register, int(index), int(load), int(store)
    return metadata


def memory_fold_digest(metadata):
    rows = (f"{name} {register} {index} {load} {store}\n"
            for name, (register, index, load, store) in sorted(metadata.items()))
    return sha256(''.join(rows).encode('ascii')).hexdigest()


def memory_fold_opcodes(tool):
    """Return verified Intel memory fold membership when the backend archive is available."""
    metadata = memory_fold_metadata(tool)
    return frozenset(metadata) if memory_fold_digest(metadata) == INTEL_X86_MEMORY_FOLD_SHA256 else None


def register_aliases(tool):
    widths, aliases = [0], [frozenset((0,))]
    for line in subprocess.check_output([tool, "--register-aliases"], text=True).splitlines():
        register, width, *members = map(int, line.split())
        if register != len(widths) or register not in members:
            raise ValueError("Invalid LLVM register alias record")
        widths.append(width)
        aliases.append(frozenset(members))
    return tuple(widths), tuple(aliases)


def register_subregisters(tool):
    result = [frozenset((0,))]
    for line in subprocess.check_output([tool, "--subregisters"], text=True).splitlines():
        register, *members = map(int, line.split())
        if register != len(result) or register not in members:
            raise ValueError("Invalid LLVM subregister record")
        result.append(frozenset(members))
    return tuple(result)


def register_parents(tool):
    names, parents = [''], [0]
    for row in subprocess.check_output([tool, '--superregisters'], text=True).splitlines():
        reg, name, parent = row.split()
        if int(reg) != len(names):
            raise ValueError('Invalid LLVM superregister record')
        names.append(name)
        parents.append(int(parent))
    return tuple(names), tuple(parents)


def encode_symbolic_forms(tool, forms, mode):
    """Encode named MC instructions with their flags and symbolic displacement placeholders."""
    if mode not in ("--measure", "--unlinked"):
        raise ValueError("Expected an LLVM symbolic encoding mode")
    lines = []
    for name, flags, operands in forms:
        fields = [name, str(len(operands)), str(flags)]
        for kind, value in operands:
            fields.extend(({1: "r", 2: "i", 5: "s"}[kind], str(value)))
        lines.append(" ".join(fields))
    return subprocess.check_output([tool, mode], input="\n".join(lines), text=True).splitlines()


def unlinked_encodings(tool, forms):
    """Return encoded bytes and each LLVM fixup's byte offset and target kind."""
    rows = []
    for line in encode_symbolic_forms(tool, forms, '--unlinked'):
        word, *fields = line.split(',')
        values = iter(map(int, fields))
        rows.append((bytes.fromhex(word) if word != '-' else b'', tuple(zip(values, values, strict=True))))
    assert len(rows) == len(forms)
    return rows


def build_encoder(directory):
    config = shutil.which("llvm-config-19")
    include = os.environ.get("LLVM19_INCLUDE_DIR")
    if include is None:
        include = subprocess.check_output([config, "--includedir"], text=True).strip() if config else "/usr/include/llvm-19"
    include = Path(include)
    library_dirs = [include.parent / "lib", include.parent.parent / "lib" / "llvm-19" / "lib"]
    if config:
        library_dirs.append(Path(subprocess.check_output([config, "--libdir"], text=True).strip()))
    archive = next((libdir / "libLLVMX86CodeGen.a" for libdir in library_dirs
                    if (libdir / "libLLVMX86CodeGen.a").is_file()), None)
    executable = directory / "encode-mc"
    source = Path(__file__).with_name("encode_llvm19_x86.cpp")
    compile_args = ["c++", "-O2", "-std=c++17", "-I", include, "-I", include.parent / "llvm-c-19", source, "-lLLVM-19"]
    if archive is not None:
        # Resolve the MC entry points from shared LLVM before selecting the table object from the archive.
        compile_args.extend(("-DIBOT_LLVM19_X86_FOLD_TABLES", archive))
    subprocess.run([*compile_args, "-o", executable], check=True)
    return executable
