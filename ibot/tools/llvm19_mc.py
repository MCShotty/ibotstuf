"""Build the upstream LLVM x86 MC bridge used by the native comparisons."""

import os
from pathlib import Path
import shutil
import subprocess


def instruction_flags(tool):
    lines = subprocess.check_output([tool, "--instruction-flags"], text=True).splitlines()
    return {name: int(flags) for name, flags in (line.split() for line in lines)}


def memory_operand_indices(tool):
    lines = subprocess.check_output([tool, "--memory-operands"], text=True).splitlines()
    return {name: int(index) for name, index in (line.split() for line in lines)}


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
    include = os.environ.get("LLVM19_INCLUDE_DIR")
    if include is None:
        config = shutil.which("llvm-config-19")
        include = subprocess.check_output([config, "--includedir"], text=True).strip() if config else "/usr/include/llvm-19"
    include = Path(include)
    executable = directory / "encode-mc"
    source = Path(__file__).with_name("encode_llvm19_x86.cpp")
    subprocess.run(["c++", "-O2", "-std=c++17", "-I", include, "-I", include.parent / "llvm-c-19",
                    source, "-lLLVM-19", "-o", executable], check=True)
    return executable
