"""Build the upstream LLVM x86 MC bridge used by the native comparisons."""

import os
from pathlib import Path
import shutil
import subprocess


def instruction_flags(tool):
    lines = subprocess.check_output([tool, "--instruction-flags"], text=True).splitlines()
    return {name: int(flags) for name, flags in (line.split() for line in lines)}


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
