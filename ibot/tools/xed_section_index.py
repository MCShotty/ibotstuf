"""Index instruction starts and runs of failed bytes using the public Intel XED decoder."""

import os
from pathlib import Path
import subprocess


def build_scanner(kit, directory):
    tool = directory / 'xed-section-lengths'
    subprocess.run([os.environ.get('CC', 'cc'), '-O2', '-std=c11', '-I', kit / 'include',
                    Path(__file__).with_name('xed_section_lengths.c'), kit / 'lib' / 'libxed.a', '-o', tool],
                   check=True)
    return tool


def section_index(tool, mapped, start, size):
    if start < 0 or size < 0 or start + size > len(mapped):
        raise ValueError('Truncated PE section')
    raw = mapped[start:start + size + 14].ljust(size + 14, b'\0')
    lengths = subprocess.check_output([tool, str(size)], input=raw)
    heads, failures = [], []
    pc = start
    previous_failed = False
    for length in lengths:
        if pc >= start + size or length > 15:
            raise ValueError('Invalid instruction length stream')
        if length:
            heads.append(pc)
        elif not previous_failed:
            failures.append(pc)
        previous_failed = not length
        pc += length or 1
    if pc < start + size:
        raise ValueError('Incomplete instruction length stream')
    return heads, failures
