"""Compare the decoded x86 branch-conversion fold catalog with Intel's catalog."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import pefile

from .audit_intel_mispredict_memory_gep import fold_rows
from .audit_intel_pass_dispatch import REFERENCE_SHA256, read_rva
from .audit_intel_x86_shortening import OPCODE_COUNT, OPCODE_INDEX, OPCODE_TEXT
from .llvm19_mc import build_encoder, instruction_flags, memory_fold_digest, memory_fold_metadata, memory_fold_opcodes


def compare(image, tool):
    offsets = struct.iter_unpack('<I', read_rva(image, OPCODE_INDEX, 4 * OPCODE_COUNT))
    names = tuple(image.get_string_at_rva(OPCODE_TEXT + offset).decode('ascii') for offset, in offsets)
    upstream_names = tuple(instruction_flags(tool))
    if len(names) != len(set(names)) or upstream_names != names:
        raise ValueError('The x86 opcode catalogs differ')

    native = {names[memory]: (names[register], flags & 7, int(bool(flags & 32)), int(bool(flags & 64)))
              for memory, (register, flags) in fold_rows(image).items()}
    upstream = memory_fold_metadata(tool)
    differences = [name for name in names if native.get(name) != upstream.get(name)]
    if differences or upstream.keys() - set(names):
        raise ValueError(f'The x86 memory fold catalogs differ at {len(differences)} opcodes: {differences[:5]}')
    if memory_fold_opcodes(tool) != native.keys():
        raise ValueError('The decoded branch-conversion gate rejected the matching fold catalog')
    return dict(opcodes=len(names), fold_entries=len(native), absent_entries=len(names) - len(native),
                native_catalog_sha256=memory_fold_digest(native), llvm_catalog_sha256=memory_fold_digest(upstream),
                library_version=subprocess.check_output([tool, '--version'], text=True).strip())


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--llvm-tool', type=Path)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    data = args.dll.read_bytes()
    digest = sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f'Unexpected Intel reference SHA-256 {digest}')
    image = pefile.PE(data=data, fast_load=True)
    with TemporaryDirectory() as directory:
        result = compare(image, args.llvm_tool or build_encoder(Path(directory)))
    args.out.write_text(json.dumps(dict(sha256=digest, comparison=result), indent=2) + '\n')


if __name__ == '__main__':
    main()
