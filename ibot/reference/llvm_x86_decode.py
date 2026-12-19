"""Read upstream LLVM MC instructions from raw x86-64 bytes at a supplied address."""

from dataclasses import dataclass
import subprocess

from .decoded_module import X86_NOPS
from .x86_relaxation import pc_relative_displacement, x86_nop_padding
from .x86_shortening import Instruction


@dataclass(frozen=True)
class SourceInstruction:
    address: int
    size: int
    instruction: Instruction
    encoded: bytes
    fixups: tuple[tuple[int, int, int], ...]

    def direct_target(self):
        # With an immediate branch operand the MC disassembler returns the
        # displacement from the end of the source instruction.
        if self.instruction.opcode not in {"JCC_1", "JCC_2", "JCC_4", "JMP_1", "JMP_2", "JMP_4", "CALL64pcrel32"}:
            return None
        kind, displacement = self.instruction.operands[0]
        if kind != 2:
            raise ValueError("Expected an immediate source branch displacement")
        return self.address + self.size + displacement

    def encode_at_source(self, features, tuning):
        """Keep source positions for branch targets, data references and padding."""
        data = bytearray(self.encoded)
        target = self.direct_target()
        if self.fixups:
            if target is None or len(self.fixups) != 1:
                raise ValueError("Unsupported source instruction fixup")
            offset, kind, constant = self.fixups[0]
            width = {6: 1, 7: 2, 8: 4}[kind]
            if offset + width != len(data):
                raise ValueError("Expected a terminal PC-relative field")
            displacement = pc_relative_displacement(target, self.address + offset, width)
            # Upstream's constant is the decoded displacement minus the field width.
            if constant != self.instruction.operands[0][1] - width:
                raise ValueError("Unexpected x86 branch expression")
            data[offset:] = displacement.to_bytes(width, "little", signed=True)
        elif target is not None:
            raise ValueError("Missing source branch fixup")
        if len(data) != self.size:
            if self.instruction.opcode not in X86_NOPS:
                raise ValueError(f"Cannot preserve source size for {self.instruction.opcode}")
            return x86_nop_padding(self.size, features, tuning)
        return bytes(data)


def decode_source(tool, code, address):
    if not code:
        return ()
    run = subprocess.run([str(tool), "--decode"], input=f"{address} {code.hex()}\n", check=True,
                         text=True, stdout=subprocess.PIPE)
    pc, result = address, []
    for line in run.stdout.splitlines():
        location, size, name, flags, count, *fields = line.split()
        encoded, *fixups = fields.pop().split(",")
        if len(fields) != 2 * int(count) or len(fixups) % 3 or int(location) != pc or int(size) <= 0:
            raise ValueError("Inconsistent upstream instruction record")
        operands = tuple(({"r": 1, "i": 2}[kind], int(value)) for kind, value in zip(fields[::2], fields[1::2], strict=True))
        fixups = tuple(tuple(map(int, fixups[i:i + 3])) for i in range(0, len(fixups), 3))
        result.append(SourceInstruction(pc, int(size), Instruction(name, int(flags), pc, operands), bytes.fromhex(encoded), fixups))
        pc += int(size)
    if pc != address + len(code):
        raise ValueError("Incomplete upstream instruction range")
    return tuple(result)
