"""Run Intel's sorting, duplicate removal and taken-edge insertion for a bound switch."""

from collections import Counter

from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as x86

from .audit_intel_x86_native_decode import STACK


SORT_PAIRS, COMPARE_PAIRS, ADD_EDGE = 0x170B1F0, 0x2B3910, 0x2C4710
SORT_TAKEN, AFTER_TAKEN = 0x2A4F36, 0x2A50C7
ARENA, PAIRS, BLOCK_INDEX, BLOCKS = 0x56000000, 0x56001000, 0x56002000, 0x56004000


class NativeSwitchCFG:
    def __init__(self, decoder):
        self.decoder = decoder
        self.calls = Counter()
        machine = decoder.vm
        machine.mem_map(ARENA, 0x20000, UC_PROT_READ | UC_PROT_WRITE)
        for name, rva in (("sort", SORT_PAIRS), ("compare", COMPARE_PAIRS), ("append", ADD_EDGE)):
            pc = decoder.base + rva
            machine.hook_add(UC_HOOK_CODE, self.count, name, begin=pc, end=pc)

    def count(self, machine, pc, size, name):
        self.calls[name] += 1

    def build(self, switch, bound_pairs):
        p, machine = self.decoder, self.decoder.vm
        pairs = ((switch.guard, switch.default), *bound_pairs)
        assert pairs[1:] == tuple((switch.jump, dest) for dest in switch.case_offsets)
        assert len(pairs) <= 32 and len(switch.heads) < 32
        machine.mem_write(ARENA, bytes(0x20000))
        p.put(ARENA + 0x68, "Q", len(switch.body))
        p.put(ARENA + 0x2c0, "Q2I", PAIRS, len(pairs), len(pairs))
        p.put(ARENA + 0x420, "Q2I", BLOCK_INDEX, len(switch.heads), len(switch.heads))
        for i, pair in enumerate(pairs):
            p.put(PAIRS + 8 * i, "2I", *pair)
        blocks = {}
        for i, (head, end) in enumerate(zip(switch.heads, (*switch.heads[1:], len(switch.body)), strict=True)):
            addr = BLOCKS + 0x800 * i
            blocks[head] = addr
            p.put(BLOCK_INDEX + 16 * i, "2Q", head, addr)
            p.put(addr + 0x80, "2I", head, end)
            for field, storage in ((0x18, 0x180), (0x28, 0x280), (0x38, 0x380)):
                p.put(addr + field, "Q2I", addr + storage, 0, 32)
        self.calls.clear()
        machine.reg_write(x86.UC_X86_REG_RSP, STACK + 0xf000)
        machine.reg_write(x86.UC_X86_REG_RSI, ARENA)
        machine.emu_start(p.base + SORT_TAKEN, p.base + AFTER_TAKEN, count=300_000)
        assert machine.reg_read(x86.UC_X86_REG_RIP) == p.base + AFTER_TAKEN
        begin, size, _ = p.get(ARENA + 0x2c0, "Q2I")
        compact = tuple(p.get(begin + i * 8, "2I") for i in range(size))
        assert compact == tuple(sorted(set(pairs)))
        assert self.calls["sort"] == 1 and self.calls["compare"] > 0 and self.calls["append"] == size
        successors, predecessors = {}, {}
        for head, addr in blocks.items():
            for observed, field in ((successors, 0x28), (predecessors, 0x18)):
                storage, count, _ = p.get(addr + field, "Q2I")
                observed[head] = tuple(p.get(b + 0x80, "I")[0] for b in p.get(storage, f"{count}Q"))
        assert successors[0] == (switch.default,)
        assert successors[switch.dispatch] == tuple(sorted(set(switch.case_offsets)))
        for head in blocks:
            assert predecessors[head] == tuple(b for b in blocks if head in successors[b])
        return successors[switch.dispatch], dict(binder_pairs=bound_pairs, sorted_taken_pairs=compact,
                                                dispatch_successors=successors[switch.dispatch], calls=dict(self.calls))
