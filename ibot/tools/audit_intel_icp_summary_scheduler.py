"""Replay Intel's interprocedural register-summary scheduler and callbacks."""

import argparse
from collections import deque
import hashlib
from itertools import product
import json
from pathlib import Path
import struct

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP

from .audit_intel_icp_alternate_summary import (
    CALLBACK as ALTERNATE_CALLBACK, CALLBACK_TABLE as ALTERNATE_TABLE, AlternateSummaryProbe,
)
from .audit_intel_icp_callee_summary import (
    ALL_REGISTERS, ANALYSIS, CALLBACK as PRIMARY_CALLBACK, CALLBACK_TABLE as PRIMARY_TABLE,
    CALLEE, CALLER, GET_SUMMARY, LOCAL_OPS, OPERANDS, OTHER, QUERY,
)
from .audit_intel_icp_index_vector import HEAP, HEAP_SIZE, REGISTER
from .audit_intel_icp_jump_validation import BC, ENTRY_SP, RETURN
from .audit_intel_icp_live_calls import CONSTRUCT
from .audit_intel_icp_live_transfer import PRESERVED_ROOTS
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, read_rva, rip_target


POSTORDER, DISPATCH, DRIVE = 0x81CA00, 0x115DE10, 0x115D670
TIMERS_ENABLED = 0x2216FF0
RANGES = {
    "construct_callback_vector": (0x822C90, 0x822E1C),
    "move_callback_vector": (0x822FE0, 0x82308F),
    "clone_primary_callback": (0x822E40, 0x822E56),
    "clone_alternate_callback": (0x822E80, 0x822E96),
    "destroy_inline_callback": (0x28D1D0, 0x28D1DF),
    "disabled_timer_path": (0x57DE80, 0x57DF54),
    "collect_postorder": (POSTORDER, 0x81D04C),
    "prepare_and_run_summary_queue": (DISPATCH, 0x115DED6),
    "run_summary_queue": (DRIVE, 0x115DDF8),
    "destroy_summary_queue": (0x368E10, 0x368EC9),
    "erase_pending_range": (0x115DEE0, 0x115E098),
    "destroy_pending_tree": (0x2AF150, 0x2AF1A5),
    "erase_pending_node_and_rebalance": (0x2F7520, 0x2F790A),
    "rotate_pending_tree": (0x2F7460, 0x2F7520),
}
CONSTRUCTOR_DISPATCH = (0x821F13, 0x822014)
BASE = 0x1450000
GRAPH, FUNCTION_LIST, NODES, EDGES, CALL_IDS, SYMBOLS, EXPRS, SYMBOL_MAP = (
    BASE + offset for offset in (0, 0x180, 0x240, 0x500, 0xA00, 0xB00, 0xC00, 0xE00)
)
FUNCTIONS = (CALLER, CALLEE, OTHER)


def observe(path, image):
    instructions, ranges = observe_instruction_ranges(
        path, image, {**RANGES, "constructor_dispatch": CONSTRUCTOR_DISPATCH},
    )
    for site in (0x81CA6A, 0x115D6E1):
        assert rip_target(instructions[site], 1) == TIMERS_ENABLED
    for site, mnemonic, operands in (
        (0x821F7E, "call", "0x822c90"), (0x821FEC, "call", "0x822c90"),
        (0x82200F, "call", "0x115de10"), (0x115DE2F, "call", "0x81ca00"),
        (0x115DED1, "jmp", "0x115d670"), (0x81CE30, "mov", "dword ptr [rsi + r13], 1"),
        (0x81CE1F, "mov", "dword ptr [rsi + r13], 2"), (0x81CF0D, "jbe", "0x81cfb3"),
        (0x115DA67, "call", "r8"), (0x115DA98, "test", "sil, sil"),
        (0x115DB6D, "mov", "r15, qword ptr [rcx + rax + 0x10]"),
        (0x115DBD2, "jae", "0x115dd34"),
    ):
        inst = instructions[site]
        assert (inst.mnemonic, inst.op_str) == (mnemonic, operands), hex(site)
    return dict(ranges=ranges, synthetic_inputs=["decoded functions", "call graph", "symbol associations",
                                                "CRT and shared lock services"])


class SummarySchedulerProbe(AlternateSummaryProbe):
    def __init__(self, image):
        super().__init__(image)
        for page in (0x2F7000, 0x368000, 0x57D000, 0x81C000, 0x81D000, 0x115D000, 0x115E000):
            self.machine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        for begin, end in RANGES.values():
            self.machine.mem_write(begin, read_rva(image, begin, end - begin))
        self.machine.mem_map(TIMERS_ENABLED & -0x1000, 0x1000, UC_PROT_READ)
        self.machine.mem_map(PRIMARY_TABLE & -0x1000, 0x1000, UC_PROT_READ)
        self.machine.mem_map(BASE, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
        base = image.OPTIONAL_HEADER.ImageBase
        for table in (PRIMARY_TABLE, ALTERNATE_TABLE):
            slots = struct.unpack("<5Q", read_rva(image, table, 40))
            self.put(table, "5Q", *(value - base for value in slots))
        for address, callback in (
            (PRIMARY_CALLBACK, self.note_callback), (ALTERNATE_CALLBACK, self.note_callback),
            (0x115DA6A, self.note_return),
        ):
            self.machine.hook_add(UC_HOOK_CODE, callback, begin=address, end=address)

    def note_callback(self, uc, address, size, data):
        function, = self.get(uc.reg_read(UC_X86_REG_RDX), "Q")
        self.current_callback = FUNCTIONS.index(function), address == ALTERNATE_CALLBACK

    def note_return(self, uc, address, size, data):
        self.schedule.append((*self.current_callback, bool(uc.reg_read(UC_X86_REG_RAX) & 0xFF)))

    def put_lookup(self, pointer, entries):
        sentinel, bucket = pointer, pointer + 0x20
        nodes = [pointer + 0x40 + 0x20 * i for i in range(len(entries))]
        self.put(bucket, "QQ", nodes[-1] if nodes else sentinel, nodes[0] if nodes else sentinel)
        for i, ((key, value), node) in enumerate(zip(entries, nodes)):
            following = nodes[i + 1] if i + 1 < len(nodes) else sentinel
            self.put(node + 8, "QQQ", following, key, value)
        return sentinel, bucket, 0

    def seed_graph(self, order, outgoing, incoming):
        indices = {function: index for index, function in enumerate(order)}
        self.put(GRAPH, "Q", NODES)
        self.put(GRAPH + 0x98, "QQQ", FUNCTION_LIST, FUNCTION_LIST + 8 * len(order), FUNCTION_LIST + 8 * len(order))
        self.put(FUNCTION_LIST, f"{len(order)}Q", *(FUNCTIONS[index] for index in order))
        sentinel, buckets, mask = self.put_lookup(CALL_IDS, [(FUNCTIONS[number], i) for i, number in enumerate(order)])
        self.put(GRAPH + 0x60, "Q", sentinel)
        self.put(GRAPH + 0x70, "Q", buckets)
        self.put(GRAPH + 0x88, "Q", mask)
        for i, function in enumerate(order):
            node = NODES + 0x40 * i
            for offset, storage, targets in (
                (0x10, EDGES + 0x80 * i, incoming[function]),
                (0x28, EDGES + 0x80 * i + 0x40, outgoing[function]),
            ):
                self.put(node + offset, "QQQ", storage, storage + 8 * len(targets), storage + 8 * len(targets))
                self.put(storage, f"{len(targets)}Q", *(indices[target] for target in targets))

    def seed_functions(self, local, outgoing):
        for i, target in enumerate(FUNCTIONS[:len(local)]):
            self.put(EXPRS + i * 0x20, "B7xQQ", 2, 0, SYMBOLS + i * 0x20)
            instructions = (local[i], *("direct" for _ in outgoing[i]))
            self.put_function(target, (instructions,))
            for index, called in enumerate(outgoing[i], start=1):
                self.put(OPERANDS + 0x1000 * i + 0x100 * index + 8, "Q", EXPRS + called * 0x20)
        sentinel, buckets, mask = self.put_lookup(
            SYMBOL_MAP, [(SYMBOLS + i * 0x20, target) for i, target in enumerate(FUNCTIONS[:len(local)])],
        )
        self.put(BC + 0x2F0, "Q", sentinel)
        self.put(BC + 0x300, "Q", buckets)
        self.put(BC + 0x318, "Q", mask)

    def run_scheduler(self, abi, order, local, outgoing):
        self.prepare_summary(abi)
        self.machine.mem_write(BASE, bytes(0x2000))
        incoming = [[] for _ in local]
        for source, targets in enumerate(outgoing):
            for target in targets:
                incoming[target].append(source)
        self.seed_functions(local, outgoing)
        self.seed_graph(order, outgoing, incoming)
        self.visited, self.schedule = 0, []
        self.put(ENTRY_SP, "Q", RETURN)
        for register, value in (
            (UC_X86_REG_RSP, ENTRY_SP), (UC_X86_REG_RCX, ANALYSIS), (UC_X86_REG_RDX, BC),
            (UC_X86_REG_R8, BC + 0xB0), (UC_X86_REG_R9, GRAPH),
        ):
            self.machine.reg_write(register, value)
        self.machine.emu_start(CONSTRUCT, RETURN, count=500_000)
        assert self.machine.reg_read(UC_X86_REG_RIP) == RETURN
        postorder = call_postorder(order, outgoing)
        expected_primary, expected_alternate, expected_schedule = self.schedule_reference(
            abi, postorder, local, outgoing, incoming,
        )
        assert self.schedule == expected_schedule, (local, order, abi, self.schedule, expected_schedule)
        for offset, expected in ((8, expected_primary), (0x18, expected_alternate)):
            assert self.get(ANALYSIS + offset + 8, "Q") == (len(order),)
            for function, mask in expected.items():
                self.put(QUERY, "Q", FUNCTIONS[function])
                self.check_mask(self.invoke(GET_SUMMARY, ANALYSIS + offset, QUERY), mask)
        assert not self.locked and self.heap_cursor < HEAP + HEAP_SIZE
        return postorder, tuple(self.schedule)

    def schedule_reference(self, abi, postorder, local, outgoing, incoming):
        fallback = ALL_REGISTERS
        if abi:
            fallback = fallback - set().union(*(self.use_aliases[reg] for reg in PRESERVED_ROOTS))
        primary, alternate = {}, {}
        work = deque(postorder)
        pending = set(postorder)
        visits = []
        while work:
            function = work.popleft()
            pending.remove(function)
            _, operands, written, read = LOCAL_OPS[local[function]]
            touched = set(read)
            touched.update(reg for kind, reg in operands if kind == REGISTER)
            changed = False
            for uses, table, regs, aliases in (
                (False, primary, written, self.use_aliases), (True, alternate, touched, self.def_aliases),
            ):
                mask = set().union(*(aliases[reg] for reg in regs))
                for target in outgoing[function]:
                    mask.update(table.get(target, ()) if primary else fallback)
                updated = function not in table or table[function] != mask
                visits.append((function, uses, updated))
                if updated:
                    table[function] = mask
                    changed = True
            if changed:
                for caller in incoming[function]:
                    if caller not in pending:
                        pending.add(caller)
                        work.append(caller)
            assert len(visits) < 1000
        return primary, alternate, visits


def call_postorder(layout, outgoing):
    stack = list(layout)
    state = [0] * len(layout)
    order = []
    while stack:
        index = stack.pop()
        if state[index] == 0:
            state[index] = 1
            stack.append(index)
            stack.extend(target for target in outgoing[index] if state[target] == 0)
        elif state[index] == 1:
            state[index] = 2
            order.append(index)
    return order


def compare(probe):
    probe.build()
    examples = {}
    cases = {
        "empty": ((), ()),
        "single": (("mov",), ((),)),
        "chain": (("jcc", "load_eax", "mov_rbx"), ((1,), (2,), ())),
        "shared_callee": (("mov", "leave", "load_eax"), ((2,), (2,), ())),
        "mutual_calls": (("load_eax", "leave"), ((1,), (0,))),
        "self_and_duplicate_calls": (("mov", "mov_rbx"), ((1, 1), (1,))),
        "cycle_with_exit": (("mov", "load_eax", "leave"), ((1, 2), (0,), ())),
    }
    count = 0
    for name, (operations, outgoing) in cases.items():
        natural = tuple(range(len(operations)))
        orders = tuple(dict.fromkeys((natural, natural[::-1], natural[::2] + natural[1::2])))
        for abi, order in product((False, True), orders):
            postorder, schedule = probe.run_scheduler(abi, order, operations, outgoing)
            if order == natural and not abi:
                examples[name] = dict(postorder=postorder, callback_results=schedule)
            count += 1
    return dict(cases=count, examples=examples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    data = args.dll.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != REFERENCE_SHA256:
        raise ValueError(f"Unexpected Intel reference SHA-256 {digest}")
    image = pefile.PE(data=data, fast_load=True)
    result = dict(sha256=digest, **observe(args.dll, image), comparison=compare(SummarySchedulerProbe(image)))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
