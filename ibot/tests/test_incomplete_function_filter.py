import unittest

from ibot.reference.control_flow import Edge, EdgeKind
from ibot.reference.decoded_call_promotion import set_annotation
from ibot.reference.decoded_module import DecodedBlock, DecodedFunction
from ibot.reference.incomplete_function_filter import incomplete_leaf
from ibot.reference.x86_shortening import Instruction


FLAGS = {'JCC_1': 0, 'JMP64r': 0, 'JMP32r': 0, 'NOOP': 0, 'CFI_INSTRUCTION': 1 << 3,
         'RET64': 1 << 5, 'CALL64r': 1 << 7}


def instruction(opcode):
    return Instruction(opcode, 0, 0, ())


def graph(code, *, incoming=EdgeKind.FALLTHROUGH, successors=(), anchors=frozenset(), state=2, translatable=True):
    entries = () if incoming is None else (Edge(20, incoming),)
    blocks = (DecodedBlock(10, (instruction('JCC_1'),), 10, entries), DecodedBlock(20, code, 5, successors),
              DecodedBlock(30, (instruction('RET64'),), 5))
    return DecodedFunction(10, blocks, (10, 30, 20), 10, anchors, state=state, translatable=translatable)


class IncompleteFunctionFilter(unittest.TestCase):
    def test_uses_owned_blocks_and_accepts_only_the_supported_states(self):
        code = (instruction('JMP64r'),)
        for state in range(6):
            with self.subTest(state=state):
                self.assertEqual(incomplete_leaf(graph(code, state=state), FLAGS), 20 if 1 <= state <= 4 else None)
        root = graph(code, translatable=False)
        second = DecodedBlock(30, code, 5)
        entry = DecodedBlock(10, root.blocks[0].code, 10, (Edge(20, EdgeKind.TAKEN), Edge(30, EdgeKind.FALLTHROUGH)))
        self.assertEqual(incomplete_leaf(DecodedFunction(10, (entry, root.blocks[1], second), (10, 30, 20), 10), FLAGS), 20)

    def test_skips_orphans_exception_blocks_and_blocks_with_successors(self):
        code = (instruction('JMP64r'),)
        for options in ({'incoming': None}, {'incoming': EdgeKind.EXCEPTION}, {'anchors': frozenset({20})},
                        {'successors': (Edge(30, EdgeKind.EXCEPTION),)}, {'successors': (Edge(30, EdgeKind.INDIRECT),)}):
            with self.subTest(options=options):
                self.assertIsNone(incomplete_leaf(graph(code, translatable=False, **options), FLAGS))
        entry, leaf, _ = graph(code).blocks
        handler_owner = DecodedBlock(30, (instruction('RET64'),), 5, (Edge(20, EdgeKind.EXCEPTION),))
        self.assertIsNone(incomplete_leaf(DecodedFunction(10, (entry, leaf, handler_owner), (10, 20, 30), 10), FLAGS))

    def test_accepts_calls_returns_and_tail_annotations_on_last_real_instruction(self):
        pseudo = instruction('CFI_INSTRUCTION')
        for code in ((), (pseudo,), (instruction('RET64'), pseudo), (instruction('CALL64r'), pseudo),
                     (set_annotation(instruction('JMP32r'), 4, 1), pseudo),
                     (set_annotation(instruction('JCC_1'), 5, 100),)):
            with self.subTest(code=code):
                self.assertIsNone(incomplete_leaf(graph(code), FLAGS))
        for code in ((instruction('JMP32r'), pseudo), (instruction('RET64'), instruction('NOOP'))):
            with self.subTest(code=code):
                self.assertEqual(incomplete_leaf(graph(code), FLAGS), 20)
