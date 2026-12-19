"""Feed native decoded indirect call operands and branch records to Intel's target selector."""

import argparse
from collections import Counter
from dataclasses import astuple
import hashlib
from itertools import product
import json
from pathlib import Path

import pefile
from unicorn.x86_const import UC_X86_REG_R13, UC_X86_REG_RAX, UC_X86_REG_RDX

from ibot.reference.profile_records import BRANCH, U64_MAX, attach_section
from ibot.reference.promotion import TargetProfile, block_admits_promotion, call_promotion_candidates, frequency_prefix
from .audit_intel_icp_call_candidates import CALL_PROFILE_TAG
from .audit_intel_icp_index_vector import IMMEDIATE, REGISTER
from .audit_intel_icp_profile_attachment import FIRST, SECOND, UNKNOWN, expected_profile
from .audit_intel_icp_profile_matching import FUNCTION_ADDRESS
from .audit_intel_icp_targets import BLOCK, DATA, TargetSelectorProbe
from .audit_intel_optimized_static_execution import BASES, source_image
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_x86_emission import EmissionProbe
from .audit_intel_x86_native_decode import MemoryAddress, NativeX86Decoder, REG64
from .audit_intel_x86_register_aliases import decode_aliases
from .audit_package_block_counts import BlockCountProbe
from .audit_package_transfer_profiles import NativeTransferProbe


MODULE_RVA = FUNCTION_ADDRESS - BASES[0]
SAMPLES = (
    ("cold_call_block", 99, (210, 90, 0), True),
    ("exact_block_and_share_thresholds", 100, (210, 90, 0), True),
    ("below_share_threshold", 100, (211, 89, 0), True),
    ("three_targets", 300, (120, 100, 90), True),
    ("unresolved_target_dominates", 300, (38, 27, 400), True),
    ("unresolved_target_only", 300, (0, 0, 400), True),
    ("no_targets", 300, (0, 0, 0), True),
    ("neighboring_profile_site", 300, (210, 90, 0), False),
)
FORMS = ("ffd0", "41ffd7", "ff10", "41ff5320", "ff1450", "ff14cd34120000", "ff1534120000",
         "6542ff548bf0", "67ff11", "67ff1534120000", "64ff142534120000")


def call_operands(decoded, registers):
    assert (decoded.kind, decoded.opcode, decoded.target) == (4, 79, None)
    (tag, operand, width), = decoded.operands
    assert width == 64
    if tag == 2:
        return 0x455, ((REGISTER, registers[REG64[operand]]),)
    assert tag == 6 and isinstance(operand, MemoryAddress)
    base, index, segment = (registers[name] if name else 0 for name in (operand.base, operand.index, operand.segment))
    return 0x452, ((REGISTER, base), (IMMEDIATE, operand.scale or 1), (REGISTER, index),
                   (IMMEDIATE, operand.displacement), (REGISTER, segment))


def profile_records(lead, call, block_count, target_counts, exact):
    source = call if exact else lead - 1
    records = [(0, 0, lead, call, block_count, 0)]
    for target, count, miss in zip((FIRST, SECOND, UNKNOWN), target_counts, (3, 7, U64_MAX), strict=True):
        if count:
            first = count // 3
            records.extend(((0, 0, source, target - FUNCTION_ADDRESS, first, miss),
                            (0, 0, source, target - FUNCTION_ADDRESS, count - first, 1)))
    return tuple(records)


def select_targets(selector, candidates, block_count):
    profiles = tuple(TargetProfile(row.count, row.misses) for row in candidates)
    total = sum(row.count for row in candidates) & U64_MAX
    selector.put(BLOCK + 0x98, "Q", block_count)
    entry = selector.run(0x3533D9, (0x353410, 0x35463F), ((UC_X86_REG_RDX, BLOCK), (UC_X86_REG_R13, DATA)))
    assert (entry == 0x353410) == block_admits_promotion(block_count)
    if entry == 0x35463F:
        return (), "cold_block"
    selector.seed_targets(profiles, total, 0)
    end = selector.run(0x35342A, (0x3534A7, 0x35445D), ((UC_X86_REG_RAX, 0),))
    assert (end == 0x35445D) == (not candidates or not total)
    if end == 0x35445D:
        return (), "no_weighted_targets"
    trial = selector.machine.reg_read(UC_X86_REG_R13)
    assert trial == min(3, len(candidates))
    prefix = selector.frequency(profiles, total, trial, 30, 50, True)
    assert prefix == frequency_prefix(profiles, total, trial, 30, 50)
    return candidates[:prefix.length], "frequency"


def compare(image, *, forms=FORMS, on_selection=None):
    decoder, encoder = NativeX86Decoder(image), EmissionProbe(image)
    profile, matcher, selector = BlockCountProbe(image), NativeTransferProbe(image), TargetSelectorProbe(image)
    registers = {name.lower(): i for i, name in enumerate(decode_aliases(image)[0])}
    totals, witnesses, digest = Counter(), [], hashlib.sha256()
    for form, prefix in product(forms, (1, 9)):
        binary = bytes.fromhex(form)
        program = b"\x90" * prefix + b"\xeb\x00" + binary + b"\xc3"
        data, *_ = source_image(program, 1, MODULE_RVA, 0x200)
        program_pe = pefile.PE(data=bytes(data), fast_load=True)
        assert program_pe.OPTIONAL_HEADER.ImageBase + program_pe.sections[0].VirtualAddress == FUNCTION_ADDRESS
        decoder.load(bytes(program_pe.sections[0].get_data()))
        status, lead = decoder.decode(prefix, len(program) - prefix, FUNCTION_ADDRESS)
        assert status == 0 and (lead.kind, lead.size, lead.target) == (2, 2, FUNCTION_ADDRESS + prefix + 2)
        offset = lead.target - FUNCTION_ADDRESS
        status, decoded = decoder.decode(offset, len(program) - offset, FUNCTION_ADDRESS)
        assert status == 0 and decoded.address == lead.target and decoded.size == len(binary)
        opcode, operands = call_operands(decoded, registers)
        encoder.set_instruction(opcode, operands)
        assert encoder.encode() == (binary, None)
        operand_words = tuple((kind, value & U64_MAX) for kind, value in operands)
        totals.update(decoded_calls=1, register_calls=opcode == 0x455, memory_calls=opcode == 0x452)
        for sample, requested, weights, exact in SAMPLES:
            records = profile_records(prefix, offset, requested, weights, exact)
            bases = (FUNCTION_ADDRESS,)
            outgoing, incoming, ranges = profile.attach(b"".join(BRANCH.pack(*row) for row in records), b"", bases, 0,
                                                        FUNCTION_ADDRESS, 0x10000)
            assert (outgoing, incoming, ranges) == attach_section(records, (), bases, 0, FUNCTION_ADDRESS, 0x10000)
            actual_count = profile.incoming_count(decoded.address, 0, True)
            assert actual_count == requested
            matcher.load_profile(profile)
            target_records = outgoing.get(decoded.address, {})
            expected = expected_profile(tuple((dest, counts[0]) for dest, counts in target_records.items()))
            totals["raw_records"] += len(records)
            for original_calls in (False, True):
                matcher.reset_attachment()
                actual = matcher.match((opcode, operand_words, None, "indirect"), offset)
                assert actual == ({CALL_PROFILE_TAG: expected} if expected else {})
                candidates = matcher.collect_attached(original_calls) if expected else ()
                assert candidates == call_promotion_candidates(expected, original_calls=original_calls)
                admitted, reason = select_targets(selector, candidates, actual_count)
                if admitted and on_selection is not None:
                    on_selection(decoded, opcode, operands, actual_count, candidates, admitted)
                totals.update(decisions=1, attached_targets=len(expected), ranked_targets=len(candidates),
                              selected_targets=len(admitted), numeric_targets=sum(bool(row.address) for row in admitted))
                totals[reason] += 1
                digest.update(repr((decoded, sample, original_calls, actual_count, candidates, admitted)).encode("ascii"))
                if form == "6542ff548bf0" and prefix == 9:
                    witnesses.append(dict(sample=sample, bytes=form, call_offset=offset, block_count=actual_count,
                                          original_calls=original_calls, raw_targets=list(target_records.items()),
                                          ranked=[astuple(row) for row in candidates], selected=[astuple(row) for row in admitted],
                                          reason=reason))
    return dict(totals=dict(totals), result_sha256=digest.hexdigest(), witnesses=witnesses)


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
    result = dict(sha256=digest, components=["x86-indirect-decode.json", "package-transfer-profiles.json", "icp-targets.json"],
                  fixtures=["synthetic PE call sites and BTF0 transfer samples", "symbol identity mappings for two targets",
                            "native block-count, target-limit and frequency decisions in separate emulated spans"], comparison=compare(image))
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
