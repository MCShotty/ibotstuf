"""Compare all x86 branch conditions with Intel's published eight-lane integer masks."""

import argparse
from collections import Counter
import ctypes
import hashlib
from itertools import product
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import capstone
import pefile

from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_vectorizer_branch_predicates import NAMES
from .audit_intel_vectorizer_float_execution import SCALAR
from .audit_intel_vectorizer_integer_masks import ALL_BITS, assembly, execute
from .audit_intel_vectorizer_integer_recipes import RecipeProbe
from .audit_intel_x86_emission import EmissionProbe
from .check_profiled_scalar_image import require_avx_host


FORMS = {"ADD32ri8": 1, "AND32ri": 0x55555555, "SHL32ri": 1, "SHR32ri": 1}


def scalar_branch(form, value, immediate, condition):
    sign_bit = 1 << 31
    if form == "ADD32ri8":
        total = value + (immediate & ALL_BITS)
        result, carry = total & ALL_BITS, total > ALL_BITS
        overflow = bool(~(value ^ immediate) & (value ^ result) & sign_bit)
    elif form == "AND32ri":
        result, carry, overflow = value & immediate, False, False
    elif form == "SHL32ri":
        assert immediate == 1
        result, carry = (value << 1) & ALL_BITS, bool(value & sign_bit)
        overflow = bool(result & sign_bit) != carry
    else:
        assert form == "SHR32ri" and immediate == 1
        result, carry, overflow = value >> 1, bool(value & 1), bool(value & sign_bit)
    sign, zero, parity = bool(result & sign_bit), result == 0, (result & 255).bit_count() % 2 == 0
    flags = int(carry) | (parity << 2) | (zero << 6) | (sign << 7) | (overflow << 11)
    positive = (overflow, carry, zero, carry or zero, sign, parity, sign != overflow, zero or sign != overflow)
    return flags, bool(positive[condition // 2]) != bool(condition & 1)


def source_branch(decoder, code, condition):
    raw = bytes.fromhex(code)
    rows = tuple(decoder.disasm(raw, SCALAR))
    assert sum(row.size for row in rows) == len(raw)
    branch, = (row for row in rows if row.group(capstone.CS_GRP_JUMP))
    assert branch.mnemonic == NAMES[condition] and branch.bytes[0] == 0x70 + condition
    return branch.address - SCALAR


def audit(dll):
    data = dll.read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise ValueError("Unexpected Intel reference SHA-256")
    require_avx_host()
    assert "avx2" in Path("/proc/cpuinfo").read_text().split()
    image = pefile.PE(data=data, fast_load=True)
    encoder = EmissionProbe(image)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    groups, records, runs = [], [], []
    for form, immediate in FORMS.items():
        probe = RecipeProbe(image)
        for local in (False, True):
            machine_forms = {}
            scalar_templates = set()
            for cc in range(16):
                case = probe.verified_case(encoder, decoder, 2, form, immediate, cc, local)
                runs.append(case)
                offset = source_branch(decoder, case["scalar"], cc)
                scalar = bytearray.fromhex(case["scalar"])
                scalar[offset] = 0x70
                scalar_templates.add((offset, scalar.hex()))
                mask_kind = "equal_to_zero" if cc == 4 else "arithmetic_result"
                assert machine_forms.setdefault(mask_kind, case["packed"]) == case["packed"]
                records.append(dict(form=form, immediate=immediate, source_input=case["source_input"],
                                    condition=cc, branch=NAMES[cc], mask=mask_kind, mask_register=case["mask_register"],
                                    packed_operand=case["packed_operand"], machine_operation=case["machine_operation"],
                                    instructions=case["instructions"], redirected_calls=case["redirected_calls"],
                                    matched_recipes=[event["scalar_recipe"] for event in probe.events],
                                    matched_rows=sum(len(event["instructions"]) for event in probe.events)))
            assert len(scalar_templates) == 1 and len(set(machine_forms.values())) == 2
            (offset, scalar), = scalar_templates
            groups.append(dict(form=form, immediate=immediate, source_input=case["source_input"],
                               scalar_with_jo=scalar, scalar_condition_offset=offset, packed=machine_forms))
    totals = Counter()
    with TemporaryDirectory() as directory:
        work = Path(directory)
        (work / "conditions.S").write_text(assembly(runs))
        subprocess.run(["cc", "-shared", "-fPIC", "-nostdlib", "conditions.S", "-o", "conditions.so"], cwd=work, check=True)
        library = ctypes.CDLL(str(work / "conditions.so"))
        for i, (case, record) in enumerate(zip(runs, records, strict=True)):
            counts = execute(library, i, case, branch_oracle=scalar_branch)
            record["hardware"] = dict(counts)
            totals.update(counts)
    for form, local in product(FORMS, ("literal", "ECX")):
        family = [r for r in records if r["form"] == form and r["source_input"] == local]
        assert len(family) == 16 and all(r["hardware"]["pairs"] for r in family)
        equality = family[4]["hardware"]
        assert equality["lanes_matching_scalar_predicate"] == equality["lanes"]
        assert all(r["hardware"]["lanes_matching_scalar_predicate"] < r["hardware"]["lanes"] for r in family if r["condition"] != 4)
    return dict(sha256=REFERENCE_SHA256, published_helpers=len(runs), redirected_calls=sum(r["redirected_calls"] for r in records),
                matched_recipe_rows=sum(r["matched_rows"] for r in records), hardware=dict(totals), groups=groups, cases=records)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    cli.add_argument("--out", required=True, type=Path)
    args = cli.parse_args()
    args.out.write_text(json.dumps(audit(args.dll), indent=2) + "\n")
