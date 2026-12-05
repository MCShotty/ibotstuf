"""Opcode sets and arithmetic families recovered for the two late vector passes."""

from typing import NamedTuple


COMMON_EXCLUSIONS = (
    ('CFCMOV16mr', 'CFCMOV64rr_REV'),
    ('CMOV16rm', 'CMOVBE_F'),
    ('CMOVB_F', 'CMOVB_F'),
    ('CMOVE_F', 'CMOVE_F'),
    ('CMOVNBE_F', 'CMOVNBE_F'),
    ('CMOVNB_F', 'CMOVNB_F'),
    ('CMOVNE_F', 'CMOVNE_F'),
    ('CMOVNP_F', 'CMOVNP_F'),
    ('CMOVP_F', 'CMOVP_F'),
    ('KMOVBkk', 'KMOVWrk_EVEX'),
    ('MASKMOVDQU', 'MASKMOVDQU64'),
    ('MMX_MASKMOVQ', 'MMX_MOVDQ2Qrr'),
    ('MMX_MOVNTQmr', 'MMX_MOVQ2DQrr'),
    ('MMX_MOVQ64mr', 'MMX_MOVQ64rr_REV'),
    ('MMX_PMOVMSKBrr', 'MMX_PMOVMSKBrr'),
    ('MOV16ao16', 'MOV64toPQIrr'),
    ('MOV8ao16', 'MOV8mr'),
    ('MOV8o16a', 'MOV8rm'),
    ('MOV8rr', 'MOV8rr'),
    ('MOV8rr_REV', 'MOVDI2PDIrr'),
    ('MOVDIR64B16', 'MOVNTSS'),
    ('MOVPDI2DImr', 'MOVSDrm'),
    ('MOVSDrr', 'MOVSDrr_REV'),
    ('MOVSHDUPrm', 'MOVSQ'),
    ('MOVSSmr', 'MOVSSrm'),
    ('MOVSSrr', 'MOVSX32rm8'),
    ('MOVSX32rr16', 'MOVSX32rr8'),
    ('MOVSX64rm16', 'MOVZX32rm8'),
    ('MOVZX32rr16', 'MOVZX32rr8'),
    ('MOVZX64rm16', 'MOVZX64rr8'),
    ('PMOVMSKBrr', 'PMOVZXWQrr'),
    ('VMASKMOVDQU64', 'VMASKMOVPSrm'),
    ('VMOV64toPQIZrm', 'VMOV64toPQIrr'),
    ('VMOVAPDYmr', 'VMOVDI2PDIrr'),
    ('VMOVDQA32Z128mr', 'VMOVSDZrm'),
    ('VMOVSDZrmk', 'VMOVSDrm'),
    ('VMOVSDrr', 'VMOVSDrr_REV'),
    ('VMOVSH2Wrr', 'VMOVSHZrm'),
    ('VMOVSHZrmk', 'VMOVSLDUPrr'),
    ('VMOVSSZmr', 'VMOVSSZrm'),
    ('VMOVSSZrmk', 'VMOVSSrm'),
    ('VMOVSSrr', 'VMOVZPQILo2PQIrr'),
    ('VPCMOVYrmr', 'VPCMOVrrr_REV'),
    ('VPMASKMOVDYmr', 'VPMASKMOVQrm'),
    ('VPMOVB2MZ128rr', 'VPMOVZXWQrr'),
)


REVECTOR_EXCLUSIONS = (
    ('MMX_PXORrm', 'MMX_PXORrr'),
    ('PXORrm', 'PXORrr'),
    ('VPXORYrm', 'VPXORrr'),
    ('VXORPDYrm', 'VXORPSrr'),
    ('XORPDrm', 'XORPSrr'),
)


ARITHMETIC_FAMILIES = (
    ('ADD32rm', 'ADD32rm', 2),
    ('ADD32rr', 'ADD32rr', 2),
    ('ADD64rm', 'ADD64rm', 4),
    ('ADD64rr', 'ADD64rr', 4),
    ('IMUL32m', 'IMUL32m', 1),
    ('IMUL32r', 'IMUL32r', 1),
    ('SUB32rm', 'SUB32rm', 3),
    ('SUB32rr', 'SUB32rr', 3),
    ('SUB64rm', 'SUB64rm', 5),
    ('SUB64rr', 'SUB64rr', 5),
    ('VADDPDYrm', 'VADDPDYrr', 13),
    ('VADDPDrm', 'VADDPDrr', 13),
    ('VADDPSYrm', 'VADDPSYrr', 12),
    ('VADDPSrm', 'VADDPSrr', 12),
    ('VADDSDrm', 'VADDSDrr_Int', 13),
    ('VADDSSrm', 'VADDSSrr_Int', 12),
    ('VMAXPDYrm', 'VMAXPDYrr', 9),
    ('VMAXPDrm', 'VMAXPDrr', 9),
    ('VMAXPSYrm', 'VMAXPSYrr', 8),
    ('VMAXPSrm', 'VMAXPSrr', 8),
    ('VMAXSDrm', 'VMAXSDrr_Int', 9),
    ('VMAXSSrm', 'VMAXSSrr_Int', 8),
    ('VMINPDYrm', 'VMINPDYrr', 7),
    ('VMINPDrm', 'VMINPDrr', 7),
    ('VMINPSYrm', 'VMINPSYrr', 6),
    ('VMINPSrm', 'VMINPSrr', 6),
    ('VMINSDrm', 'VMINSDrr_Int', 7),
    ('VMINSSrm', 'VMINSSrr_Int', 6),
    ('VPADDDYrm', 'VPADDDYrr', 2),
    ('VPADDDrm', 'VPADDDrr', 2),
    ('VPADDQYrm', 'VPADDQYrr', 4),
    ('VPADDQrm', 'VPADDQrr', 4),
    ('VPMULLDYrm', 'VPMULLDYrr', 1),
    ('VPMULLDrm', 'VPMULLDrr', 1),
    ('VPSUBDYrm', 'VPSUBDYrr', 3),
    ('VPSUBDrm', 'VPSUBDrr', 3),
    ('VPSUBQYrm', 'VPSUBQYrr', 5),
    ('VPSUBQrm', 'VPSUBQrr', 5),
    ('VSUBPDYrm', 'VSUBPDYrr', 11),
    ('VSUBPDrm', 'VSUBPDrr', 11),
    ('VSUBPSYrm', 'VSUBPSYrr', 10),
    ('VSUBPSrm', 'VSUBPSrr', 10),
    ('VSUBSDrm', 'VSUBSDrr_Int', 11),
    ('VSUBSSrm', 'VSUBSSrr_Int', 10),
)


class VectorOpcode(NamedTuple):
    excluded: bool
    re_excluded: bool
    vector: bool
    family: int


def classify_opcodes(opcodes, wide_registers):
    """Expand the original inclusive opcode sets in LLVM 19 instruction order."""
    def expand(ranges):
        return {i for first, last in ranges for i in range(opcodes[first], opcodes[last] + 1)}

    excluded = expand(COMMON_EXCLUSIONS)
    re_excluded = expand(REVECTOR_EXCLUSIONS)
    families = {i: family for first, last, family in ARITHMETIC_FAMILIES
                for i in range(opcodes[first], opcodes[last] + 1)}
    result = {}
    for name, i in opcodes.items():
        end = next((j for j, char in enumerate(name) if "a" <= char <= "z"), len(name))
        vector = name in wide_registers and not name[:end].endswith(("SS", "SD"))
        result[name] = VectorOpcode(i in excluded, i in re_excluded, vector, families.get(i, 0))
    return result
