"""x86 opcode membership and width-specific lookups in Intel's forward vectorizer."""

_REGULAR = {
    "ADD32i32": "VPADDDYrr",
    "ADD32ri8": "VPADDDYrr",
    "AND32i32": "VPANDYrr",
    "AND32ri": "VPANDYrr",
    "CALL64pcrel32": "CALL64pcrel32",
    "MOV32rr": "VMOVDQUYrr",
    "OR32i32": "VPORYrr",
    "SHL32ri": "VPSLLDYri",
    "SHR32ri": "VPSRLDYri",
    "VADDSSrr_Int": "VADDPSYrr",
    "VANDPSrr": "VPANDYrr",
    "VBROADCASTSSrm": "VBROADCASTSSYrm",
    "VCVTSI2SSrr_Int": "VCVTDQ2PSYrr",
    "VCVTTSS2SIrr_Int": "VCVTPS2DQYrr",
    "VDIVSSrr_Int": "VDIVPSYrr",
    "VFMADD213SSr_Int": "VFMADD213PSYr",
    "VFMADD231SSr_Int": "VFMADD231PSYr",
    "VMOVAPSrr": "VMOVAPSYrr",
    "VMOVAPSrr_REV": "VMOVAPSYrr",
    "VMOVDI2PDIrr": "VMOVDQUYrr",
    "VMOVPDI2DIrr": "VMOVDQUYrr",
    "VMOVSSrm": "VMOVDQUYrm",
    "VMULSSrm_Int": "VMULPSYrm",
    "VMULSSrr_Int": "VMULPSYrr",
    "VORPSrr": "VPORYrr",
    "VROUNDSSri_Int": "VROUNDPSYri",
    "VSUBSSrr_Int": "VSUBPSYrr",
    "VUCOMISSrr": "VCMPPSYrri",
    "VXORPSrr": "VXORPSYrr",
}
_ALTERNATE = {
    "VADDSSrm_Int": "VADDPSYrr",
    "VFMADD213SSm_Int": "VFMADD213PSYr",
    "VFMADD231SSm_Int": "VFMADD231PSYr",
    "VMAXSSrm_Int": "VMAXPSYrr",
    "VMINSSrm_Int": "VMINPSYrr",
    "VMOVSSrm": "VMOVDQUYrr",
    "VMULSSrm_Int": "VMULPSYrr",
}
# These three have a regular lookup entry and fail the separate membership check.
_MEMBERS = frozenset(_REGULAR.keys() | _ALTERNATE.keys()) - {"VCVTSI2SSrr_Int", "VROUNDSSri_Int", "VUCOMISSrr"}


def admits_packed_opcode(opcode: str) -> bool:
    """Return the original builder's membership decision for a decoded x86 opcode."""
    return opcode in _MEMBERS


def lookup_packed_opcode(opcode: str, source_bits: int, target_bits: int, *, alternate: bool = False) -> str | None:
    """Return the opcode in the requested table, including entries outside the membership set."""
    if (source_bits, target_bits) == (32, 256):
        return (_ALTERNATE if alternate else _REGULAR).get(opcode)
    if (source_bits, target_bits) == (8, 64) and opcode == "MOV8mr":
        return "VMOVPQI2QImr"
    return None
