"""Select the pinned Intel library's internal byte-fill and byte-copy implementations."""


INTERMEDIATE_FEATURES = 0x6E
FULL_FEATURES = 0x9D9FEE


def memory_implementation(feature_word):
    """Return the implementation tier, or None when the cold resolver must initialize the CPU word."""
    if feature_word == 0:
        return None
    return initialized_memory_tier(feature_word)


def initialized_memory_tier(feature_word):
    if feature_word & FULL_FEATURES == FULL_FEATURES:
        return 'full'
    if feature_word & INTERMEDIATE_FEATURES == INTERMEDIATE_FEATURES:
        return 'intermediate'
    return 'baseline'


def cpuid_memory_features(leaf1_ecx, leaf1_edx, leaf7_ebx, extended1_ecx, xcr0):
    """Return the 17 CPU feature bits used by the library's memory selectors on the Intel CPUID path."""
    def moved(value, positions):
        return sum(((value >> src) & 1) << dst for src, dst in positions)

    out = moved(leaf1_edx, ((0, 1), (15, 2), (23, 3)))
    if leaf1_edx & (1 << 24):  # FXSAVE/FXRSTOR
        out |= moved(leaf1_edx, ((25, 5), (26, 6)))
        out |= moved(leaf1_ecx, ((0, 7), (9, 8), (19, 9), (20, 10), (22, 11), (23, 12)))
    if leaf1_ecx & (1 << 27) and xcr0 & 6 == 6:  # OSXSAVE and enabled XMM/YMM state
        out |= moved(leaf1_ecx, ((29, 15), (28, 16), (12, 18)))
        out |= moved(leaf7_ebx, ((5, 23),))
    if leaf7_ebx & 0x108 == 0x108:  # BMI1 and BMI2 share an internal bit
        out |= 1 << 19
    return out | moved(extended1_ecx, ((5, 20),))
