"""Select the pinned Intel library's internal byte-fill and byte-copy implementations."""


INTERMEDIATE_FEATURES = 0x6E
FULL_FEATURES = 0x9D9FEE


def memory_implementation(feature_word):
    """Return the implementation tier, or None when the cold resolver must initialize the CPU word."""
    if feature_word == 0:
        return None
    if feature_word & FULL_FEATURES == FULL_FEATURES:
        return 'full'
    if feature_word & INTERMEDIATE_FEATURES == INTERMEDIATE_FEATURES:
        return 'intermediate'
    return 'baseline'
