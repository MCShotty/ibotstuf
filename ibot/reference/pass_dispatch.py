"""Pass ordering and settings reads in the iBOT 1.0.10072.1125 module dispatcher."""

from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import NamedTuple


class PassSite(NamedTuple):
    name: str
    call_rva: int


# A group shares one settings read, even when its first pass changes that setting.
_GROUPS = (
    ("DoDebugDump", 0, (PassSite("IBTDebugDumpPass", 0x17632B),)),
    ("DoRemoveNops", 1, (PassSite("RemoveNops", 0x1763A4),)),
    ("DoRemovePrefetch", 0, (PassSite("AngelFireRemovePrefetch", 0x17641E),)),
    ("DoNtStoreOptimizer", 0, (PassSite("AngelFireNtStoreOptimizer", 0x1764B5),)),
    ("DoVect", 0, (PassSite("AngelFireVect", 0x17659A),)),
    ("DoNormalizeCFG", 1, (PassSite("NormalizeCFG", 0x176611),)),
    ("DoPeekCmpxchg", 0, (PassSite("IBTPeekCmpxchg", 0x176683),)),
    ("DoICP", 1, (PassSite("IndirectCallPromotion", 0x176868),)),
    ("DoInline", 1, (PassSite("AngelFireInliner", 0x1768D8),)),
    ("DoMispredictOpt", 1, (PassSite("IBTMispredictOpt", 0x17694A),)),
    ("DoReorder", 1, (PassSite("ReorderBasicBlocks", 0x1769BC),)),
    ("DoFalseDepBreak", 1, (PassSite("AngelFireFalseDepBreaker", 0x176A2E),)),
    ("ColdHotSplit", 1, (PassSite("SplitFunctions", 0x176AAB),)),
    ("FunctionReorder", 1, (PassSite("ReorderFunctions", 0x176DA8),)),
    (None, 1, (PassSite("FixupBranches", 0x176E19),)),
    ("DoNormalizeCFG", 1, (PassSite("NormalizeCFG", 0x176E83),)),
    ("DoReorderData", 0, (PassSite("AngelFireMAPAdder", 0x176F00), PassSite("ReorderData", 0x17705A))),
    ("DoDeVector", 0, (PassSite("AngelFireDeVector", 0x177117),)),
    ("DoReVectorizer", 0, (PassSite("AngelFireReVectorizer", 0x177194),)),
    ("DoTpauseExp", 1, (PassSite("AngelFireTPause", 0x17720D),)),
    ("StaticBT", 0, (PassSite("AngelFireSerialize", 0x177286),)),
    ("DoAligner", 1, (PassSite("AlignerPass", 0x17731E),)),
)
DEFAULT_SETTINGS = MappingProxyType({name: default for name, default, _ in _GROUPS if name is not None})
_FAILURE_MESSAGES = {
    "SplitFunctions": "SplitFunction fail",
    "ReorderFunctions": "FunctionReorder fail",
    "AlignerPass": "AlignerPass fail",
}


class DispatchResult(NamedTuple):
    calls: tuple[PassSite, ...]
    errors: tuple[PassSite, ...]
    messages: tuple[str, ...]
    relativizer: int


def dispatch_passes(
    run: Callable[[PassSite, int], object | None], settings: Mapping[str, int] = DEFAULT_SETTINGS,
    *, initial_relativizer: int = 0,
) -> DispatchResult:
    """Visit enabled sites in native order, passing the current ICP relativizer byte.

    Settings use the Intel names without the Settings:: prefix. An omitted
    setting takes its constructor default. A callback can update the settings
    mapping between visits. Returning an error object records the failure and
    continues the dispatch. A successful callback returns None.
    """
    calls, errors, messages = [], [], []
    relativizer = initial_relativizer & 0xFF
    for setting, default, sites in _GROUPS:
        if setting is not None:
            mask = 0xFF if setting == "StaticBT" else 0xFFFFFFFF
            if (settings.get(setting, default) & mask) == 0:
                continue
        for site in sites:
            if site.name == "IndirectCallPromotion":
                relativizer = settings.get("StaticBT", DEFAULT_SETTINGS["StaticBT"]) & 0xFF
            calls.append(site)
            if run(site, relativizer) is not None:
                errors.append(site)
                if site.name in _FAILURE_MESSAGES:
                    messages.append(_FAILURE_MESSAGES[site.name])
    return DispatchResult(tuple(calls), tuple(errors), tuple(messages), relativizer)
