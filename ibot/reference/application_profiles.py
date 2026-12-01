"""Module names proposed by Intel's published application settings."""

from collections.abc import Sequence


def profile_module_names(main_image: str, configured: Sequence[str], *, exclude_executable: bool,
                         pci_subkeys: Sequence[str] | None) -> tuple[str, ...]:
    """Return candidate names in native order. None means the PCI key could not be opened."""
    names = [] if exclude_executable else [main_image]
    for module in configured:
        if module == "nvwgf2umx.dll" and pci_subkeys is not None:
            if not any("VEN_10DE" in key for key in pci_subkeys):
                continue
        if module not in names:
            names.append(module)
    return tuple(names)
