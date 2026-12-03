"""Admission to the persistent translation reader in Intel build 1.0.10072.1125."""

from .translation_metadata import TranslationFile


def eligible_cached_header(header: TranslationFile, version: tuple[int, int],
                           current_identity: tuple[int, bytes], current_strings: tuple[bytes, bytes],
                           required_build: tuple[bytes, bytes] | None) -> bool:
    """Compare an already decoded header with the image and settings for this lookup."""
    if version != (4, 0) or header.identity_type not in (1, 2):
        return False
    if required_build is not None and required_build != (header.build, header.build_id):
        return False
    return ((header.identity_type, header.identity) == current_identity
            and (not current_strings[0] or current_strings[0] == header.strings[0])
            and current_strings[1] == header.strings[1]
            and 0 < header.header_flags <= 0xff)
