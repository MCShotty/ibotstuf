"""Match function starts against Intel's DebugNoOptimizeFuncAddresses setting."""

from collections.abc import Iterable
import re

from .profile_records import U64_MAX


PREFERRED_TEXT = 0x140001000
_HEX_DIGITS = re.compile(r'[0-9A-Fa-f]*')
_CLASSIC_WHITESPACE = ' \t\n\r\v\f'


def debug_address_list(setting: str) -> tuple[int, ...]:
    """Read the hexadecimal prefixes from the comma-separated setting in the classic locale."""
    fields = setting.split(',')
    if not fields[-1]:
        fields.pop()
    values = []
    for field in fields:
        text = field.lstrip(_CLASSIC_WHITESPACE)
        if not text:
            if not values:
                raise ValueError('A leading blank field leaves the native address uninitialized')
            values.append(values[-1])
            continue
        negative = text.startswith('-')
        if text.startswith(('+', '-')):
            text = text[1:]
        if text.startswith(('0x', '0X')):
            text = text[2:]
        digits = _HEX_DIGITS.match(text).group()
        value = int(digits, 16) if digits else 0
        if value > U64_MAX:
            value = U64_MAX
        elif negative:
            value = -value & U64_MAX
        values.append(value)
    return tuple(values)


def preferred_debug_address(function_start: int, loaded_text: int) -> int:
    """Convert a loaded function start using the first selected code section."""
    return (PREFERRED_TEXT + function_start - loaded_text) & U64_MAX


def debug_excluded_functions(function_starts: Iterable[int], loaded_text: int, setting: str) -> tuple[int, ...]:
    """Return the removed starts in ascending function-index order."""
    addresses = frozenset(debug_address_list(setting))
    return tuple(sorted({start for start in function_starts if preferred_debug_address(start, loaded_text) in addresses}))
