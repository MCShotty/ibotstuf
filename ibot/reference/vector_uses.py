"""Reachability through forwarding definitions in Intel's vectorizer use graph."""

from collections.abc import Mapping
from typing import NamedTuple


class ValueUses(NamedTuple):
    users: tuple[int, ...] = ()
    forwarding: bool = False
    attached: bool = True
    ignored_use: bool = False


def terminal_consumers(root: int, values: Mapping[int, ValueUses]) -> frozenset[int]:
    """Follow forwarding definitions and collect attached, visible terminal users.

    Attachment and ignore flags apply when a use reaches a terminal instruction.
    Multiple paths to that instruction contribute one consumer.
    """
    pending = list(values[root].users)
    expanded, consumers = set(), set()
    while pending:
        user = pending.pop()
        value = values[user]
        if value.forwarding:
            if user not in expanded:
                expanded.add(user)
                pending.extend(value.users)
        elif value.attached and not value.ignored_use:
            consumers.add(user)
    return frozenset(consumers)
