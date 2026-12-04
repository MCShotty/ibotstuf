"""Verify the fixed read_both PE profile from native caller and helper traces."""

from collections import Counter
import hashlib
import struct

from ibot.reference.branch_profile_writer import write_file_hash_profile

from .nt_store_profile import FixtureText
from .vector_read_paths import trace_fixture_calls
from .zlib_workload import BranchTrace


def measure_source_profile(directory, module, raw, workload, *, filename, check_last_square=False):
    """Build BTF0 by tracing one original PE call per distinct workload row."""
    entries = {entry.name.decode(): entry.address for entry in module.DIRECTORY_ENTRY_EXPORT.symbols}
    caller, helper = (entries[name] for name in ('read_both', 'twice'))
    assert caller == module.OPTIONAL_HEADER.AddressOfEntryPoint
    ends = {row.struct.BeginAddress: row.struct.EndAddress for row in module.DIRECTORY_ENTRY_EXCEPTION}
    image = module.get_memory_mapped_image()
    text = FixtureText(0, image)
    decoder = BranchTrace(0).decode
    sizes = {}
    for begin in (caller, helper):
        end = ends[begin]
        rows = list(decoder.disasm(image[begin:end], begin))
        assert sum(row.size for row in rows) == end - begin
        sizes.update((row.address, row.size) for row in rows)

    frequencies = Counter()
    for count, first, second, repetitions in workload:
        assert repetitions > 0
        frequencies[count, first, second] += repetitions
    alignment = 0
    calls = [(*args, alignment) for args in frequencies]
    paths = trace_fixture_calls(directory, image, caller, calls, check_last_square=check_last_square)
    digest = hashlib.sha256()
    branches, intervals = Counter(), Counter()
    traced, weighted_instructions = [], 0
    for args, path in zip(frequencies, paths, strict=True):
        assert path and path[0] == caller
        repetitions = frequencies[args]
        trace = BranchTrace(0)
        for pc in path:
            trace.observe(text, pc, sizes[pc])
        trace.leave()
        branches.update({edge: count * repetitions for edge, count in trace.branches.items()})
        intervals.update({interval: count * repetitions for interval, count in trace.intervals.items()})
        weighted_instructions += trace.visits * repetitions
        digest.update(struct.pack('<6I', *args, alignment, repetitions, len(path)))
        digest.update(struct.pack(f'<{len(path)}I', *path))
        traced.append(dict(inputs=args, repetitions=repetitions, instructions=trace.visits,
                           helper_calls=path.count(helper)))

    branch_rows = [(source, target, count, 0) for (source, target), count in sorted(branches.items())]
    interval_rows = [(first, last, count) for (first, last), count in sorted(intervals.items())]
    wire = write_file_hash_profile(filename, hashlib.sha512(raw).digest(), branch_rows, interval_rows)
    report = dict(traced_workload=traced, input_alignment=alignment, hardware_calls=len(paths),
                  represented_calls=sum(frequencies.values()), executed_instructions=weighted_instructions,
                  branch_rows=len(branch_rows), interval_rows=len(interval_rows),
                  path_sha256=digest.hexdigest(), profile_sha256=hashlib.sha256(wire).hexdigest())
    return wire, branch_rows, interval_rows, report


def verify_source_profile(directory, module, raw, workload, wire, measurements, *, filename):
    """Match the modeled BTF0 and each measured row against the original PE trace."""
    actual_wire, branch_rows, interval_rows, report = measure_source_profile(directory, module, raw, workload,
                                                                            filename=filename)
    assert branch_rows == [tuple(row) for row in measurements['branches']]
    assert interval_rows == [tuple(row) for row in measurements['intervals']]
    assert report['executed_instructions'] == measurements['executed_instructions']
    assert actual_wire == wire and report['profile_sha256'] == measurements['profile_sha256']
    return report
