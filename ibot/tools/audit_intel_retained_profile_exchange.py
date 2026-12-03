"""Follow one-module solver profiles through the original Intel trace agent, client, PE identity check and compiler."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
from uuid import NAMESPACE_OID, UUID, uuid5

import pefile

from ibot.reference.branch_profile_writer import write_codeview_profile
from .audit_intel_pass_dispatch import REFERENCE_SHA256
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_retained_serialized_profiles import SerializedProfileFilter, check_case, complete_inputs
from .audit_package_btf0 import PROFILE, TRACE_AGENT_SHA256, read_profile
from .audit_package_profile_identity import IdentityProbe
from .audit_package_trace_response import AgentTraceResponseProbe, IntelTraceClientProbe, check_response, map_buffer


MODULE = 'ibtpgo64.dll'


def codeview(image):
    records = [image.get_data(entry.struct.AddressOfRawData, entry.struct.SizeOfData)
               for entry in image.DIRECTORY_ENTRY_DEBUG if entry.struct.Type == 2]
    record, = (record for record in records if record.startswith(b'RSDS'))
    guid, age = struct.unpack_from('<16sI', record, 4)
    return UUID(bytes_le=guid), age


def match_image(probe, response, root, module=MODULE):
    size = map_buffer(probe.machine, response)
    try:
        assert probe.lookup(root, module.upper()) == (True, 0)
        assert probe.lookup(root, module + '.old') == (False, 0xdeadbeef)
        return probe.match(root, module)
    finally:
        probe.machine.mem_unmap(PROFILE, size)


def exchange(producer, client, profile):
    details, offsets = read_profile(profile)
    assert producer.verify(profile) == (True, offsets)
    digest = hashlib.sha256(profile).hexdigest()
    identifier = str(uuid5(NAMESPACE_OID, digest)).encode('ascii')
    response = producer.response(profile, identifier)
    proof = check_response(profile, response, client.decode(response), identifier)
    assert [len(offsets[k]) for k in ('module', 'vector_40', 'vector_32', 'guid_identity')] == [1, 1, 1, 1]
    return response, proof, details['modules'][0], digest


def compare(dll_path, agent_path):
    raw, agent = dll_path.read_bytes(), agent_path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REFERENCE_SHA256 or hashlib.sha256(agent).hexdigest() != TRACE_AGENT_SHA256:
        raise ValueError('Expected the pinned Intel translator and trace agent')
    image = pefile.PE(data=raw, fast_load=True)
    image.parse_data_directories(directories=[1, 6])
    guid, age = codeview(image)
    identity = IdentityProbe(image, file_view=0x30000000, file_size=len(raw))
    identity.machine.mem_write(identity.file_view, raw)
    producer = AgentTraceResponseProbe(pefile.PE(data=agent, fast_load=True))
    client = IntelTraceClientProbe(image)
    coverage_bytes = (EVIDENCE / 'retained-profile-coverage.json').read_bytes()
    coverage = json.loads(coverage_bytes)
    imported_bytes = (EVIDENCE / 'retained-serialized-profiles.json').read_bytes()
    imported = json.loads(imported_bytes)
    assert hashlib.sha256(coverage_bytes).hexdigest() == imported['profile_coverage_sha256']
    cases = []
    for inputs, captured, previous in zip(complete_inputs(image, coverage), coverage['cases'], imported['cases'], strict=True):
        e, _, _, branches, ranges, _, _ = inputs
        assert e == captured['eighths'] == previous['eighths']
        rows = [(a, b, n, 0) for (a, b), n in sorted(branches.items())]
        profile = write_codeview_profile(MODULE, guid, age, rows, ranges)
        response, proof, module, digest = exchange(producer, client, profile)
        assert module['index'] == 0 and module['file_name'] == MODULE
        assert module['identity']['guid'] == str(guid) and module['identity']['tail'] == age
        nested = proof['profile_root']
        accepted, calls = match_image(identity, response, nested)
        assert accepted and calls == ('map', 'unmap', 'close', 'close')
        probe = SerializedProfileFilter(image, response, coverage['source_span'], profile_root=nested)
        graph = check_case(image, coverage['source_span'], coverage['base'], inputs, captured['variants']['with_incoming'], probe=probe)
        assert all(graph[key] == previous[key] for key in ('graph_sha256', 'retained', 'range_rows', 'branch_rows', 'blocks', 'edges'))
        assert proof['rows'] == {'40': graph['branch_rows'], '32': graph['range_rows']}
        cases.append(dict(eighths=e, btf0_bytes=len(profile), btf0_sha256=digest, response=proof, identity_file_calls=calls,
                          graph_sha256=graph['graph_sha256'], blocks=graph['blocks'], edges=graph['edges'],
                          interval_rows_read=graph['rows_read_during_compilation']))
        if e == 4:
            # A structurally valid profile for a different CodeView age reaches the file comparison and is rejected.
            other = write_codeview_profile(MODULE, guid, age ^ 1, rows, ranges)
            other_response, other_proof, _, _ = exchange(producer, client, other)
            matched, services = match_image(identity, other_response, other_proof['profile_root'])
            assert not matched and services == calls
            age_control = dict(eighths=e, different_age=age ^ 1, client_accepted=True, image_matched=matched,
                               response_sha256=other_proof['sha256'], identity_file_calls=services)
    return dict(sha256=REFERENCE_SHA256, trace_agent_sha256=TRACE_AGENT_SHA256, module=MODULE, guid=str(guid), age=age,
                serialized_profile_receipt_sha256=hashlib.sha256(imported_bytes).hexdigest(), cases=cases, age_control=age_control,
                scope=['Offline execution of the pinned agent response encoder, DLL client verifier, DLL module identity check and native section reader',
                       'The file view contains the complete unmodified translator PE, which owns the measured solver routines',
                       'The harness transfers the response bytes between emulators, supplies loaded-module lookup and mapping, and selects the solver section span'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('dll', type=Path)
    cli.add_argument('--agent', type=Path, help='trace-agent.exe from the same Intel package')
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    agent = args.agent or args.dll.resolve().parent.parent / TRACE_AGENT_SHA256[:16] / 'trace-agent.exe'
    args.out.write_text(json.dumps(compare(args.dll, agent), indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
