"""Observe the shipped trace agent's catalog query, identity bindings and selected profile."""

import argparse
from collections import Counter
from contextlib import closing
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
import sqlite3

import pefile
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn import x86_const as reg

from ..reference.trace_catalog import CatalogRow, preferred_trace_ids
from .audit_intel_pass_dispatch import REFERENCE_SHA256, observe_instruction_ranges, rip_target
from .audit_intel_profiled_distance_score import EVIDENCE
from .audit_intel_x86_shortening import RETURN
from .audit_package_btf0 import PROFILE, STACK, STATE, TRACE_AGENT_SHA256, installed_files
from .audit_package_trace_response import AgentTraceResponseProbe, HEAP, IntelTraceClientProbe, check_response, get, put


LOOKUP, PREPARE, BIND, STEP, COLUMN = 0x4b3b0, 0x1a8300, 0x1a88e0, 0x18cff0, 0x18e4d0
RANGES = {
    "schema_use": (0x4959e, 0x495c9), "upsert_use": (0x49f3b, 0x49f51),
    "query_and_return": (LOOKUP, 0x4bc2e),
}


def identity(image):
    if "rsds_info" in image:
        info = image["rsds_info"]
        return f"rsds_{info['guid']}_{info['age']}"
    info = image["hash_info"]
    return f"{info['method']}_{info['content']}_{info['value']}"


class CatalogProbe(AgentTraceResponseProbe):
    """Run the original selector with the C++ allocation services and an in-memory SQLite database."""

    def __init__(self, image):
        image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
        image.relocate_image(0)
        super().__init__(pefile.PE(data=bytes(image.write()), fast_load=True))
        vm = self.vm
        vm.mem_map(PROFILE, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        for rva, callback in ((PREPARE, self.prepare), (BIND, self.bind), (STEP, self.step),
                              (COLUMN, self.column), (0x2f8240, self.strlen)):
            vm.mem_write(rva, b"\xc3")
            vm.hook_add(UC_HOOK_CODE, callback, begin=rva, end=rva)
        # Observe the first-image callback on SQLITE_DONE. The fixture supplies its false result.
        vm.hook_add(UC_HOOK_CODE, self.no_match, begin=0x4b9ed, end=0x4b9ed)

    def cstring(self, address):
        result = bytearray()
        while True:
            count = 4096 - (address & 4095)
            chunk = bytes(self.vm.mem_read(address, count))
            prefix, terminator, _ = chunk.partition(b"\0")
            result.extend(prefix)
            if terminator:
                return bytes(result)
            address += count

    def std_string(self, address):
        length, capacity = get(self.vm, address + 16, "2Q")
        pointer = get(self.vm, address, "Q")[0] if capacity >= 16 else address
        return bytes(self.vm.mem_read(pointer, length)).decode("ascii")

    def store_input_text(self, field, text, value):
        encoded = value.encode("ascii")
        if len(encoded) < 16:
            put(self.vm, field, "16s2Q", encoded, len(encoded), 15)
            return text
        self.vm.mem_write(text, encoded + b"\0")
        put(self.vm, field, "Q8x2Q", text, len(encoded), len(encoded))
        return text + len(encoded) + 1

    def strlen(self, vm, address, size, data):
        vm.reg_write(reg.UC_X86_REG_RAX, len(self.cstring(vm.reg_read(reg.UC_X86_REG_RCX))))

    def prepare(self, vm, address, size, data):
        assert vm.reg_read(reg.UC_X86_REG_RCX) == STATE + 0x200
        assert vm.reg_read(reg.UC_X86_REG_R8D) == 0xffffffff
        self.query = self.cstring(vm.reg_read(reg.UC_X86_REG_RDX)).decode("ascii")
        put(vm, vm.reg_read(reg.UC_X86_REG_R9), "Q", STATE + 0x400)
        vm.reg_write(reg.UC_X86_REG_RAX, 0)

    def bind(self, vm, address, size, data):
        assert vm.reg_read(reg.UC_X86_REG_RCX) == STATE + 0x400
        assert vm.reg_read(reg.UC_X86_REG_EDX) == len(self.bindings) + 1
        assert vm.reg_read(reg.UC_X86_REG_R9D) == 0xffffffff
        self.bindings.append(self.cstring(vm.reg_read(reg.UC_X86_REG_R8)).decode("ascii"))
        vm.reg_write(reg.UC_X86_REG_RAX, 0)

    def step(self, vm, address, size, data):
        assert vm.reg_read(reg.UC_X86_REG_RCX) == STATE + 0x400
        self.row = self.db.execute(self.query, self.bindings).fetchone()
        vm.reg_write(reg.UC_X86_REG_RAX, 100 if self.row is not None else 101)

    def column(self, vm, address, size, data):
        assert self.row is not None and vm.reg_read(reg.UC_X86_REG_EDX) == 0
        assert vm.reg_read(reg.UC_X86_REG_RCX) == STATE + 0x400
        vm.mem_write(STATE + 0x500, self.row[0].encode("ascii") + b"\0")
        vm.reg_write(reg.UC_X86_REG_RAX, STATE + 0x500)

    def no_match(self, vm, address, size, data):
        assert self.row is None and self.std_string(vm.reg_read(reg.UC_X86_REG_RDX)) == self.bindings[0]
        self.fallback = True
        vm.reg_write(reg.UC_X86_REG_RAX, 0)
        vm.reg_write(reg.UC_X86_REG_RIP, 0x4b9f3)

    def write_images(self, images):
        vm, text = self.vm, PROFILE + 0x2000
        for i, image in enumerate(images):
            slot = PROFILE + 0x80 * i
            text = self.store_input_text(slot, text, image["name"])
            if "rsds_info" in image:
                info = image["rsds_info"]
                field, value = slot + 0x20, info["guid"]
                put(vm, field + 0x20, "QB", info["age"], 1)
            else:
                info = image["hash_info"]
                assert (info["content"], info["method"]) == ("File", "SHA512")
                field, value = slot + 0x50, info["value"]
                put(vm, field + 0x20, "2B6xB", 2, 3, 1)
            text = self.store_input_text(field, text, value)

    def lookup(self, db, images):
        assert 1 <= len(images) <= 32
        self.db, self.bindings, self.query, self.row, self.fallback = db, [], None, None, False
        self.heap, self.allocations = HEAP, set()
        vm = self.vm
        vm.mem_write(STATE, bytes(0x1000))
        vm.mem_write(PROFILE, bytes(0x10000))
        self.write_images(images)
        end = PROFILE + 0x80 * len(images)
        put(vm, STATE, "Q", STATE + 0x50)
        put(vm, STATE + 0x50 + 0x18, "Q", RETURN)
        put(vm, STATE + 0x600, "3Q", PROFILE, end, end)
        sp = STACK + 0x3008
        put(vm, sp, "Q", RETURN)
        put(vm, sp + 0x28, "Q", STATE + 0x600)
        for register, value in ((reg.UC_X86_REG_RSP, sp), (reg.UC_X86_REG_RCX, STATE),
                                (reg.UC_X86_REG_RDX, STATE + 0x100), (reg.UC_X86_REG_R8, STATE + 0x300),
                                (reg.UC_X86_REG_R9, STATE + 0x200)):
            vm.reg_write(register, value)
        vm.emu_start(LOOKUP, RETURN, count=500_000)
        assert vm.reg_read(reg.UC_X86_REG_RIP) == RETURN and vm.reg_read(reg.UC_X86_REG_RSP) == sp + 8
        assert self.bindings == [identity(image) for image in images]
        assert self.query.count("?") == len(images) and self.query.count(" UNION ALL ") == len(images) - 1
        result = vm.reg_read(reg.UC_X86_REG_RAX)
        assert result == STATE + 0x100 and get(vm, result + 0x28, "B") == (1,)
        matched, = get(vm, result + 0x20, "B")
        assert self.fallback == (not matched) == (self.row is None)
        if matched:
            selected = self.std_string(result)
            assert selected == self.row[0]
            return selected
        return None


def read_catalog(tables, members):
    inventory, hashes = installed_files(tables, (".bin", ".json"))
    agent = inventory.pop("trace-agent.exe")
    previous = json.loads((EVIDENCE / "package-btf0.json").read_bytes())
    assert hashes == previous["msi_table_sha256"]
    manifests, images, rows = {}, [], []
    for name, file in sorted(inventory.items()):
        if not name.endswith(".json"):
            continue
        raw = (members / file["member"]).read_bytes()
        doc = json.loads(raw)
        assert len(raw) == file["size_bytes"]
        trace, = doc["traces"]
        image, = trace["images"]
        assert image == doc["main_image"]
        profile = trace["id"] + ".bin"
        target, = previous["profiles"][profile]["modules"]
        target_id = target["identity"]
        if target_id["kind"] == "guid":
            assert image["rsds_info"] == {"guid": target_id["guid"], "age": target_id["tail"]}
        else:
            assert target_id["flags"] == [2, 3] and image["hash_info"]["value"] == target_id["value"]
        assert image["name"] == target["file_name"]
        assert (doc["version"], trace["version"], trace["rank"]) == (1, 1, 1)
        images.append(image)
        rows.append((trace["id"], trace["version"], doc["published"], trace["rank"], image["name"],
                     identity(image), None))
        manifests[name] = dict(member=file["member"], sha256=sha256(raw).hexdigest(), profile=profile,
                               module=image["name"], identity=identity(image), rank=trace["rank"])
    assert len(manifests) == len(images) == len(set(map(identity, images))) == 32
    assert {r[0] + ".bin" for r in rows} == set(previous["profiles"])
    return agent, hashes, manifests, images, rows, {name: item for name, item in inventory.items() if name.endswith(".bin")}


def audit(dll, tables, members):
    assert sha256(dll.read_bytes()).hexdigest() == REFERENCE_SHA256
    agent, hashes, manifests, images, rows, profiles = read_catalog(tables, members)
    path = members / agent["member"]
    assert sha256(path.read_bytes()).hexdigest() == TRACE_AGENT_SHA256
    image = pefile.PE(str(path), fast_load=True)
    code, ranges = observe_instruction_ranges(path, image, RANGES)
    schema = image.get_string_at_rva(rip_target(code[0x4959e], 1)).decode("ascii")
    upsert = image.get_string_at_rva(rip_target(code[0x49f3b], 1)).decode("ascii")
    assert [code[pc].op_str for pc in (0x4b5df, 0x4b706, 0x4b74e, 0x4b809)] == [
        hex(rva) for rva in (PREPARE, BIND, STEP, COLUMN)]
    producer = AgentTraceResponseProbe(image)
    consumer = IntelTraceClientProbe(pefile.PE(str(dll), fast_load=True))
    reference = json.loads((EVIDENCE / "package-trace-response.json").read_bytes())
    probe = CatalogProbe(image)
    totals, queries, controls, delivered = Counter(), {}, {}, {}
    unknown = {"name": images[0]["name"], "rsds_info": {"guid": "00000000-0000-0000-0000-000000000001", "age": 1}}
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute(schema)
        db.executemany(upsert, rows)

        def stored_rows():
            return [CatalogRow(*row) for row in db.execute("SELECT trace_id, identity, rank FROM traces")]

        def check(inventory, catalog, group):
            winners = preferred_trace_ids(catalog, map(identity, inventory))
            chosen = probe.lookup(db, inventory)
            assert chosen in (winners or {None})
            if winners:
                ranks = [r.rank for r in catalog if r.trace_id == chosen]
                assert probe.row == (chosen, len(ranks), chosen, len(ranks), max(ranks))
            queries[len(inventory)] = sha256(probe.query.encode()).hexdigest()
            totals[group] += 1
            totals["image_bindings"] += len(inventory)
            return winners

        catalog = stored_rows()
        for item, row in zip(images, rows, strict=True):
            assert check([item], catalog, "single_image") == {row[0]}
            selected = probe.row[0]
            name = selected + ".bin"
            profile = (members / profiles[name]["member"]).read_bytes()
            identifier = selected.encode("ascii")
            response = producer.response(profile, identifier)
            proof = check_response(profile, response, consumer.decode(response), identifier)
            assert {"input_sha256": sha256(profile).hexdigest(), **proof} == reference["responses"][name]
            delivered[name] = proof["sha256"]
            totals["branch_rows_delivered"] += proof["rows"]["40"]
            totals["interval_rows_delivered"] += proof["rows"]["32"]
        for (i, first), (j, second) in combinations(enumerate(images), 2):
            for order in ([first, second], [second, first]):
                assert check(order, catalog, "two_image_orderings") == {rows[i][0], rows[j][0]}
        for order in (images, list(reversed(images))):
            assert len(check(order, catalog, "all_images")) == 32
        assert not check([unknown], catalog, "unseen_identity")
        renamed = {**images[0], "name": "renamed.dll"}
        assert check([renamed], catalog, "same_identity_new_name") == {rows[0][0]}
        guid_image = next(i for i in images if "rsds_info" in i)
        guid_info = guid_image["rsds_info"]
        new_age = {**guid_image, "rsds_info": {**guid_info, "age": guid_info["age"] + 1}}
        assert not check([new_age], catalog, "changed_age")
        for hash_image in (i for i in images if "hash_info" in i):
            info = hash_image["hash_info"]
            changed = info["value"][:-2] + f"{int(info['value'][-2:], 16) ^ 1:02x}"
            assert not check([{**hash_image, "hash_info": {**info, "value": changed}}], catalog, "changed_hash_tail")

        db.execute("DELETE FROM traces")
        a, b, c = images[:3]
        variants = [
            ("one-high", 1, 90, a), ("two-low", 1, 1, a), ("two-low", 1, 1, b),
            ("two-high", 1, 2, a), ("two-high", 1, 7, b), ("three-low", 1, 1, a),
            ("three-low", 1, 1, b), ("three-low", 1, 1, c),
        ]
        db.executemany(upsert, [(name, v, 1, rank, i["name"], identity(i), 10) for name, v, rank, i in variants])
        for label, inventory, expected in (
            ("partial", [a], "one-high"), ("rank_after_row_count", [a, b], "two-high"),
            ("row_count_before_rank", [a, b, c], "three-low"), ("repeated_loaded_image", [a, b, a], "two-high"),
            ("extra_loaded_image", [a, unknown], "one-high"), ("incomplete", [b, c], None),
        ):
            assert check(inventory, stored_rows(), "constructed_catalogs") == ({expected} if expected else set())
            controls[label] = expected
        # The installed schema can hold two versions of the same ID, both attached to one image.
        for version in (1, 2):
            db.execute(upsert, ("two-versions", version, 1, 1, a["name"], identity(a), 10))
        assert check([a], stored_rows(), "constructed_catalogs") == {"two-versions"}
        controls["two_stored_versions_one_image"] = "two-versions"
        db.execute(upsert, ("", 1, 1, 1, unknown["name"], identity(unknown), 10))
        assert check([unknown], stored_rows(), "constructed_catalogs") == {""}
        controls["matched_empty_id"] = ""
    return dict(agent_sha256=TRACE_AGENT_SHA256, dll_sha256=REFERENCE_SHA256, msi_table_sha256=hashes, native_ranges=ranges,
                manifests=manifests, query_sha256_by_image_count=dict(sorted(queries.items())), controls=controls,
                delivered_response_sha256=delivered,
                totals=dict(totals), scope="Original query construction, identity formatting, binds and return. "
                "Host SQLite executes the emitted SQL in memory. The no-match callback returns false in the fixture. "
                "Each single-image result selects a cabinet member for the original response writer and decoder.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dll", type=Path)
    parser.add_argument("tables", type=Path)
    parser.add_argument("--members", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(audit(args.dll, args.tables, args.members), indent=2) + "\n")
