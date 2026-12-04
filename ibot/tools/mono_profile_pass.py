"""Initialize Intel's compiler on its shipped Mono profile and compare a pass at two addresses."""

from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from .audit_package_mono_compiler_intake import measure, replay_compiler
from .audit_package_mono_image_writer import initialize_handler_cache
from .audit_package_mono_optimization_passes import ModuleCompiler
from .llvm19_mc import build_encoder


def compare_module(image, module, raw, section, profile, decoded, previous, loaded, encoder, compare):
    machine = ModuleCompiler(image, module, raw, loaded)
    initialize_handler_cache(machine, image)
    replay_compiler(machine, image, module, section, profile, decoded, previous, loaded)
    return compare(machine, image, encoder)


def compare_profiled_pass(dll, module, tables, members, compare):
    with TemporaryDirectory() as directory:
        encoder = build_encoder(Path(directory))
        version = subprocess.check_output([encoder, '--version'], text=True).strip()
        assert version == '19.1.7'
        image, prior, runs = measure(dll, module, tables, members, lambda *a: compare_module(*a, encoder, compare))
    return image, prior, runs, version
