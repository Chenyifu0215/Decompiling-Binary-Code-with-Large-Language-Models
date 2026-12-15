"""Static helper projects must rebuild under both runtime profiles."""
import json
import shutil
import subprocess
import sys

import pytest

import decompile_helper as helper
from dynamic.builder import compile_profiles, resolve_build
from dynamic.config import load_config
from dynamic.runner import decode
from dynamic.workspace import snapshot

HEADERS = ["ghidra_types.h", "compat.h", "dynamic_imports.h", "function_prototypes.h", "globals.h"]


def project(tmp_path, **build):
    src = tmp_path / "build"
    src.mkdir()
    (src / "main.c").write_text("int main(void) { return 0; }\n")
    config = tmp_path / "config.yaml"
    config.write_text(json.dumps({"schema_version": 1, "target": {"source_dir": "build"}, "build": build}))
    return src, load_config(config)


@pytest.mark.skipif(sys.platform != "linux" or not all(map(shutil.which, ("gcc", "make"))),
                    reason="Linux GCC and Make required")
def test_generated_project_rebuilds_both_profiles(tmp_path):
    src, config = project(tmp_path)
    for name in HEADERS:
        (src / name).touch()
    (src / "dynamic_imports.h").write_text("typedef int imported_type;\n")
    (src / "function_prototypes.h").write_text("extern imported_type *get_value(void);\n")
    (src / "main.c").write_text(
        "int main(void) { long nil = 0; imported_type *p = nil; return p != 0; }\n"
    )
    (src / "unused.c").write_text("#error must respect SRCS\n")
    helper.write_makefile(src, ["main.c"], "rebuilt.exe")
    subprocess.run(["make", "-C", str(src)], check=True, timeout=30)
    frozen = tmp_path / "snapshot"
    resolve_build(config, snapshot(src, frozen))
    assert config["build"]["force_include"] == HEADERS
    builds = compile_profiles(frozen, tmp_path, config)
    assert set(builds) == {"normal", "instrumented"}
    for profile, build in builds.items():
        assert build["ok"], decode(build["stderr"]).decode(errors="replace")
        assert "-Wno-error=int-conversion" in build["argv"]
        assert "-Wno-error=incompatible-pointer-types" in build["argv"]
        assert ("-fsanitize=address,undefined" in build["argv"]) == (profile == "instrumented")
        assert ("-fno-sanitize-recover=all" in build["argv"]) == (profile == "instrumented")


@pytest.mark.parametrize("setting,expected", [(None, True), (True, True), (False, False)])
def test_explicit_sources_and_header_override(tmp_path, setting, expected):
    src, config = project(tmp_path, pseudoc_compat=setting, sources=["main.c"], force_include=[])
    (src / "dynamic_imports.h").touch()
    helper.write_makefile(src, ["different.c"], "unused")
    resolve_build(config, snapshot(src, tmp_path / "snapshot"))
    assert config["build"]["sources"] == ["main.c"]
    assert config["build"]["force_include"] == []
    assert config["build"]["pseudoc_compat"] is expected


def test_plain_project_does_not_inherit_custom_compiler_options(tmp_path):
    src, config = project(tmp_path)
    (src / "Makefile").write_text("SRCS = main.c\nPSEUDOC_COMPAT ?= -w\nCFLAGS = -Wno-error\n")
    resolve_build(config, snapshot(src, tmp_path / "snapshot"))
    assert config["build"]["pseudoc_compat"] is False


def test_reject_non_boolean_compat_option(tmp_path):
    with pytest.raises(ValueError, match="pseudoc_compat"):
        project(tmp_path, pseudoc_compat="false")
