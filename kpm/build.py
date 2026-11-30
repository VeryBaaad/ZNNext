#!/usr/bin/env python3
import argparse
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import build as znn

KPM_DIR = ROOT / "kpm"
MANIFEST = KPM_DIR / "version.properties"

COMPILER_FLAGS = [
    "-ffreestanding",
    "-nostdlib",
    "-fno-stack-protector",
    "-fno-pic",
    "-fno-builtin",
    "-fno-asynchronous-unwind-tables",
    "-fno-unwind-tables",
    "-fvisibility=hidden",
    "-mno-outline-atomics",
]
INCLUDE_DIRECTORIES = [
    "external/kpatch/include",
    "external/kpatch/patch/include",
    "external/kpatch/linux/include",
    "external/kpatch/linux/arch/arm64/include",
]


def manifest_version():
    for line in MANIFEST.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^\s*version\s*=\s*(.*)$", line)
        if match:
            return match.group(1).strip()
    return ""


def toolchain(ndk):
    binaries = ndk / "toolchains" / "llvm" / "prebuilt" / znn.host_tag() / "bin"
    if not binaries.is_dir():
        raise znn.BuildError(f"NDK toolchain directory not found: {binaries}")
    suffixes = (".exe", ".cmd", "") if sys.platform == "win32" else ("",)
    scored = []
    for rank, suffix in enumerate(suffixes):
        for path in binaries.glob(f"aarch64-linux-android*-clang{suffix}"):
            if not path.is_file():
                continue
            api_str = path.name.removeprefix(
                "aarch64-linux-android"
            ).removesuffix(f"-clang{suffix}")
            if api_str.isdigit():
                scored.append((int(api_str), rank, path))
    scored.sort(key=lambda item: (item[0], item[1]))
    if not scored:
        raise znn.BuildError(f"no aarch64-linux-android<api>-clang in {binaries}")
    clang = next(
        (path for api, _, path in scored if api == 26),
        scored[0][2],
    )
    linker_names = (
        ("ld.lld.exe", "aarch64-linux-android-ld.exe", "ld.lld", "aarch64-linux-android-ld")
        if sys.platform == "win32"
        else ("ld.lld", "aarch64-linux-android-ld")
    )
    linker = next(
        (binaries / name for name in linker_names if (binaries / name).is_file()),
        None,
    )
    if linker is None:
        raise znn.BuildError(f"no aarch64 linker in {binaries}")
    return clang, linker


def compile_kpm(ndk, output_dir, btf):
    settings = znn.optimize.from_environment()
    level = (
        "2" if settings.profile == znn.optimize.PROFILE_NONE else settings.codegen_level
    )
    clang, linker = toolchain(ndk)
    output_dir.mkdir(parents=True, exist_ok=True)
    source = KPM_DIR / "src" / "znn.c"
    object_file = output_dir / "znn.o"
    artifact = output_dir / "znn.kpm"
    version = manifest_version()
    if not version:
        raise znn.BuildError(f"{MANIFEST} has no version= entry")

    missing = [entry for entry in INCLUDE_DIRECTORIES if not (KPM_DIR / entry).is_dir()]
    if missing:
        raise znn.BuildError(
            "KPM headers are missing; initialize submodules: "
            + ", ".join(missing)
        )

    command = [
        clang,
        f"-O{level or 'z'}",
        *COMPILER_FLAGS,
        f'-DZNN_KPM_VERSION="{version}"',
    ]
    if settings.merge_constants:
        command.append("-fmerge-all-constants")
    if not settings.ident:
        command.append("-fno-ident")
    if settings.section_gc:
        command.extend(["-ffunction-sections", "-fdata-sections"])
    if btf:
        command.append("-DZNN_WITH_BTF=1")
    for entry in INCLUDE_DIRECTORIES:
        command.append(f"-I{(KPM_DIR / entry).resolve()}")
    command += ["-c", source, "-o", object_file]
    znn.run(command, cwd=KPM_DIR, prefix="kpm")

    if not object_file.is_file():
        raise znn.BuildError(f"KPM compile produced no object at {object_file}")

    znn.run(
        [linker, "-r", object_file, "-o", artifact],
        cwd=KPM_DIR,
        prefix="kpm",
    )
    if not artifact.is_file():
        raise znn.BuildError(f"KPM link produced no artifact at {artifact}")
    print(
        f"kpm: {artifact} ({artifact.stat().st_size} bytes, {clang.name}, "
        f"NDK {ndk.name})",
        flush=True,
    )


def parse_arguments(argv):
    parser = argparse.ArgumentParser(prog="kpm/build.py")
    parser.add_argument("variant", choices=znn.VARIANTS)
    parser.add_argument("--ndk", default=None)
    parser.add_argument("--no-kpm", action="store_true")
    parser.add_argument("--btf", action="store_true")
    return parser.parse_args(argv)


def main(argv=None):
    options = parse_arguments(argv)
    if options.no_kpm:
        out = znn.kpm_output(options.variant)
        if out.is_symlink() or out.is_file():
            out.unlink()
        elif out.is_dir():
            for stale in (out / "znn.kpm", out / "znn.o"):
                stale.unlink(missing_ok=True)
            shutil.rmtree(out, ignore_errors=True)
        stale_obj = out.with_suffix(".o")
        if stale_obj.is_symlink() or stale_obj.is_file():
            stale_obj.unlink()
        print(f"kpm ({options.variant}): disabled", flush=True)
        return 0
    ndk = znn.ndk_dir(options.ndk)
    compile_kpm(ndk, znn.kpm_output(options.variant), options.btf)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except znn.BuildError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
