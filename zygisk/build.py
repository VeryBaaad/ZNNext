#!/usr/bin/env python3
import argparse
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import build as znn
import loader.build as loader_build

ZYGISK_DIR = ROOT / "zygisk"


def run(command):
    try:
        subprocess.run([str(value) for value in command], cwd=ROOT, check=True)
    except (OSError, subprocess.CalledProcessError) as error:
        raise znn.BuildError(f"zygisk build failed: {error}") from error


def build_abi(
    abi, variant, ndk, legacy_ndk, jobs, prefab_root, cmake, cmake_version_value
):
    legacy = abi in znn.LEGACY_ANDROID_ABIS
    build_ndk = legacy_ndk if legacy else ndk
    build_dir = ZYGISK_DIR / "build" / variant / abi
    output_dir = ZYGISK_DIR / "build" / variant / abi / "out"
    output_dir.mkdir(parents=True, exist_ok=True)
    split_symbols = os.environ.get("ZNN_SPLIT_DEBUG_SYMBOLS") == "1"
    flags = znn.variant_cflags(variant, legacy)
    linker = znn.variant_linker_flags(variant, legacy)
    if split_symbols:
        linker = linker.removesuffix(" -Wl,--strip-all") + " -Wl,--build-id=sha1"
    cxx_dir = ZYGISK_DIR / "build" / "prefab" / variant / abi
    if not legacy:
        loader_build.write_cxx_config(prefab_root, abi, cxx_dir)
    arguments = [
        "-S", str(ZYGISK_DIR / "src"), "-B", str(build_dir), "-G", "Ninja",
        f"-DCMAKE_TOOLCHAIN_FILE={build_ndk / 'build/cmake/android.toolchain.cmake'}",
        f"-DANDROID_ABI={abi}",
        f"-DANDROID_PLATFORM=android-{znn.ANDROID_MIN_SDK}",
        f"-DANDROID_STL={'c++_static' if legacy else 'none'}",
        f"-DCMAKE_BUILD_TYPE={'Debug' if variant == 'debug' else 'RelWithDebInfo'}",
        f"-DCMAKE_LIBRARY_OUTPUT_DIRECTORY={output_dir}",
        f"-DCMAKE_CXX_FLAGS={' '.join(flags)}",
        f"-DCMAKE_SHARED_LINKER_FLAGS={linker}",
        f"-DZNN_LEGACY_ABIS={';'.join(znn.LEGACY_ANDROID_ABIS)}",
    ]
    if not legacy:
        arguments.append(f"-Dcxx_DIR={cxx_dir}")
    if cmake_version_value >= (4, 0, 0):
        arguments.append("-DCMAKE_POLICY_VERSION_MINIMUM=3.5")
    ninja_name = "ninja.exe" if os.name == "nt" else "ninja"
    sibling_ninja = Path(cmake).with_name(ninja_name)
    if sibling_ninja.is_file():
        arguments.append(f"-DCMAKE_MAKE_PROGRAM={sibling_ninja}")
    elif shutil.which("ninja"):
        arguments.append(f"-DCMAKE_MAKE_PROGRAM={shutil.which('ninja')}")
    run([cmake, *arguments])
    run([cmake, "--build", str(build_dir), "--parallel", str(max(1, jobs))])
    artifact = output_dir / "libzygisk.so"
    if not artifact.is_file():
        raise znn.BuildError(f"zygisk produced no library for {abi}")
    destination = ZYGISK_DIR / "build" / variant / abi / artifact.name
    if split_symbols:
        if ndk is None:
            raise znn.BuildError("the modern NDK is required to split debug symbols")
        from native_symbols import split_binary

        strip_mode = "all" if variant == "release" else "none"
        split_binary(artifact, destination, ndk, strip_mode)
    else:
        shutil.copy2(artifact, destination)
        destination.with_name(destination.name + ".dbg").unlink(missing_ok=True)
    print(f"zygisk: built {abi} ({destination.stat().st_size} bytes)", flush=True)


def parse_arguments(argv):
    parser = argparse.ArgumentParser(prog="zygisk/build.py")
    parser.add_argument("variant", choices=znn.VARIANTS)
    parser.add_argument("--jobs", type=int, default=znn.cpu_count())
    parser.add_argument("--abi", action="append", choices=znn.ANDROID_ABIS)
    parser.add_argument("--ndk", default=None)
    parser.add_argument("--ndk-legacy", default=None)
    parser.add_argument("--libcxx-aar", default=None)
    parser.add_argument("--verbose", action="store_true")
    return parser.parse_args(argv)


def main(argv=None):
    options = parse_arguments(argv)
    abis = options.abi or znn.selected_abis(os.environ.get("ZNN_ABIS"))
    modern = any(abi not in znn.LEGACY_ANDROID_ABIS for abi in abis)
    legacy = any(abi in znn.LEGACY_ANDROID_ABIS for abi in abis)
    split_symbols = os.environ.get("ZNN_SPLIT_DEBUG_SYMBOLS") == "1"
    ndk = znn.ndk_dir(options.ndk) if (modern or split_symbols) else None
    legacy_ndk = (
        znn.ndk_dir(options.ndk_legacy, znn.LEGACY_NDK_VERSION) if legacy else None
    )
    prefab_root = (
        loader_build.ensure_libcxx(
            znn.LIBCXX_VERSION, options.libcxx_aar, options.verbose
        )
        if modern
        else None
    )
    cmake, cmake_version_value = loader_build.cmake_executable()
    errors = []
    with ThreadPoolExecutor(max_workers=len(abis)) as pool:
        futures = {
            pool.submit(
                build_abi,
                abi,
                options.variant,
                ndk,
                legacy_ndk,
                max(1, options.jobs // len(abis)),
                prefab_root,
                cmake,
                cmake_version_value,
            ): abi
            for abi in abis
        }
        for future in as_completed(futures):
            try:
                future.result()
            except Exception as error:
                errors.append((futures[future], error))
    if errors:
        abi, error = errors[0]
        raise znn.BuildError(f"zygisk {abi} failed: {error}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except znn.BuildError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
