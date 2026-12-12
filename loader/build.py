#!/usr/bin/env python3
import argparse
import hashlib
import os
import re
import shutil
import sys
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import build as znn

DEPENDENCY_DIR = ROOT / "loader" / "build" / "deps"
YUKILINKER_ABIS = {"arm64-v8a", "armeabi-v7a", "x86", "x86_64", "riscv64"}


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def download(url, destination):
    temporary = destination.with_name(destination.name + ".part")
    with urllib.request.urlopen(url) as response, temporary.open("wb") as stream:
        shutil.copyfileobj(response, stream)
    temporary.replace(destination)


def ensure_libcxx(version, override, verbose):
    base = DEPENDENCY_DIR / f"libcxx-{version}"
    marker = base / ".complete"
    if (
        marker.is_file()
        and (base / "prefab" / "modules" / "cxx" / "include" / "type_traits").is_file()
    ):
        return base

    explicit = override or os.environ.get("ZNN_LIBCXX_AAR")
    archive = DEPENDENCY_DIR / f"libcxx-{version}.aar"
    if explicit:
        archive = Path(explicit).expanduser().resolve()
        if not archive.is_file():
            raise znn.BuildError(f"libcxx AAR not found: {archive}")
    else:
        archive.parent.mkdir(parents=True, exist_ok=True)
        valid = archive.is_file() and sha256_file(archive) == znn.LIBCXX_SHA256
        if not valid:
            if archive.exists():
                archive.unlink()
            if verbose:
                print(f"loader: downloading {znn.LIBCXX_URL}", flush=True)
            try:
                download(znn.LIBCXX_URL, archive)
            except OSError as error:
                raise znn.BuildError(
                    f"cannot download {znn.LIBCXX_URL}: {error}; "
                    "set ZNN_LIBCXX_AAR to a local AAR"
                ) from error
        digest = sha256_file(archive)
        if digest != znn.LIBCXX_SHA256:
            raise znn.BuildError(
                f"libcxx AAR checksum mismatch: {digest} != {znn.LIBCXX_SHA256}"
            )

    shutil.rmtree(base, ignore_errors=True)
    base.mkdir(parents=True)
    try:
        with zipfile.ZipFile(archive) as package:
            package.extractall(base)
    except (OSError, zipfile.BadZipFile) as error:
        raise znn.BuildError(f"cannot extract {archive}: {error}") from error

    include = base / "prefab" / "modules" / "cxx" / "include" / "type_traits"
    if not include.is_file():
        raise znn.BuildError(f"{archive} does not contain a prefab cxx package")
    marker.write_text(version, encoding="utf-8")
    return base


def write_cxx_config(prefab_root, abi, destination):
    module = prefab_root / "prefab" / "modules" / "cxx"
    library = module / "libs" / f"android.{abi}" / "libcxx.a"
    include = module / "include"
    if not library.is_file():
        raise znn.BuildError(f"libcxx has no {abi} library: {library}")
    destination.mkdir(parents=True, exist_ok=True)
    content = (
        "if(NOT TARGET cxx::cxx)\n"
        "    add_library(cxx::cxx STATIC IMPORTED)\n"
        "    set_target_properties(cxx::cxx PROPERTIES\n"
        f'        IMPORTED_LOCATION "{library.as_posix()}"\n'
        f'        INTERFACE_INCLUDE_DIRECTORIES "{include.as_posix()}")\n'
        "endif()\n"
    )
    cfg_path = destination / "cxxConfig.cmake"
    if cfg_path.is_file() and cfg_path.read_text(encoding="utf-8") == content:
        return
    cfg_path.write_text(content, encoding="utf-8")


def cmake_version(executable):
    try:
        output = znn.run_capture([executable, "--version"])
    except znn.BuildError:
        return None
    match = re.search(r"version (\d+)\.(\d+)\.(\d+)", output)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


@lru_cache(maxsize=1)
def cmake_executable():
    override = os.environ.get("CMAKE")
    if override:
        version = cmake_version(override)
        if version is None:
            raise znn.BuildError(f"cannot run CMake: {override}")
        if version < (3, 22, 1):
            raise znn.BuildError(
                f"CMake 3.22.1 or newer is required, found {fmt_version(version)}"
            )
        return override, version

    sdk_roots = []
    for variable in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        value = os.environ.get(variable)
        if value:
            sdk_roots.append(Path(value))
    configured = znn.local_sdk()
    if configured is not None:
        sdk_roots.append(configured)

    cmake_name = "cmake.exe" if os.name == "nt" else "cmake"
    sdk_candidates = []
    for sdk_root in dict.fromkeys(sdk_roots):
        root = sdk_root / "cmake"
        if root.is_dir():
            sdk_candidates.extend(root.glob(f"*/bin/{cmake_name}"))

    scored = []
    for candidate in sdk_candidates:
        version = cmake_version(candidate)
        if version is not None and version >= (3, 22, 1):
            scored.append((version, str(candidate)))
    if scored:
        scored.sort(reverse=True)
        return scored[0][1], scored[0][0]

    executable = shutil.which("cmake")
    if not executable:
        raise znn.BuildError(
            "cmake was not found in the Android SDK or on PATH"
        )
    version = cmake_version(executable)
    if version is None:
        raise znn.BuildError(f"cannot determine the version of {executable}")
    if version < (3, 22, 1):
        raise znn.BuildError(
            f"CMake 3.22.1 or newer is required, found {fmt_version(version)}"
        )
    return executable, version


def fmt_version(version):
    return ".".join(str(part) for part in version)


def build_yukilinker_backend(
    abi, variant, build_type, optimization, linker_flags, ndk, cxx_dir, cmake,
    cmake_version_value, jobs, ccache, verbose
):
    api = 37 if abi == "riscv64" else 26
    build_dir = ROOT / "loader" / "build" / "yukilinker" / variant / abi
    output_dir = build_dir / "out"
    output_dir.mkdir(parents=True, exist_ok=True)
    arguments = [
        "-S",
        str(ROOT / "loader" / "src" / "yukilinker-backend"),
        "-B",
        str(build_dir),
        "-G",
        "Ninja",
        f"-DCMAKE_TOOLCHAIN_FILE={ndk / 'build/cmake/android.toolchain.cmake'}",
        f"-DANDROID_ABI={abi}",
        f"-DANDROID_PLATFORM=android-{api}",
        f"-DANDROID_STL=none",
        f"-Dcxx_DIR={cxx_dir}",
        f"-DCMAKE_BUILD_TYPE={build_type}",
        f"-DCMAKE_LIBRARY_OUTPUT_DIRECTORY={output_dir}",
        f"-DCMAKE_SHARED_LINKER_FLAGS={linker_flags}",
        f"-DCMAKE_CXX_FLAGS_{build_type.upper()}={optimization}",
    ]
    ninja_name = "ninja.exe" if os.name == "nt" else "ninja"
    sibling_ninja = Path(cmake).with_name(ninja_name)
    if sibling_ninja.is_file():
        arguments.append(f"-DCMAKE_MAKE_PROGRAM={sibling_ninja}")
    elif shutil.which("ninja"):
        arguments.append(f"-DCMAKE_MAKE_PROGRAM={shutil.which('ninja')}")
    if cmake_version_value >= (4, 0, 0):
        arguments.append("-DCMAKE_POLICY_VERSION_MINIMUM=3.5")
    if ccache:
        arguments.append(f"-DNDK_CCACHE={ccache}")

    if verbose:
        znn.run([cmake, *arguments], prefix=f"YukiLinker {abi} configure")
    else:
        znn.run_capture([cmake, *arguments])
    znn.run(
        [
            cmake,
            "--build",
            str(build_dir),
            "--target",
            "znn_yukilinker_backend",
            "--parallel",
            str(jobs),
        ],
        prefix=f"YukiLinker {abi}",
    )
    library = output_dir / "libznn_yukilinker_backend.so"
    if not library.is_file():
        raise znn.BuildError(f"YukiLinker produced no backend for {abi}")

    assembly = ROOT / "loader" / "build" / "generated" / variant / abi / "yukilinker_backend.S"
    assembly.parent.mkdir(parents=True, exist_ok=True)
    escaped = library.resolve().as_posix().replace("\\", "\\\\").replace('"', '\\"')
    assembly.write_text(
        ".section .rodata\n"
        ".balign 16\n"
        ".global znn_yuki_backend_start\n"
        "znn_yuki_backend_start:\n"
        f'.incbin "{escaped}"\n'
        ".global znn_yuki_backend_end\n"
        "znn_yuki_backend_end:\n",
        encoding="utf-8",
    )
    return assembly


def build_abi(abi, variant, jobs, ndk, legacy_ndk, prefab_root, ccache, verbose):
    legacy = abi in znn.LEGACY_ANDROID_ABIS
    build_ndk = legacy_ndk if legacy else ndk
    split_symbols = os.environ.get("ZNN_SPLIT_DEBUG_SYMBOLS") == "1"
    build_dir = ROOT / "loader" / "build" / "cxx" / variant / abi
    output_dir = znn.loader_output(variant) / abi
    raw_output = build_dir / "unstripped" if split_symbols else output_dir
    cxx_dir = ROOT / "loader" / "build" / "prefab" / variant / abi
    raw_output.mkdir(parents=True, exist_ok=True)
    if not legacy:
        write_cxx_config(prefab_root, abi, cxx_dir)

    cmake, cmake_version_value = cmake_executable()
    settings = znn.optimize.from_environment()
    if settings.profile == znn.optimize.PROFILE_NONE:
        build_type, optimization = znn.variant_cmake_optimization(variant)
        optimization_flags = znn.variant_cflags(variant, legacy)
        linker_flags = znn.variant_linker_flags(variant, legacy)
        if split_symbols:
            linker_flags = linker_flags.removesuffix(" -Wl,--strip-all")
    else:
        build_type, optimization = znn.optimize.cmake_optimization(
            settings, variant, legacy
        )
        optimization_flags = znn.optimize.loader_compile_flags(
            settings, variant, legacy
        )
        link_settings = (
            znn.optimize.source_symbol_settings(settings) if split_symbols else settings
        )
        linker_flags = znn.optimize.loader_linker_flags(link_settings, variant, legacy)
    if split_symbols:
        linker_flags += " -Wl,--build-id=sha1"
    base_flags = [
        flag for flag in znn.DEFAULT_CFLAGS
        if not (legacy and flag.startswith("-D__FILE__"))
    ]
    cflags = [
        "-std=c11" if legacy else "-std=c18",
        *base_flags,
        *optimization_flags,
    ]
    cxxflags = [
        "-std=c++1z" if legacy else "-std=c++20",
        *base_flags,
        *optimization_flags,
    ]

    yuki_assembly = None
    cmake, cmake_version_value = cmake_executable()
    if abi in YUKILINKER_ABIS:
        yuki_assembly = build_yukilinker_backend(
            abi,
            variant,
            build_type,
            optimization,
            linker_flags,
            build_ndk,
            cxx_dir,
            cmake,
            cmake_version_value,
            jobs,
            ccache,
            verbose,
        )

    arguments = [
        "-S",
        str(ROOT / "loader" / "src"),
        "-B",
        str(build_dir),
        "-G",
        "Ninja",
        f"-DCMAKE_TOOLCHAIN_FILE={build_ndk / 'build/cmake/android.toolchain.cmake'}",
        f"-DANDROID_ABI={abi}",
        f"-DANDROID_PLATFORM=android-{znn.ANDROID_MIN_SDK}",
        f"-DANDROID_STL={'c++_static' if legacy else 'none'}",
        f"-DANDROID_NDK={build_ndk}",
        f"-DCMAKE_BUILD_TYPE={build_type}",
        f"-DLSPLT_STANDALONE={'OFF' if legacy else 'ON'}",
        f"-DCMAKE_C_FLAGS={' '.join(cflags)}",
        f"-DCMAKE_CXX_FLAGS={' '.join(cxxflags)}",
        f"-DCMAKE_C_FLAGS_{build_type.upper()}={optimization}",
        f"-DCMAKE_CXX_FLAGS_{build_type.upper()}={optimization}",
        f"-DCMAKE_SHARED_LINKER_FLAGS={linker_flags}",
        f"-DCMAKE_EXE_LINKER_FLAGS={linker_flags}",
        f"-DCMAKE_LIBRARY_OUTPUT_DIRECTORY={raw_output}",
        f"-DCMAKE_RUNTIME_OUTPUT_DIRECTORY={raw_output}",
        f"-DZNN_CARGO_JOBS={jobs}",
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
    ]
    if yuki_assembly is not None:
        arguments.append(f"-DZNN_YUKI_HELPER_ASM={yuki_assembly}")
    if not legacy:
        arguments.append(f"-Dcxx_DIR={cxx_dir}")
    ninja_name = "ninja.exe" if os.name == "nt" else "ninja"
    sibling_ninja = Path(cmake).with_name(ninja_name)
    if sibling_ninja.is_file():
        arguments.append(f"-DCMAKE_MAKE_PROGRAM={sibling_ninja}")
    elif shutil.which("ninja"):
        arguments.append(f"-DCMAKE_MAKE_PROGRAM={shutil.which('ninja')}")
    if cmake_version_value >= (4, 0, 0):
        arguments.append("-DCMAKE_POLICY_VERSION_MINIMUM=3.5")
    if ccache:
        arguments.append(f"-DNDK_CCACHE={ccache}")

    if verbose:
        znn.run([cmake, *arguments], prefix=f"loader {abi} configure")
    else:
        znn.run_capture([cmake, *arguments])

    znn.run(
        [
            cmake,
            "--build",
            str(build_dir),
            "--target",
            "zn_all",
            "--parallel",
            str(jobs),
        ],
        prefix=f"loader {abi}",
    )

    artifact = raw_output / "libzn_loader.so"
    if not artifact.is_file():
        raise znn.BuildError(f"loader produced no library at {artifact}")
    if split_symbols:
        from native_symbols import split_binary

        if settings.profile == znn.optimize.PROFILE_NONE:
            strip_mode = "none" if variant == "debug" else "all"
        else:
            strip_mode = znn.optimize.strip_mode(settings, variant)
        destination = output_dir / artifact.name
        split_binary(artifact, destination, ndk, strip_mode)
    else:
        destination = artifact
        destination.with_name(f"{destination.name}.dbg").unlink(missing_ok=True)
    print(f"loader: built {abi} (core {destination.stat().st_size} bytes)", flush=True)


def parse_arguments(argv):
    parser = argparse.ArgumentParser(prog="loader/build.py")
    parser.add_argument("variant", choices=znn.VARIANTS)
    parser.add_argument("--jobs", type=int, default=znn.cpu_count())
    parser.add_argument("--abi", action="append", choices=znn.ANDROID_ABIS)
    parser.add_argument("--ndk", default=None)
    parser.add_argument("--ndk-legacy", default=None)
    parser.add_argument("--ccache", default=None)
    parser.add_argument("--libcxx-aar", default=None)
    parser.add_argument("--verbose", action="store_true")
    return parser.parse_args(argv)


def main(argv=None):
    options = parse_arguments(argv)
    jobs = max(1, options.jobs)
    abis = options.abi or list(znn.ANDROID_ABIS)
    needs_modern = any(abi not in znn.LEGACY_ANDROID_ABIS for abi in abis)
    needs_legacy = any(abi in znn.LEGACY_ANDROID_ABIS for abi in abis)
    split_symbols = os.environ.get("ZNN_SPLIT_DEBUG_SYMBOLS") == "1"
    ndk = znn.ndk_dir(options.ndk) if (needs_modern or split_symbols) else None
    legacy_ndk = (
        znn.ndk_dir(options.ndk_legacy, znn.LEGACY_NDK_VERSION)
        if needs_legacy
        else None
    )
    ccache = znn.ccache_path(options.ccache)
    prefab_root = None
    if needs_modern:
        prefab_root = ensure_libcxx(
            znn.LIBCXX_VERSION, options.libcxx_aar, options.verbose
        )
    per_abi = max(1, jobs // len(abis))

    ndk_parts = []
    if ndk is not None:
        ndk_parts.append(f"NDK {ndk.name}")
    if legacy_ndk is not None:
        ndk_parts.append(f"legacy {legacy_ndk.name}")
    print(
        f"loader: {options.variant}, {len(abis)} ABI(s), {per_abi} job(s) each, "
        f"{', '.join(ndk_parts)}",
        flush=True,
    )
    if ccache:
        print(f"loader: ccache {ccache}", flush=True)
    cmake, cmake_version_value = cmake_executable()
    print(
        f"loader: cmake {cmake} ({fmt_version(cmake_version_value)})",
        flush=True,
    )

    errors = []
    with ThreadPoolExecutor(max_workers=len(abis)) as pool:
        futures = {
            pool.submit(
                build_abi,
                abi,
                options.variant,
                per_abi,
                ndk,
                legacy_ndk,
                prefab_root,
                ccache,
                options.verbose,
            ): abi
            for abi in abis
        }
        for future in as_completed(futures):
            abi = futures[future]
            try:
                future.result()
            except Exception as error:
                errors.append((abi, error))
                print(f"[loader {abi}] failed: {error}", file=sys.stderr, flush=True)
    if errors:
        abi, error = errors[0]
        raise znn.BuildError(f"loader {abi} failed: {error}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except znn.BuildError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
