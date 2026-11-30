#!/usr/bin/env python3
import argparse
import os
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import build as znn
import legacy

DAEMON_DIR = ROOT / "daemon"


def resolve_mazoku_path(env=None):
    source_env = os.environ if env is None else env
    explicit = source_env.get("ZNN_MAZOKU_PATH", "").strip()
    if explicit:
        path = Path(explicit)
        if not path.is_absolute():
            path = (ROOT / path).resolve()
        return path
    if (ROOT / "module" / "private_key").is_file():
        return None
    devkey_dir = znn.ensure_ephemeral_devkey()
    if devkey_dir is None:
        return None
    return (devkey_dir / "mazoku").resolve()


def riscv64_linker(ndk):
    binaries = ndk / "toolchains" / "llvm" / "prebuilt" / znn.host_tag() / "bin"
    suffixes = (".exe", ".cmd", "") if os.name == "nt" else ("",)
    matched = []
    for suffix in suffixes:
        for path in binaries.glob(f"riscv64-linux-android*-clang{suffix}"):
            if not path.is_file():
                continue
            api = path.name.removeprefix("riscv64-linux-android").removesuffix(
                f"-clang{suffix}"
            )
            if api.isdigit() and int(api) >= 35:
                matched.append((int(api), suffixes.index(suffix), path))
    if not matched:
        raise znn.BuildError(
            f"the NDK has no riscv64 clang (API >= 35) in {binaries}; NDK r27 or newer is required"
        )
    matched.sort(key=lambda item: (item[0], item[1]))
    return matched[0][2]


def build_abi(abi, variant, jobs, ndk, legacy_ndk, target_dir):
    settings = znn.optimize.from_environment()
    target = znn.RUST_TARGETS[abi]
    profile = "debug" if variant == "debug" else "release"
    target_dir.mkdir(parents=True, exist_ok=True)
    legacy_abi = abi in znn.LEGACY_ANDROID_ABIS
    build_ndk = legacy_ndk if legacy_abi else ndk
    unoptimized = settings.profile == znn.optimize.PROFILE_NONE
    build_std = znn.optimize.rust_build_std_arguments(settings)
    split_symbols = os.environ.get("ZNN_SPLIT_DEBUG_SYMBOLS") == "1"
    source_settings = (
        znn.optimize.source_symbol_settings(settings) if split_symbols else settings
    )
    target_flags = znn.optimize.rust_target_flags_key(target)

    environment = os.environ.copy()
    environment.pop("RUSTFLAGS", None)
    environment.pop("CARGO_ENCODED_RUSTFLAGS", None)
    if not unoptimized:
        codegen_units = znn.optimize.rust_codegen_units_for(settings, abi)
        if codegen_units != settings.rust_codegen_units:
            print(
                f"daemon {abi}: codegen-units={codegen_units} "
                "(single-unit LLVM MIPS64 crash workaround)",
                flush=True,
            )
        environment.update(
            znn.optimize.rust_profile_environment(source_settings, variant, codegen_units)
        )
        environment.update(
            znn.optimize.rust_target_environment(
                source_settings,
                variant,
                target,
                legacy_abi,
                allow_immediate_abort=bool(build_std) and abi != "armeabi",
            )
        )
    environment["ZNN_VERSION"] = znn.reported_version(variant)
    environment["KPM_VERSION"] = znn.KPM_VERSION
    environment["ZNN_ANDROID_ABI"] = abi
    mazoku_path = resolve_mazoku_path(environment)
    if mazoku_path is not None:
        environment["ZNN_MAZOKU_PATH"] = str(mazoku_path)
    environment["CARGO_TARGET_DIR"] = str(target_dir)
    environment["CARGO_BUILD_JOBS"] = str(jobs)
    environment["ANDROID_NDK_HOME"] = str(build_ndk)
    environment["ANDROID_NDK_ROOT"] = str(build_ndk)
    if split_symbols and unoptimized:
        cargo_profile = "DEV" if variant == "debug" else "RELEASE"
        environment[f"CARGO_PROFILE_{cargo_profile}_STRIP"] = "none"
        environment[f"CARGO_PROFILE_{cargo_profile}_DEBUG"] = "line-tables-only"

    if abi == "riscv64":
        linker = riscv64_linker(build_ndk)
        ar_name = "llvm-ar.exe" if os.name == "nt" else "llvm-ar"
        environment["CARGO_TARGET_RISCV64_LINUX_ANDROID_LINKER"] = str(linker)
        environment["CC_riscv64_linux_android"] = str(linker)
        environment["AR_riscv64_linux_android"] = str(linker.parent / ar_name)
        command = [
            "cargo",
            "+nightly",
            "build",
            *(build_std or ["-Z", "build-std=std,panic_abort"]),
            "--target",
            target,
        ]
    elif legacy_abi:
        workdir = DAEMON_DIR / "build" / "legacy" / abi
        linker = legacy.legacy_linker(build_ndk, abi, workdir)
        environment[f"CARGO_TARGET_{target.upper().replace('-', '_')}_LINKER"] = str(linker)
        if unoptimized:
            existing = environment.get(target_flags, "")
            environment[target_flags] = (
                f"{existing} -Zunstable-options -C linker-flavor=gnu-cc".strip()
            )
        if abi == "armeabi":
            command = ["cargo", "+nightly", "build", "--target", target]
        else:
            environment["CARGO_HOME"] = str(legacy.prepare_cargo_home(workdir))
            target = str((legacy.TARGET_DIR / f"{target}.json").resolve())
            command = [
                "cargo",
                "+nightly",
                "build",
                "-Zjson-target-spec",
                *(build_std or ["-Z", "build-std=std,panic_abort"]),
                "--target",
                target,
            ]
    else:
        rustflags_tokens = environment.get(target_flags, "").split()
        needs_nightly = (
            bool(build_std)
            or (not unoptimized and settings.rust_location_detail == "none")
            or any(token.startswith("-Z") for token in rustflags_tokens)
        )
        command = [
            "cargo",
            *(("+nightly",) if needs_nightly else ()),
            "ndk",
            "-t",
            abi,
            "-P",
            str(znn.ANDROID_MIN_SDK),
            "build",
            *build_std,
        ]
    if variant == "release":
        command.append("--release")
    if split_symbols:
        flags = environment.get(target_flags, "")
        environment[target_flags] = f"{flags} -C link-arg=-Wl,--build-id=sha1".strip()

    znn.run(command, cwd=DAEMON_DIR, env=environment, prefix=f"daemon {abi}")

    target_name = Path(target).stem if target.endswith(".json") else target
    produced = target_dir / target_name / profile / "znnd"
    if not produced.is_file():
        raise znn.BuildError(f"cargo produced no binary at {produced}")
    destination = znn.daemon_output(variant) / abi / "znnd"
    destination.parent.mkdir(parents=True, exist_ok=True)
    if split_symbols:
        from native_symbols import split_binary

        if unoptimized:
            strip_mode = "none" if variant == "debug" else "all"
        else:
            strip_mode = znn.optimize.strip_mode(settings, variant)
        split_binary(produced, destination, ndk, strip_mode)
    else:
        shutil.copy2(produced, destination)
        destination.with_name(f"{destination.name}.dbg").unlink(missing_ok=True)
    print(
        f"daemon: built {abi} ({destination.stat().st_size} bytes)",
        flush=True,
    )


def parse_arguments(argv):
    parser = argparse.ArgumentParser(prog="daemon/build.py")
    parser.add_argument("variant", choices=znn.VARIANTS)
    parser.add_argument("--jobs", type=int, default=znn.cpu_count())
    parser.add_argument("--abi", action="append", choices=znn.ANDROID_ABIS)
    parser.add_argument("--ndk", default=None)
    parser.add_argument("--ndk-legacy", default=None)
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
    parallel = jobs >= 8 and len(abis) > 1
    per_abi = max(1, jobs // len(abis)) if parallel else jobs

    if any(abi in ("mips", "mips64") for abi in abis):
        legacy.patch_std_source()
    resolve_mazoku_path()
    ndk_parts = []
    if ndk is not None:
        ndk_parts.append(f"NDK {ndk.name}")
    if legacy_ndk is not None:
        ndk_parts.append(f"legacy {legacy_ndk.name}")
    print(
        f"daemon: {options.variant}, {len(abis)} ABI(s), {per_abi} job(s), "
        f"{'parallel' if parallel else 'shared target'}, "
        f"{', '.join(ndk_parts)}",
        flush=True,
    )

    if not parallel:
        shared = DAEMON_DIR / "target"
        for abi in abis:
            build_abi(abi, options.variant, jobs, ndk, legacy_ndk, shared)
        return 0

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
                DAEMON_DIR / "target" / abi,
            ): abi
            for abi in abis
        }
        for future in as_completed(futures):
            abi = futures[future]
            try:
                future.result()
            except Exception as error:
                errors.append((abi, error))
                print(f"[daemon {abi}] failed: {error}", file=sys.stderr, flush=True)
    if errors:
        abi, error = errors[0]
        raise znn.BuildError(f"daemon {abi} failed: {error}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except znn.BuildError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
