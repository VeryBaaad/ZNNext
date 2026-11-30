#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import re
import shutil
import string
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import build as znn
from module.elf_alignment import load_segments_aligned_16k
from native_symbols import validate_pair

MODULE_DIR = ROOT / "module"
SOURCE_DIR = MODULE_DIR / "src"
STAGE_ROOT = MODULE_DIR / "build" / "outputs" / "module"
PRIVATE_KEY = MODULE_DIR / "private_key"
DEVKEY_DIR = MODULE_DIR / "build" / "devkey"
SIGNER = MODULE_DIR / "sign" / "Cargo.toml"

TEMPLATED_FILES = {"module.prop", "customize.sh", "late-load.sh", "post-fs-data.sh", "uninstall.sh"}
SKIPPED_FILES = {*TEMPLATED_FILES, "mazoku"}

MACHIKADO_LAYOUT = {
    "machikado.arm64": ("arm64-v8a", "armeabi-v7a", "arm64-v8a"),
    "machikado.x64": ("x86_64", "x86", "x86_64"),
    "machikado.arm": ("armeabi-v7a", "armeabi-v7a", "armeabi-v7a"),
    "machikado.armeabi": ("armeabi", "armeabi", "armeabi"),
    "machikado.x86": ("x86", "x86", "x86"),
    "machikado.riscv64": ("riscv64", "riscv64", "riscv64"),
    "machikado.mips": ("mips", "mips", "mips"),
    "machikado.mips64": ("mips64", "mips", "mips64"),
}


def write_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8"))


def sanitize_component(value):
    return re.sub(r"[^A-Z0-9]+", "_", value.upper()).strip("_")


LICENSE_FILE_PATTERN = re.compile(r"^(LICENSE|COPYING)([._-].*)?$", re.IGNORECASE)
MAIN_LICENSE_NAMES = ("license", "copying")


def license_rank(path):
    lower = path.name.lower()
    try:
        rank = MAIN_LICENSE_NAMES.index(lower)
    except ValueError:
        rank = len(MAIN_LICENSE_NAMES)
    return rank, lower


def merge_license_files(sources, destination):
    merged = bytearray()
    seen_blobs = set()
    for item in sources:
        blob = item.read_bytes() if isinstance(item, Path) else item
        if blob in seen_blobs:
            continue
        seen_blobs.add(blob)
        if merged:
            merged.extend(b"\n" if merged.endswith(b"\n") else b"\n\n")
        merged.extend(blob)
    destination.write_bytes(bytes(merged))


def extract_header_license_comment(header_path):
    if not header_path.is_file():
        return None
    text = header_path.read_text(encoding="utf-8", errors="replace")
    match = re.match(r"\s*/\*.*?\*/", text, re.DOTALL)
    if not match:
        return None
    comment = match.group(0).strip() + "\n"
    if "Copyright" in comment and "Redistribution" in comment:
        return comment.encode("utf-8")
    return None


def component_licenses(component):
    search_dirs = [
        component,
        component / "src",
        component / component.name,
        component / "src" / "DOC",
    ]
    found = []
    seen_paths = set()
    for directory in search_dirs:
        if not directory.is_dir():
            continue
        entries = sorted(
            (
                candidate
                for candidate in directory.iterdir()
                if candidate.is_file() and LICENSE_FILE_PATTERN.match(candidate.name)
            ),
            key=license_rank,
        )
        for candidate in entries:
            resolved = candidate.resolve()
            if resolved not in seen_paths:
                seen_paths.add(resolved)
                found.append(candidate)
    if not found and component.name == "plthook":
        extracted = extract_header_license_comment(component / "plthook.h")
        if extracted is not None:
            found.append(extracted)
    return found


def prepare_licenses(stage):
    output = stage / "licenses"
    output.mkdir(parents=True, exist_ok=True)
    project_licenses = [ROOT / "LICENSE", ROOT / "LICENSE-DCLPL"]
    for path in project_licenses:
        if not path.is_file():
            raise znn.BuildError(f"{path.relative_to(ROOT)} is missing")
    merge_license_files(project_licenses, output / "LICENSE-ZNNext")

    external = ROOT / "loader" / "src" / "external"
    components = []
    if external.is_dir():
        for component in sorted(external.iterdir(), key=lambda path: path.name.lower()):
            if not component.is_dir():
                continue
            licenses = component_licenses(component)
            if licenses:
                components.append(
                    (sanitize_component(component.name) or "EXTERNAL", licenses)
                )

    used = {"LICENSE-ZNNext"}
    count = 1
    for component, licenses in components:
        base = f"LICENSE-{component}"
        target = base
        duplicate = 2
        while target in used:
            target = f"{base}-{duplicate}"
            duplicate += 1
        used.add(target)
        merge_license_files(licenses, output / target)
        count += 1
    print(f"licenses: packaged {count} files into licenses/", flush=True)


def copy_source_tree(stage):
    for path in sorted(SOURCE_DIR.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(SOURCE_DIR).as_posix()
        if relative in SKIPPED_FILES:
            continue
        data = path.read_bytes()
        data = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        destination = stage / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        shutil.copymode(path, destination)


def expand_module_prop(stage, variant):
    contents = (SOURCE_DIR / "module.prop").read_text(encoding="utf-8")
    values = {
        "moduleId": znn.MODULE_ID,
        "moduleName": znn.MODULE_NAME,
        "versionName": (
            f"{znn.VER_NAME} ({znn.version_code()}-{znn.commit_hash()}-{variant})"
        ),
        "versionCode": str(znn.version_code()),
        "updateUrl": znn.UPDATE_URL,
    }
    write_text(stage / "module.prop", string.Template(contents).substitute(values))


def expand_scripts(stage, variant):
    tokens = {
        "DEBUG": "true" if variant == "debug" else "false",
        "MIN_SDK": str(znn.ANDROID_MIN_SDK),
        "MIN_KSU_VERSION": str(znn.MIN_KSU_VERSION),
        "MIN_KSUD_VERSION": str(znn.MIN_KSUD_VERSION),
        "MIN_MAGISK_VERSION": str(znn.MIN_MAGISK_VERSION),
        "MIN_APATCH_VERSION": str(znn.MIN_APATCH_VERSION),
        "KPM_ID": znn.KPM_ID,
    }
    for name in ("customize.sh", "late-load.sh", "post-fs-data.sh", "uninstall.sh"):
        contents = (SOURCE_DIR / name).read_text(encoding="utf-8")
        expanded = re.sub(
            r"@([A-Z0-9_]+)@",
            lambda match: tokens.get(match.group(1), match.group(0)),
            contents,
        )
        write_text(stage / name, expanded)


def resolve_signing_keys(env=None):
    source_env = os.environ if env is None else env
    explicit = source_env.get("ZNN_MAZOKU_PATH", "").strip()
    if explicit:
        mazoku = Path(explicit)
        if not mazoku.is_absolute():
            mazoku = (ROOT / mazoku).resolve()
        if not mazoku.is_file():
            raise znn.BuildError(f"ZNN_MAZOKU_PATH does not exist: {mazoku}")
        sibling_key = mazoku.parent / "private_key"
        if sibling_key.is_file():
            return mazoku, sibling_key
        if PRIVATE_KEY.is_file():
            return mazoku, PRIVATE_KEY
        devkey_private = DEVKEY_DIR / "private_key"
        if devkey_private.is_file():
            return mazoku, devkey_private
        raise znn.BuildError(
            f"ZNN_MAZOKU_PATH={mazoku} has no matching private_key in "
            f"{mazoku.parent}, {PRIVATE_KEY}, or {DEVKEY_DIR}"
        )
    if PRIVATE_KEY.is_file():
        mazoku = SOURCE_DIR / "mazoku"
        if not mazoku.is_file():
            raise znn.BuildError(f"{mazoku.relative_to(ROOT)} is missing")
        return mazoku, PRIVATE_KEY
    devkey_private = DEVKEY_DIR / "private_key"
    devkey_mazoku = DEVKEY_DIR / "mazoku"
    if devkey_private.is_file() and devkey_mazoku.is_file():
        return devkey_mazoku, devkey_private
    raise znn.BuildError(
        "missing module/private_key and module/build/devkey; "
        "build daemon first or provide module/private_key"
    )


def copy_mazoku(stage):
    mazoku, _ = resolve_signing_keys()
    shutil.copy2(mazoku, stage / "mazoku")


def copy_webroot(stage):
    webroot = MODULE_DIR / "webroot"
    if not webroot.is_dir():
        print("webui: module/webroot is missing; the zip has no WebUI", flush=True)
        return
    for path in webroot.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(webroot)
        destination = stage / "webroot" / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, destination)


def required_artifacts(variant):
    artifacts = []
    missing_plugins = []
    for abi in znn.selected_abis(os.environ.get("ZNN_ABIS")):
        loader = Path(abi) / "libzn_loader.so"
        daemon = Path(abi) / "znnd"
        artifacts.append((znn.loader_output(variant) / loader, Path("lib") / loader))
        artifacts.append((znn.daemon_output(variant) / daemon, Path("bin") / daemon))

        plugins_dir = znn.loader_output(variant) / abi / "plugins"
        plugins = (
            sorted(plugins_dir.glob("libzn_*.so")) if plugins_dir.is_dir() else []
        )
        if not plugins and abi not in ("mips", "mips64"):
            missing_plugins.append(plugins_dir.relative_to(ROOT))
        for plugin in plugins:
            artifacts.append(
                (plugin, Path("lib") / abi / "plugins" / plugin.name)
            )

    missing = [
        source.relative_to(ROOT) for source, _ in artifacts if not source.is_file()
    ]
    missing.extend(missing_plugins)
    if missing:
        paths = "\n".join(f"  {path}" for path in missing)
        raise znn.BuildError(f"missing required {variant} artifacts:\n{paths}")
    return artifacts


def copy_kpm(stage, variant, no_kpm):
    if no_kpm:
        print("kpm: disabled, the zip will not contain znn.kpm", file=sys.stderr)
        return
    artifact = znn.kpm_output(variant) / "znn.kpm"
    if artifact.is_file():
        shutil.copy2(artifact, stage / "znn.kpm")
        print("kpm: packaging KernelPatch backend: znn.kpm", flush=True)
        return
    raise znn.BuildError(
        "znn.kpm was not built; build with a complete NDK or pass --no-kpm"
    )


def eligible_machikado_layouts(stage, packaged_abis=None):
    allowed = None if packaged_abis is None else set(packaged_abis)
    selected = {}
    for output, (abi, abi32, abi64) in MACHIKADO_LAYOUT.items():
        if allowed is not None and abi not in allowed:
            continue
        if not (stage / f"bin/{abi}/znnd").is_file():
            continue
        if not (stage / f"lib/{abi64}/libzn_loader.so").is_file():
            continue
        if abi == abi32 and not (stage / f"lib/{abi32}/libzn_loader.so").is_file():
            continue
        selected[output] = (abi, abi32, abi64)
    if not selected:
        raise znn.BuildError("no machikado layouts match the packaged ABIs in stage")
    return selected


def sign_stage(stage, packaged_abis=None):
    _, private_key = resolve_signing_keys()
    layouts = eligible_machikado_layouts(stage, packaged_abis)

    lines = []
    for output, (abi, abi32, abi64) in layouts.items():
        entries = [
            ("module.prop.orig", "module.prop"),
            ("post-fs-data.sh", "post-fs-data.sh"),
            ("late-load.sh", "late-load.sh"),
            ("emulated-soft-reboot.sh", "emulated-soft-reboot.sh"),
            ("bugreport.sh", "bugreport.sh"),
            ("sepolicy.rule", "sepolicy.rule"),
            ("uninstall.sh", "uninstall.sh"),
            ("mazoku", "mazoku"),
            ("bin/znnd", f"bin/{abi}/znnd"),
            ("lib/libzn_loader.so", f"lib/{abi32}/libzn_loader.so"),
            ("lib64/libzn_loader.so", f"lib/{abi64}/libzn_loader.so"),
        ]
        if abi != abi32:
            entries.append(("bin/znnd32", f"bin/{abi32}/znnd"))
        if output == "machikado.arm64":
            entries.append(("znn.kpm", "znn.kpm"))
        for target, source in entries:
            if not (stage / source).is_file():
                continue
            lines.append(f"{output}\t{target}\t{source}")
        for target_prefix, plugin_abi in (
            ("lib/plugins", abi32),
            ("lib64/plugins", abi64),
        ):
            plugin_dir = stage / "lib" / plugin_abi / "plugins"
            if not plugin_dir.is_dir():
                continue
            for plugin in sorted(plugin_dir.glob("*.so")):
                if plugin.is_file():
                    source_rel = plugin.relative_to(stage).as_posix()
                    lines.append(
                        f"{output}\t{target_prefix}/{plugin.name}\t{source_rel}"
                    )
        webroot = stage / "webroot"
        if webroot.is_dir():
            for path in sorted(webroot.rglob("*")):
                if path.is_file():
                    relative = path.relative_to(stage).as_posix()
                    lines.append(f"{output}\t{relative}\t{relative}")

    jobs_file = MODULE_DIR / "build" / "sign-jobs.txt"
    jobs_file.parent.mkdir(parents=True, exist_ok=True)
    jobs_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    staged_mazoku = stage / "mazoku"
    if not staged_mazoku.is_file():
        raise znn.BuildError("staged mazoku is missing before signing")
    mazoku_bytes = staged_mazoku.read_bytes()
    if len(mazoku_bytes) != 96:
        raise znn.BuildError(
            f"staged mazoku must be 96 bytes, found {len(mazoku_bytes)}"
        )
    private_key_bytes = private_key.read_bytes()
    if len(private_key_bytes) != 64:
        raise znn.BuildError(
            f"private key {private_key} must be 64 bytes, found {len(private_key_bytes)}"
        )
    expected_member_pk = private_key_bytes[32:64]
    expected_org_pk = mazoku_bytes[64:96]

    environment = os.environ.copy()
    environment["CARGO_TARGET_DIR"] = str(MODULE_DIR / "build" / "sign-target")
    znn.run(
        [
            "cargo",
            "run",
            "--quiet",
            "--release",
            "--locked",
            "--manifest-path",
            str(SIGNER),
            "--",
            str(stage),
            str(private_key),
            str(jobs_file),
            str(staged_mazoku),
            znn.MODULE_ID,
        ],
        cwd=ROOT,
        env=environment,
        prefix="sign",
    )
    for name in layouts:
        path = stage / name
        if not path.is_file() or path.stat().st_size != 96:
            raise znn.BuildError(f"signer produced no valid {name}")
        blob = path.read_bytes()
        if blob[64:96] != expected_member_pk:
            raise znn.BuildError(
                f"{name} embedded public key does not match {private_key}"
            )
    checked_daemons = set()
    for abi, abi32, _ in layouts.values():
        for daemon_abi in (abi, abi32):
            daemon_rel = Path("bin") / daemon_abi / "znnd"
            daemon_path = stage / daemon_rel
            if daemon_rel in checked_daemons or not daemon_path.is_file():
                continue
            checked_daemons.add(daemon_rel)
            if expected_org_pk not in daemon_path.read_bytes():
                raise znn.BuildError(
                    f"{daemon_rel.as_posix()} does not contain the ORG_PUBLIC_KEY "
                    "from staged mazoku; rebuild daemon with matching ZNN_MAZOKU_PATH"
                )


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_checksums(stage):
    files = sorted(path for path in stage.rglob("*") if path.is_file())
    for path in files:
        path.with_name(path.name + ".sha256").write_text(sha256(path), encoding="ascii")
    print(f"checksums: wrote {len(files)} sha256 files", flush=True)


def xz_options(settings):
    if settings.profile == znn.optimize.PROFILE_NONE:
        return ["-mx=9", "-mm=XZ"]
    return [f"-mx={settings.xz_level}", "-mm=XZ"]


def build_zip(stage, archive, sevenzip_path):
    settings = znn.optimize.from_environment()
    threshold = (
        znn.XZ_MIN_ENTRY_SIZE
        if settings.profile == znn.optimize.PROFILE_NONE
        else settings.xz_threshold
    )
    files = sorted(
        path.relative_to(stage).as_posix() for path in stage.rglob("*") if path.is_file()
    )
    deflated = [
        name
        for name in files
        if (stage / name).stat().st_size < threshold
    ]
    xz = [
        name
        for name in files
        if (stage / name).stat().st_size >= threshold
    ]

    for method, members in (("Deflate", deflated), ("XZ", xz)):
        if not members:
            continue
        options = xz_options(settings) if method == "XZ" else ["-mm=Deflate", "-mx=9"]
        znn.run(
            [
                sevenzip_path,
                "a",
                "-tzip",
                *options,
                "-bso0",
                "-bsp0",
                str(archive),
                *members,
            ],
            cwd=stage,
            prefix="zip",
        )

    if not archive.is_file():
        raise znn.BuildError(f"7-Zip produced no archive at {archive}")
    print(
        f"{archive.name}: {archive.stat().st_size} bytes "
        f"({len(xz)} xz + {len(deflated)} deflate entries)",
        flush=True,
    )


def archive_load_alignment(archive, abis, entries, sevenzip):
    members = {}
    for abi in abis:
        plugin_prefix = f"lib/{abi}/plugins/"
        plugins = sorted(
            entry
            for entry in entries
            if entry.startswith(plugin_prefix) and entry.endswith(".so")
        )
        members[abi] = (f"bin/{abi}/znnd", f"lib/{abi}/libzn_loader.so", *plugins)
    if not members:
        return {}
    with tempfile.TemporaryDirectory() as directory:
        paths = [name for group in members.values() for name in group]
        znn.run(
            [
                znn.seven_zip(sevenzip), "x", "-tzip", "-y", "-bso0", "-bsp0",
                archive.resolve(), *paths,
            ],
            cwd=directory,
            prefix="alignment",
        )
        return {
            abi: {
                Path(name).name: load_segments_aligned_16k(Path(directory) / name)
                for name in group
            }
            for abi, group in members.items()
        }


def write_compatibility_manifest(archive, sevenzip=None):
    try:
        with zipfile.ZipFile(archive) as package_zip:
            entries = set(package_zip.namelist())
    except zipfile.BadZipFile as error:
        raise znn.BuildError(f"invalid output ZIP {archive.name}: {error}") from error
    abis = [
        abi
        for abi in znn.ANDROID_ABIS
        if f"bin/{abi}/znnd" in entries and f"lib/{abi}/libzn_loader.so" in entries
    ]
    manifest = {
        "archive": archive.name,
        "sha256": sha256(archive),
        "packagedAbis": abis,
        "elfLoadAligned16KiB": archive_load_alignment(
            archive, abis, entries, sevenzip
        ),
        "minSdk": znn.ANDROID_MIN_SDK,
        "webui": "webroot/index.html" in entries,
        "kpm": "znn.kpm" in entries,
    }
    path = archive.with_suffix(".compat.json")
    write_text(path, json.dumps(manifest, indent=2) + "\n")
    return path


def write_symbol_archive(output, stage, artifacts, variant):
    _ = variant
    ndk = znn.ndk_dir()
    build_ids = {}
    with tempfile.TemporaryDirectory(dir=output.parent) as directory, zipfile.ZipFile(
        output, "w", compression=zipfile.ZIP_DEFLATED
    ) as symbols:
        for index, (source, relative) in enumerate(artifacts):
            debug = source.with_name(source.name + ".dbg")
            if not debug.is_file():
                raise znn.BuildError(
                    f"missing debug symbols for {relative}: rebuild with --split-debug-symbols"
                )
            name = relative.as_posix() + ".dbg"
            snapshot = Path(directory) / f"{index}_{debug.name}"
            shutil.copy2(debug, snapshot)
            build_ids[name] = validate_pair(stage / relative, snapshot, ndk)
            symbols.write(snapshot, name)
        symbols.writestr("build-ids.json", json.dumps(build_ids, indent=2) + "\n")


def package(variant, no_kpm, sevenzip=None):
    packaged_abis = znn.selected_abis(os.environ.get("ZNN_ABIS"))
    artifacts = required_artifacts(variant)
    stage = STAGE_ROOT / variant
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(parents=True)

    copy_source_tree(stage)
    copy_mazoku(stage)
    expand_module_prop(stage, variant)
    expand_scripts(stage, variant)
    copy_webroot(stage)
    prepare_licenses(stage)
    for source, relative in artifacts:
        destination = stage / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
    copy_kpm(stage, variant, no_kpm)
    sign_stage(stage, packaged_abis)
    write_checksums(stage)
    archive = znn.zip_path(variant)
    archive.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=archive.parent) as directory:
        built = Path(directory) / archive.name
        symbols = built.with_suffix(".symbols.zip")
        split = os.environ.get("ZNN_SPLIT_DEBUG_SYMBOLS") == "1"
        if split:
            write_symbol_archive(symbols, stage, artifacts, variant)
        build_zip(stage, built, znn.seven_zip(sevenzip))
        manifest = write_compatibility_manifest(built, sevenzip)
        destination = archive.with_name(manifest.name)
        destination.unlink(missing_ok=True)
        symbol_destination = archive.with_name(symbols.name)
        symbol_destination.unlink(missing_ok=True)
        built.replace(archive)
        if split:
            symbols.replace(symbol_destination)
        manifest.replace(destination)
    if split:
        print(f"debug symbols: {symbol_destination.name}", flush=True)
    print(f"compatibility manifest: {destination.name}", flush=True)
    return archive


def push(variant):
    archive = znn.zip_path(variant)
    if not archive.is_file():
        raise znn.BuildError(f"{archive.relative_to(ROOT)} does not exist; build it first")
    znn.run(["adb", "push", str(archive), "/data/local/tmp"], prefix="adb")
    return archive


def install_ksu(variant):
    archive = push(variant)
    remote = f"/data/local/tmp/{archive.name}"
    znn.run(
        [
            "adb",
            "shell",
            f"echo '/data/adb/ksud module install {remote}' > /data/local/tmp/install.sh",
        ],
        prefix="adb",
    )
    znn.run(
        ["adb", "shell", "chmod", "755", "/data/local/tmp/install.sh"],
        prefix="adb",
    )
    znn.run(
        ["adb", "shell", "su", "-c", "/data/local/tmp/install.sh"],
        prefix="adb",
    )


def install_magisk(variant):
    archive = push(variant)
    remote = f"/data/local/tmp/{archive.name}"
    znn.run(
        ["adb", "shell", "su", "-M", "-c", f"magisk --install-module {remote}"],
        prefix="adb",
    )


def reboot():
    znn.run(["adb", "reboot"], prefix="adb")


def parse_arguments(argv):
    parser = argparse.ArgumentParser(prog="module/build.py")
    subparsers = parser.add_subparsers(dest="command", required=True)

    package_parser = subparsers.add_parser("package")
    package_parser.add_argument("variant", choices=znn.VARIANTS)
    package_parser.add_argument("--no-kpm", action="store_true")
    package_parser.add_argument("--sevenzip", default=None)

    for name in (
        "push",
        "install-ksu",
        "install-magisk",
        "install-ksu-reboot",
        "install-magisk-reboot",
    ):
        command_parser = subparsers.add_parser(name)
        command_parser.add_argument("variant", choices=znn.VARIANTS)
    return parser.parse_args(argv)


def main(argv=None):
    options = parse_arguments(argv)
    if options.command == "package":
        package(options.variant, options.no_kpm, options.sevenzip)
    elif options.command == "push":
        push(options.variant)
    elif options.command == "install-ksu":
        install_ksu(options.variant)
    elif options.command == "install-magisk":
        install_magisk(options.variant)
    elif options.command == "install-ksu-reboot":
        install_ksu(options.variant)
        reboot()
    elif options.command == "install-magisk-reboot":
        install_magisk(options.variant)
        reboot()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except znn.BuildError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
