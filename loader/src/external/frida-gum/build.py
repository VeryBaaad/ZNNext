#!/usr/bin/env python3

import argparse
import errno
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path


def parseArgs():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--deps", type=Path, required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--build-machine", required=True)
    parser.add_argument("--ndk", type=Path, required=True)
    parser.add_argument("--cflags", default="")
    parser.add_argument("--jobs", type=int, default=0)
    parser.add_argument("--ninja", type=Path, required=True)
    parser.add_argument("--strip", type=Path, required=True)
    return parser.parse_args()


def run(argv, cwd=None, env=None):
    print("+ " + " ".join(str(item) for item in argv), flush=True)
    subprocess.run([str(item) for item in argv], cwd=cwd, env=env, check=True)


def lockDirectory(path):
    path.mkdir(parents=True, exist_ok=True)
    handle = open(path / ".znn-frida-gum.lock", "a+")
    try:
        try:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            unlock = lambda: fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except ImportError:
            import msvcrt

            while True:
                try:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError as err:
                    if err.errno not in (errno.EACCES, errno.EDEADLK):
                        raise
                    time.sleep(0.25)

            def unlock():
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)

        return handle, unlock
    except BaseException:
        handle.close()
        raise


def syncDependencies(source, deps, host, buildMachine):
    depsScript = source / "releng" / "deps.py"
    toolchainMachine = (
        "windows-x86"
        if buildMachine in ("windows-x86", "windows-x86_64")
        else buildMachine
    )
    buildSdkMachine = (
        f"{buildMachine}-mt"
        if buildMachine.startswith("windows-") and buildMachine.count("-") == 1
        else buildMachine
    )
    run(
        [
            sys.executable,
            depsScript,
            "sync",
            "toolchain",
            toolchainMachine,
            deps / f"toolchain-{toolchainMachine}",
        ]
    )
    run(
        [
            sys.executable,
            depsScript,
            "sync",
            "sdk",
            buildSdkMachine,
            deps / f"sdk-{buildSdkMachine}",
        ]
    )
    run(
        [
            sys.executable,
            depsScript,
            "sync",
            "sdk",
            host,
            deps / f"sdk-{host}",
        ]
    )


def write_legacy_ndk_override(real_ndk, host, cflags, build_dir):
    if host != "android-arm":
        return None

    host_tag = (
        "darwin-x86_64"
        if sys.platform == "darwin"
        else ("windows-x86_64" if sys.platform == "win32" else "linux-x86_64")
    )
    exe = ".exe" if sys.platform == "win32" else ""
    prefix = "arm-linux-androideabi"
    llvm_bin = real_ndk / "toolchains" / "llvm" / "prebuilt" / host_tag / "bin"
    gcc_root = (
        real_ndk / "toolchains" / f"{prefix}-4.9" / "prebuilt" / host_tag
    )
    gcc_bin = gcc_root / "bin"
    sysroot_headers = real_ndk / "sysroot"
    platform_sysroot = real_ndk / "platforms" / "android-21" / "arch-arm"
    libcxx_inc = real_ndk / "sources" / "cxx-stl" / "llvm-libc++" / "include"
    support_inc = real_ndk / "sources" / "android" / "support" / "include"
    libcxxabi_inc = (
        real_ndk / "sources" / "cxx-stl" / "llvm-libc++abi" / "include"
    )
    libcxx_libdir = (
        real_ndk / "sources" / "cxx-stl" / "llvm-libc++" / "libs" / "armeabi"
    )

    extra_tokens = shlex.split(cflags.replace("\\", "/")) if cflags else []
    common_flags = [
        "--target=armv5te-none-linux-androideabi",
        f"--gcc-toolchain={gcc_root.as_posix()}",
        f"-B{gcc_bin.as_posix()}",
        "-D__ANDROID_API__=21",
        "-fno-integrated-as",
    ]
    compile_flags = [
        f"--sysroot={sysroot_headers.as_posix()}",
        "-isystem",
        (sysroot_headers / "usr" / "include" / prefix).as_posix(),
        *extra_tokens,
    ]
    cxx_compile_flags = [
        "-isystem",
        libcxx_inc.as_posix(),
        "-isystem",
        support_inc.as_posix(),
        "-isystem",
        libcxxabi_inc.as_posix(),
    ]
    link_flags = [
        f"--sysroot={platform_sysroot.as_posix()}",
        f"-L{libcxx_libdir.as_posix()}",
        "-Wl,-z,relro",
        "-Wl,-z,noexecstack",
        "-Wl,--gc-sections",
        "-Qunused-arguments",
    ]
    cxx_link_flags = [
        "-lc++_static",
        "-lc++abi",
        "-landroid_support",
        "-lunwind",
        "-latomic",
        "-lm",
    ]

    helper_dir = build_dir / "znn-releng"
    helper_dir.mkdir(parents=True, exist_ok=True)
    objcopy_bin = str(gcc_bin / f"{prefix}-objcopy{exe}")
    if sys.platform == "win32":
        objcopy_wrap = helper_dir / "znn_objcopy_wrap.py"
        objcopy_wrap.write_text(
            textwrap.dedent(
                """\
                import ctypes
                import os
                import subprocess
                import sys
                import tempfile

                def read_shared_win32(path: str) -> bytes:
                    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                    kernel32.CreateFileW.argtypes = [
                        ctypes.c_wchar_p,
                        ctypes.c_uint32,
                        ctypes.c_uint32,
                        ctypes.c_void_p,
                        ctypes.c_uint32,
                        ctypes.c_uint32,
                        ctypes.c_void_p,
                    ]
                    kernel32.CreateFileW.restype = ctypes.c_void_p
                    kernel32.ReadFile.argtypes = [
                        ctypes.c_void_p,
                        ctypes.c_void_p,
                        ctypes.c_uint32,
                        ctypes.POINTER(ctypes.c_ulong),
                        ctypes.c_void_p,
                    ]
                    kernel32.ReadFile.restype = ctypes.c_int
                    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
                    kernel32.CloseHandle.restype = ctypes.c_int
                    GENERIC_READ = 0x80000000
                    SHARE_ALL = 0x00000001 | 0x00000002 | 0x00000004
                    OPEN_EXISTING = 3
                    INVALID_HANDLE = ctypes.c_void_p(-1).value
                    handle = kernel32.CreateFileW(
                        path,
                        GENERIC_READ,
                        SHARE_ALL,
                        None,
                        OPEN_EXISTING,
                        0,
                        None,
                    )
                    if handle is None or handle == INVALID_HANDLE:
                        err = ctypes.get_last_error()
                        raise ctypes.WinError(err)
                    try:
                        chunks = []
                        buf = ctypes.create_string_buffer(65536)
                        read_bytes = ctypes.c_ulong(0)
                        while True:
                            ok = kernel32.ReadFile(
                                ctypes.c_void_p(handle),
                                buf,
                                len(buf),
                                ctypes.byref(read_bytes),
                                None,
                            )
                            if not ok:
                                err = ctypes.get_last_error()
                                raise ctypes.WinError(err)
                            if read_bytes.value == 0:
                                break
                            chunks.append(buf.raw[: read_bytes.value])
                        return b"".join(chunks)
                    finally:
                        kernel32.CloseHandle(ctypes.c_void_p(handle))

                def main() -> int:
                    real_objcopy = sys.argv[1]
                    args = list(sys.argv[2:])
                    cleanup = []
                    try:
                        for i, arg in enumerate(args):
                            if arg.startswith("--redefine-syms="):
                                src = arg.split("=", 1)[1]
                                data = read_shared_win32(src)
                                fd, copy_path = tempfile.mkstemp(prefix="znn_syms_")
                                cleanup.append(copy_path)
                                with os.fdopen(fd, "wb") as f:
                                    f.write(data)
                                args[i] = f"--redefine-syms={copy_path}"
                        return subprocess.call([real_objcopy, *args])
                    finally:
                        for p in cleanup:
                            try:
                                os.unlink(p)
                            except OSError:
                                pass

                if __name__ == "__main__":
                    sys.exit(main())
                """
            ),
            encoding="utf-8",
        )
        objcopy_cmd = helper_dir / "znn_objcopy_wrap.cmd"
        with objcopy_cmd.open("w", encoding="utf-8", newline="") as f:
            f.write(
                "@echo off\r\n"
                f'"{_cmd_escape(sys.executable)}" "{_cmd_escape(objcopy_wrap)}" "{_cmd_escape(objcopy_bin)}" %*\r\n'
            )
        objcopy_argv = [str(objcopy_cmd)]
    else:
        objcopy_argv = [objcopy_bin]

    binaries_map = {
        "c": ([str(llvm_bin / f"clang{exe}")], True),
        "cpp": ([str(llvm_bin / f"clang++{exe}")], True),
        "ar": ([str(gcc_bin / f"{prefix}-ar{exe}")], False),
        "nm": ([str(gcc_bin / f"{prefix}-nm{exe}")], False),
        "ranlib": ([str(gcc_bin / f"{prefix}-ranlib{exe}")], False),
        "strip": ([str(gcc_bin / f"{prefix}-strip{exe}"), "--strip-all"], False),
        "readelf": ([str(gcc_bin / f"{prefix}-readelf{exe}")], False),
        "objcopy": (objcopy_argv, False),
        "objdump": ([str(gcc_bin / f"{prefix}-objdump{exe}")], False),
    }

    payload = {
        "binaries": binaries_map,
        "common_flags": common_flags,
        "compile_flags": compile_flags,
        "cxx_compile_flags": cxx_compile_flags,
        "link_flags": link_flags,
        "cxx_link_flags": cxx_link_flags,
    }
    (helper_dir / "znn_legacy_ndk.json").write_text(
        json.dumps(payload, indent=2), encoding="utf-8"
    )
    (helper_dir / "znn_legacy_ndk.py").write_text(
        textwrap.dedent(
            """\
            import json
            from pathlib import Path
            from releng import env_android
            from releng.machine_file import strv_to_meson

            def install(config_path: str) -> None:
                spec = json.loads(Path(config_path).read_text(encoding="utf-8"))

                def custom_init(machine, build_machine, is_cross_build, environ,
                                toolchain_prefix, sdk_prefix, call_selected_meson,
                                config, outpath, outenv, outdir, apple_min_os=None):
                    if not is_cross_build:
                        return env_android._orig_init(
                            machine, build_machine, is_cross_build, environ,
                            toolchain_prefix, sdk_prefix, call_selected_meson,
                            config, outpath, outenv, outdir, apple_min_os)
                    binaries = config["binaries"]
                    for ident, (argv, add_common) in spec["binaries"].items():
                        raw = strv_to_meson(argv)
                        if add_common:
                            raw += " + common_flags"
                        binaries[ident] = raw

                    c_like = ["-DANDROID", "-ffunction-sections", "-fdata-sections"]
                    constants = config["constants"]
                    constants["common_flags"] = strv_to_meson(spec["common_flags"])
                    constants["c_like_flags"] = strv_to_meson(c_like)
                    constants["linker_flags"] = strv_to_meson(spec["link_flags"])
                    constants["cxx_like_flags"] = strv_to_meson(spec["cxx_compile_flags"])
                    constants["cxx_link_flags"] = strv_to_meson(spec["cxx_link_flags"])

                    opts = config["built-in options"]
                    opts["c_args"] = "c_like_flags + " + strv_to_meson(spec["compile_flags"])
                    opts["cpp_args"] = "c_like_flags + cxx_like_flags + " + strv_to_meson(spec["compile_flags"])
                    opts["c_link_args"] = "linker_flags"
                    opts["cpp_link_args"] = "linker_flags + cxx_link_flags"
                    opts["b_lundef"] = "true"

                env_android._orig_init = env_android.init_machine_config
                env_android.init_machine_config = custom_init
            """
        ),
        encoding="utf-8",
    )
    return helper_dir, helper_dir / "znn_legacy_ndk.json"


def ndk_major(ndk):
    properties = ndk / "source.properties"
    for line in properties.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("Pkg.Revision"):
            return int(line.split("=", 1)[1].strip().split(".")[0])
    return 0


def _cmd_escape(value):
    return str(value).replace("%", "%%")


def write_windows_shlex_override(build):
    helper_dir = build / "znn-releng"
    helper_dir.mkdir(parents=True, exist_ok=True)
    (helper_dir / "sitecustomize.py").write_text(
        textwrap.dedent(
            """\
            import os
            import re
            import shlex

            if os.name == "nt":
                _orig_split = shlex.split
                _WIN_PATH_RE = re.compile(r"(?:^|[\\s=\\\"'-]|-[ILB])[A-Za-z]:\\\\")
                _WIN_DQUOTE_PATH_RE = re.compile(r'(?<!\\\\)"([A-Za-z]:\\\\[^"]*)"')
                _WIN_SQUOTE_PATH_RE = re.compile(r"(?<!\\\\)'([A-Za-z]:\\\\[^']*)'")
                _WIN_BARE_PATH_RE = re.compile(
                    r"[A-Za-z]:\\\\(?:[^\\s\\\"'\\\\]|\\\\(?![\\s\\\"']))*"
                )

                def _win_shlex_split(s, comments=False, posix=True):
                    if posix and isinstance(s, str) and _WIN_PATH_RE.search(s):
                        s = s.replace("\\\\\\r\\n", " ").replace("\\\\\\n", " ")
                        s = _WIN_DQUOTE_PATH_RE.sub(
                            lambda m: '"' + m.group(1).replace("\\\\", "/") + '"', s
                        )
                        s = _WIN_SQUOTE_PATH_RE.sub(
                            lambda m: "'" + m.group(1).replace("\\\\", "/") + "'", s
                        )
                        s = _WIN_BARE_PATH_RE.sub(
                            lambda m: m.group(0).replace("\\\\", "/"), s
                        )
                    return _orig_split(s, comments=comments, posix=posix)

                shlex.split = _win_shlex_split
            """
        ),
        encoding="utf-8",
    )
    return helper_dir


def detectWindowsMsvc():
    if sys.platform != "win32":
        return None
    base = os.environ.get("ProgramFiles(x86)") or os.environ.get("ProgramFiles")
    if not base:
        return None
    vswhere = (
        Path(base) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    )
    if not vswhere.is_file():
        return None
    result = subprocess.run(
        [
            str(vswhere),
            "-sort",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    install_paths = [
        Path(line.strip()) for line in result.stdout.splitlines() if line.strip()
    ]
    if not install_paths:
        return None

    candidates = [
        ("Hostx64", "x64", "windows-x86_64", "x64", "vcvars64.bat"),
        ("Hostx86", "x86", "windows-x86", "x86", "vcvars32.bat"),
        ("Hostx64", "x86", "windows-x86", "x64", "vcvarsamd64_x86.bat"),
        ("Hostx86", "x64", "windows-x86_64", "x86", "vcvarsx86_amd64.bat"),
    ]
    vs_dir = None
    selected_msvc_dir = None
    selected = None
    for candidate_vs in install_paths:
        def _ver_key(p):
            parts = []
            for part in p.name.split("."):
                parts.append(int(part) if part.isdigit() else -1)
            return tuple(parts)

        msvc_versions = sorted(
            (candidate_vs / "VC" / "Tools" / "MSVC").glob("*.*.*"),
            key=_ver_key,
            reverse=True,
        )
        for msvc_dir in msvc_versions:
            for host_dir, tgt_dir, build_machine, msvc_host, vcvars_name in candidates:
                if (msvc_dir / "bin" / host_dir / tgt_dir / "cl.exe").is_file():
                    vs_dir = candidate_vs
                    selected_msvc_dir = msvc_dir
                    selected = (build_machine, msvc_host, vcvars_name)
                    break
            if selected is not None:
                break
        if selected is not None:
            break
    if vs_dir is None or selected is None or selected_msvc_dir is None:
        return None

    build_machine, msvc_host, vcvars_name = selected
    vcvars = vs_dir / "VC" / "Auxiliary" / "Build" / vcvars_name
    vc_env = {}
    if vcvars.is_file():
        fd, temp_cmd = tempfile.mkstemp(prefix="znn_vcvars_", suffix=".cmd")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\r\n") as f:
                f.write("@echo off\n")
                f.write("chcp 65001 >nul\n")
                f.write(f'call "{_cmd_escape(vcvars)}" >nul\n')
                f.write("if errorlevel 1 exit /b %errorlevel%\n")
                f.write(
                    f'"{_cmd_escape(sys.executable)}" -c '
                    '"import json, os; print(json.dumps(dict(os.environ)))"\n'
                )
            proc = subprocess.run(
                ["cmd.exe", "/d", "/c", temp_cmd],
                capture_output=True,
                text=True,
                check=False,
            )
        finally:
            try:
                os.unlink(temp_cmd)
            except OSError:
                pass
        if proc.returncode != 0:
            raise SystemExit(
                f"error: {vcvars} exited with code {proc.returncode}: {proc.stderr.strip()}"
            )
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        if lines:
            try:
                raw_env = json.loads(lines[-1])
                if isinstance(raw_env, dict):
                    vc_env = {k.upper(): v for k, v in raw_env.items()}
            except json.JSONDecodeError as err:
                raise SystemExit(
                    f"error: failed to parse vcvars environment JSON: {err}"
                ) from err
    if not vc_env:
        raise SystemExit(f"error: failed to capture MSVC environment from {vcvars}")
    return vs_dir, build_machine, msvc_host, vc_env, selected_msvc_dir


def configure(
    source, build, deps, host, effective_build_machine, ndk, cflags, win_msvc=None
):
    environment = os.environ.copy()
    real_ndk = ndk
    ndk_rev = ndk_major(ndk)
    legacy = ndk_rev < 17
    legacy_override = None
    if legacy:
        legacy_override = write_legacy_ndk_override(real_ndk, host, cflags, build)
    environment["ANDROID_NDK_ROOT"] = str(ndk)
    if cflags and not legacy:
        posix_cflags = cflags.replace("\\", "/")
        environment["CFLAGS"] = posix_cflags
        environment["CXXFLAGS"] = posix_cflags
        environment["LDFLAGS"] = posix_cflags
    environment["FRIDA_DEPS"] = str(deps)

    bootstrap = (
        "import sys; sys.path.insert(0, sys.argv[1]); "
        f"from releng import env_android; env_android.NDK_REQUIRED = {ndk_rev}; "
    )
    extra_configure_args = [f"--build={effective_build_machine}"]
    if sys.platform == "win32":
        shlex_helper_dir = write_windows_shlex_override(build)
        existing_py = environment.get("PYTHONPATH", "")
        environment["PYTHONPATH"] = (
            f"{shlex_helper_dir}{os.pathsep}{existing_py}"
            if existing_py
            else str(shlex_helper_dir)
        )
        host_bin = build / "host-bin"
        host_bin.mkdir(parents=True, exist_ok=True)
        py_exe_cmd = _cmd_escape(sys.executable)
        (host_bin / "python3.cmd").write_text(
            f'@echo off\r\nchcp 65001 >nul\r\n"{py_exe_cmd}" %*\r\n',
            encoding="utf-8",
            newline="",
        )
        base_path = environment.get("PATH", "")
        if win_msvc is not None:
            vs_dir, _msvc_bm, msvc_host, vc_env, msvc_dir = win_msvc
            for key in (
                "INCLUDE",
                "LIB",
                "LIBPATH",
                "VSINSTALLDIR",
                "VCINSTALLDIR",
                "WINDOWSSDKDIR",
                "WINDOWSSDKVERSION",
                "UCRTVERSION",
                "UNIVERSALCRTSDKDIR",
            ):
                value = vc_env.get(key)
                if value is not None:
                    environment[key] = value
            if "PATH" in vc_env:
                base_path = vc_env["PATH"]
            bootstrap += (
                "from pathlib import Path; from releng import winenv; "
                f"winenv.cached_msvs_dir = Path({repr(os.fspath(vs_dir))}); "
                f"winenv.cached_msvc_dir = Path({repr(os.fspath(msvc_dir))}); "
                f"winenv.msvc_host_platform = lambda bm: {repr(msvc_host)}; "
            )
        environment["PATH"] = f"{host_bin}{os.pathsep}{base_path}"
        extra_configure_args.append("--prefix=/usr/local")
    if legacy_override is not None:
        helper_dir, spec_json = legacy_override
        existing_py = environment.get("PYTHONPATH", "")
        environment["PYTHONPATH"] = (
            f"{helper_dir}{os.pathsep}{existing_py}"
            if existing_py
            else str(helper_dir)
        )
        bootstrap += (
            f"sys.path.insert(0, {repr(os.fspath(helper_dir))}); "
            f"import znn_legacy_ndk; znn_legacy_ndk.install({repr(os.fspath(spec_json))}); "
        )
    bootstrap += "from releng.meson_configure import main; main()"
    argv = [
        sys.executable,
        "-c",
        bootstrap,
        source,
        *extra_configure_args,
        f"--host={host}",
        "--enable-diet",
        "--disable-graft-tool",
        "--disable-tests",
        "--with-devkits=gum",
    ]
    run(argv, cwd=build, env=environment)
    return environment


def main():
    args = parseArgs()

    source = args.source.resolve()
    build = args.build.resolve()
    deps = args.deps.resolve()
    ndk = args.ndk.resolve()
    library = build / "gum" / "devkit" / "libfrida-gum.a"
    enums = build / "gum" / "gumenumtypes.h"

    if not (source / "releng" / "meson" / "meson.py").exists():
        raise SystemExit(
            "frida-gum's releng submodule is not initialized; run "
            "'git submodule update --init --recursive'"
        )
    if not (source / "releng" / "tomlkit").is_dir():
        raise SystemExit(
            "frida-gum's releng/tomlkit submodule is not initialized; run "
            "'git submodule update --init --recursive'"
        )
    if not (ndk / "source.properties").exists():
        raise SystemExit(f"invalid Android NDK: {ndk}")

    win_msvc = detectWindowsMsvc()
    if sys.platform == "win32" and win_msvc is None:
        raise SystemExit(
            "MSVC build tools were not found; Visual Studio C++ x86/x64 tools are required on Windows"
        )
    effective_build_machine = (
        win_msvc[1] if win_msvc is not None else args.build_machine
    )

    handle, unlock = lockDirectory(deps)
    try:
        syncDependencies(source, deps, args.host, effective_build_machine)
    finally:
        try:
            unlock()
        finally:
            handle.close()

    shutil.rmtree(build, ignore_errors=True)
    build.mkdir(parents=True, exist_ok=True)

    build_env = configure(
        source,
        build,
        deps,
        args.host,
        effective_build_machine,
        ndk,
        args.cflags,
        win_msvc=win_msvc,
    )
    ninja_argv = [args.ninja]
    if args.jobs > 0:
        ninja_argv.extend(["-j", str(args.jobs)])
    run(ninja_argv, cwd=build, env=build_env)
    if not library.exists():
        raise SystemExit(f"frida-gum build did not produce {library}")
    if not enums.exists():
        raise SystemExit(f"frida-gum build did not produce {enums}")

    try:
        run([args.strip, "--strip-debug", library])
    except subprocess.CalledProcessError:
        library.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    main()
