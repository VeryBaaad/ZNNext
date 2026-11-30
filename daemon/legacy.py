import errno
import inspect
import os
import re
import shlex
import shutil
import stat
import sys
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import build as znn

TARGET_DIR = ROOT / "daemon" / "targets"
LIBC_VERSIONS = ("0.2.185", "0.2.191")
NDK_MIN_SDK = znn.ANDROID_MIN_SDK


def _exe(name):
    return f"{name}.exe" if os.name == "nt" else name


def legacy_linker(ndk, abi, workdir):
    workdir.mkdir(parents=True, exist_ok=True)
    if abi == "armeabi":
        return _armv5_linker(ndk, workdir)
    return _mips_linker(ndk, abi, workdir)


def _lock_file(lock_path):
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(lock_path, "a+")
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
                    time.sleep(0.2)

            def unlock():
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)

        return handle, unlock
    except BaseException:
        handle.close()
        raise


_GETRANDOM_SOURCE = """#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <sys/syscall.h>
#include <unistd.h>

ssize_t getrandom(void *buffer, size_t length, unsigned int flags) {
    for (;;) {
        long result = syscall(SYS_getrandom, buffer, length, flags);
        if (result >= 0) return (ssize_t) result;
        if (errno == EINTR) continue;
        if (errno != ENOSYS) return -1;
        break;
    }
    int fd;
    do {
        fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    size_t total = 0;
    while (total < length) {
        ssize_t count = read(fd, (char *) buffer + total, length - total);
        if (count < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        if (count == 0) {
            close(fd);
            errno = EIO;
            return -1;
        }
        total += (size_t) count;
    }
    close(fd);
    return (ssize_t) total;
}
"""


def _compile_getrandom(cc, ar, ndk, abi, destination):
    source = destination.parent / "getrandom.c"
    source.write_text(_GETRANDOM_SOURCE, encoding="utf-8")
    object = destination.parent / f"getrandom-{abi}.o"
    header = {
        "armeabi": "arm-linux-androideabi",
        "mips": "mipsel-linux-android",
        "mips64": "mips64el-linux-android",
    }[abi]
    flags = [f"--sysroot={ndk / 'sysroot'}", f"-I{ndk / 'sysroot' / 'usr' / 'include' / header}"]
    if abi == "armeabi":
        flags += ["-march=armv5te", "-msoft-float"]
    elif abi == "mips":
        flags += ["-mips32r2", "-mfpxx", "-mno-odd-spreg"]
    elif abi == "mips64":
        flags += ["-mips64r6"]
    znn.run([cc, *flags, "-fPIC", "-c", source, "-o", object])
    znn.run([ar, "rcs", destination, object])


def _symlink_or_copy(source, destination):
    destination.unlink(missing_ok=True)
    try:
        destination.symlink_to(source)
    except OSError:
        shutil.copy2(source, destination)


def _cmd_escape(value):
    return str(value).replace("%", "%%")


def _ensure_getrandom(cc, ar, ndk, abi, destination):
    source = destination.parent / "getrandom.c"
    if destination.is_file() and source.is_file():
        try:
            if source.read_text(encoding="utf-8") == _GETRANDOM_SOURCE:
                return
        except OSError:
            pass
    _compile_getrandom(cc, ar, ndk, abi, destination)


def _armv5_linker(ndk, workdir):
    prefix = "arm-linux-androideabi"
    gcc_root = ndk / "toolchains" / f"{prefix}-4.9" / "prebuilt" / znn.host_tag()
    gcc = gcc_root / "bin" / _exe(f"{prefix}-gcc")
    ar = gcc_root / "bin" / _exe(f"{prefix}-ar")
    clang = ndk / "toolchains" / "llvm" / "prebuilt" / znn.host_tag() / "bin" / _exe("clang")
    ld = gcc_root / "bin" / _exe(f"{prefix}-ld")
    libs = workdir / "libs"
    libs.mkdir(parents=True, exist_ok=True)
    _ensure_getrandom(str(gcc), str(ar), ndk, "armeabi", libs / "libgetrandom-armeabi.a")
    sysroot = ndk / "platforms" / f"android-{NDK_MIN_SDK}" / "arch-arm"
    cxx_libs = ndk / "sources" / "cxx-stl" / "llvm-libc++" / "libs" / "armeabi"
    gcc_libs = gcc_root / "lib" / "gcc" / prefix / "4.9.x"
    if os.name == "nt":
        linker = workdir / "armv5te-linux-androideabi-clang.cmd"
        linker.write_text(
            "@echo off\r\n"
            "chcp 65001 >nul\r\n"
            f'"{_cmd_escape(clang)}" --target=armv5te-linux-androideabi{NDK_MIN_SDK} '
            f'"--sysroot={_cmd_escape(sysroot)}" "--gcc-toolchain={_cmd_escape(gcc_root)}" '
            f'"-fuse-ld={_cmd_escape(ld)}" '
            f'"-L{_cmd_escape(cxx_libs)}" "-L{_cmd_escape(libs)}" "-L{_cmd_escape(gcc_libs)}" '
            "%* -lgetrandom-armeabi\r\n",
            encoding="utf-8",
            newline="",
        )
        return linker
    linker = workdir / "armv5te-linux-androideabi-clang"
    linker.write_text(
        "#!/bin/sh\n"
        f"exec {shlex.quote(str(clang))} --target=armv5te-linux-androideabi{NDK_MIN_SDK} "
        f"{shlex.quote(f'--sysroot={sysroot}')} "
        f"{shlex.quote(f'--gcc-toolchain={gcc_root}')} {shlex.quote(f'-fuse-ld={ld}')} "
        f"{shlex.quote(f'-L{cxx_libs}')} "
        f"{shlex.quote(f'-L{libs}')} {shlex.quote(f'-L{gcc_libs}')} "
        '"$@" -lgetrandom-armeabi\n',
        encoding="utf-8",
    )
    linker.chmod(0o755)
    return linker


def _mips_linker(ndk, abi, workdir):
    prefix = "mipsel-linux-android" if abi == "mips" else "mips64el-linux-android"
    arch = "mips" if abi == "mips" else "mips64"
    gcc_root = ndk / "toolchains" / f"{prefix}-4.9" / "prebuilt" / znn.host_tag()
    gcc = gcc_root / "bin" / _exe(f"{prefix}-gcc")
    ar = gcc_root / "bin" / _exe(f"{prefix}-ar")
    clang = ndk / "toolchains" / "llvm" / "prebuilt" / znn.host_tag() / "bin" / _exe("clang")
    ld = gcc_root / "bin" / _exe(f"{prefix}-ld")
    libs = workdir / "libs"
    libs.mkdir(parents=True, exist_ok=True)
    gcc_base = gcc_root / "lib" / "gcc" / prefix / "4.9.x"
    gcc_libs = (gcc_base / "mips-r2") if abi == "mips" and (gcc_base / "mips-r2").is_dir() else gcc_base
    _symlink_or_copy(
        gcc_libs / "libgcc.a",
        libs / "libunwind.a",
    )
    _ensure_getrandom(str(gcc), str(ar), ndk, abi, libs / f"libgetrandom-{abi}.a")
    sysroot = ndk / "platforms" / f"android-{NDK_MIN_SDK}" / f"arch-{arch}"
    plat_libs = sysroot / "usr" / ("lib64" if abi == "mips64" else "lib")
    arch_flags = "-mips32r2 -mfpxx -mno-odd-spreg" if abi == "mips" else "-mips64r6"
    if os.name == "nt":
        linker = workdir / f"{prefix}-clang.cmd"
        linker.write_text(
            "@echo off\r\n"
            "chcp 65001 >nul\r\n"
            f'"{_cmd_escape(clang)}" --target={prefix}{NDK_MIN_SDK} {arch_flags} '
            f'"--sysroot={_cmd_escape(sysroot)}" "--gcc-toolchain={_cmd_escape(gcc_root)}" '
            f'"-fuse-ld={_cmd_escape(ld)}" '
            f'"-L{_cmd_escape(libs)}" "-L{_cmd_escape(gcc_libs)}" "-L{_cmd_escape(plat_libs)}" '
            f"%* -lgetrandom-{abi}\r\n",
            encoding="utf-8",
            newline="",
        )
        return linker
    linker = workdir / f"{prefix}-clang"
    linker.write_text(
        "#!/bin/sh\n"
        f"exec {shlex.quote(str(clang))} --target={prefix}{NDK_MIN_SDK} {arch_flags} "
        f"{shlex.quote(f'--sysroot={sysroot}')} {shlex.quote(f'--gcc-toolchain={gcc_root}')} "
        f"{shlex.quote(f'-fuse-ld={ld}')} "
        f"{shlex.quote(f'-L{libs}')} {shlex.quote(f'-L{gcc_libs}')} "
        f"{shlex.quote(f'-L{plat_libs}')} "
        f'"$@" -lgetrandom-{abi}\n',
        encoding="utf-8",
    )
    linker.chmod(0o755)
    return linker


def _libc_versions():
    sysroot = znn.run_capture(["rustc", "+nightly", "--print", "sysroot"]).strip()
    locks = [
        Path(sysroot) / "lib/rustlib/src/rust/library/Cargo.lock",
        ROOT / "daemon/Cargo.lock",
    ]
    versions = set()
    for lock in locks:
        if not lock.is_file():
            continue
        versions.update(
            re.findall(
                r'name = "libc"\nversion = "([^"]+)"',
                lock.read_text(encoding="utf-8"),
            )
        )
    return sorted(versions) or list(LIBC_VERSIONS)


def _is_junction(path):
    if os.name != "nt":
        return False
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is not None:
        return isjunction(path)
    try:
        st = os.lstat(path)
    except OSError:
        return False
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    mount_point = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
    if reparse_tag:
        return reparse_tag == mount_point
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attrs & reparse_attr) and not os.path.islink(path)


def _is_cargo_transient_file(filename):
    return (
        filename.startswith(".cargo-lock")
        or filename.startswith(".package-cache")
        or filename.endswith(".tmp")
        or filename.endswith(".lock")
    )


def _copy_file_retry(src_file, dst_file):
    for attempt in range(4):
        try:
            shutil.copy2(src_file, dst_file)
            return
        except FileNotFoundError:
            return
        except PermissionError:
            if attempt == 3:
                raise
            time.sleep(0.05 * (attempt + 1))


def _sync_registry_dir(source, target):
    if _is_junction(target):
        os.rmdir(target)
    elif target.is_symlink():
        target.unlink()
    if not source.exists():
        return
    target.mkdir(parents=True, exist_ok=True)
    for current, dirnames, filenames in os.walk(source):
        rel = Path(current).relative_to(source)
        dest_dir = target / rel
        dest_dir.mkdir(parents=True, exist_ok=True)
        for dirname in dirnames:
            (dest_dir / dirname).mkdir(exist_ok=True)
        for filename in filenames:
            if _is_cargo_transient_file(filename):
                continue
            src_file = Path(current) / filename
            dst_file = dest_dir / filename
            try:
                src_stat = src_file.stat()
            except FileNotFoundError:
                continue
            if not dst_file.exists():
                _copy_file_retry(src_file, dst_file)
                continue
            try:
                dst_stat = dst_file.stat()
            except FileNotFoundError:
                _copy_file_retry(src_file, dst_file)
                continue
            if src_stat.st_size != dst_stat.st_size or src_stat.st_mtime_ns > dst_stat.st_mtime_ns:
                _copy_file_retry(src_file, dst_file)


def prepare_cargo_home(workdir):
    cargo_home = workdir / "cargo-home"
    registry = cargo_home / "registry"
    raw_cargo_home = os.environ.get("CARGO_HOME", "").strip()
    real_home = Path(raw_cargo_home) if raw_cargo_home else (Path.home() / ".cargo")
    lock_file = workdir.parent / ".znn-legacy-cargo.lock"
    handle, unlock = _lock_file(lock_file)
    try:
        registry.mkdir(parents=True, exist_ok=True)
        source_root = registry / "src"
        source_root.mkdir(parents=True, exist_ok=True)
        for root_dir in (
            real_home / "registry" / "src",
            real_home / "registry" / "index",
            real_home / "registry" / "cache",
        ):
            if root_dir.is_dir():
                for index in root_dir.glob("*"):
                    if index.is_dir():
                        (source_root / index.name).mkdir(exist_ok=True)
        for version in _libc_versions():
            for crate in _extract_libc(version, source_root, real_home, workdir):
                patch_libc(crate)
        for name in ("index", "cache"):
            _sync_registry_dir(real_home / "registry" / name, registry / name)
    finally:
        try:
            unlock()
        finally:
            handle.close()
    return cargo_home


def _libc_archive(version, real_home, workdir):
    for cache in (real_home / "registry" / "cache").glob(f"*/libc-{version}.crate"):
        return cache
    fetch_dir = workdir / f"fetch-libc-{version}"
    manifest = fetch_dir / "Cargo.toml"
    src_dir = fetch_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "lib.rs").write_text("", encoding="utf-8")
    manifest.write_text(
        "[package]\n"
        f'name = "fetch-libc-{version.replace(".", "-")}"\n'
        'version = "0.0.0"\n'
        'edition = "2021"\n\n'
        "[dependencies]\n"
        f'libc = "={version}"\n',
        encoding="utf-8",
    )
    environment = os.environ.copy()
    environment["CARGO_HOME"] = str(real_home)
    znn.run(
        ["cargo", "+nightly", "fetch", "--manifest-path", manifest],
        env=environment,
    )
    for cache in (real_home / "registry" / "cache").glob(f"*/libc-{version}.crate"):
        return cache
    raise znn.BuildError(f"cannot fetch libc {version} for the MIPS build shim")


def _safe_extract_tar(package, dest_dir):
    dest_resolved = dest_dir.resolve()
    safe_members = []
    for member in package.getmembers():
        if not (member.isfile() or member.isdir()):
            raise znn.BuildError(
                f"unsafe tar entry type in crate archive: {member.name!r}"
            )
        member_path = Path(member.name)
        if member_path.is_absolute() or member_path.drive or ".." in member_path.parts:
            raise znn.BuildError(
                f"unsafe tar entry path in crate archive: {member.name!r}"
            )
        resolved = (dest_resolved / member_path).resolve()
        if resolved != dest_resolved and dest_resolved not in resolved.parents:
            raise znn.BuildError(
                f"tar entry escapes destination directory: {member.name!r}"
            )
        member.mode &= 0o755 if (member.isdir() or (member.mode & 0o100)) else 0o644
        safe_members.append(member)
    if "filter" in inspect.signature(package.extractall).parameters:
        filter_error = getattr(tarfile, "FilterError", ())
        try:
            package.extractall(dest_dir, members=safe_members, filter="data")
        except filter_error as error:
            raise znn.BuildError(
                f"unsafe tar entry in crate archive: {error}"
            ) from error
        return
    package.extractall(dest_dir, members=safe_members)


def _remove_path(path):
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    else:
        shutil.rmtree(path, ignore_errors=True)


def _extract_libc(version, source_root, real_home, workdir):
    name = f"libc-{version}"
    archive = _libc_archive(version, real_home, workdir)
    archive_index = source_root / archive.parent.name
    archive_index.mkdir(parents=True, exist_ok=True)
    indices = [p for p in source_root.iterdir() if p.is_dir()]
    if archive_index not in indices:
        indices.append(archive_index)
    extracted = []
    for index in indices:
        candidate = index / name
        marker = candidate / ".cargo-ok"
        if not marker.is_file():
            staging = index / f".{name}.tmp-{os.getpid()}"
            backup = index / f".{name}.old-{os.getpid()}"
            _remove_path(staging)
            _remove_path(backup)
            staging.mkdir(parents=True, exist_ok=True)
            try:
                with tarfile.open(archive, "r:gz") as package:
                    _safe_extract_tar(package, staging)
                staged_crate = staging / name
                if not staged_crate.is_dir():
                    raise znn.BuildError(
                        f"archive {archive} did not produce expected directory {name}"
                    )
                (staged_crate / ".cargo-ok").write_text('{"v":1}', encoding="utf-8")
                moved_existing = False
                if candidate.exists() or candidate.is_symlink():
                    candidate.replace(backup)
                    moved_existing = True
                try:
                    staged_crate.replace(candidate)
                except BaseException:
                    if moved_existing and (backup.exists() or backup.is_symlink()):
                        if not (candidate.exists() or candidate.is_symlink()):
                            try:
                                backup.replace(candidate)
                            except OSError:
                                pass
                    raise
                if moved_existing:
                    _remove_path(backup)
            finally:
                _remove_path(staging)
        if marker.is_file():
            extracted.append(candidate)
    return extracted


_ANDROID_MIPS_FCNTL_CONSTS = (
    "pub const O_APPEND:",
    "pub const O_CREAT:",
    "pub const O_EXCL:",
    "pub const O_NOCTTY:",
    "pub const O_NONBLOCK:",
    "pub const O_SYNC:",
    "pub const O_ASYNC:",
    "pub const O_NDELAY:",
    "pub const O_DSYNC:",
)

_ANDROID_B32_MIPS_STAT_TARGETS = (
    "pub type stat64 = stat;",
    "pub struct stat {",
    "pub struct stat64 {",
)

_MIPS32_STD_RAW_ARCH = """
#[cfg(target_arch = "mips")]
mod arch {
    use crate::os::raw::{c_long, c_longlong, c_uint, c_ulong, c_ulonglong};
    use crate::os::unix::raw::{gid_t, uid_t};

    #[stable(feature = "raw_ext", since = "1.1.0")]
    pub type dev_t = u32;
    #[stable(feature = "raw_ext", since = "1.1.0")]
    pub type mode_t = c_uint;

    #[stable(feature = "raw_ext", since = "1.1.0")]
    pub type blkcnt_t = c_ulong;
    #[stable(feature = "raw_ext", since = "1.1.0")]
    pub type blksize_t = c_ulong;
    #[stable(feature = "raw_ext", since = "1.1.0")]
    pub type ino_t = c_ulong;
    #[stable(feature = "raw_ext", since = "1.1.0")]
    pub type nlink_t = u32;
    #[stable(feature = "raw_ext", since = "1.1.0")]
    pub type off_t = i32;
    #[stable(feature = "raw_ext", since = "1.1.0")]
    pub type time_t = c_long;

    #[repr(C)]
    #[derive(Clone)]
    #[stable(feature = "raw_ext", since = "1.1.0")]
    pub struct stat {
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_dev: c_uint,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub __pad0: [c_uint; 3],
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_ino: c_ulonglong,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_mode: c_uint,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_nlink: nlink_t,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_uid: uid_t,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_gid: gid_t,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_rdev: c_uint,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub __pad1: [c_uint; 3],
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_size: c_longlong,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_atime: time_t,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_atime_nsec: c_long,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_mtime: time_t,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_mtime_nsec: c_long,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_ctime: time_t,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_ctime_nsec: c_long,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_blksize: c_uint,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub __pad2: c_uint,
        #[stable(feature = "raw_ext", since = "1.1.0")]
        pub st_blocks: c_ulonglong,
    }
}
"""


def _write_text_if_changed(path, text):
    if path.is_file():
        try:
            if path.read_text(encoding="utf-8") == text:
                return
        except OSError:
            pass
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    try:
        tmp.replace(path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _gate_lines_for_non_mips(text, targets, cfg_attr):
    lines = text.splitlines(keepends=True)
    out = []
    for line in lines:
        stripped = line.lstrip(" ")
        indent = line[: len(line) - len(stripped)]
        if any(stripped.startswith(target) for target in targets):
            prev = out[-1].strip() if out else ""
            if prev != cfg_attr:
                out.append(f"{indent}{cfg_attr}\n")
        out.append(line)
    return "".join(out)


def _mips_stat_block(arch):
    if arch == "mips":
        fields = (
            "        pub st_dev: c_uint,\n"
            "        __pad0: [c_uint; 3],\n"
            "        pub st_ino: c_ulonglong,\n"
            "        pub st_mode: c_uint,\n"
            "        pub st_nlink: crate::nlink_t,\n"
            "        pub st_uid: crate::uid_t,\n"
            "        pub st_gid: crate::gid_t,\n"
            "        pub st_rdev: c_uint,\n"
            "        __pad1: [c_uint; 3],\n"
            "        pub st_size: c_longlong,\n"
            "        pub st_atime: crate::time_t,\n"
            "        pub st_atime_nsec: c_long,\n"
            "        pub st_mtime: crate::time_t,\n"
            "        pub st_mtime_nsec: c_long,\n"
            "        pub st_ctime: crate::time_t,\n"
            "        pub st_ctime_nsec: c_long,\n"
            "        pub st_blksize: c_uint,\n"
            "        __pad2: c_uint,\n"
            "        pub st_blocks: c_ulonglong,\n"
        )
    else:
        fields = (
            "        pub st_dev: crate::dev_t,\n"
            "        pub st_ino: crate::ino_t,\n"
            "        pub st_mode: c_uint,\n"
            "        pub st_nlink: crate::nlink_t,\n"
            "        pub st_uid: crate::uid_t,\n"
            "        pub st_gid: crate::gid_t,\n"
            "        pub st_rdev: crate::dev_t,\n"
            "        __pad1: c_ulong,\n"
            "        pub st_size: off64_t,\n"
            "        pub st_blksize: c_uint,\n"
            "        __pad2: c_int,\n"
            "        pub st_blocks: c_long,\n"
            "        pub st_atime: crate::time_t,\n"
            "        pub st_atime_nsec: c_long,\n"
            "        pub st_mtime: crate::time_t,\n"
            "        pub st_mtime_nsec: c_long,\n"
            "        pub st_ctime: crate::time_t,\n"
            "        pub st_ctime_nsec: c_long,\n"
            "        __unused4: c_uint,\n"
            "        __unused5: c_uint,\n"
        )
    return (
        "s! {\n"
        "    pub struct stat {\n"
        f"{fields}"
        "    }\n"
        "    pub struct stat64 {\n"
        f"{fields}"
        "    }\n"
        "}\n\n"
    )


def patch_libc(crate):
    macros_path = crate / "src/macros.rs"
    if not macros_path.is_file():
        raise znn.BuildError(f"missing expected libc file: {macros_path}")
    macros = macros_path.read_text(encoding="utf-8")
    modern = "either `safe` or `unsafe` must be specified" in macros
    targets = (
        ("b32", "mips", "src/unix/linux_like/linux/gnu/b32/mips/mod.rs"),
        ("b64", "mips64", "src/unix/linux_like/linux/gnu/b64/mips64/mod.rs"),
    )
    marker = "    } else {\n        // Unknown target_arch\n"
    planned_writes = []
    for bits, arch, linux in targets:
        linux_path = crate / linux
        if not linux_path.is_file():
            raise znn.BuildError(f"missing expected libc file: {linux_path}")
        module = crate / f"src/unix/linux_like/android/{bits}/mod.rs"
        if not module.is_file():
            raise znn.BuildError(f"missing expected libc file: {module}")
        module_text = module.read_text(encoding="utf-8")
        already_wired = f'target_arch = "{arch}"' in module_text
        if not already_wired and marker not in module_text:
            raise znn.BuildError(
                f"cannot patch {module}: expected target_arch marker not found"
            )
        constants = [
            line
            for line in linux_path.read_text(encoding="utf-8").splitlines()
            if line.startswith("pub const SYS_")
        ]
        if not constants:
            raise znn.BuildError(
                f"cannot patch {crate}: no SYS_ constants found in {linux_path}"
            )
        header = (
            "// MIPS Android support added by the ZNNext legacy build shim.\n"
            "use crate::prelude::*;\n"
        )
        if arch == "mips64":
            header += "use crate::off64_t;\n"
        header += (
            "\npub type wchar_t = i32;\n"
            "pub const O_APPEND: c_int = 0x0008;\n"
            "pub const O_DSYNC: c_int = 0x0010;\n"
            "pub const O_NONBLOCK: c_int = 0x0080;\n"
            "pub const O_NDELAY: c_int = O_NONBLOCK;\n"
            "pub const O_CREAT: c_int = 0x0100;\n"
            "pub const O_EXCL: c_int = 0x0400;\n"
            "pub const O_NOCTTY: c_int = 0x0800;\n"
            "pub const O_ASYNC: c_int = 0x1000;\n"
            "pub const O_LARGEFILE: c_int = 0x2000;\n"
            "pub const O_SYNC: c_int = 0x4010;\n"
            "pub const O_DIRECT: c_int = 0x8000;\n"
            "pub const O_DIRECTORY: c_int = 0x10000;\n"
            "pub const O_NOFOLLOW: c_int = 0x20000;\n\n"
        )
        version = tuple(int(part) for part in crate.name.removeprefix("libc-").split("."))
        needs_alias = arch == "mips64" and version < (0, 2, 191)
        if needs_alias:
            header += (
                "pub type __u64 = c_ulong;\n"
                "pub type __s64 = c_long;\n\n"
            )
        header += _mips_stat_block(arch)
        function = "pub unsafe fn" if modern else "pub fn"
        body = (
            "f! {\n"
            "    // Android before 5.0 does not expose accept4; call the syscall directly.\n"
            f"    {function} accept4(\n"
            "        fd: c_int,\n"
            "        addr: *mut crate::sockaddr,\n"
            "        len: *mut crate::socklen_t,\n"
            "        flg: c_int,\n"
            "    ) -> c_int {\n"
            "        crate::syscall(SYS_accept4, fd, addr, len, flg) as c_int\n"
            "    }\n"
            "}\n"
        )
        arch_file = crate / f"src/unix/linux_like/android/{bits}/{arch}.rs"
        planned_writes.append((arch_file, header + "\n".join(constants) + "\n\n" + body))

        updated_module = module_text
        if arch == "mips":
            updated_module = _gate_lines_for_non_mips(
                updated_module,
                _ANDROID_B32_MIPS_STAT_TARGETS,
                '#[cfg(not(target_arch = "mips"))]',
            )
        if not already_wired:
            addition = (
                f'    }} else if #[cfg(target_arch = "{arch}")] {{\n'
                f'        mod {arch};\n'
                f'        pub use self::{arch}::*;\n'
                f'    }} else {{\n'
                f'        // Unknown target_arch\n'
            )
            wired = updated_module.replace(marker, addition, 1)
            if wired == updated_module:
                raise znn.BuildError(f"failed to patch {module} for {arch}")
            updated_module = wired
        planned_writes.append((module, updated_module))

    android_mod = crate / "src/unix/linux_like/android/mod.rs"
    if not android_mod.is_file():
        raise znn.BuildError(f"missing expected libc file: {android_mod}")
    android_text = android_mod.read_text(encoding="utf-8")
    updated_android = _gate_lines_for_non_mips(
        android_text,
        _ANDROID_MIPS_FCNTL_CONSTS,
        '#[cfg(not(any(target_arch = "mips", target_arch = "mips64")))]',
    )
    planned_writes.append((android_mod, updated_android))

    for path, expected in planned_writes:
        _write_text_if_changed(path, expected)


def patch_std_source():
    output = znn.run_capture(["rustc", "+nightly", "--print", "sysroot"])
    raw = Path(output.strip()) / "lib/rustlib/src/rust/library/std/src/os/android/raw.rs"
    if not raw.is_file():
        raise znn.BuildError(
            f"rust-src file not found: {raw}; install the nightly rust-src component"
        )
    text = raw.read_text(encoding="utf-8")
    updated = text
    old_shared_32 = '#[cfg(any(target_arch = "arm", target_arch = "mips", target_arch = "x86"))]'
    clean_32 = '#[cfg(any(target_arch = "arm", target_arch = "x86"))]'
    if old_shared_32 in updated:
        updated = updated.replace(old_shared_32, clean_32)
    if '#[cfg(target_arch = "mips")]' not in updated:
        if clean_32 not in updated:
            raise znn.BuildError(
                f"cannot patch {raw} for mips: expected 32-bit target_arch cfg not found"
            )
        updated = updated.rstrip() + "\n" + _MIPS32_STD_RAW_ARCH
    if 'target_arch = "mips64"' not in updated:
        old_64 = '#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]'
        new_64 = '#[cfg(any(target_arch = "aarch64", target_arch = "mips64", target_arch = "riscv64"))]'
        if old_64 not in updated:
            raise znn.BuildError(
                f"cannot patch {raw} for mips64: expected 64-bit target_arch cfg not found"
            )
        updated = updated.replace(old_64, new_64)
    if updated == text:
        return
    try:
        _write_text_if_changed(raw, updated)
    except OSError as error:
        raise znn.BuildError(
            f"cannot patch {raw} for MIPS: {error}; the rust-src component must be writable"
        ) from error
