#!/usr/bin/env python3
import ast
import errno
import importlib.util
import io
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import build as znn


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class BuildAndModuleRegressionTests(unittest.TestCase):
    def test_sync_version_updates_both_packages_in_shared_lock(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for source in (
                znn.BUILD_SCRIPT,
                znn.DAEMON_MANIFEST,
                znn.ZYGISK_MANIFEST,
                znn.DAEMON_LOCK,
            ):
                target = root / source.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)

            build = load_module("znn_sync_version", root / "build.py")
            build.sync_version("v1.2.3.4")
            self.assertEqual(build.lock_package_version("daemon"), "1.2.3+4")
            self.assertEqual(build.lock_package_version("zygisk"), "1.2.3+4")

            script = root / "build.py"
            build = load_module("znn_sync_version", script)
            timestamp = script.stat().st_mtime
            build.sync_version("v1.2.3.5")
            os.utime(script, (timestamp, timestamp))
            reloaded = load_module("znn_sync_version", script)
            self.assertEqual(reloaded.VER_NAME, "v1.2.3.5")
            reloaded.verify_versions()

    def test_builtin_zygisk_policy_uses_flat_installed_host_paths(self):
        post_fs = (ROOT / "module" / "src" / "post-fs-data.sh").read_text(
            encoding="utf-8"
        )
        customize = (ROOT / "module" / "src" / "customize.sh").read_text(
            encoding="utf-8"
        )
        sepolicy = (ROOT / "module" / "src" / "sepolicy.rule").read_text(
            encoding="utf-8"
        )

        self.assertIn('"$MODDIR"/lib/libzygisk.so', post_fs)
        self.assertIn('"$MODDIR"/lib64/libzygisk.so', post_fs)
        self.assertNotIn('"$MODDIR"/lib/*/libzygisk.so', post_fs)
        self.assertIn('lib/$MIPS32_ABI/libzygisk.so', customize)
        self.assertIn('getprop ro.product.cpu.abilist64', post_fs)
        self.assertIn('has-zygisk-modules "$abi"', post_fs)
        self.assertIn('arm64-v8a | x86_64 | riscv64 | mips64)', post_fs)
        self.assertNotIn(".builtin_zygisk_policy_ready", post_fs)
        self.assertNotIn("allow zygote adb_data_file", sepolicy)
        self.assertIn('rule_zygote_dir="allow zygote adb_data_file dir search"', post_fs)
        self.assertIn(
            'rule_zygote_file="allow zygote adb_data_file file { getattr open map read }"',
            post_fs,
        )
        self.assertIn('rule_system_dir="allow system_server adb_data_file dir search"', post_fs)
        self.assertIn(
            'rule_system_file="allow system_server adb_data_file file { getattr open map read }"',
            post_fs,
        )

    def test_zygisk_jni_signatures_include_current_aosp_entries(self):
        host = (ROOT / "zygisk" / "src" / "jni.cpp").read_text(encoding="utf-8")
        adjacent_literals_joined = re.sub(r'"\s*"', "", host)

        self.assertIn(
            "(II[II[[IILjava/lang/String;Ljava/lang/String;[I[IZLjava/lang/String;"
            "Ljava/lang/String;Z[Ljava/lang/String;[Ljava/lang/String;ZZZ)I",
            adjacent_literals_joined,
        )
        self.assertIn(
            "(II[II[[IILjava/lang/String;Ljava/lang/String;ZLjava/lang/String;"
            "Ljava/lang/String;Z[Ljava/lang/String;[Ljava/lang/String;ZZZ)V",
            adjacent_literals_joined,
        )
        self.assertIn("(II[II[[IJJ)I", adjacent_literals_joined)

    def test_legacy_copy_file_retry_raises_on_persistent_permission_error(self):
        source = (ROOT / "daemon" / "legacy.py").read_text(encoding="utf-8")
        self.assertNotIn("mklink", source)
        self.assertNotIn("def _link_dir(", source)

        legacy = load_module("znn_daemon_legacy_retry", ROOT / "daemon" / "legacy.py")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            src = base / "src.txt"
            src.write_text("ok", encoding="utf-8")
            dst = base / "dst.txt"
            with (
                mock.patch.object(
                    legacy.shutil,
                    "copy2",
                    side_effect=PermissionError(errno.EACCES, "locked"),
                ),
                mock.patch.object(legacy.time, "sleep"),
            ):
                with self.assertRaises(PermissionError):
                    legacy._copy_file_retry(src, dst)

    def test_legacy_libc_archive_creates_src_lib_rs(self):
        legacy = load_module("znn_daemon_legacy_archive", ROOT / "daemon" / "legacy.py")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            real_home = base / "cargo-home"
            workdir = base / "work"
            seen = {}

            def fake_run(cmd, env=None):
                seen["cmd"] = cmd
                seen["env"] = env
                fetch_dir = workdir / "fetch-libc-0.2.191"
                self.assertTrue((fetch_dir / "Cargo.toml").is_file())
                self.assertTrue((fetch_dir / "src" / "lib.rs").is_file())
                cache_dir = real_home / "registry" / "cache" / "index.crates.io-test"
                cache_dir.mkdir(parents=True, exist_ok=True)
                (cache_dir / "libc-0.2.191.crate").write_bytes(b"fake")
                return 0

            with mock.patch.object(legacy.znn, "run", side_effect=fake_run):
                archive = legacy._libc_archive("0.2.191", real_home, workdir)
            self.assertEqual(archive.name, "libc-0.2.191.crate")
            self.assertIn("--manifest-path", seen["cmd"])

    def test_legacy_patch_errors_on_missing_or_unmatched_sources(self):
        legacy = load_module("znn_daemon_legacy_patch", ROOT / "daemon" / "legacy.py")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            with mock.patch.object(
                legacy.znn, "run_capture", return_value=str(base / "sysroot")
            ):
                with self.assertRaises(znn.BuildError):
                    legacy.patch_std_source()

            raw = (
                base
                / "sysroot"
                / "lib/rustlib/src/rust/library/std/src/os/android/raw.rs"
            )
            raw.parent.mkdir(parents=True, exist_ok=True)
            raw.write_text("// unexpected upstream format\n", encoding="utf-8")
            with mock.patch.object(
                legacy.znn, "run_capture", return_value=str(base / "sysroot")
            ):
                with self.assertRaises(znn.BuildError):
                    legacy.patch_std_source()

            crate = base / "libc-0.2.191"
            (crate / "src").mkdir(parents=True)
            (crate / "src/macros.rs").write_text("", encoding="utf-8")
            (crate / "src/unix/linux_like/linux/gnu/b32/mips").mkdir(parents=True)
            (crate / "src/unix/linux_like/linux/gnu/b32/mips/mod.rs").write_text(
                "pub const SYS_accept4: c_long = 1;\n", encoding="utf-8"
            )
            (crate / "src/unix/linux_like/android/b32").mkdir(parents=True)
            (crate / "src/unix/linux_like/android/b32/mod.rs").write_text(
                "// missing marker\n", encoding="utf-8"
            )
            with self.assertRaises(znn.BuildError):
                legacy.patch_libc(crate)
            self.assertFalse(
                (crate / "src/unix/linux_like/android/b32/mips.rs").exists()
            )

    def test_legacy_patch_libc_mips32_stat_fcntl_and_stale_overwrite(self):
        legacy = load_module("znn_daemon_legacy_mips_patch", ROOT / "daemon" / "legacy.py")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            crate = base / "libc-0.2.191"
            (crate / "src/unix/linux_like/linux/gnu/b32/mips").mkdir(parents=True)
            (crate / "src/unix/linux_like/linux/gnu/b64/mips64").mkdir(parents=True)
            (crate / "src/unix/linux_like/android/b32").mkdir(parents=True)
            (crate / "src/unix/linux_like/android/b64").mkdir(parents=True)
            (crate / "src/macros.rs").write_text(
                "either `safe` or `unsafe` must be specified\n", encoding="utf-8"
            )
            (crate / "src/unix/linux_like/linux/gnu/b32/mips/mod.rs").write_text(
                "pub const SYS_accept4: c_long = 4334;\n", encoding="utf-8"
            )
            (crate / "src/unix/linux_like/linux/gnu/b64/mips64/mod.rs").write_text(
                "pub const SYS_accept4: c_long = 5293;\n", encoding="utf-8"
            )
            b32_mod = crate / "src/unix/linux_like/android/b32/mod.rs"
            b32_mod.write_text(
                "pub type stat64 = stat;\n"
                "s! {\n"
                "    pub struct stat {\n"
                "        pub st_dev: c_ulonglong,\n"
                "    }\n"
                "}\n"
                "cfg_if! {\n"
                '    if #[cfg(target_arch = "arm")] {\n'
                "        mod arm;\n"
                "    } else {\n"
                "        // Unknown target_arch\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            b64_mod = crate / "src/unix/linux_like/android/b64/mod.rs"
            b64_mod.write_text(
                "cfg_if! {\n"
                '    if #[cfg(target_arch = "aarch64")] {\n'
                "        mod aarch64;\n"
                '    } else if #[cfg(target_arch = "mips64")] {\n'
                "        mod mips64;\n"
                "        pub use self::mips64::*;\n"
                "    } else {\n"
                "        // Unknown target_arch\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            # Pre-seed a stale mips64.rs to verify M-7 content comparison overwrites it.
            stale_mips64 = crate / "src/unix/linux_like/android/b64/mips64.rs"
            stale_mips64.write_text("// stale broken mips64\n", encoding="utf-8")
            android_mod = crate / "src/unix/linux_like/android/mod.rs"
            android_mod.write_text(
                "pub const O_APPEND: c_int = 1024;\n"
                "pub const O_CREAT: c_int = 64;\n"
                "pub const O_EXCL: c_int = 128;\n"
                "pub const O_NOCTTY: c_int = 256;\n"
                "pub const O_NONBLOCK: c_int = 2048;\n"
                "pub const O_SYNC: c_int = 0x101000;\n"
                "pub const O_ASYNC: c_int = 0x2000;\n"
                "pub const O_NDELAY: c_int = 0x800;\n"
                "pub const O_DSYNC: c_int = 4096;\n",
                encoding="utf-8",
            )

            legacy.patch_libc(crate)

            mips32 = (crate / "src/unix/linux_like/android/b32/mips.rs").read_text(
                encoding="utf-8"
            )
            mips64 = stale_mips64.read_text(encoding="utf-8")
            self.assertIn("pub st_dev: c_uint,", mips32)
            self.assertIn("__pad0: [c_uint; 3],", mips32)
            self.assertIn("pub st_ino: c_ulonglong,", mips32)
            self.assertIn("pub st_blksize: c_uint,", mips32)
            self.assertIn("pub st_blocks: c_ulonglong,", mips32)
            self.assertNotIn("stale broken", mips64)
            self.assertIn("pub struct stat {", mips64)
            for content in (mips32, mips64):
                self.assertIn("pub const O_APPEND: c_int = 0x0008;", content)
                self.assertIn("pub const O_NONBLOCK: c_int = 0x0080;", content)
                self.assertIn("pub const O_CREAT: c_int = 0x0100;", content)
                self.assertIn("pub const O_EXCL: c_int = 0x0400;", content)
            self.assertIn(
                '#[cfg(not(target_arch = "mips"))]\npub type stat64 = stat;',
                b32_mod.read_text(encoding="utf-8"),
            )
            self.assertIn(
                '    #[cfg(not(target_arch = "mips"))]\n    pub struct stat {',
                b32_mod.read_text(encoding="utf-8"),
            )
            android_out = android_mod.read_text(encoding="utf-8")
            self.assertIn(
                '#[cfg(not(any(target_arch = "mips", target_arch = "mips64")))]\npub const O_NONBLOCK: c_int = 2048;',
                android_out,
            )

            # Idempotency check
            legacy.patch_libc(crate)
            self.assertEqual(android_mod.read_text(encoding="utf-8"), android_out)

            # patch_std_source must split mips out of arm/x86 and keep its own layout
            raw = (
                base
                / "sysroot"
                / "lib/rustlib/src/rust/library/std/src/os/android/raw.rs"
            )
            raw.parent.mkdir(parents=True)
            raw.write_text(
                '#[cfg(any(target_arch = "arm", target_arch = "mips", target_arch = "x86"))]\n'
                "mod arch {}\n"
                '#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]\n'
                "mod arch {}\n",
                encoding="utf-8",
            )
            with mock.patch.object(
                legacy.znn, "run_capture", return_value=str(base / "sysroot")
            ):
                legacy.patch_std_source()
            raw_text = raw.read_text(encoding="utf-8")
            self.assertIn('#[cfg(any(target_arch = "arm", target_arch = "x86"))]', raw_text)
            self.assertIn('#[cfg(target_arch = "mips")]', raw_text)
            self.assertIn("pub __pad0: [c_uint; 3],", raw_text)
            self.assertIn(
                '#[cfg(any(target_arch = "aarch64", target_arch = "mips64", target_arch = "riscv64"))]',
                raw_text,
            )

    def test_legacy_cmd_wrappers_use_newline_empty(self):
        text = (ROOT / "daemon" / "legacy.py").read_text(encoding="utf-8")
        self.assertGreaterEqual(text.count('newline="",'), 2)

    def test_daemon_riscv64_linker_selects_lowest_api_ge_35(self):
        daemon_dir = str(ROOT / "daemon")
        sys.path.insert(0, daemon_dir)
        try:
            daemon_build = load_module("znn_daemon_build", ROOT / "daemon" / "build.py")
        finally:
            if daemon_dir in sys.path:
                sys.path.remove(daemon_dir)

        with tempfile.TemporaryDirectory() as td:
            ndk = Path(td)
            binaries = (
                ndk / "toolchains" / "llvm" / "prebuilt" / znn.host_tag() / "bin"
            )
            binaries.mkdir(parents=True)
            suffix = ".cmd" if os.name == "nt" else ""
            for api in (34, 35, 36, 37):
                (binaries / f"riscv64-linux-android{api}-clang{suffix}").write_text(
                    "", encoding="utf-8"
                )
            chosen = daemon_build.riscv64_linker(ndk)
            self.assertEqual(chosen.name, f"riscv64-linux-android35-clang{suffix}")

    def test_local_sdk_unescapes_windows_properties(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "local.properties").write_text(
                "# Android Studio generated\n"
                r"sdk.dir=C\:\\Users\\anan\\AppData\\Local\\Android\\Sdk"
                "\n",
                encoding="utf-8",
            )
            with mock.patch.object(znn, "ROOT", root):
                self.assertEqual(
                    znn.local_sdk(),
                    Path(r"C:\Users\anan\AppData\Local\Android\Sdk"),
                )
            (root / "local.properties").write_text(
                r"sdk.dir = D\:\\sdk\=root\\android\ \u4e2d\u6587" "\n",
                encoding="utf-8",
            )
            with mock.patch.object(znn, "ROOT", root):
                self.assertEqual(
                    znn.local_sdk(),
                    Path(r"D:\sdk=root\android 中文"),
                )

    @unittest.skipUnless((ROOT / "plugins/plugin_fridagum/CMakeLists.txt").exists(), "standalone Frida repository is not present")
    def test_frida_gum_python3_cmd_uses_newline_empty(self):
        source = (
            ROOT / "plugins" / "plugin_fridagum" / "src" / "external" / "frida-gum" / "build.py"
        ).read_text(encoding="utf-8")
        tree = ast.parse(source)
        found_python3_cmd = False
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "write_text"
                and isinstance(node.func.value, ast.BinOp)
                and isinstance(node.func.value.right, ast.Constant)
                and node.func.value.right.value == "python3.cmd"
            ):
                found_python3_cmd = True
                newline_kw = [kw for kw in node.keywords if kw.arg == "newline"]
                self.assertEqual(len(newline_kw), 1)
                self.assertIsInstance(newline_kw[0].value, ast.Constant)
                self.assertEqual(newline_kw[0].value.value, "")
        self.assertTrue(found_python3_cmd)

    @unittest.skipUnless((ROOT / "plugins/plugin_fridagum/CMakeLists.txt").exists(), "standalone Frida repository is not present")
    def test_frida_gum_win_path_regex_matches_quoted_and_flag_paths(self):
        source = (
            ROOT / "plugins" / "plugin_fridagum" / "src" / "external" / "frida-gum" / "build.py"
        ).read_text(encoding="utf-8")
        self.assertIn('shlex.split(cflags.replace("\\\\", "/"))', source)
        tree = ast.parse(source)
        sitecustomize_src = None
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and "_WIN_PATH_RE" in node.value
            ):
                sitecustomize_src = textwrap.dedent(node.value)
                break
        self.assertIsNotNone(sitecustomize_src)

        orig_split = shlex.split
        ns = {}
        try:
            with mock.patch.object(os, "name", "nt"):
                exec(compile(sitecustomize_src, "sitecustomize.py", "exec"), ns)
            pattern = ns["_WIN_PATH_RE"]
            self.assertIsNotNone(pattern.search('"C:\\foo\\bar"'))
            self.assertIsNotNone(pattern.search("'D:\\ndk\\bin'"))
            self.assertIsNotNone(pattern.search("-IC:\\include"))
            self.assertIsNotNone(pattern.search("-LD:\\libs"))
            self.assertIsNotNone(pattern.search("-BE:\\ndk\\bin"))
            self.assertIsNone(pattern.search("-I/usr/include"))
            self.assertEqual(
                ns["_win_shlex_split"]('"C:\\foo\\bar" -ID:\\inc\\dir -BE:\\ndk\\bin'),
                ["C:/foo/bar", "-ID:/inc/dir", "-BE:/ndk/bin"],
            )
            self.assertEqual(
                ns["_win_shlex_split"](
                    '"C:\\ndk\\bin\\clang.exe" -DG_LOG_DOMAIN=\\"Frida\\" '
                    '-DSDK_DIR=\\"C:\\Android\\Sdk\\" "C:\\Program Files\\Kit\\"'
                ),
                [
                    "C:/ndk/bin/clang.exe",
                    '-DG_LOG_DOMAIN="Frida"',
                    '-DSDK_DIR="C:/Android/Sdk"',
                    "C:/Program Files/Kit/",
                ],
            )
        finally:
            shlex.split = orig_split

        self.assertIs(shlex.split, orig_split)

    @unittest.skipUnless(os.name == "nt", "Windows-only junction test")
    def test_windows_junction_detection_safe_on_regular_dir(self):
        legacy = load_module("znn_daemon_legacy_win", ROOT / "daemon" / "legacy.py")
        with tempfile.TemporaryDirectory() as td:
            regular = Path(td) / "regular"
            regular.mkdir()
            self.assertFalse(legacy._is_junction(regular))
            self.assertFalse(znn._is_windows_junction(regular))

    def test_sepolicy_and_installer_invariants(self):
        sepolicy = (ROOT / "module" / "src" / "sepolicy.rule").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("untrusted_app_all_tmpfs", sepolicy)
        self.assertNotIn("tmpfs_type", sepolicy)
        self.assertNotIn("allow domain self ", sepolicy)
        self.assertNotIn("allow domain domain process execmem", sepolicy)
        self.assertNotIn("allow domain keystore_tmpfs file", sepolicy)
        self.assertIn("allow domain tmpfs file", sepolicy)
        self.assertIn("allow appdomain appdomain_tmpfs file", sepolicy)
        self.assertIn("allow installd installd_tmpfs file", sepolicy)
        self.assertIn("allow netd netd_tmpfs file", sepolicy)
        self.assertIn("allow keystore keystore_tmpfs file", sepolicy)
        self.assertIn("allow drmserver drmserver_tmpfs file", sepolicy)
        self.assertIn("allow su su_tmpfs file", sepolicy)
        self.assertIn("allow ksu ksu_tmpfs file", sepolicy)
        self.assertIn("allow magisk magisk_tmpfs file", sepolicy)
        self.assertIn("allow domain domain memfd_file", sepolicy)
        self.assertIn("allow domain ksu unix_stream_socket connectto", sepolicy)
        self.assertIn("allow domain su unix_stream_socket connectto", sepolicy)
        self.assertIn("allow domain magisk unix_stream_socket connectto", sepolicy)

        mod_build = load_module("znn_module_build_layout", ROOT / "module" / "build.py")
        self.assertEqual(
            mod_build.MACHIKADO_LAYOUT["machikado.mips64"],
            ("mips64", "mips", "mips64"),
        )

        customize = (ROOT / "module" / "src" / "customize.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("reject_stage_symlinks", customize)
        self.assertIn("verify_sha256", customize)
        self.assertNotIn("zip_has_file 'znn.kpm'", customize)
        self.assertIn('zip_has_file "$MACHIKADO"', customize)
        self.assertRegex(customize, r':\s*>\s*"\$MODPATH/skip_mount"')
        self.assertIn("extract_znnd32", customize)
        self.assertIn('rm -f "$TMPDIR/verify.sh"', customize)
        self.assertIn("if ! unzip -o \"$ZIPFILE\" 'verify.sh'", customize)
        self.assertNotIn('echo "$(cat "$hash_file")', customize)

        verify = (ROOT / "module" / "src" / "verify.sh").read_text(encoding="utf-8")
        self.assertIn("reject_zip_symlink_entries", verify)
        self.assertIn("reject_stage_symlinks", verify)
        self.assertIn("verify_sha256", verify)
        self.assertIn('unzip -l "$zip"', verify)
        self.assertIn('unzip -Z -l "$zip"', verify)
        self.assertIn("[0-9a-f]{64}", verify)
        self.assertIn('[ -L "$file_path" ]', verify)
        self.assertIn('[ -L "$hash_path" ]', verify)
        self.assertIn('rm -f "$file_path" "$hash_path"', verify)
        self.assertIn("printf '%s  %s\\n'", verify)
        self.assertNotIn('echo "$(cat "$hash_path")', verify)
        self.assertNotIn("Download from Magisk app", verify)

        smoke = (ROOT / "module" / "tests" / "install-smoke.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('test -f "$2/skip_mount"', smoke)
        self.assertIn('test "$(stat -c \'%s\' "$2/machikado")" -eq 96', smoke)
        self.assertIn("META-INF/com/google/android/update-binary.sha256", smoke)

        guest = (ROOT / "module" / "tests" / "android-install-guest.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('test ! -e "$2/lib64/plugins"', guest)
        self.assertNotIn("x86 | x86_64)", guest)
        self.assertNotIn('"$machikado_size" -ne 0', guest)
        self.assertIn('test "$(stat -c \'%s\' "$2/machikado")" -eq 96', guest)

        fmt_sh = (ROOT / "fmt.sh").read_text(encoding="utf-8")
        self.assertIn('[ ! -L "$file" ]', fmt_sh)

    def test_legacy_extract_libc_includes_new_archive_index_dir(self):
        legacy = load_module("znn_daemon_legacy_extract", ROOT / "daemon" / "legacy.py")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            source_root = base / "src"
            old_index = source_root / "index.crates.io-old"
            old_index.mkdir(parents=True)
            real_home = base / "cargo-home"
            new_cache = real_home / "registry" / "cache" / "index.crates.io-new"
            new_cache.mkdir(parents=True)
            archive = new_cache / "libc-0.2.191.crate"
            with tarfile.open(archive, "w:gz") as tf:
                payload = b"// libc\n"
                info = tarfile.TarInfo("libc-0.2.191/src/lib.rs")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            extracted = legacy._extract_libc("0.2.191", source_root, real_home, base)
            extracted_parents = {p.parent.name for p in extracted}
            self.assertIn("index.crates.io-old", extracted_parents)
            self.assertIn("index.crates.io-new", extracted_parents)
            self.assertTrue(
                (source_root / "index.crates.io-new" / "libc-0.2.191" / "src" / "lib.rs").is_file()
            )

    def test_legacy_sync_registry_dir_skips_cargo_locks(self):
        legacy = load_module("znn_daemon_legacy_sync", ROOT / "daemon" / "legacy.py")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            src = base / "src_reg"
            dst = base / "dst_reg"
            (src / "idx").mkdir(parents=True)
            (src / ".cargo-lock").write_text("lock", encoding="utf-8")
            (src / ".package-cache").write_text("lock", encoding="utf-8")
            (src / "idx" / ".package-cache-mutate").write_text("lock", encoding="utf-8")
            (src / "idx" / "crate.crate").write_bytes(b"ok")
            legacy._sync_registry_dir(src, dst)
            self.assertFalse((dst / ".cargo-lock").exists())
            self.assertFalse((dst / ".package-cache").exists())
            self.assertFalse((dst / "idx" / ".package-cache-mutate").exists())
            self.assertTrue((dst / "idx" / "crate.crate").is_file())

    def test_legacy_mips_and_armv5_cmd_wrappers_escape_percent_and_crlf(self):
        legacy = load_module("znn_daemon_legacy_cmd", ROOT / "daemon" / "legacy.py")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "dir%1"
            ndk = base / "ndk"
            workdir = base / "work"
            workdir.mkdir(parents=True)
            gcc_root = (
                ndk
                / "toolchains"
                / "mipsel-linux-android-4.9"
                / "prebuilt"
                / znn.host_tag()
            )
            gcc_libs = (
                gcc_root / "lib" / "gcc" / "mipsel-linux-android" / "4.9.x" / "mips-r2"
            )
            gcc_libs.mkdir(parents=True)
            (gcc_libs / "libgcc.a").write_bytes(b"!<arch>\n")
            with mock.patch.object(os, "name", "nt"), mock.patch.object(
                legacy, "_ensure_getrandom"
            ):
                mips_cmd = legacy._mips_linker(ndk, "mips", workdir)
                armv5_cmd = legacy._armv5_linker(ndk, workdir)
            for cmd in (mips_cmd, armv5_cmd):
                raw = cmd.read_bytes()
                self.assertNotIn(b"\r\r\n", raw)
                self.assertIn(b"\r\n", raw)
                self.assertIn(b"dir%%1", raw)
                self.assertNotIn(b"-fuse-ld=bfd", raw)
            mips_raw = mips_cmd.read_text(encoding="utf-8")
            armv5_raw = armv5_cmd.read_text(encoding="utf-8")
            self.assertIn(
                f'"-fuse-ld={legacy._cmd_escape(gcc_root / "bin" / "mipsel-linux-android-ld.exe")}"',
                mips_raw,
            )
            armv5_gcc_root = (
                ndk
                / "toolchains"
                / "arm-linux-androideabi-4.9"
                / "prebuilt"
                / znn.host_tag()
            )
            self.assertIn(
                f'"-fuse-ld={legacy._cmd_escape(armv5_gcc_root / "bin" / "arm-linux-androideabi-ld.exe")}"',
                armv5_raw,
            )

    def test_split_debug_symbols_requires_modern_ndk_for_package_only(self):
        source = (ROOT / "build.py").read_text(encoding="utf-8")
        self.assertIn(
            "needs_symbol_ndk = options.split_debug_symbols and (",
            source,
        )
        self.assertIn("builds_abi_native or needs_package", source)

        znn_mod = load_module("znn_root_symbol_ndk_test", ROOT / "build.py")
        with (
            mock.patch.object(znn_mod, "ndk_dir", return_value=Path("/fake-ndk")) as ndk_mock,
            mock.patch.object(znn_mod, "package_variant") as pkg_mock,
        ):
            rc = znn_mod.main(
                ["zipRelease", "--no-build", "--skip-webui", "--split-debug-symbols"]
            )
        self.assertEqual(rc, 0)
        ndk_mock.assert_called_once()
        pkg_mock.assert_called_once()

        with (
            mock.patch.object(znn_mod, "ndk_dir") as ndk_mock,
            mock.patch.object(znn_mod, "build_artifacts") as build_mock,
        ):
            rc = znn_mod.main(
                ["assembleRelease", "--components", "webui", "--split-debug-symbols"]
            )
        self.assertEqual(rc, 0)
        ndk_mock.assert_not_called()
        build_mock.assert_called_once()

    def test_legacy_safe_extract_tar_rejects_traversal_and_recovers_partial_dir(self):
        legacy = load_module("znn_daemon_legacy_tar", ROOT / "daemon" / "legacy.py")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            bad_tar = base / "bad.tar.gz"
            with tarfile.open(bad_tar, "w:gz") as tf:
                payload = b"evil"
                info = tarfile.TarInfo("../escape.txt")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            dest = base / "dest"
            dest.mkdir()
            with tarfile.open(bad_tar, "r:gz") as tf:
                sig_no_filter = legacy.inspect.Signature(
                    [
                        legacy.inspect.Parameter(
                            "path", legacy.inspect.Parameter.POSITIONAL_OR_KEYWORD
                        ),
                        legacy.inspect.Parameter(
                            "members", legacy.inspect.Parameter.POSITIONAL_OR_KEYWORD
                        ),
                    ]
                )
                with mock.patch.object(
                    legacy.inspect, "signature", return_value=sig_no_filter
                ):
                    with self.assertRaises(znn.BuildError):
                        legacy._safe_extract_tar(tf, dest)
            self.assertFalse((base / "escape.txt").exists())

            source_root = base / "src"
            partial = source_root / "index.crates.io-new" / "libc-0.2.191"
            partial.mkdir(parents=True)
            (partial / "stale.txt").write_text("incomplete", encoding="utf-8")
            real_home = base / "cargo-home"
            cache = real_home / "registry" / "cache" / "index.crates.io-new"
            cache.mkdir(parents=True)
            good_tar = cache / "libc-0.2.191.crate"
            with tarfile.open(good_tar, "w:gz") as tf:
                payload = b"// complete\n"
                info = tarfile.TarInfo("libc-0.2.191/src/lib.rs")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            legacy._extract_libc("0.2.191", source_root, real_home, base)
            self.assertTrue((partial / ".cargo-ok").is_file())
            self.assertTrue((partial / "src" / "lib.rs").is_file())
            self.assertFalse((partial / "stale.txt").exists())

    @unittest.skipUnless((ROOT / "plugins/plugin_fridagum/CMakeLists.txt").exists(), "standalone Frida repository is not present")
    def test_frida_gum_windows_shlex_override_and_cmd_escape(self):
        fg = load_module(
            "znn_frida_gum_build",
            ROOT / "plugins" / "plugin_fridagum" / "src" / "external" / "frida-gum" / "build.py",
        )
        self.assertEqual(fg._cmd_escape(r"C:\dir%1\python.exe"), r"C:\dir%%1\python.exe")
        with tempfile.TemporaryDirectory() as td:
            build_dir = Path(td)
            helper_dir = fg.write_windows_shlex_override(build_dir)
            self.assertTrue((helper_dir / "sitecustomize.py").is_file())
        source = (
            ROOT / "plugins" / "plugin_fridagum" / "src" / "external" / "frida-gum" / "build.py"
        ).read_text(encoding="utf-8")
        self.assertIn("shlex_helper_dir = write_windows_shlex_override(build)", source)
        self.assertIn('call "{_cmd_escape(vcvars)}" >nul', source)
        self.assertIn('["cmd.exe", "/d", "/c", temp_cmd]', source)
        self.assertNotIn('f\'"{temp_cmd}"\'', source)
        self.assertIn("chcp 65001 >nul", source)

    def test_legacy_mips64_bionic_stat_and_build_script_hardening(self):
        legacy_src = (ROOT / "daemon" / "legacy.py").read_text(encoding="utf-8")
        self.assertNotIn("st_pad1:", legacy_src)
        self.assertNotIn("st_pad5:", legacy_src)
        self.assertIn("pub st_dev: crate::dev_t,", legacy_src)
        self.assertIn("pub st_mode: c_uint,", legacy_src)
        self.assertIn("__pad1: c_ulong,", legacy_src)
        self.assertIn("__pad2: c_int,", legacy_src)
        self.assertIn("__unused4: c_uint,", legacy_src)
        self.assertIn("__unused5: c_uint,", legacy_src)
        self.assertIn("chcp 65001 >nul", legacy_src)

        if (ROOT / "plugins/plugin_srxinlinehook").is_dir() and (ROOT / "plugins/plugin_fridagum").is_dir():
            srx_inline_cmake = (
                ROOT / "plugins" / "plugin_srxinlinehook" / "src" / "external" / "srx_inline_hook" / "CMakeLists.txt"
            ).read_text(encoding="utf-8")
            self.assertIn('"--unset=RUSTFLAGS"', srx_inline_cmake)
            self.assertNotIn("ENV{RUSTFLAGS}", srx_inline_cmake)

            frida_cmake = (
                ROOT / "plugins" / "plugin_fridagum" / "src" / "external" / "frida-gum" / "CMakeLists.txt"
            ).read_text(encoding="utf-8")
            self.assertIn("arm-linux-androideabi-strip", frida_cmake)

    def test_build_selected_components_and_job_allocation(self):
        znn = load_module("znn_root_components_test", ROOT / "build.py")
        self.assertEqual(
            znn.selected_components(None),
            ["loader", "daemon", "webui"],
        )
        self.assertEqual(
            znn.selected_components("daemon, loader"),
            ["loader", "daemon"],
        )
        with self.assertRaises(znn.BuildError):
            znn.selected_components("   ")
        with self.assertRaises(znn.BuildError):
            znn.selected_components("loader,unknown")

        recorded = []

        def fake_run(cmd, cwd=None, env=None, prefix=None):
            _ = cwd, env, prefix
            recorded.append([str(part) for part in cmd])
            return 0

        state = {"webui": False, "env": {}}
        opts_loader = znn.parse_arguments(
            [
                "assembleRelease",
                "--jobs",
                "4",
                "--components",
                "loader",
                "--abis",
                "arm64-v8a",
            ]
        )
        with (
            mock.patch.object(znn, "run", side_effect=fake_run),
            mock.patch.object(znn, "verify_versions") as verify_mock,
        ):
            znn.build_artifacts("release", opts_loader, state)
        verify_mock.assert_called_once_with()
        self.assertEqual(len(recorded), 1)
        self.assertTrue(recorded[0][1].endswith(str(Path("loader") / "build.py")))
        jobs_idx = recorded[0].index("--jobs") + 1
        self.assertEqual(recorded[0][jobs_idx], "4")

        recorded.clear()
        state = {"webui": False, "env": {}}
        opts_both = znn.parse_arguments(
            [
                "assembleRelease",
                "--jobs",
                "4",
                "--components",
                "loader,daemon",
                "--abis",
                "arm64-v8a",
            ]
        )
        fake_devkey = Path("/fake-devkey")
        with (
            mock.patch.object(znn, "run", side_effect=fake_run),
            mock.patch.object(znn, "verify_versions"),
            mock.patch.object(
                znn, "ensure_ephemeral_devkey", return_value=fake_devkey
            ) as devkey_mock,
            mock.patch.object(znn, "MODULE_DIR", Path("/nonexistent-module-dir")),
        ):
            znn.build_artifacts("release", opts_both, state)
        devkey_mock.assert_called_once_with()
        self.assertEqual(
            state["env"]["ZNN_MAZOKU_PATH"],
            str((fake_devkey / "mazoku").resolve()),
        )
        self.assertEqual(len(recorded), 2)
        loader_cmd = next(c for c in recorded if "loader" in c[1])
        daemon_cmd = next(c for c in recorded if "daemon" in c[1])
        self.assertEqual(loader_cmd[loader_cmd.index("--jobs") + 1], "2")
        self.assertEqual(daemon_cmd[daemon_cmd.index("--jobs") + 1], "2")

        ci_yml = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        for marker in (
            "stage-common",
            "stage-loader-${{ matrix.abi }}-${{ matrix.variant }}",
            "stage-zygisk-${{ matrix.abi }}-${{ matrix.variant }}",
            "stage-daemon-${{ matrix.abi }}",
            "--components webui",
            "--components loader",
            "--components zygisk",
            "--components daemon",
            "zipRelease zipDebug --no-build --skip-webui",
            "--abis arm64-v8a,armeabi-v7a,x86_64,x86,riscv64",
            'test "$count" -eq 26',
        ):
            self.assertIn(marker, ci_yml)

    def test_core_build_has_no_hook_engines(self):
        cmake = (ROOT / "loader/src/CMakeLists.txt").read_text(encoding="utf-8")
        self.assertNotIn("znn_add_backend_plugin", cmake)
        self.assertNotIn("ZNN_HAS_INLINE_", cmake)
        self.assertIn("add_custom_target(zn_all DEPENDS zn_loader)", cmake)

    def test_daemon_build_opt_none_legacy_split_symbols_uses_target_rustflags_only(self):
        daemon_dir = str(ROOT / "daemon")
        sys.path.insert(0, daemon_dir)
        try:
            daemon_build = load_module(
                "znn_daemon_build_rustflags", ROOT / "daemon" / "build.py"
            )
        finally:
            if daemon_dir in sys.path:
                sys.path.remove(daemon_dir)

        import native_symbols

        for variant, expected_strip in (("release", "all"), ("debug", "none")):
            with tempfile.TemporaryDirectory() as td:
                base = Path(td)
                target_dir = base / "target"
                out_dir = base / "out"
                captured = {}
                profile = "debug" if variant == "debug" else "release"

                target_triple = znn.RUST_TARGETS["armeabi"]
                target_key = znn.optimize.rust_target_flags_key(target_triple)

                def fake_run(cmd, cwd=None, env=None, prefix=None):
                    _ = cwd, prefix
                    captured["cmd"] = cmd
                    captured["env"] = dict(env)
                    produced = target_dir / target_triple / profile / "znnd"
                    produced.parent.mkdir(parents=True, exist_ok=True)
                    produced.write_bytes(b"\x7fELF")
                    return 0

                def fake_split(produced, destination, ndk, strip_mode):
                    _ = produced, ndk
                    captured["strip_mode"] = strip_mode
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(b"\x7fELF")

                env_overrides = {
                    znn.optimize.ENVIRONMENT_KEY: znn.optimize.profile_settings(
                        znn.optimize.PROFILE_NONE
                    ).to_environment(),
                    "ZNN_SPLIT_DEBUG_SYMBOLS": "1",
                    "RUSTFLAGS": "-C target-cpu=native",
                    "CARGO_ENCODED_RUSTFLAGS": "-C\x1ftarget-cpu=native",
                }
                with (
                    mock.patch.dict(os.environ, env_overrides, clear=False),
                    mock.patch.object(daemon_build, "ROOT", base / "repo"),
                    mock.patch.object(
                        daemon_build.znn,
                        "ensure_ephemeral_devkey",
                        return_value=base / "devkey",
                    ),
                    mock.patch.object(
                        daemon_build.legacy,
                        "legacy_linker",
                        return_value=base / "fake-linker",
                    ),
                    mock.patch.object(daemon_build.znn, "run", side_effect=fake_run),
                    mock.patch.object(
                        daemon_build.znn, "daemon_output", return_value=out_dir
                    ),
                    mock.patch.object(
                        native_symbols, "split_binary", side_effect=fake_split
                    ),
                ):
                    daemon_build.build_abi(
                        "armeabi",
                        variant,
                        2,
                        base / "ndk",
                        base / "legacy-ndk",
                        target_dir,
                    )

                self.assertNotIn("RUSTFLAGS", captured["env"])
                self.assertNotIn("CARGO_ENCODED_RUSTFLAGS", captured["env"])
                self.assertEqual(
                    captured["env"]["ZNN_MAZOKU_PATH"],
                    str((base / "devkey" / "mazoku").resolve()),
                )
                self.assertIn(target_key, captured["env"])
                flags = captured["env"][target_key]
                self.assertIn("-Zunstable-options", flags)
                self.assertIn("-C linker-flavor=gnu-cc", flags)
                self.assertIn("-C link-arg=-Wl,--build-id=sha1", flags)
                self.assertEqual(captured["strip_mode"], expected_strip)

    def test_ci_pr_devkey_shared_between_daemon_and_build(self):
        ci_yml = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertEqual(
            len(re.findall(r"cargo run[^\n]*mazoku-devkey", ci_yml)),
            1,
        )

        def job_section(job_name):
            match = re.search(
                rf"(?m)^  {job_name}:\n(.*?)(?=^  [a-z0-9_-]+:\n|\Z)",
                ci_yml,
                re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing job {job_name} in ci.yml")
            return match.group(1)

        common_job = job_section("common")
        loader_job = job_section("loader")
        devkey_job = job_section("devkey")
        daemon_job = job_section("daemon")
        zygisk_job = job_section("zygisk")
        build_job = job_section("build")

        self.assertIn("cargo test --locked --manifest-path daemon/Cargo.toml", common_job)
        self.assertIn(
            "cargo clippy --locked --manifest-path daemon/Cargo.toml --all-targets -- -D warnings",
            common_job,
        )
        self.assertIn("cargo +nightly clippy", daemon_job)
        self.assertIn("--all-targets -- -D warnings", daemon_job)

        self.assertIn("abi: [arm64-v8a, armeabi-v7a, x86_64, x86, riscv64]", loader_job)
        self.assertNotIn("rust_target", loader_job)
        self.assertNotIn("cargo-ndk", loader_job)
        self.assertIn(
            "abi: [arm64-v8a, armeabi-v7a, x86_64, x86, riscv64]", zygisk_job
        )
        self.assertIn("--components zygisk", zygisk_job)
        self.assertIn("stage-zygisk-${{ matrix.abi }}-${{ matrix.variant }}", zygisk_job)
        self.assertNotIn("cargo-ndk", zygisk_job)

        self.assertIn("github.event_name == 'pull_request'", devkey_job)
        self.assertIn("github.event_name == 'merge_group'", devkey_job)
        self.assertIn("github.ref != 'refs/heads/master'", devkey_job)
        self.assertIn("mazoku-devkey", devkey_job)
        self.assertIn("--out-dir module/build/devkey", devkey_job)
        self.assertIn("name: stage-devkey", devkey_job)
        self.assertIn("retention-days: 1", devkey_job)
        self.assertIn("module/build/devkey/mazoku", devkey_job)
        self.assertIn("module/build/devkey/private_key", devkey_job)

        self.assertRegex(daemon_job, r"needs:\s*\[[^\]]*\bdevkey\b[^\]]*\]")
        self.assertIn("rust_target: riscv64-linux-android", daemon_job)
        self.assertIn("matrix.abi != 'riscv64'", daemon_job)
        self.assertIn("name: stage-devkey", daemon_job)
        self.assertIn("ZNN_MAZOKU_PATH=", daemon_job)
        self.assertLess(
            daemon_job.index("ZNN_MAZOKU_PATH="),
            daemon_job.index("--components daemon"),
        )

        self.assertRegex(
            build_job,
            r"needs:\s*\[[^\]]*\bcommon\b[^\]]*\bloader\b[^\]]*\bdaemon\b[^\]]*\bzygisk\b[^\]]*\bdevkey\b[^\]]*\]",
        )
        self.assertIn("name: stage-devkey", build_job)
        self.assertIn("module/build/devkey/mazoku", build_job)
        self.assertIn("module/build/devkey/private_key", build_job)
        self.assertIn("module/private_key", build_job)
        self.assertNotIn("mazoku-devkey", build_job)
        self.assertIn("secrets.PRIVATE_KEY", build_job)

    def test_legacy_safe_extract_tar_real_data_filter_and_atomic_backup_restore(self):
        legacy = load_module("znn_daemon_legacy_filter", ROOT / "daemon" / "legacy.py")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            bad_tar = base / "traversal.tar.gz"
            with tarfile.open(bad_tar, "w:gz") as tf:
                payload = b"evil"
                info = tarfile.TarInfo("../escape-real.txt")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            dest = base / "dest"
            dest.mkdir()
            with tarfile.open(bad_tar, "r:gz") as tf:
                with self.assertRaises(znn.BuildError):
                    legacy._safe_extract_tar(tf, dest)
            self.assertFalse((base / "escape-real.txt").exists())

            symlink_tar = base / "symlink.tar.gz"
            with tarfile.open(symlink_tar, "w:gz") as tf:
                info = tarfile.TarInfo("libc-0.2.191/evil-link")
                info.type = tarfile.SYMTYPE
                info.linkname = "../../outside"
                tf.addfile(info)
            with tarfile.open(symlink_tar, "r:gz") as tf:
                with self.assertRaises(znn.BuildError):
                    legacy._safe_extract_tar(tf, dest)

            # Relative symlink that stays inside staging but escapes after promotion
            staging_escape_tar = base / "staging-escape.tar.gz"
            with tarfile.open(staging_escape_tar, "w:gz") as tf:
                info = tarfile.TarInfo("libc-0.2.191/escape")
                info.type = tarfile.SYMTYPE
                info.linkname = "../sibling_in_index"
                tf.addfile(info)
            with tarfile.open(staging_escape_tar, "r:gz") as tf:
                with self.assertRaises(znn.BuildError):
                    legacy._safe_extract_tar(tf, dest)
            self.assertFalse((dest / "libc-0.2.191" / "escape").exists())

            hardlink_tar = base / "hardlink.tar.gz"
            with tarfile.open(hardlink_tar, "w:gz") as tf:
                payload = b"ok"
                finfo = tarfile.TarInfo("libc-0.2.191/real.txt")
                finfo.size = len(payload)
                tf.addfile(finfo, io.BytesIO(payload))
                linfo = tarfile.TarInfo("libc-0.2.191/hard.txt")
                linfo.type = tarfile.LNKTYPE
                linfo.linkname = "libc-0.2.191/real.txt"
                tf.addfile(linfo)
            with tarfile.open(hardlink_tar, "r:gz") as tf:
                with self.assertRaises(znn.BuildError):
                    legacy._safe_extract_tar(tf, dest)

            source_root = base / "src"
            existing = source_root / "index.crates.io-new" / "libc-0.2.191"
            existing.mkdir(parents=True)
            (existing / "keep.txt").write_text("original", encoding="utf-8")
            real_home = base / "cargo-home"
            cache = real_home / "registry" / "cache" / "index.crates.io-new"
            cache.mkdir(parents=True)
            good_tar = cache / "libc-0.2.191.crate"
            with tarfile.open(good_tar, "w:gz") as tf:
                payload = b"// replacement\n"
                info = tarfile.TarInfo("libc-0.2.191/src/lib.rs")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))

            orig_replace = Path.replace

            def fail_staged_replace(self_path, target):
                if ".tmp-" in str(self_path) and target == existing:
                    raise OSError(errno.EIO, "simulated replace failure")
                return orig_replace(self_path, target)

            with mock.patch.object(Path, "replace", fail_staged_replace):
                with self.assertRaises(OSError):
                    legacy._extract_libc("0.2.191", source_root, real_home, base)

            self.assertTrue((existing / "keep.txt").is_file())
            self.assertEqual(
                (existing / "keep.txt").read_text(encoding="utf-8"), "original"
            )
            self.assertEqual(
                list((source_root / "index.crates.io-new").glob(".libc-0.2.191.old-*")),
                [],
            )

    def test_loader_build_requires_only_the_core_library(self):
        loader_build = load_module(
            "znn_loader_build_manifest", ROOT / "loader" / "build.py"
        )
        for abi, manifest_content, should_fail in (
            ("arm64-v8a", None, False),
            ("arm64-v8a", "\n   \n", False),
            ("mips64", None, False),
            ("mips64", "", False),
        ):
            with tempfile.TemporaryDirectory() as td:
                base = Path(td)
                fake_root = base / "repo"
                out_dir = base / "out"

                def fake_run(cmd, cwd=None, env=None, prefix=None):
                    _ = cwd, env, prefix
                    if "--build" in cmd:
                        build_dir = Path(cmd[cmd.index("--build") + 1])
                        build_dir.mkdir(parents=True, exist_ok=True)
                        if "znn_yukilinker_backend" in cmd:
                            yuki_out = build_dir / "out"
                            yuki_out.mkdir(parents=True, exist_ok=True)
                            (yuki_out / "libznn_yukilinker_backend.so").write_bytes(
                                b"\x7fELF"
                            )
                        else:
                            raw_out = out_dir / abi
                            raw_out.mkdir(parents=True, exist_ok=True)
                            (raw_out / "libzn_loader.so").write_bytes(b"\x7fELF")
                            if manifest_content is not None:
                                (build_dir / "plugins_manifest.txt").write_text(
                                    manifest_content, encoding="utf-8"
                                )
                    return 0

                with (
                    mock.patch.dict(
                        os.environ, {"ZNN_SPLIT_DEBUG_SYMBOLS": "0"}, clear=False
                    ),
                    mock.patch.object(loader_build, "ROOT", fake_root),
                    mock.patch.object(
                        loader_build,
                        "cmake_executable",
                        return_value=("cmake", (3, 30, 0)),
                    ),
                    mock.patch.object(loader_build, "write_cxx_config"),
                    mock.patch.object(
                        loader_build.znn, "loader_output", return_value=out_dir
                    ),
                    mock.patch.object(loader_build.znn, "run_capture", return_value=""),
                    mock.patch.object(loader_build.znn, "run", side_effect=fake_run),
                ):
                    if should_fail:
                        with self.assertRaises(znn.BuildError):
                            loader_build.build_abi(
                                abi,
                                "release",
                                2,
                                base / "ndk",
                                base / "legacy-ndk",
                                base / "prefab",
                                None,
                                False,
                            )
                    else:
                        loader_build.build_abi(
                            abi,
                            "release",
                            2,
                            base / "ndk",
                            base / "legacy-ndk",
                            base / "prefab",
                            None,
                            False,
                        )
                        self.assertTrue((out_dir / abi / "libzn_loader.so").is_file())

    def test_ephemeral_devkey_and_mazoku_key_resolution(self):
        znn_mod = load_module("znn_devkey_test", ROOT / "build.py")
        daemon_dir = str(ROOT / "daemon")
        sys.path.insert(0, daemon_dir)
        try:
            daemon_build = load_module(
                "znn_daemon_mazoku_test", ROOT / "daemon" / "build.py"
            )
        finally:
            if daemon_dir in sys.path:
                sys.path.remove(daemon_dir)

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            mod_dir = base / "module"
            devkey_dir = mod_dir / "build" / "devkey"
            mod_dir.mkdir(parents=True)

            (mod_dir / "private_key").write_bytes(b"\x01" * 64)
            with (
                mock.patch.object(znn_mod, "MODULE_DIR", mod_dir),
                mock.patch.object(znn_mod, "DEVKEY_DIR", devkey_dir),
                mock.patch.object(znn_mod, "run") as run_mock,
            ):
                self.assertIsNone(znn_mod.ensure_ephemeral_devkey())
            run_mock.assert_not_called()

            (mod_dir / "private_key").unlink()
            calls = []

            def fake_devkey_run(cmd, cwd=None, env=None, prefix=None):
                _ = cwd, prefix
                calls.append((cmd, dict(env)))
                out_idx = cmd.index("--out-dir") + 1
                out = Path(cmd[out_idx])
                out.mkdir(parents=True, exist_ok=True)
                (out / "private_key").write_bytes(b"\x11" * 64)
                (out / "mazoku").write_bytes(b"\x22" * 96)
                return 0

            with (
                mock.patch.object(znn_mod, "MODULE_DIR", mod_dir),
                mock.patch.object(znn_mod, "DEVKEY_DIR", devkey_dir),
                mock.patch.object(znn_mod, "run", side_effect=fake_devkey_run),
            ):
                produced = znn_mod.ensure_ephemeral_devkey()
                self.assertEqual(produced, devkey_dir)
                self.assertEqual(len(calls), 1)
                self.assertEqual(
                    calls[0][1]["CARGO_TARGET_DIR"],
                    str(mod_dir / "build" / "devkey-target"),
                )
                reused = znn_mod.ensure_ephemeral_devkey()
                self.assertEqual(reused, devkey_dir)
                self.assertEqual(len(calls), 1)

            with mock.patch.object(daemon_build, "ROOT", base):
                explicit = daemon_build.resolve_mazoku_path(
                    {"ZNN_MAZOKU_PATH": "module/src/mazoku"}
                )
                self.assertEqual(explicit, (base / "module/src/mazoku").resolve())
                (mod_dir / "private_key").write_bytes(b"\x01" * 64)
                self.assertIsNone(daemon_build.resolve_mazoku_path({}))

    def test_module_signing_key_fallback_and_abi_filtered_machikado(self):
        mod_build = load_module("znn_module_sign_test", ROOT / "module" / "build.py")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            mod_dir = base / "module"
            src_dir = mod_dir / "src"
            devkey_dir = mod_dir / "build" / "devkey"
            stage = base / "stage"
            src_dir.mkdir(parents=True)
            stage.mkdir(parents=True)
            (src_dir / "mazoku").write_bytes(b"\xaa" * 96)

            with (
                mock.patch.object(mod_build, "MODULE_DIR", mod_dir),
                mock.patch.object(mod_build, "SOURCE_DIR", src_dir),
                mock.patch.object(mod_build, "PRIVATE_KEY", mod_dir / "private_key"),
                mock.patch.object(mod_build, "DEVKEY_DIR", devkey_dir),
            ):
                with self.assertRaises(znn.BuildError):
                    mod_build.copy_mazoku(stage)
                with self.assertRaises(znn.BuildError):
                    mod_build.sign_stage(stage, ["arm64-v8a"])
                self.assertEqual(list(stage.glob("machikado*")), [])

                devkey_dir.mkdir(parents=True)
                (devkey_dir / "private_key").write_bytes(b"\xbb" * 64)
                (devkey_dir / "mazoku").write_bytes(b"\xcc" * 96)

                mod_build.copy_mazoku(stage)
                self.assertEqual((stage / "mazoku").read_bytes(), b"\xcc" * 96)

                with self.assertRaises(znn.BuildError):
                    mod_build.sign_stage(stage, ["arm64-v8a"])

                (stage / "module.prop").write_text("id=zygisknextsu\n", encoding="utf-8")
                (stage / "bin" / "arm64-v8a").mkdir(parents=True)
                (stage / "bin" / "arm64-v8a" / "znnd").write_bytes(
                    b"\x7fELF" + b"\xcc" * 32
                )
                (stage / "lib" / "arm64-v8a").mkdir(parents=True)
                (stage / "lib" / "arm64-v8a" / "libzn_loader.so").write_bytes(b"\x7fELF")
                (stage / "bin" / "riscv64").mkdir(parents=True)
                (stage / "bin" / "riscv64" / "znnd").write_bytes(
                    b"\x7fELF" + b"\xcc" * 32
                )
                (stage / "lib" / "riscv64").mkdir(parents=True)
                (stage / "lib" / "riscv64" / "libzn_loader.so").write_bytes(b"\x7fELF")

                seen_signer = {}

                def fake_signer(cmd, cwd=None, env=None, prefix=None):
                    _ = cwd, env, prefix
                    sep = cmd.index("--")
                    stage_arg = Path(cmd[sep + 1])
                    key_arg = Path(cmd[sep + 2])
                    jobs_arg = Path(cmd[sep + 3])
                    mazoku_arg = Path(cmd[sep + 4])
                    seen_signer["key"] = key_arg
                    seen_signer["mazoku"] = mazoku_arg
                    seen_signer["jobs"] = jobs_arg.read_text(encoding="utf-8")
                    member_pk = key_arg.read_bytes()[32:64]
                    outputs = {
                        line.split("\t", 1)[0]
                        for line in seen_signer["jobs"].splitlines()
                        if line.strip()
                    }
                    for name in outputs:
                        (stage_arg / name).write_bytes(b"\xdd" * 64 + member_pk)
                    return 0

                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("ZNN_MAZOKU_PATH", None)
                    with mock.patch.object(mod_build.znn, "run", side_effect=fake_signer):
                        mod_build.sign_stage(stage, ["arm64-v8a", "riscv64"])

                self.assertEqual(seen_signer["key"], devkey_dir / "private_key")
                self.assertEqual(seen_signer["mazoku"], stage / "mazoku")
                generated = sorted(p.name for p in stage.glob("machikado.*"))
                self.assertEqual(generated, ["machikado.arm64", "machikado.riscv64"])

                # Mismatched embedded ORG_PUBLIC_KEY in znnd must fail sign_stage
                (mod_dir / "private_key").write_bytes(b"\xee" * 64)
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("ZNN_MAZOKU_PATH", None)
                    mod_build.copy_mazoku(stage)
                    self.assertEqual((stage / "mazoku").read_bytes(), b"\xaa" * 96)
                    with mock.patch.object(mod_build.znn, "run", side_effect=fake_signer):
                        with self.assertRaises(znn.BuildError):
                            mod_build.sign_stage(stage, ["arm64-v8a"])

                # Once znnd embeds the matching ORG_PUBLIC_KEY, sign_stage succeeds
                (stage / "bin" / "arm64-v8a" / "znnd").write_bytes(
                    b"\x7fELF" + b"\xaa" * 32
                )
                with mock.patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("ZNN_MAZOKU_PATH", None)
                    with mock.patch.object(mod_build.znn, "run", side_effect=fake_signer):
                        mod_build.sign_stage(stage, ["arm64-v8a"])
                self.assertEqual(seen_signer["key"], mod_dir / "private_key")

                # Explicit ZNN_MAZOKU_PATH takes precedence over module/private_key
                custom_dir = base / "custom_key"
                custom_dir.mkdir()
                (custom_dir / "mazoku").write_bytes(b"\x77" * 96)
                (custom_dir / "private_key").write_bytes(b"\x88" * 64)
                resolved_mazoku, resolved_key = mod_build.resolve_signing_keys(
                    {"ZNN_MAZOKU_PATH": str(custom_dir / "mazoku")}
                )
                self.assertEqual(resolved_mazoku, custom_dir / "mazoku")
                self.assertEqual(resolved_key, custom_dir / "private_key")

    def test_webui_dynamic_disable_label_and_ru_seed_translation(self):
        config_model = (ROOT / "webui" / "src" / "config-model.ts").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("disable: t(", config_model)
        self.assertIn('if (id === "disable") return t("config.disable");', config_model)

        ru_i18n = (ROOT / "webui" / "src" / "i18n" / "ru.ts").read_text(
            encoding="utf-8"
        )
        self.assertIn('"color.seed": "Базовый цвет",', ru_i18n)
        self.assertNotIn("Цвет семени", ru_i18n)

    def test_eh_frame_hdr_always_retained_for_exception_enabled_loader_and_plugins(self):
        cmake = (ROOT / "loader" / "src" / "CMakeLists.txt").read_text(encoding="utf-8")
        self.assertNotIn("ZNN_EH_FRAME_HDR", cmake)
        self.assertGreaterEqual(
            cmake.count("target_link_options(") and cmake.count("-Wl,--eh-frame-hdr"),
            1,
        )

        hook_cpp = (ROOT / "loader" / "src" / "api" / "hook.cpp").read_text(
            encoding="utf-8"
        )
        self.assertIn("inlineHookChainingEnabled()", hook_cpp)
        self.assertIn("if (!can_chain || it->second.unhooking_count > 0 ||", hook_cpp)

        max_settings = znn.optimize.profile_settings(znn.optimize.PROFILE_MAX)
        self.assertFalse(max_settings.eh_frame_hdr)
        loader_ldflags = znn.optimize.loader_linker_flags(
            max_settings, "release", legacy=False
        )
        self.assertNotIn("--no-eh-frame-hdr", loader_ldflags)
        rust_ldflags = znn.optimize.rust_flags(max_settings, "release", legacy=False)
        self.assertIn("-C link-arg=-Wl,--no-eh-frame-hdr", rust_ldflags)

    def test_sepolicy_scopes_execmem_and_allows_memfd_dual_mapping(self):
        sepolicy = (ROOT / "module" / "src" / "sepolicy.rule").read_text(
            encoding="utf-8"
        )
        for line in sepolicy.splitlines():
            self.assertNotIn(";", line)
        rules = [
            line.strip()
            for line in sepolicy.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        allowed_execmem = {
            "allow zygote zygote process execmem",
            "allow system_server system_server process execmem",
        }
        for rule in rules:
            self.assertNotIn("execmem", rule)
            self.assertNotRegex(rule, r"\bopen\b")
        runtime = (ROOT / "module" / "src" / "post-fs-data.sh").read_text(
            encoding="utf-8"
        )
        for rule in allowed_execmem:
            self.assertIn(rule, runtime)
        self.assertIn(
            "allow domain tmpfs file { getattr map read write execute }", rules
        )
        self.assertIn(
            "allow domain domain memfd_file { getattr map read write execute }",
            rules,
        )

    def test_late_load_reuses_post_fs_data_for_zygisk_policy(self):
        late_load = (ROOT / "module" / "src" / "late-load.sh").read_text(
            encoding="utf-8"
        )
        post_fs = (ROOT / "module" / "src" / "post-fs-data.sh").read_text(
            encoding="utf-8"
        )
        soft_reboot = (ROOT / "module" / "src" / "emulated-soft-reboot.sh").read_text(
            encoding="utf-8"
        )

        self.assertIn('. "$MODDIR/post-fs-data.sh"', late_load)
        self.assertNotIn("./bin/znnd", late_load)
        self.assertIn("apply_zygisk_execmem", post_fs)
        self.assertIn('setsid "$MODDIR/bin/znnd" "$MODDIR"', post_fs)
        self.assertIn('"$MODDIR/bin/znnd" --ctl exit', soft_reboot)

    def test_late_load_completes_recovery_in_the_blocking_stage(self):
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td)
            state = directory / "state"
            state.mkdir()
            for name in ("late-load.sh", "post-fs-data.sh"):
                (directory / name).write_text(
                    (ROOT / "module/src" / name).read_text()
                    .replace("/data/adb/zygisknextsu", str(state))
                )
            binary = directory / "bin/znnd"
            binary.parent.mkdir()
            binary.write_text(
                '#!/bin/sh\n[ "$1" = --ctl ] && [ "$2" = late-load ] || exit 8\nexit 7\n'
            )
            binary.chmod(0o755)
            result = subprocess.run(["sh", str(directory / "late-load.sh")])
            self.assertEqual(result.returncode, 7)

    def test_zygisk_component_build_and_libcxx_flag(self):
        znn = load_module("znn_root_zygisk_component_test", ROOT / "build.py")
        self.assertIn("zygisk", znn.OPTIONAL_COMPONENTS)
        self.assertEqual(znn.selected_components("zygisk"), ["zygisk"])

        recorded = []

        def fake_run(cmd, cwd=None, env=None, prefix=None):
            _ = cwd, env, prefix
            recorded.append([str(part) for part in cmd])
            return 0

        opts = znn.parse_arguments(
            [
                "assembleRelease",
                "--jobs",
                "4",
                "--components",
                "loader,zygisk",
                "--abis",
                "arm64-v8a",
                "--libcxx-aar",
                "/fake/libcxx.aar",
            ]
        )
        state = {"webui": True, "env": {}}
        with (
            mock.patch.object(znn, "run", side_effect=fake_run),
            mock.patch.object(znn, "verify_versions"),
        ):
            znn.build_artifacts("release", opts, state)
        self.assertEqual(len(recorded), 2)
        zygisk_cmd = next(c for c in recorded if "zygisk" in c[1])
        self.assertEqual(
            zygisk_cmd[zygisk_cmd.index("--libcxx-aar") + 1],
            "/fake/libcxx.aar",
        )

        recorded.clear()
        opts_default = znn.parse_arguments(
            [
                "assembleRelease",
                "--jobs",
                "4",
                "--abis",
                "arm64-v8a",
            ]
        )
        state = {"webui": True, "env": {}}
        with (
            mock.patch.object(znn, "run", side_effect=fake_run),
            mock.patch.object(znn, "verify_versions"),
            mock.patch.object(znn, "ensure_ephemeral_devkey", return_value=None),
            mock.patch.object(znn, "MODULE_DIR", Path("/nonexistent-module-dir")),
        ):
            znn.build_artifacts("release", opts_default, state)
        self.assertTrue(any("zygisk" in c[1] for c in recorded))

    def test_module_package_required_artifacts_follow_selected_components(self):
        mod_build = load_module(
            "znn_module_required_components_test", ROOT / "module" / "build.py"
        )
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            abi = "arm64-v8a"
            for path in (
                base / "loader" / abi / "libzn_loader.so",
                base / "daemon" / abi / "znnd",
            ):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture")
            with (
                mock.patch.dict(
                    os.environ,
                    {"ZNN_ABIS": abi, "ZNN_COMPONENTS": "loader,daemon"},
                ),
                mock.patch.object(
                    mod_build.znn, "selected_abis", return_value=[abi]
                ),
                mock.patch.object(mod_build.znn, "loader_output", return_value=base / "loader"),
                mock.patch.object(mod_build.znn, "daemon_output", return_value=base / "daemon"),
                mock.patch.object(mod_build.znn, "zygisk_output", return_value=base / "zygisk"),
            ):
                artifacts = mod_build.required_artifacts("release")
        self.assertEqual(
            {relative for _, relative in artifacts},
            {
                Path("lib") / abi / "libzn_loader.so",
                Path("bin") / abi / "znnd",
            },
        )


if __name__ == "__main__":
    unittest.main()
