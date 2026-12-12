#!/usr/bin/env python3
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "module/src/default-plugins.sh"


class DefaultPluginInstallTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory(prefix="znn-default-plugins-")
        self.addCleanup(workspace.cleanup)
        self.base = Path(workspace.name)
        self.commands = self.base / "commands"
        self.module = self.base / "module"
        self.plugins = self.base / "plugins"
        self.temporary = self.base / "tmp"
        self.download_log = self.base / "downloads.jsonl"
        self.install_log = self.base / "installs.jsonl"
        for directory in (self.commands, self.module / "bin", self.temporary):
            directory.mkdir(parents=True)
        self.executable(
            self.commands / "curl",
            r'''
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            url = args[-1]
            with open(os.environ["ZNN_TEST_DOWNLOAD_LOG"], "a") as log:
                log.write(json.dumps(url) + "\n")
            if "/releases/latest/download/" not in url:
                sys.exit("installer must request latest release assets")
            if os.environ.get("ZNN_TEST_DOWNLOAD_FAILURE", "\0") in url:
                sys.exit(22)
            if url.endswith("/update.json"):
                body = os.environ.get(
                    "ZNN_TEST_UPDATE_JSON",
                    '{\n  "libUrl": {},\n  "version": "new release",\n  "versionCode": 37\n}\n',
                )
            else:
                body = url
            output = None
            for option in ("--output", "-o"):
                if option in args:
                    output = Path(args[args.index(option) + 1])
            if output is None:
                sys.stdout.write(body)
            else:
                output.write_text(body)
            ''',
        )
        self.executable(
            self.module / "bin/znnd",
            r'''
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            with open(os.environ["ZNN_TEST_INSTALL_LOG"], "a") as log:
                log.write(json.dumps(args) + "\n")
            if len(args) != 7 or args[:2] != ["--ctl", "plugin-install"]:
                sys.exit("invalid plugin-install invocation")
            source, repository, abi, library, version = args[2:]
            expected = f"{repository}/releases/latest/download/{Path(library).stem}-{abi}.so"
            if Path(source).read_text() != expected or version != "37":
                sys.exit("downloaded library or expected metadata does not match")
            if os.environ.get("ZNN_TEST_REJECT_REPOSITORY", "\0") in repository:
                sys.exit("plugin metadata rejected")
            target = Path(os.environ["ZNN_TEST_PLUGIN_ROOT"]) / abi / library
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(expected)
            ''',
        )

    def executable(self, path, source):
        path.write_text(f"#!{sys.executable}\n" + textwrap.dedent(source).lstrip())
        path.chmod(0o755)

    def read_log(self, path):
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines()]

    def run_installer(self, arch="arm64", is64bit=True, arm32="armeabi-v7a", **extra):
        environment = {
            **os.environ,
            "ARCH": arch,
            "IS64BIT": "true" if is64bit else "false",
            "ARM32_ABI": arm32,
            "MODPATH": str(self.module),
            "TMPDIR": str(self.temporary),
            "PATH": str(self.commands) + os.pathsep + os.defpath,
            "ZNN_TEST_DOWNLOAD_LOG": str(self.download_log),
            "ZNN_TEST_INSTALL_LOG": str(self.install_log),
            "ZNN_TEST_PLUGIN_ROOT": str(self.plugins),
            **extra,
        }
        result = subprocess.run(
            [
                "/bin/sh",
                "-ec",
                'umask 077; original_umask=$(umask); '
                'ui_print() { printf "%s\\n" "$*"; }; . "$1"; '
                'install_default_plugins "$2"; [ "$(umask)" = "$original_umask" ]',
                "default-plugin-test",
                str(INSTALLER),
                str(self.plugins),
            ],
            env=environment,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(list(self.temporary.iterdir()), [], "download staging was not removed")
        return result.stdout + result.stderr

    def installed(self):
        return {str(path.relative_to(self.plugins)) for path in self.plugins.glob("*/*.so")}

    def add_32bit_loader(self):
        loader = self.module / "lib/libzn_loader.so"
        loader.parent.mkdir(parents=True)
        loader.touch()

    def test_empty_install_fetches_latest_for_both_arm_abis_and_preserves_on_reinstall(self):
        self.add_32bit_loader()
        self.run_installer()
        self.assertEqual(
            self.installed(),
            {
                f"{abi}/{library}"
                for abi in ("arm64-v8a", "armeabi-v7a")
                for library in ("libinline_dobby.so", "libplt_yukiplt.so")
            },
        )
        urls = self.read_log(self.download_log)
        self.assertEqual(len(urls), 6)
        self.assertTrue(all("/releases/latest/download/" in url for url in urls))
        self.assertEqual(sum(url.endswith("/update.json") for url in urls), 2)
        self.assertEqual(len(self.read_log(self.install_log)), 4)
        self.assertEqual(stat.S_IMODE(self.plugins.stat().st_mode), 0o755)
        for path in self.plugins.glob("*/*"):
            self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        self.run_installer()
        self.assertEqual(self.read_log(self.download_log), urls)
        self.assertEqual(len(self.read_log(self.install_log)), 4)

    def test_primary_abis_choose_the_expected_defaults(self):
        cases = [
            ("arm64", True, "arm64-v8a", "dobby"),
            ("arm", False, "armeabi-v7a", "dobby"),
            ("x64", True, "x86_64", "dobby"),
            ("x86", False, "x86", "dobby"),
            ("riscv64", True, "riscv64", "rv64hook"),
        ]
        for arch, is64bit, abi, inline in cases:
            with self.subTest(arch=arch):
                self.run_installer(arch=arch, is64bit=is64bit)
                self.assertEqual(
                    self.installed(),
                    {f"{abi}/libinline_{inline}.so", f"{abi}/libplt_yukiplt.so"},
                )
                shutil.rmtree(self.plugins)

    def test_x64_installs_x86_plugins_when_32bit_loader_is_present(self):
        self.add_32bit_loader()
        self.run_installer(arch="x64")
        self.assertEqual(
            self.installed(),
            {
                f"{abi}/{library}"
                for abi in ("x86_64", "x86")
                for library in ("libinline_dobby.so", "libplt_yukiplt.so")
            },
        )

    def test_any_existing_abi_plugin_prevents_downloads_and_updates(self):
        existing = self.plugins / "x86/libinline_custom.so"
        existing.parent.mkdir(parents=True)
        existing.write_bytes(b"existing plugin")
        self.run_installer()
        self.assertEqual(existing.read_bytes(), b"existing plugin")
        self.assertEqual(self.read_log(self.download_log), [])
        self.assertEqual(self.read_log(self.install_log), [])

    def test_existing_symlink_is_preserved(self):
        existing = self.plugins / "arm64-v8a/libinline_dobby.so"
        existing.parent.mkdir(parents=True)
        existing.symlink_to("missing-plugin")
        self.run_installer()
        self.assertTrue(existing.is_symlink())
        self.assertEqual(self.read_log(self.download_log), [])

    def test_unsupported_abis_skip_without_network_requests(self):
        for arch, is64bit in (("arm", False), ("mips", False), ("mips64", True)):
            with self.subTest(arch=arch):
                output = self.run_installer(arch=arch, is64bit=is64bit, arm32="armeabi")
                self.assertTrue(output.strip(), "unsupported defaults need a visible explanation")
        self.assertEqual(self.read_log(self.download_log), [])
        self.assertEqual(self.read_log(self.install_log), [])

    def test_missing_curl_does_not_abort_module_installation(self):
        utilities = self.base / "utilities"
        utilities.mkdir()
        for name in ("mkdir", "mktemp", "rm", "sed", "awk", "find", "dirname", "head", "tr"):
            command = shutil.which(name)
            if command:
                (utilities / name).symlink_to(command)
        output = self.run_installer(PATH=str(utilities))
        self.assertIn("curl", output)
        self.assertEqual(self.read_log(self.install_log), [])

    def test_release_download_failure_still_attempts_the_other_plugin(self):
        output = self.run_installer(ZNN_TEST_DOWNLOAD_FAILURE="plugin_dobby/")
        self.assertEqual(self.installed(), {"arm64-v8a/libplt_yukiplt.so"})
        self.assertIn("dobby", output)
        self.assertEqual(len(self.read_log(self.install_log)), 1)

    def test_library_download_failure_never_reaches_the_installer(self):
        self.run_installer(ZNN_TEST_DOWNLOAD_FAILURE="libinline_dobby-")
        self.assertEqual(self.installed(), {"arm64-v8a/libplt_yukiplt.so"})
        self.assertEqual(len(self.read_log(self.install_log)), 1)

    def test_invalid_release_version_never_installs_a_library(self):
        for version in ('"37"', "0", "-1", "37.5"):
            with self.subTest(version=version):
                output = self.run_installer(
                    ZNN_TEST_UPDATE_JSON='{\n  "versionCode": ' + version + '\n}\n'
                )
                self.assertTrue(output.strip())
                self.assertEqual(self.read_log(self.install_log), [])
        self.assertEqual(self.installed(), set())

    def test_metadata_rejection_preserves_success_of_the_other_plugin(self):
        output = self.run_installer(ZNN_TEST_REJECT_REPOSITORY="plugin_dobby")
        self.assertEqual(self.installed(), {"arm64-v8a/libplt_yukiplt.so"})
        self.assertIn("dobby", output)
        self.assertEqual(len(self.read_log(self.install_log)), 2)


if __name__ == "__main__":
    unittest.main()
