/*
 * SPDX-License-Identifier: GPL-3.0-or-later AND LicenseRef-DCLPL-2.0
 *
 * This file is part of ZNNext.
 *
 * ZNNext is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * ZNNext is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with ZNNext. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (C) 2026 VeryBaaad <verybaaad@outlook.com>
 */

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use machikado_rs::{FileEntry, verify};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::daemon::MODULE_ID;
use crate::mazoku::ORG_PUBLIC_KEY;
use crate::sys::fs as raw_fs;
use crate::sys::fs::EntryKind;

const REQUIRED_SIGNED_FILES: [&str; 10] = [
    "bin/znnd",
    "bugreport.sh",
    "emulated-soft-reboot.sh",
    "late-load.sh",
    "lib64/libzn_loader.so",
    "mazoku",
    "module.prop.orig",
    "post-fs-data.sh",
    "sepolicy.rule",
    "uninstall.sh",
];

const OPTIONAL_SIGNED_FILES: [&str; 3] = ["bin/znnd32", "lib/libzn_loader.so", "znn.kpm"];

const UNSIGNED_ROOT_ALLOWLIST: [&str; 6] = [
    "machikado",
    "module.prop",
    "skip_mount",
    "disable",
    "remove",
    "update",
];

const ALLOWED_DIRECTORIES: [&str; 7] = [
    "bin",
    "lib",
    "lib/plugins",
    "lib64",
    "lib64/plugins",
    "webroot",
    "licenses",
];

#[derive(Debug)]
pub(crate) struct VerifiedModule {
    pub root_fd: OwnedFd,
    pub version: Option<String>,
    digests: BTreeMap<String, [u8; 32]>,
}

impl VerifiedModule {
    pub(crate) fn has_file(&self, relative_path: &str) -> bool {
        self.digests.contains_key(relative_path)
    }

    pub(crate) fn has_plugin(&self, is_64: bool, soname: &str) -> bool {
        let key = format!("{}/plugins/{soname}", if is_64 { "lib64" } else { "lib" });
        self.digests.contains_key(&key)
    }

    pub(crate) fn plugin_paths(&self) -> impl Iterator<Item = &str> {
        self.digests
            .keys()
            .map(String::as_str)
            .filter(|path| path.starts_with("lib64/plugins/") || path.starts_with("lib/plugins/"))
    }

    pub(crate) fn open_verified_file(&self, relative_path: &str) -> io::Result<(File, Vec<u8>)> {
        let Some(expected) = self.digests.get(relative_path) else {
            return Err(with_path(
                relative_path,
                io::Error::from_raw_os_error(libc::ENOENT),
            ));
        };
        let context = |error| with_path(relative_path, error);
        let mut file = raw_fs::open_path_nofollow_components(self.root_fd.as_fd(), relative_path)
            .map_err(context)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(context)?;
        let actual = sha256_digest(&bytes);
        if !bool::from(actual.ct_eq(expected)) {
            return Err(with_path(
                relative_path,
                io::Error::new(io::ErrorKind::InvalidData, "verified file digest mismatch"),
            ));
        }
        let _ = file.rewind();
        Ok((file, bytes))
    }

    pub(crate) fn open_verified_exec(&self, relative_path: &str) -> io::Result<File> {
        let (file, _) = self.open_verified_file(relative_path)?;
        let meta = file
            .metadata()
            .map_err(|error| with_path(relative_path, error))?;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(with_path(
                relative_path,
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "verified executable is not marked executable",
                ),
            ));
        }
        Ok(file)
    }

    pub(crate) fn loader_content(&self, is_64: bool) -> io::Result<Vec<u8>> {
        let key = if is_64 {
            "lib64/libzn_loader.so"
        } else {
            "lib/libzn_loader.so"
        };
        self.open_verified_file(key).map(|(_, bytes)| bytes)
    }

    pub(crate) fn plugin_content(&self, is_64: bool, soname: &str) -> io::Result<Vec<u8>> {
        let key = format!("{}/plugins/{soname}", if is_64 { "lib64" } else { "lib" });
        self.open_verified_file(&key).map(|(_, bytes)| bytes)
    }
}

struct TreeScan {
    machikado: Option<Vec<u8>>,
    entries: Vec<FileEntry>,
    has_lib64_plugins_dir: bool,
}

fn with_path(path: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{path}: {error}"))
}

fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn read_file_from_root(root_fd: BorrowedFd<'_>, relative_path: &str) -> io::Result<Vec<u8>> {
    let context = |error| with_path(relative_path, error);
    let mut file =
        raw_fs::open_path_nofollow_components(root_fd, relative_path).map_err(context)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(context)?;
    Ok(bytes)
}

fn read_file_in_dir(
    dir_fd: BorrowedFd<'_>,
    name: &OsStr,
    relative_path: &str,
) -> io::Result<Vec<u8>> {
    let context = |error| with_path(relative_path, error);
    let mut file = raw_fs::open_file_nofollow_nonblock(dir_fd, name).map_err(context)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(context)?;
    Ok(bytes)
}

fn is_allowed_directory(relative_path: &str) -> bool {
    ALLOWED_DIRECTORIES.contains(&relative_path) || relative_path.starts_with("webroot/")
}

fn is_unsigned_allowed_file(relative_path: &str) -> bool {
    UNSIGNED_ROOT_ALLOWLIST.contains(&relative_path)
        || relative_path
            .strip_prefix("licenses/")
            .is_some_and(|name| !name.is_empty() && !name.contains('/'))
}

fn is_orphan_prop_temp(relative_path: &str) -> bool {
    relative_path
        .strip_prefix(".module.prop.tmp.")
        .is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn is_signed_candidate_file(relative_path: &str) -> bool {
    REQUIRED_SIGNED_FILES.contains(&relative_path)
        || OPTIONAL_SIGNED_FILES.contains(&relative_path)
        || relative_path.starts_with("lib/plugins/")
        || relative_path.starts_with("lib64/plugins/")
        || relative_path.starts_with("webroot/")
}

fn walk_dir(dir_fd: BorrowedFd<'_>, prefix: &str, scan: &mut TreeScan) -> io::Result<()> {
    let mut names = raw_fs::read_dir_names(dir_fd).map_err(|error| {
        if prefix.is_empty() {
            error
        } else {
            with_path(prefix, error)
        }
    })?;
    names.sort();

    for name in names {
        let Some(name_str) = name.to_str() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "non-UTF-8 entry in module directory",
            ));
        };
        let relative_path = if prefix.is_empty() {
            name_str.to_owned()
        } else {
            format!("{prefix}/{name_str}")
        };
        match raw_fs::stat_at_nofollow(dir_fd, &name)
            .map_err(|error| with_path(&relative_path, error))?
        {
            EntryKind::Dir => {
                if !is_allowed_directory(&relative_path) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{relative_path}: unexpected directory in module tree"),
                    ));
                }
                if relative_path == "lib64/plugins" {
                    scan.has_lib64_plugins_dir = true;
                }
                let child_fd = raw_fs::openat_dir_nofollow(dir_fd, &name)
                    .map_err(|error| with_path(&relative_path, error))?;
                walk_dir(child_fd.as_fd(), &relative_path, scan)?;
            }
            EntryKind::File => {
                if relative_path == "machikado" {
                    scan.machikado = Some(read_file_in_dir(dir_fd, &name, &relative_path)?);
                } else if is_unsigned_allowed_file(&relative_path) {
                    let _ = raw_fs::open_file_nofollow_nonblock(dir_fd, &name)
                        .map_err(|error| with_path(&relative_path, error))?;
                } else if prefix.is_empty() && is_orphan_prop_temp(&relative_path) {
                    let _ = raw_fs::open_file_nofollow_nonblock(dir_fd, &name)
                        .map_err(|error| with_path(&relative_path, error))?;
                    match raw_fs::unlink_at(dir_fd, &name) {
                        Ok(()) => {
                            crate::log::logw!(
                                "machikado: cleaned up orphaned temporary file {relative_path}"
                            );
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(with_path(&relative_path, error)),
                    }
                } else if is_signed_candidate_file(&relative_path) {
                    scan.entries.push(FileEntry {
                        content: read_file_in_dir(dir_fd, &name, &relative_path)?,
                        relative_path,
                    });
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{relative_path}: unexpected file in module directory"),
                    ));
                }
            }
            EntryKind::Other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{relative_path}: expected a regular file or directory"),
                ));
            }
        }
    }
    Ok(())
}

fn collect_verified_tree(root_fd: BorrowedFd<'_>) -> io::Result<(Vec<u8>, Vec<FileEntry>)> {
    let mut scan = TreeScan {
        machikado: None,
        entries: Vec::new(),
        has_lib64_plugins_dir: false,
    };
    walk_dir(root_fd, "", &mut scan)?;
    scan.entries
        .sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

    for required in REQUIRED_SIGNED_FILES {
        if scan
            .entries
            .binary_search_by(|entry| entry.relative_path.as_str().cmp(required))
            .is_err()
        {
            return Err(with_path(
                required,
                io::Error::from_raw_os_error(libc::ENOENT),
            ));
        }
    }
    if !scan.has_lib64_plugins_dir {
        return Err(with_path(
            "lib64/plugins",
            io::Error::from_raw_os_error(libc::ENOENT),
        ));
    }
    let Some(machikado) = scan.machikado else {
        return Err(with_path(
            "machikado",
            io::Error::from_raw_os_error(libc::ENOENT),
        ));
    };
    Ok((machikado, scan.entries))
}

fn version(contents: &[u8]) -> Option<String> {
    let value = std::str::from_utf8(contents)
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("version="))?
        .trim();
    (!value.is_empty()).then(|| value.to_owned())
}

pub(crate) fn installed_version(module_dir: &Path) -> Option<String> {
    let root_fd = raw_fs::open_dir_nofollow(module_dir).ok()?;
    let contents = match read_file_from_root(root_fd.as_fd(), "module.prop.orig") {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            read_file_from_root(root_fd.as_fd(), "module.prop").ok()?
        }
        result => result.ok()?,
    };
    version(&contents)
}

pub(crate) fn verify_module_open(module_dir: &Path) -> io::Result<VerifiedModule> {
    let root_fd = raw_fs::open_dir_nofollow(module_dir)?;
    let (machikado, entries) = collect_verified_tree(root_fd.as_fd())?;
    let contents = |path: &str| {
        entries
            .binary_search_by(|entry| entry.relative_path.as_str().cmp(path))
            .ok()
            .map(|index| entries[index].content.as_slice())
    };
    let mazoku =
        contents("mazoku").ok_or_else(|| io::Error::other("missing signed mazoku entry"))?;
    let (ok, error) = verify(&machikado, mazoku, &entries, MODULE_ID, &ORG_PUBLIC_KEY);
    if !ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            error.map_or_else(
                || "signature verification failed".to_owned(),
                |error| error.to_string(),
            ),
        ));
    }
    let version = contents("module.prop.orig").and_then(version);
    let digests = entries
        .into_iter()
        .map(|entry| {
            let digest = sha256_digest(&entry.content);
            (entry.relative_path, digest)
        })
        .collect();
    Ok(VerifiedModule {
        root_fd,
        version,
        digests,
    })
}

pub(crate) fn verify_module(module_dir: &Path) -> io::Result<Option<String>> {
    verify_module_open(module_dir).map(|verified| verified.version)
}

pub(crate) fn restore_prop(module_dir: &Path) {
    let Ok(root_fd) = raw_fs::open_dir_nofollow(module_dir) else {
        return;
    };
    let Ok(bytes) = read_file_from_root(root_fd.as_fd(), "module.prop.orig") else {
        return;
    };
    let temp_name = format!(".module.prop.tmp.{}", std::process::id());
    let _ = raw_fs::write_file_atomic_in_dir(
        root_fd.as_fd(),
        OsStr::new("module.prop"),
        OsStr::new(&temp_name),
        &bytes,
    );
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn temp_dir(label: &str) -> std::path::PathBuf {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "znn-machikado-{label}-{}-{}-{}",
            std::process::id(),
            crate::procfs::now_ms(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn populate_valid_tree(module: &Path) {
        fs::create_dir_all(module.join("bin")).unwrap();
        fs::create_dir_all(module.join("lib/plugins")).unwrap();
        fs::create_dir_all(module.join("lib64/plugins")).unwrap();
        fs::create_dir_all(module.join("webroot/assets")).unwrap();
        fs::create_dir_all(module.join("licenses")).unwrap();

        for path in REQUIRED_SIGNED_FILES {
            fs::write(module.join(path), b"signed-placeholder").unwrap();
        }
        fs::write(module.join("module.prop.orig"), b"version=2.0.0\n").unwrap();
        fs::write(module.join("bin/znnd32"), b"znnd32").unwrap();
        fs::write(module.join("lib/libzn_loader.so"), b"loader32").unwrap();
        fs::write(module.join("znn.kpm"), b"kpm").unwrap();
        fs::write(module.join("lib64/plugins/libzn_inline_dobby.so"), b"p64").unwrap();
        fs::write(module.join("lib/plugins/libzn_inline_dobby.so"), b"p32").unwrap();
        fs::write(module.join("webroot/index.html"), b"<html/>").unwrap();
        fs::write(module.join("webroot/assets/app.js"), b"js").unwrap();

        fs::write(module.join("machikado"), b"sig").unwrap();
        fs::write(module.join("module.prop"), b"version=2.0.0\n").unwrap();
        fs::write(module.join("skip_mount"), b"").unwrap();
        fs::write(module.join("update"), b"").unwrap();
        fs::write(module.join("licenses/LICENSE-GPL-3.0"), b"GPL").unwrap();
    }

    #[test]
    fn accepts_clean_tree_and_rejects_unexpected_files_and_dirs() {
        let base = temp_dir("full-tree");
        let clean = base.join("clean");
        populate_valid_tree(&clean);
        let clean_fd = raw_fs::open_dir_nofollow(&clean).unwrap();
        let (machikado, entries) = collect_verified_tree(clean_fd.as_fd()).unwrap();
        assert_eq!(machikado, b"sig");
        assert!(entries.iter().any(|e| e.relative_path == "bin/znnd"));
        assert!(
            entries
                .iter()
                .any(|e| e.relative_path == "webroot/assets/app.js")
        );
        assert!(
            !entries
                .iter()
                .any(|e| e.relative_path.starts_with("licenses/"))
        );

        for unexpected_file in [
            "service.sh",
            "system.prop",
            "zn_modules.txt",
            "bin/extra",
            "lib64/extra.so",
            "lib/extra.so",
        ] {
            let dir = base.join(unexpected_file.replace('/', "_"));
            populate_valid_tree(&dir);
            fs::write(dir.join(unexpected_file), b"evil").unwrap();
            let fd = raw_fs::open_dir_nofollow(&dir).unwrap();
            let err = collect_verified_tree(fd.as_fd()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains(unexpected_file));
            assert!(verify_module(&dir).is_err());
        }

        for unexpected_dir in ["system", "system/bin", "vendor", "licenses/nested"] {
            let dir = base.join(format!("dir_{}", unexpected_dir.replace('/', "_")));
            populate_valid_tree(&dir);
            fs::create_dir_all(dir.join(unexpected_dir)).unwrap();
            let fd = raw_fs::open_dir_nofollow(&dir).unwrap();
            let err = collect_verified_tree(fd.as_fd()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(verify_module(&dir).is_err());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_symlinks_anywhere_in_module_tree() {
        let base = temp_dir("symlinks");
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("payload"), b"fake").unwrap();

        for symlink_rel in [
            "service.sh",
            "module.prop",
            "bin/extra_link",
            "lib64/extra_link.so",
            "webroot/index_link.html",
            "licenses/LICENSE-LINK",
        ] {
            let dir = base.join(format!("sym_{}", symlink_rel.replace('/', "_")));
            populate_valid_tree(&dir);
            let target_path = dir.join(symlink_rel);
            let _ = fs::remove_file(&target_path);
            symlink(outside.join("payload"), &target_path).unwrap();
            let fd = raw_fs::open_dir_nofollow(&dir).unwrap();
            let err = collect_verified_tree(fd.as_fd()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains(symlink_rel));
            assert!(verify_module(&dir).is_err());
        }

        let dir_sym = base.join("sym_bin_dir");
        populate_valid_tree(&dir_sym);
        fs::remove_dir_all(dir_sym.join("bin")).unwrap();
        symlink(&outside, dir_sym.join("bin")).unwrap();
        let fd = raw_fs::open_dir_nofollow(&dir_sym).unwrap();
        assert!(read_file_from_root(fd.as_fd(), "bin/znnd").is_err());
        assert!(collect_verified_tree(fd.as_fd()).is_err());
        assert!(verify_module(&dir_sym).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn restore_prop_replaces_symlink_without_writing_target() {
        let base = temp_dir("restore");
        let outside = base.join("outside.prop");
        let module = base.join("module");
        fs::create_dir_all(&module).unwrap();
        fs::write(&outside, b"sentinel").unwrap();
        fs::write(module.join("module.prop.orig"), b"version=1.0\n").unwrap();
        symlink(&outside, module.join("module.prop")).unwrap();

        restore_prop(&module);

        assert_eq!(fs::read(&outside).unwrap(), b"sentinel");
        let meta = fs::symlink_metadata(module.join("module.prop")).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(
            fs::read(module.join("module.prop")).unwrap(),
            b"version=1.0\n"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cleans_orphan_prop_temp_regular_file_and_rejects_symlinks_or_bad_names() {
        let base = temp_dir("orphan-prop-tmp");
        let clean = base.join("clean");
        populate_valid_tree(&clean);
        let orphan = clean.join(".module.prop.tmp.4242");
        fs::write(&orphan, b"partial write").unwrap();

        let fd = raw_fs::open_dir_nofollow(&clean).unwrap();
        let (machikado, _) = collect_verified_tree(fd.as_fd()).unwrap();
        assert_eq!(machikado, b"sig");
        assert!(!orphan.exists());

        let sym_dir = base.join("sym_orphan");
        populate_valid_tree(&sym_dir);
        let outside = base.join("outside.txt");
        fs::write(&outside, b"keep").unwrap();
        symlink(&outside, sym_dir.join(".module.prop.tmp.999")).unwrap();
        let sym_fd = raw_fs::open_dir_nofollow(&sym_dir).unwrap();
        let err = collect_verified_tree(sym_fd.as_fd()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(outside.is_file());

        for bad_rel in [
            ".module.prop.tmp.",
            ".module.prop.tmp.abc",
            "bin/.module.prop.tmp.123",
        ] {
            let dir = base.join(bad_rel.replace(['/', '.'], "_"));
            populate_valid_tree(&dir);
            fs::write(dir.join(bad_rel), b"bad").unwrap();
            let bad_fd = raw_fs::open_dir_nofollow(&dir).unwrap();
            let err = collect_verified_tree(bad_fd.as_fd()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn verified_module_enforces_root_fd_and_digest_against_post_verify_tampering() {
        let base = temp_dir("tamper-guard");
        let clean = base.join("clean");
        populate_valid_tree(&clean);
        fs::set_permissions(clean.join("bin/znnd32"), fs::Permissions::from_mode(0o755)).unwrap();

        let root_fd = raw_fs::open_dir_nofollow(&clean).unwrap();
        let (_, entries) = collect_verified_tree(root_fd.as_fd()).unwrap();
        let digests = entries
            .into_iter()
            .map(|e| (e.relative_path, sha256_digest(&e.content)))
            .collect();
        let verified = VerifiedModule {
            root_fd,
            version: Some("2.0.0".to_owned()),
            digests,
        };

        assert_eq!(verified.loader_content(false).unwrap(), b"loader32");
        assert_eq!(
            verified
                .plugin_content(true, "libzn_inline_dobby.so")
                .unwrap(),
            b"p64"
        );
        assert!(verified.open_verified_exec("bin/znnd32").is_ok());

        // In-place overwrite after verification must fail SHA-256 check.
        fs::write(clean.join("lib/libzn_loader.so"), b"tampered-loader").unwrap();
        let err = verified.loader_content(false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("digest mismatch"));

        // Atomic rename replacement of a plugin must also fail SHA-256 check.
        let staged = clean.join("lib64/plugins/.swap.so");
        fs::write(&staged, b"evil-plugin").unwrap();
        fs::rename(&staged, clean.join("lib64/plugins/libzn_inline_dobby.so")).unwrap();
        let err = verified
            .plugin_content(true, "libzn_inline_dobby.so")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Dropping execute bit on znnd32 must reject open_verified_exec.
        fs::set_permissions(clean.join("bin/znnd32"), fs::Permissions::from_mode(0o644)).unwrap();
        let err = verified.open_verified_exec("bin/znnd32").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let _ = fs::remove_dir_all(&base);
    }
}
