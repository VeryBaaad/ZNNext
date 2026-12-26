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

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const REPOSITORY: &str = "https://github.com/example/plugin.git";
const ABI: &str = "arm64-v8a";
const LIB: &str = "libinline_test.so";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "znn-plugin-install-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    fn root(&self) -> PathBuf {
        self.0.join("plugins")
    }

    fn library(&self) -> PathBuf {
        self.root().join(ABI).join(LIB)
    }

    fn source(&self, bytes: &[u8]) -> PathBuf {
        let path = self.0.join("download.so");
        fs::write(&path, bytes).unwrap();
        path
    }

    fn install(&self, bytes: &[u8], version: u64) -> io::Result<Plugin> {
        install_into(
            &self.source(bytes),
            REPOSITORY,
            ABI,
            LIB,
            version,
            &self.root(),
        )
    }

    fn install_auto(&self, bytes: &[u8]) -> io::Result<Plugin> {
        install_into_auto(&self.source(bytes), &self.root())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn plugin(version: u64) -> Vec<u8> {
    super::super::tests::image(
        &super::super::tests::metadata()
            .replace("\"versionCode\":2", &format!("\"versionCode\":{version}")),
    )
}

#[test]
fn direct_image_install_is_atomic_and_rejects_same_or_older_versions() {
    let fixture = Fixture::new();
    let initial = plugin(2);
    let installed = fixture.install(&initial, 2).unwrap();
    assert_eq!(installed.metadata.version_code, 2);
    assert_eq!(installed.lib, LIB);
    assert_eq!(fs::read(fixture.library()).unwrap(), initial);
    fs::set_permissions(fixture.library(), fs::Permissions::from_mode(0o640)).unwrap();
    let mut previous = File::open(fixture.library()).unwrap();

    let update = plugin(3);
    let installed = fixture.install(&update, 3).unwrap();
    assert_eq!(installed.metadata.version_code, 3);
    assert_eq!(fs::read(fixture.library()).unwrap(), update);
    let mut original_bytes = Vec::new();
    previous.read_to_end(&mut original_bytes).unwrap();
    assert_eq!(original_bytes, initial);
    assert_eq!(
        fs::metadata(fixture.library())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    assert!(
        !fixture
            .root()
            .join(ABI)
            .join(format!(".{LIB}.update"))
            .exists()
    );
    for version in [1, 2, 3] {
        assert!(fixture.install(&plugin(version), version).is_err());
        assert_eq!(fs::read(fixture.library()).unwrap(), update);
    }
}

#[test]
fn downloaded_image_must_match_requested_architecture_abi_kind_id_repository_and_version() {
    let fixture = Fixture::new();
    let mut wrong_architecture = plugin(2);
    wrong_architecture[18..20].copy_from_slice(&62u16.to_le_bytes());
    let metadata = super::super::tests::metadata();
    for bytes in [
        b"not an ELF".to_vec(),
        wrong_architecture,
        super::super::tests::image(&metadata.replace("arm64-v8a", "x86_64")),
        super::super::tests::image(&metadata.replace("\"inline\"", "\"plt\"")),
        super::super::tests::image(&metadata.replace("\"test\"", "\"different\"")),
        super::super::tests::image(
            &metadata.replace(REPOSITORY, "https://github.com/foreign/plugin"),
        ),
        plugin(3),
    ] {
        assert!(fixture.install(&bytes, 2).is_err());
        assert!(!fixture.root().exists());
    }
    let source = fixture.source(&plugin(2));
    for (abi, lib, version) in [
        ("x86_64", LIB, 2),
        ("arm64-v8a/../x86_64", LIB, 2),
        (ABI, "libplt_test.so", 2),
        (ABI, "libinline_different.so", 2),
        (ABI, "../libinline_test.so", 2),
        (ABI, "libinline_test.so/../../escape", 2),
        (ABI, LIB, 0),
    ] {
        assert!(install_into(&source, REPOSITORY, abi, lib, version, &fixture.root()).is_err());
        assert!(!fixture.root().exists());
    }
}

#[test]
fn metadata_can_supply_install_arguments_automatically() {
    let fixture = Fixture::new();
    let image = plugin(2);
    let installed = fixture.install_auto(&image).unwrap();
    assert_eq!(installed.metadata.repository, REPOSITORY);
    assert_eq!(installed.metadata.abi, ABI);
    assert_eq!(installed.metadata.version_code, 2);
    assert_eq!(installed.lib, LIB);
    assert_eq!(fs::read(fixture.library()).unwrap(), image);
}

#[test]
fn installed_repository_cannot_be_replaced_by_another_repository() {
    let fixture = Fixture::new();
    let initial = plugin(2);
    fixture.install(&initial, 2).unwrap();
    let foreign_repository = "https://github.com/foreign/plugin";
    let foreign = super::super::tests::image(
        &super::super::tests::metadata()
            .replace(REPOSITORY, foreign_repository)
            .replace("\"versionCode\":2", "\"versionCode\":3"),
    );
    assert!(
        install_into(
            &fixture.source(&foreign),
            foreign_repository,
            ABI,
            LIB,
            3,
            &fixture.root()
        )
        .is_err()
    );
    assert_eq!(fs::read(fixture.library()).unwrap(), initial);
}

#[test]
fn rejects_oversized_or_nonregular_downloads_before_creating_install_directories() {
    let fixture = Fixture::new();
    let path = fixture.source(b"");
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(super::super::MAX_IMAGE_SIZE + 1)
        .unwrap();
    assert!(install_into(&path, REPOSITORY, ABI, LIB, 2, &fixture.root()).is_err());
    assert!(!fixture.root().exists());
    assert!(install_into(&fixture.0, REPOSITORY, ABI, LIB, 2, &fixture.root()).is_err());
    assert!(!fixture.root().exists());
}

#[test]
fn rejects_symlinked_download_root_abi_and_destination() {
    for component in ["download", "root", "abi", "library"] {
        let fixture = Fixture::new();
        let source = fixture.source(&plugin(2));
        let outside = fixture.0.join("outside");
        fs::create_dir(&outside).unwrap();
        let requested_source = match component {
            "download" => {
                let link = fixture.0.join("link.so");
                symlink(&source, &link).unwrap();
                link
            }
            "root" => {
                symlink(&outside, fixture.root()).unwrap();
                source
            }
            "abi" => {
                fs::create_dir(fixture.root()).unwrap();
                symlink(&outside, fixture.root().join(ABI)).unwrap();
                source
            }
            "library" => {
                fs::create_dir_all(fixture.root().join(ABI)).unwrap();
                fs::write(outside.join(LIB), b"unrelated").unwrap();
                symlink(outside.join(LIB), fixture.library()).unwrap();
                source
            }
            _ => unreachable!(),
        };
        assert!(
            install_into(&requested_source, REPOSITORY, ABI, LIB, 2, &fixture.root()).is_err(),
            "{component}"
        );
        if component == "library" {
            assert_eq!(fs::read(outside.join(LIB)).unwrap(), b"unrelated");
        } else {
            assert!(!outside.join(LIB).exists());
        }
    }
}

#[test]
fn failed_atomic_write_preserves_the_installed_image() {
    let fixture = Fixture::new();
    let initial = plugin(2);
    fixture.install(&initial, 2).unwrap();
    fs::create_dir(fixture.root().join(ABI).join(format!(".{LIB}.update"))).unwrap();
    assert!(fixture.install(&plugin(3), 3).is_err());
    assert_eq!(fs::read(fixture.library()).unwrap(), initial);
}
