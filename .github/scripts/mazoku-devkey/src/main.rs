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
 * Copyright (C) 2026 Rouyashiki Developers
 */

use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use machikado_rs::{generate_keypair, sign_file_entries, sign_mazoku, verify};

const MODULE_ID: &str = "zygisknextsu";

fn main() -> Result<(), Box<dyn Error>> {
    let (private_key_path, mazoku_path) = match parse_out_dir()? {
        Some(out_dir) => {
            fs::create_dir_all(&out_dir)?;
            (out_dir.join("private_key"), out_dir.join("mazoku"))
        }
        None => {
            let root = repository_root()?;
            let module_dir = root.join("module");
            (
                module_dir.join("private_key"),
                module_dir.join("src/mazoku"),
            )
        }
    };

    let org_key_pair = generate_keypair();
    let member_key_pair = generate_keypair();

    let mazoku = sign_mazoku(
        MODULE_ID,
        &member_key_pair.public_key,
        &org_key_pair.private_key,
    )?;
    verify_generated_chain(&org_key_pair.public_key, &member_key_pair, &mazoku)?;

    fs::write(&private_key_path, member_key_pair.private_key)?;
    println!("wrote {}", private_key_path.display());

    fs::write(&mazoku_path, mazoku.as_bytes())?;
    println!("wrote {}", mazoku_path.display());
    Ok(())
}

fn verify_generated_chain(
    org_public_key: &[u8; 32],
    member_key_pair: &machikado_rs::Ed25519KeyPair,
    mazoku: &machikado_rs::SignedBlob,
) -> Result<(), Box<dyn Error>> {
    if mazoku.public_key() != org_public_key {
        return Err("generated mazoku public key does not match org public key".into());
    }
    if member_key_pair.private_key[32..] != member_key_pair.public_key {
        return Err("generated member keypair public bytes mismatch".into());
    }
    let probe = sign_file_entries(&[], &member_key_pair.private_key)?;
    if probe.public_key() != &member_key_pair.public_key {
        return Err("probe signature public key does not match member public key".into());
    }
    let (ok, err) = verify(
        &probe.as_bytes(),
        &mazoku.as_bytes(),
        &[],
        MODULE_ID,
        org_public_key,
    );
    if !ok {
        return Err(format!("generated key chain failed self-verification: {err:?}").into());
    }
    Ok(())
}

fn parse_out_dir() -> Result<Option<PathBuf>, Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let mut out_dir = None;
    while let Some(arg) = args.next() {
        if arg == "--out-dir" {
            let value = args
                .next()
                .filter(|v| !v.is_empty())
                .ok_or("missing directory path after --out-dir")?;
            out_dir = Some(PathBuf::from(value));
        } else if let Some(value) = arg.strip_prefix("--out-dir=") {
            if value.is_empty() {
                return Err("missing directory path after --out-dir=".into());
            }
            out_dir = Some(PathBuf::from(value));
        } else {
            return Err(format!("unexpected argument: {arg} (expected [--out-dir <dir>])").into());
        }
    }
    Ok(out_dir)
}

fn repository_root() -> Result<PathBuf, Box<dyn Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .ancestors()
        .find(|dir| dir.join("module/src").is_dir() && dir.join("daemon/Cargo.toml").is_file())
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            format!(
                "cannot locate the repository root from {}",
                manifest_dir.display()
            )
            .into()
        })
}
