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

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::log::{loge, logi, logw};
use crate::paths;
use crate::procfs;
use crate::targets;

const ZN_MODULE_DIR: &str = "/data/adb/modules/zygisksu";

const ZN_CLI: [&str; 3] = ["bin/zygiskd", "bin/zygiskd64", "bin/zygiskd32"];
const PTRACE_MONITORS: [&str; 2] = ["bin/zygisk-ptrace64", "bin/zygisk-ptrace32"];

const DAEMON_WAIT: Duration = Duration::from_secs(30);
const RETRY_INTERVAL: Duration = Duration::from_millis(25);
const APPLY_RETRY_BACKOFF_MS: [u64; 5] = [50, 100, 150, 250, 500];
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

pub fn should_manage_zn() -> bool {
    let root = Path::new(ZN_MODULE_DIR);
    targets::is_enabled(root)
        && cli_path_in(root).is_some()
        && is_original_zygisk_next(&installed_identity_in(root))
}

pub fn cli_path() -> Option<PathBuf> {
    cli_path_in(Path::new(ZN_MODULE_DIR))
}

fn cli_path_in(root: &Path) -> Option<PathBuf> {
    for relative in ZN_CLI {
        let candidate = root.join(relative);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn has_ptrace_monitor(root: &Path) -> bool {
    PTRACE_MONITORS
        .iter()
        .any(|relative| root.join(relative).is_file())
}

pub fn zygisksu_active(boot_completed: bool) -> bool {
    is_zygisksu_enabled_in(Path::new(ZN_MODULE_DIR)) && (!boot_completed || daemon_present())
}

fn is_zygisksu_enabled_in(zn_root: &Path) -> bool {
    if !zn_root.is_dir() || !targets::is_enabled(zn_root) {
        return false;
    }
    has_ptrace_monitor(zn_root)
        || cli_path_in(zn_root).is_some()
        || !installed_identity_in(zn_root).id.is_empty()
}

struct ZnIdentity {
    id: String,
    name: String,
    version: String,
    author: String,
    update_json: String,
}

fn installed_identity() -> ZnIdentity {
    installed_identity_in(Path::new(ZN_MODULE_DIR))
}

fn installed_identity_in(directory: &Path) -> ZnIdentity {
    ZnIdentity {
        id: targets::read_prop(directory, "id"),
        name: targets::read_prop(directory, "name"),
        version: targets::read_prop(directory, "version"),
        author: targets::read_prop(directory, "author"),
        update_json: targets::read_prop(directory, "updateJson"),
    }
}

fn is_closed_source_zygisk_next(identity: &ZnIdentity) -> bool {
    identity.id == "zygisksu"
        && identity.name == "Zygisk Next"
        && (identity.author.contains("5ec1cff")
            || identity.author.contains("Nullptr")
            || identity.author.contains("Dr-TSNG")
            || identity.author.contains("LSPosed"))
}

fn is_original_zygisk_next(identity: &ZnIdentity) -> bool {
    is_closed_source_zygisk_next(identity) && identity.update_json.contains("zygisk-next")
}

fn identity_is_original() -> bool {
    let identity = installed_identity();
    logi!(
        "zn modules: zygisksu is {} {} by {} (update {})",
        identity.name,
        identity.version,
        identity.author,
        identity.update_json
    );
    if is_original_zygisk_next(&identity) {
        return true;
    }
    logw!(
        "zn modules: {ZN_MODULE_DIR} is not the original Zygisk Next \
         (possibly a maintained fork); refusing to run znmod"
    );
    false
}

fn supports_znmod(cli: &Path) -> bool {
    let mut command = Command::new(cli);
    command.arg("znmod").stdin(Stdio::null());
    let Some(output) = run_with_timeout(&mut command, PROBE_TIMEOUT) else {
        logw!("zn modules: znmod probe failed or timed out; treating it as unsupported");
        return false;
    };
    let mut text = String::from_utf8_lossy(&output.stdout).to_lowercase();
    text.push_str(&String::from_utf8_lossy(&output.stderr).to_lowercase());
    let supported = text.contains("znmod") && (text.contains("disable") || text.contains("reload"));
    if supported {
        logi!("zn modules: znmod support confirmed");
    } else {
        logw!("zn modules: installed zygisksu does not advertise znmod; skipping");
    }
    supported
}

struct DeclaredModule {
    id: String,
    path: String,
    name: Option<String>,
}

fn declared_modules() -> Vec<DeclaredModule> {
    let mut modules = Vec::new();
    let Ok(entries) = fs::read_dir(paths::MODULES_DIR) else {
        return modules;
    };
    for entry in entries.flatten() {
        let id = entry.file_name().to_string_lossy().into_owned();
        if targets::is_excluded_module_id(&id) {
            continue;
        }
        let directory = entry.path();
        if directory.join("remove").exists() {
            continue;
        }
        if !directory.join("zn_modules.txt").is_file() {
            continue;
        }
        let name = targets::read_prop(&directory, "name");
        modules.push(DeclaredModule {
            path: directory.to_string_lossy().into_owned(),
            name: (!name.is_empty()).then_some(name),
            id,
        });
    }
    modules.sort_by(|left, right| left.id.cmp(&right.id));
    modules
}

fn controller_operands(module: &DeclaredModule) -> Vec<&str> {
    let mut operands = vec![module.id.as_str(), module.path.as_str()];
    if let Some(name) = module.name.as_deref() {
        operands.push(name);
    }
    operands
}

pub(crate) fn daemon_present() -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    let mut comm = [0u8; 32];
    for entry in entries.flatten() {
        let name = entry.file_name();
        let bytes = name.as_encoded_bytes();
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            continue;
        }
        let Ok(pid_str) = std::str::from_utf8(bytes) else {
            continue;
        };
        if let Ok(exe) = fs::read_link(format!("/proc/{pid_str}/exe"))
            && exe.starts_with(ZN_MODULE_DIR)
            && exe.to_string_lossy().contains("/bin/zygiskd")
        {
            return true;
        }
        if let Ok(mut file) = fs::File::open(format!("/proc/{pid_str}/comm"))
            && let Ok(read) = file.read(&mut comm)
            && matches!(
                std::str::from_utf8(&comm[..read]).map(str::trim),
                Ok("zygiskd" | "zygiskd64" | "zygiskd32")
            )
        {
            return true;
        }
    }
    false
}

fn run_with_timeout(command: &mut Command, timeout: Duration) -> Option<Output> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let mut stderr = child.stderr.take()?;
    let (stdout_tx, stdout_rx) = mpsc::channel();
    let (stderr_tx, stderr_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stdout.read_to_end(&mut buffer);
        let _ = stdout_tx.send(buffer);
    });
    thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stderr.read_to_end(&mut buffer);
        let _ = stderr_tx.send(buffer);
    });

    let deadline = Instant::now() + timeout;
    let remaining = deadline.saturating_duration_since(Instant::now());
    let Ok(stdout) = stdout_rx.recv_timeout(remaining) else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    let Ok(stderr) = stderr_rx.recv_timeout(remaining) else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Some(Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn run_action(cli: &Path, action: &str, module: &str) -> Result<(), String> {
    let mut command = Command::new(cli);
    command
        .arg("znmod")
        .arg(action)
        .arg(module)
        .stdin(Stdio::null());
    let output = run_with_timeout(&mut command, Duration::from_secs(5))
        .ok_or_else(|| format!("{}: timed out", cli.display()))?;

    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = if stderr.trim().is_empty() {
        stdout
    } else {
        stderr
    };
    Err(format!("{}: {}", output.status, detail.trim()))
}

fn ready_to_apply(daemon_present: bool, foreign_init_holder: bool) -> bool {
    daemon_present && !foreign_init_holder
}

fn init_held_by_foreign_tracer() -> bool {
    procfs::foreign_tracer(1).is_some_and(|pid| !procfs::is_daemon_alive(pid))
}

fn apply_one(cli: &Path, action: &str, module: DeclaredModule) -> Option<DeclaredModule> {
    let mut last_error = String::new();
    for operand in controller_operands(&module) {
        match run_action(cli, action, operand) {
            Ok(()) => {
                logi!("zn modules: {action} {}: ok", module.id);
                return None;
            }
            Err(error) => last_error = error,
        }
    }
    logw!("zn modules: {action} {}: failed: {last_error}", module.id);
    Some(module)
}

fn apply_remaining(cli: &Path, disable: bool, remaining: &mut Vec<DeclaredModule>) -> bool {
    let action = if disable { "disable" } else { "enable" };
    if remaining.len() <= 1 {
        let mut failed = Vec::new();
        for module in remaining.drain(..) {
            if let Some(module) = apply_one(cli, action, module) {
                failed.push(module);
            }
        }
        *remaining = failed;
        return remaining.is_empty();
    }

    let modules = std::mem::take(remaining);
    let failed: Vec<DeclaredModule> = thread::scope(|scope| {
        let handles: Vec<_> = modules
            .into_iter()
            .map(|module| scope.spawn(move || apply_one(cli, action, module)))
            .collect();
        handles
            .into_iter()
            .filter_map(|handle| handle.join().ok().flatten())
            .collect()
    });
    *remaining = failed;
    remaining.is_empty()
}

fn apply(disable: bool) -> bool {
    let Some(cli) = cli_path() else {
        logi!("zn modules: Zygisk Next is not installed");
        return true;
    };
    let mut modules = declared_modules();
    if modules.is_empty() {
        logi!("zn modules: no module declares zn_modules.txt");
        return true;
    }
    apply_remaining(&cli, disable, &mut modules)
}

pub fn apply_now(disable: bool) -> bool {
    let Some(cli) = cli_path() else {
        logi!("zn modules: Zygisk Next is not installed");
        return true;
    };
    if !targets::is_enabled(Path::new(ZN_MODULE_DIR)) {
        logi!("zn modules: Zygisk Next is disabled");
        return true;
    }
    if !identity_is_original() {
        return false;
    }
    if !daemon_present() {
        logw!("zn modules: zygiskd is not running; the toggle will apply on the next boot");
        return false;
    }
    if !supports_znmod(&cli) {
        return false;
    }
    apply(disable)
}

pub fn wait_and_apply(disable: bool) -> bool {
    if !disable {
        logi!("zn modules: takeover disabled; leaving Zygisk Next's ZN loader enabled");
        return true;
    }
    let Some(cli) = cli_path() else {
        logi!("zn modules: Zygisk Next is not installed");
        return true;
    };
    if !targets::is_enabled(Path::new(ZN_MODULE_DIR)) {
        logi!("zn modules: Zygisk Next is disabled");
        return true;
    }
    if !identity_is_original() {
        return false;
    }

    let deadline = Instant::now() + DAEMON_WAIT;
    while Instant::now() < deadline {
        if ready_to_apply(daemon_present(), init_held_by_foreign_tracer()) {
            let mut remaining = declared_modules();
            if remaining.is_empty() {
                logi!("zn modules: no module declares zn_modules.txt");
                return true;
            }
            if apply_remaining(&cli, disable, &mut remaining) {
                return true;
            }
            if !supports_znmod(&cli) {
                return false;
            }
            for &delay_ms in &APPLY_RETRY_BACKOFF_MS {
                thread::sleep(Duration::from_millis(delay_ms));
                while Instant::now() < deadline && init_held_by_foreign_tracer() {
                    thread::sleep(RETRY_INTERVAL);
                }
                if apply_remaining(&cli, disable, &mut remaining) {
                    return true;
                }
            }
            logw!("zn modules: some module updates failed");
            return false;
        }
        thread::sleep(RETRY_INTERVAL);
    }

    loge!(
        "zn modules: zygiskd did not start within {} seconds",
        DAEMON_WAIT.as_secs()
    );
    false
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn detects_enabled_zygisksu_variants_and_original_identity() {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let zn_dir = std::env::temp_dir().join(format!(
            "znn-zn-kind-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&zn_dir);
        assert!(!is_zygisksu_enabled_in(&zn_dir));

        fs::create_dir_all(zn_dir.join("bin")).unwrap();
        fs::write(
            zn_dir.join("module.prop"),
            "id=zygisksu\nname=Zygisk Next\nauthor=LSPosed Developers\nupdateJson=https://lsposed.zip/zygisk-next/update.json\n",
        )
        .unwrap();
        fs::write(zn_dir.join("bin/zygiskd"), b"").unwrap();
        assert!(is_zygisksu_enabled_in(&zn_dir));
        assert!(is_original_zygisk_next(&installed_identity_in(&zn_dir)));

        fs::write(
            zn_dir.join("module.prop"),
            "id=zygisksu\nname=NeoZygisk\nauthor=JingMatrix\n",
        )
        .unwrap();
        assert!(is_zygisksu_enabled_in(&zn_dir));
        assert!(!is_original_zygisk_next(&installed_identity_in(&zn_dir)));

        fs::write(zn_dir.join("bin/zygisk-ptrace64"), b"").unwrap();
        assert!(is_zygisksu_enabled_in(&zn_dir));

        fs::write(zn_dir.join("disable"), b"").unwrap();
        assert!(!is_zygisksu_enabled_in(&zn_dir));

        let _ = fs::remove_dir_all(&zn_dir);
    }

    #[test]
    fn waits_until_zygiskd_is_running_and_init_is_released() {
        assert!(!ready_to_apply(false, false));
        assert!(!ready_to_apply(false, true));
        assert!(!ready_to_apply(true, true));
        assert!(ready_to_apply(true, false));
    }
}
