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

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::thread;
use std::time::{Duration, Instant};
use std::{fs, io};

use clap::builder::ValueParser;
use clap::{Arg, ArgMatches, Command as ClapCommand};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;

use crate::config;
use crate::daemon::{ModeReason, VERSION};
use crate::paths;
use crate::procfs;
use crate::state::SystemReport;
use crate::state_socket;
use crate::sys::Pid;
use crate::sys::process;
use crate::sys::signal;

/// Name of the argument carrying the control command and its operands.
const CTL_ARGUMENT: &str = "ctl";
const COMPANION_HELPER_ARGUMENT: &str = "companion-helper";
pub const COMPANION_HELPER_FLAG: &str = "--companion-helper";

const CTL_VALUE_NAME: &str = "COMMAND";
const MODULE_DIR_ARGUMENT: &str = "module-dir";

/// How long `--ctl restart` / `--ctl exit` waits for a running daemon to go
/// away before reporting a failure (600 * 25 ms = 15 s, exceeding the 10 s
/// shutdown drain timeout and matching startup handoff wait).
const STOP_INTERVAL: Duration = Duration::from_millis(25);
const STOP_ATTEMPTS: u32 = 600;

const START_TIMEOUT: Duration = Duration::from_secs(4);

const USAGE: &str = "usage: znnd --ctl <status|system|modules|zygisk-modules|backends|plugins|plugin-install <FILE> [<REPOSITORY> <ABI> <LIB> <VERSION_CODE>]|has-zygisk-modules <ABI>|update-check|safe-boot <status|arm|cancel|enable ID>|config|config-export|config-diff [JSON]|config-import [JSON]|config-reset|config-undo|config-set <inline|inline32|plt|plt32|mode|linker|debugdata|disable-zn|hot-update|plugin-updates|chain-inline-hook|builtin-zygisk|isolate-zygote-next|anonymous-memory|inject-zygote|inject-zygote-secondary|denylist-policy> <value>|znmod <enable|disable|reload> <MODULE[:LIB]> [SERVICE]|apply-zn [wait]|start|late-load|restart|rescan|exit>";

const CONFIG_SET_USAGE: &str = "usage: znnd --ctl config-set <inline|inline32|plt|plt32|mode|linker|debugdata|disable-zn|hot-update|plugin-updates|chain-inline-hook|builtin-zygisk|isolate-zygote-next|anonymous-memory|inject-zygote|inject-zygote-secondary|denylist-policy> <value>";
const PLUGIN_INSTALL_USAGE: &str =
    "usage: znnd --ctl plugin-install <FILE> [<REPOSITORY> <ABI> <LIB> <VERSION_CODE>]";

pub fn command() -> ClapCommand {
    ClapCommand::new("znnd")
        .about("Serves the Zygisk Next module API, or answers a control command.")
        .version(VERSION)
        .arg(
            Arg::new(MODULE_DIR_ARGUMENT)
                .value_name("MODULE_DIR")
                .value_parser(ValueParser::path_buf())
                .help("Installed module directory; defaults to the parent of this binary."),
        )
        .arg(
            Arg::new(CTL_ARGUMENT)
                .long(CTL_ARGUMENT)
                .value_name(CTL_VALUE_NAME)
                .num_args(1..=6)
                .conflicts_with(MODULE_DIR_ARGUMENT)
                .help(
                    "Control command: status, system, modules, zygisk-modules, plugins, plugin-install <FILE> [<REPOSITORY> <ABI> <LIB> <VERSION_CODE>], has-zygisk-modules <ABI>, backends (last selected hook backends by ABI), \
                       update-check (verify the staged hot update), \
                       safe-boot <status|arm|cancel|enable ID> \
                       (pause ZNNext module loading for the next boot, then enable modules individually), \
                       config, config-export, \
                       config-diff [JSON] and config-import [JSON] (default to stdin), \
                       config-reset (restore device defaults), config-undo (undo the last change), \
                       config-set <inline|inline32|plt|plt32|mode|linker|debugdata|disable-zn|hot-update|plugin-updates|chain-inline-hook|builtin-zygisk|isolate-zygote-next|anonymous-memory|inject-zygote|inject-zygote-secondary|denylist-policy> \
                       <value>, apply-zn [wait], start, late-load (KernelSU stage), restart, rescan or exit.",
                ),
        )
        .arg(
            Arg::new(COMPANION_HELPER_ARGUMENT)
                .long(COMPANION_HELPER_ARGUMENT)
                .hide(true)
                .action(clap::ArgAction::SetTrue)
                .conflicts_with_all([MODULE_DIR_ARGUMENT, CTL_ARGUMENT]),
        )
}

pub fn is_companion_helper(matches: &ArgMatches) -> bool {
    matches.get_flag(COMPANION_HELPER_ARGUMENT)
}

/// The module directory to serve, when the caller named one.
pub fn module_dir(matches: &ArgMatches) -> Option<PathBuf> {
    matches.get_one::<PathBuf>(MODULE_DIR_ARGUMENT).cloned()
}

/// The control command and its operands, when `--ctl` was given.
pub fn ctl_arguments(matches: &ArgMatches) -> Option<Vec<String>> {
    let arguments = matches.get_many::<String>(CTL_ARGUMENT)?;
    Some(arguments.cloned().collect())
}

pub fn ctl_main(arguments: &[String]) -> i32 {
    let Some((command, arguments)) = arguments.split_first() else {
        return usage();
    };

    match command.as_str() {
        "rescan" => signal_daemon(signal::SIGHUP, |pid| {
            format!("daemon ({pid}) requested to rescan modules")
        }),
        "exit" => exit_daemon(),
        "start" => start_daemon(false),
        "restart" => start_daemon(true),
        "backends" if arguments.is_empty() => print_report(crate::backends::report()),
        "plugins" if arguments.is_empty() => print_report(crate::plugins::scan()),
        "zygisk-modules" if arguments.is_empty() => {
            print_json(&crate::builtin_zygisk::webui_report())
        }
        "has-zygisk-modules" => match arguments {
            [abi] => match zygisk::discover(Path::new(crate::paths::MODULES_DIR), abi) {
                Ok(modules) => i32::from(modules.is_empty()),
                Err(error) => {
                    eprintln!("cannot discover Zygisk modules for {abi}: {error}");
                    1
                }
            },
            _ => usage(),
        },
        "plugin-install" => match arguments {
            [source] => print_report(crate::plugins::install::install_auto(Path::new(source))),
            [source, repository, abi, lib, version_code] => match version_code.parse::<u64>() {
                Ok(version_code) => print_report(crate::plugins::install::install(
                    Path::new(source),
                    repository,
                    abi,
                    lib,
                    version_code,
                )),
                Err(_) => {
                    eprintln!("plugin versionCode must be a positive integer");
                    1
                }
            },
            _ => {
                eprintln!("{PLUGIN_INSTALL_USAGE}");
                1
            }
        },
        "update-check" if arguments.is_empty() => print_json(&crate::update::check::report()),
        "safe-boot" => print_report(crate::safe_boot::command(arguments)),
        "config" => print_json(&config::effective().report()),
        "config-export" if arguments.is_empty() => {
            config_result(read_config().map(|config| print_json(&config)))
        }
        "config-set" => config_result(config_set(arguments)),
        "config-undo" => config_result(config_undo(arguments)),
        "config-diff" | "config-import" | "config-reset" => {
            config_result(config_snapshot(command, arguments))
        }
        "apply-zn" => apply_zn(arguments),
        "late-load" if arguments.is_empty() => config_result(crate::late_load::run().map(|()| 0)),
        "znmod" => znmod(arguments),
        "clean-zygote-next-mount" => crate::zygote_next::handle_ctl(arguments),
        "isolate-zygote-next" => crate::zygote_next::handle_isolate_ctl(arguments),
        "status" | "system" | "modules" => query_state(command),
        _ => usage(),
    }
}

const ZNMOD_USAGE: &str = "usage: znnctl znmod <enable|disable|reload> <MODULE[:LIB]> [SERVICE]\nMODULE is a module ID, module directory, or module.prop name.";

fn znmod(arguments: &[String]) -> i32 {
    let Some((action, operands)) = arguments.split_first() else {
        eprintln!("{ZNMOD_USAGE}");
        return 1;
    };

    match action.as_str() {
        "enable" | "disable" | "reload" if (1..=2).contains(&operands.len()) => {
            let service = operands.get(1).map(String::as_str);
            match apply_znmod(action, &operands[0], service) {
                Ok(result) => {
                    request_znmod_rescan();
                    println!("{result}");
                    0
                }
                Err(error) => {
                    eprintln!("{error}");
                    1
                }
            }
        }
        _ => {
            eprintln!("{ZNMOD_USAGE}");
            1
        }
    }
}

pub(crate) fn apply_znmod(
    action: &str,
    target: &str,
    service: Option<&str>,
) -> Result<String, String> {
    let (selector, library) = split_znmod_target(target).map_err(|_| ZNMOD_USAGE.to_owned())?;
    let id = resolve_zn_module(selector)?;
    match action {
        "enable" | "disable" => {
            let disabled = action == "disable";
            let change = crate::module_control::set_target(&id, library, service, disabled)
                .map_err(|error| format!("cannot update {id}: {error}"))?;
            let target = library.map_or_else(|| id.clone(), |library| format!("{id}:{library}"));
            let scope = match change.scope {
                crate::module_control::ControlScope::Module => "module",
                crate::module_control::ControlScope::Library => "library",
                crate::module_control::ControlScope::Service => "service",
            };
            Ok(format!(
                "{target}{}: {} ({scope})",
                service.map_or_else(String::new, |service| format!(" {service}")),
                if disabled { "disabled" } else { "enabled" }
            ))
        }
        "reload" => {
            let library_path = library
                .map(|library| crate::module_control::library_path(&id, library))
                .transpose()
                .map_err(|error| format!("cannot resolve {id}: {error}"))?;
            let reloaded = reload_running_module(&id, library_path.as_deref(), service)?;
            Ok(format!(
                "{}: reload {}",
                library.map_or_else(|| id.clone(), |library| format!("{id}:{library}")),
                if reloaded { "requested" } else { "scheduled" }
            ))
        }
        _ => Err(ZNMOD_USAGE.to_owned()),
    }
}

fn reload_running_module(
    id: &str,
    library: Option<&str>,
    service: Option<&str>,
) -> Result<bool, String> {
    let Some(daemon) = procfs::find_daemon_pid() else {
        return Ok(false);
    };
    let bytes = crate::state_socket::read(daemon)
        .map_err(|error| format!("cannot read daemon state: {error}"))?;
    let report: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("cannot decode daemon state: {error}"))?;
    let Some(modules) = report.get("modules").and_then(serde_json::Value::as_array) else {
        return Ok(false);
    };
    let Some(module) = modules
        .iter()
        .find(|module| module.get("id").and_then(serde_json::Value::as_str) == Some(id))
    else {
        return Ok(false);
    };
    let Some(processes) = module
        .get("processes")
        .and_then(serde_json::Value::as_array)
    else {
        return Ok(false);
    };
    let mut requested = false;
    let directory = Path::new(paths::MODULES_DIR).join(id);
    let declarations = crate::targets::declarations(&directory)
        .map_err(|error| format!("cannot read declarations for {id}: {error}"))?;
    for process in processes {
        let name = process
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if let Some(service) = service
            && !name.ends_with(service)
        {
            continue;
        }
        let Some(pid) = process.get("pid").and_then(serde_json::Value::as_u64) else {
            continue;
        };
        let libraries = declarations
            .iter()
            .filter(|declaration| {
                library.is_none_or(|path| {
                    crate::targets::resolve_library(&directory, &declaration.library).as_deref()
                        == Some(path)
                }) && declaration.target.matches(name)
            })
            .filter_map(|declaration| {
                crate::targets::resolve_library(&directory, &declaration.library)
            });
        for path in libraries {
            if crate::state_socket::reload_process(pid as Pid, &path).unwrap_or(false) {
                requested = true;
            }
        }
    }
    Ok(requested)
}

fn split_znmod_target(target: &str) -> Result<(&str, Option<&str>), i32> {
    let Some((module, library)) = target.split_once(':') else {
        return Ok((target, None));
    };
    if module.is_empty()
        || library.is_empty()
        || library
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte == b'\0')
    {
        eprintln!("{ZNMOD_USAGE}");
        return Err(1);
    }
    Ok((module, Some(library)))
}

fn resolve_zn_module(selector: &str) -> Result<String, String> {
    if selector.is_empty() || selector.bytes().any(|byte| byte == b'\0') {
        return Err(format!("unknown ZN module {selector:?}"));
    }
    let entries = fs::read_dir(paths::MODULES_DIR)
        .map_err(|error| format!("cannot list {}: {error}", paths::MODULES_DIR))?;
    let mut matches = Vec::new();
    for entry in entries.flatten() {
        let id = entry.file_name().to_string_lossy().into_owned();
        if crate::targets::is_excluded_module_id(&id) {
            continue;
        }
        let directory = entry.path();
        if !directory.join("zn_modules.txt").is_file() {
            continue;
        }
        let path = directory.to_string_lossy();
        let name = crate::targets::read_prop(&directory, "name");
        if selector == id || selector == path || (!name.is_empty() && selector == name) {
            matches.push(id);
        }
    }
    matches.sort();
    matches.dedup();
    match matches.as_slice() {
        [id] => Ok(id.clone()),
        [] => Err(format!("unknown ZN module {selector:?}")),
        _ => Err(format!("module selector {selector:?} is ambiguous")),
    }
}

fn request_znmod_rescan() {
    if let Some(pid) = procfs::find_daemon_pid()
        && let Err(error) = process::kill(pid, signal::SIGHUP)
    {
        eprintln!("cannot rescan znnd ({pid}): {error}");
    }
}

fn config_result(result: Result<i32, String>) -> i32 {
    result.unwrap_or_else(|error| {
        eprintln!("{error}");
        1
    })
}

/// Echo the part of the snapshot the WebUI renders as the device information.
fn system(snapshot: Option<&StateSnapshot>) -> i32 {
    match snapshot.and_then(|state| state.system.as_deref()) {
        Some(system) => print_json(system),
        None => print_json(&SystemReport::empty()),
    }
}

fn modules(snapshot: Option<&StateSnapshot>) -> i32 {
    let Some(StateSnapshot {
        modules: Some(live),
        idle_declarations,
        ..
    }) = snapshot
    else {
        return print_json(&Vec::<Value>::new());
    };
    let fingerprints = idle_declarations
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw.get()).ok())
        .unwrap_or_default();
    match crate::module_diagnostics::include_diagnostics(
        live,
        &fingerprints,
        Path::new(paths::MODULES_DIR),
        Path::new("/proc"),
    ) {
        Ok(Some(modules)) => print_json(&modules),
        Ok(None) => print_json(live),
        Err(error) => {
            eprintln!("cannot read module diagnostics: {error}");
            print_json(live)
        }
    }
}

#[derive(Debug, Deserialize)]
struct StateSnapshot {
    #[serde(default, deserialize_with = "lenient")]
    mode: Option<String>,
    #[serde(default, rename = "requestedMode", deserialize_with = "lenient")]
    requested_mode: Option<String>,
    #[serde(default, rename = "modeReason")]
    mode_reason: Option<Box<RawValue>>,
    #[serde(default, deserialize_with = "lenient")]
    version: Option<String>,
    #[serde(default)]
    system: Option<Box<RawValue>>,
    #[serde(default)]
    modules: Option<Box<RawValue>>,
    #[serde(default, rename = "idleDeclarationFingerprints")]
    idle_declarations: Option<Box<RawValue>>,
}

/// Read a scalar the way the WebUI does: a value that arrived as a JSON string
/// must not turn a malformed snapshot into a hard failure.
fn lenient<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + FromStr,
{
    let Ok(value) = Option::<Value>::deserialize(deserializer) else {
        return Ok(None);
    };
    Ok(match value {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => text.parse().ok(),
        Some(value) => T::deserialize(value).ok(),
    })
}

fn live_state(pid: Pid) -> io::Result<StateSnapshot> {
    serde_json::from_slice(&state_socket::read(pid)?).map_err(Into::into)
}

fn query_state(command: &str) -> i32 {
    let pid = procfs::find_daemon_pid();
    let snapshot = match pid {
        Some(pid) => match live_state(pid) {
            Ok(snapshot) => Some(snapshot),
            Err(_) if command == "status" => {
                return status(procfs::is_daemon_alive(pid).then_some(pid), None);
            }
            Err(error) if procfs::is_daemon_alive(pid) => {
                eprintln!("cannot query daemon ({pid}): {error}");
                return 1;
            }
            Err(_) => None,
        },
        None => None,
    };
    match command {
        "status" => status(pid, snapshot.as_ref()),
        "system" => system(snapshot.as_ref()),
        "modules" => modules(snapshot.as_ref()),
        _ => usage(),
    }
}

/// Bring the daemon up from this process, which is how the WebUI recovers after
/// a userspace restart that skipped the module's boot scripts. The child gets
/// its own session and stdio on /dev/null, so it outlives the caller.
fn start_daemon(restart: bool) -> i32 {
    let mut previous_state = None;
    if let Some(pid) = procfs::find_daemon_pid() {
        if !restart {
            return status(Some(pid), live_state(pid).ok().as_ref());
        }
        match state_socket::read(pid) {
            Ok(bytes) => previous_state = Some(bytes),
            Err(error) => eprintln!("previous daemon state unavailable: {error}"),
        }
        if let Err(error) = stop_daemon(pid) {
            eprintln!("{error}");
            return 1;
        }
    }

    let Ok(executable) = fs::read_link("/proc/self/exe") else {
        eprintln!("cannot resolve the daemon path");
        return 1;
    };
    let module_dir = module_dir_of_self();
    if module_dir.as_os_str().is_empty() {
        eprintln!("cannot resolve the module directory");
        return 1;
    }
    match process::spawn_detached(&executable, &module_dir, previous_state.as_deref()) {
        Ok(pid) => {
            let deadline = Instant::now() + START_TIMEOUT;
            while Instant::now() < deadline && !procfs::process_gone(pid) {
                if let Ok(snapshot) = live_state(pid) {
                    return status(Some(pid), Some(&snapshot));
                }
                thread::sleep(STOP_INTERVAL);
            }
            eprintln!("daemon ({pid}) did not answer a status query during startup");
            1
        }
        Err(error) => {
            eprintln!("cannot start the daemon: {error}");
            1
        }
    }
}

fn exit_daemon() -> i32 {
    let Some(pid) = procfs::find_daemon_pid() else {
        println!("daemon is not running");
        return 1;
    };
    match stop_daemon(pid) {
        Ok(()) => {
            println!("daemon ({pid}) exited");
            0
        }
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

fn stop_daemon(pid: Pid) -> Result<(), String> {
    let _ = process::kill(pid, signal::SIGTERM);
    for _ in 0..STOP_ATTEMPTS {
        if !procfs::is_daemon_alive(pid) {
            return Ok(());
        }
        thread::sleep(STOP_INTERVAL);
    }
    Err(format!(
        "daemon ({pid}) is still running; it may be holding an armed breakpoint, so it is not killed"
    ))
}

pub fn module_dir_of_self() -> PathBuf {
    let Ok(executable) = fs::read_link("/proc/self/exe") else {
        return PathBuf::new();
    };
    match executable.parent().and_then(Path::parent) {
        Some(module_dir) => module_dir.to_path_buf(),
        None => PathBuf::new(),
    }
}

fn signal_daemon(requested: i32, message: fn(Pid) -> String) -> i32 {
    let Some(pid) = procfs::find_daemon_pid() else {
        println!("daemon is not running");
        return 1;
    };
    if let Err(error) = process::kill(pid, requested) {
        eprintln!("cannot signal daemon ({pid}): {error}");
        return 1;
    }
    println!("{}", message(pid));
    0
}

fn read_config() -> Result<config::HookConfig, String> {
    config::for_export().map_err(|error| format!("cannot read {}: {error}", paths::CONFIG_FILE))
}

fn lock_config() -> Result<fs::File, String> {
    config::lock_for_update().map_err(|error| format!("cannot lock {}: {error}", paths::STATE_DIR))
}

fn config_snapshot(command: &str, arguments: &[String]) -> Result<i32, String> {
    let proposed = match command {
        "config-reset" if arguments.is_empty() => config::defaults(),
        "config-reset" => return Err("usage: znnd --ctl config-reset".into()),
        _ => crate::config_diff::read_snapshot(command, arguments)?,
    };
    let write = matches!(command, "config-import" | "config-reset");
    let guard = if write { Some(lock_config()?) } else { None };
    let current = read_config()?;
    let diff =
        crate::config_diff::compare(current.clone(), &proposed, config::HookConfig::options)?;
    let status = if write && !diff.changes.is_empty() {
        persist_config(
            &proposed,
            Some(&current),
            diff.changes.contains_key("disable-zn"),
        )?
    } else {
        0
    };
    drop(guard);
    Ok(print_json(&diff).max(status))
}

fn config_undo(arguments: &[String]) -> Result<i32, String> {
    if !arguments.is_empty() {
        return Err("usage: znnd --ctl config-undo".into());
    }
    let guard = lock_config()?;
    let (current, previous) = config::undo::read()?;
    let diff = crate::config_diff::compare(current, &previous, config::HookConfig::stored_options)?;
    let status = persist_config(&previous, None, diff.changes.contains_key("disable-zn"))?;
    drop(guard);
    Ok(print_json(&diff).max(status))
}

fn config_set(arguments: &[String]) -> Result<i32, String> {
    let [kind, value] = arguments else {
        return Err(CONFIG_SET_USAGE.into());
    };

    let Some(options) = config::HookConfig::options(kind) else {
        if kind == "inline32" || kind == "plt32" {
            return Err("this device has no secondary 32-bit ABI".into());
        }
        return Err(CONFIG_SET_USAGE.into());
    };
    if !config::option_in(&options, value) {
        return Err(format!("invalid {kind} value \"{value}\" for this device"));
    }

    let guard = lock_config()?;
    let current = read_config()?;
    let mut updated = current.clone();
    updated.set(kind, value);
    let status = persist_config(&updated, Some(&current), kind == "disable-zn")?;
    drop(guard);
    Ok(print_json(&updated.report()).max(status))
}

fn persist_config(
    updated: &config::HookConfig,
    previous: Option<&config::HookConfig>,
    apply_zn: bool,
) -> Result<i32, String> {
    if previous != Some(updated) {
        config::write(updated, previous)
            .map_err(|error| format!("cannot write {}: {error}", paths::CONFIG_FILE))?;
    }
    let applied = !apply_zn || crate::zn::apply_now(updated.disable_zn == config::DISABLE_ZN_TRUE);
    if !applied {
        eprintln!(
            "the setting was saved, but Zygisk Next could not be updated; see the module log"
        );
    }

    if let Some(pid) = procfs::find_daemon_pid() {
        let _ = process::kill(pid, signal::SIGHUP);
    }

    Ok(i32::from(!applied))
}

fn apply_zn(arguments: &[String]) -> i32 {
    if arguments.iter().any(|argument| argument != "wait") {
        eprintln!("usage: znnd --ctl apply-zn [wait]");
        return 1;
    }

    let wait = arguments.iter().any(|argument| argument == "wait");
    let disable = config::effective().disable_zn == config::DISABLE_ZN_TRUE;
    let ok = if wait {
        crate::zn::wait_and_apply(disable)
    } else {
        crate::zn::apply_now(disable)
    };
    if ok { 0 } else { 1 }
}

fn status(pid: Option<Pid>, snapshot: Option<&StateSnapshot>) -> i32 {
    let recorded_mode = snapshot
        .and_then(|state| state.mode.as_deref())
        .filter(|mode| {
            *mode == config::MODE_KERNEL
                || *mode == config::MODE_PTRACE
                || *mode == config::MODE_PROC
                || *mode == config::MODE_LATE
        });
    let pid = pid.unwrap_or(0);
    let running = pid > 0;
    let mode = match recorded_mode {
        Some(mode) if running => mode,
        _ => "unknown",
    };
    let version = snapshot
        .and_then(|state| state.version.as_deref())
        .filter(|_| running);
    let live = snapshot.filter(|_| running && recorded_mode.is_some());
    let requested_mode = live
        .and_then(|state| state.requested_mode.as_deref())
        .filter(|mode| {
            matches!(
                *mode,
                config::MODE_AUTO
                    | config::MODE_KERNEL
                    | config::MODE_PROC
                    | config::MODE_LATE
                    | config::MODE_PTRACE
            )
        });
    let mode_reason = live
        .and_then(|state| state.mode_reason.as_deref())
        .and_then(|reason| serde_json::from_str(reason.get()).ok());
    print_json(&StatusReport {
        running,
        pid: if running { pid } else { 0 },
        mode,
        requested_mode,
        mode_reason,
        version,
    })
}

#[derive(Debug, Serialize)]
struct StatusReport<'a> {
    running: bool,
    pid: Pid,
    mode: &'a str,
    #[serde(rename = "requestedMode", skip_serializing_if = "Option::is_none")]
    requested_mode: Option<&'a str>,
    #[serde(rename = "modeReason", skip_serializing_if = "Option::is_none")]
    mode_reason: Option<ModeReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
}

fn print_report<T: Serialize>(report: Result<T, impl std::fmt::Display>) -> i32 {
    match report {
        Ok(value) => print_json(&value),
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

fn print_json<T: Serialize + ?Sized>(value: &T) -> i32 {
    match serde_json::to_string(value) {
        Ok(json) => {
            println!("{json}");
            0
        }
        Err(error) => {
            eprintln!("cannot encode the answer: {error}");
            1
        }
    }
}

fn usage() -> i32 {
    eprintln!("{USAGE}");
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_install_accepts_every_expected_image_field() {
        let arguments = [
            "znnd",
            "--ctl",
            "plugin-install",
            "/data/local/tmp/plugin.so",
            "https://github.com/ZNNPlugins/plugin_dobby",
            "arm64-v8a",
            "libinline_dobby.so",
            "42",
        ];
        let parsed = command().try_get_matches_from(arguments).unwrap();
        assert_eq!(ctl_arguments(&parsed).unwrap(), arguments[2..]);
        assert!(
            command()
                .try_get_matches_from(arguments.into_iter().chain(["extra"]))
                .is_err()
        );

        let arguments = [
            "znnd",
            "--ctl",
            "plugin-install",
            "/data/local/tmp/plugin.so",
        ];
        let parsed = command().try_get_matches_from(arguments).unwrap();
        assert_eq!(ctl_arguments(&parsed).unwrap(), arguments[2..]);
    }

    #[test]
    fn zygisk_module_probe_accepts_one_abi() {
        let arguments = ["znnd", "--ctl", "has-zygisk-modules", "arm64-v8a"];
        let parsed = command().try_get_matches_from(arguments).unwrap();
        assert_eq!(ctl_arguments(&parsed).unwrap(), arguments[2..]);
    }
}
