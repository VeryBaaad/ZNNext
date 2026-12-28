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

#[derive(Debug, Clone, PartialEq, Eq)]
struct MountEntry {
    id: u64,
    root: String,
    target: String,
    source: String,
    super_options: String,
}

fn split_fields(text: &str) -> Vec<&str> {
    text.split_whitespace().collect()
}

fn parse_u64(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn unescape_path(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut result = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && (b'0'..=b'3').contains(&bytes[index + 1])
            && (b'0'..=b'7').contains(&bytes[index + 2])
            && (b'0'..=b'7').contains(&bytes[index + 3])
        {
            let value = ((bytes[index + 1] - b'0') << 6)
                | ((bytes[index + 2] - b'0') << 3)
                | (bytes[index + 3] - b'0');
            result.push(value);
            index += 4;
            continue;
        }
        result.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&result).into_owned()
}

fn parse_mountinfo(contents: &str) -> Vec<MountEntry> {
    let mut records = Vec::new();
    for line in contents.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left = split_fields(left);
        let right = split_fields(right);
        if left.len() < 5 || right.len() < 2 {
            continue;
        }
        let Some(id) = parse_u64(left[0]) else {
            continue;
        };
        records.push(MountEntry {
            id,
            root: unescape_path(left[3]),
            target: unescape_path(left[4]),
            source: unescape_path(right[1]),
            super_options: right
                .get(2)
                .map_or_else(String::new, |value| unescape_path(value)),
        });
    }
    records
}

fn path_is_or_under(path: &str, base: &str) -> bool {
    path == base
        || (path.len() > base.len()
            && path.starts_with(base)
            && path.as_bytes().get(base.len()) == Some(&b'/'))
}

fn options_reference_path(options: &str, path: &str) -> bool {
    let mut cursor = 0;
    while let Some(found) = options[cursor..].find(path) {
        let start = cursor + found;
        let end = start + path.len();
        let left_boundary =
            start == 0 || matches!(options.as_bytes()[start - 1], b',' | b'=' | b':' | b' ');
        let right_boundary =
            end == options.len() || matches!(options.as_bytes()[end], b'/' | b',' | b':' | b' ');
        if left_boundary && right_boundary {
            return true;
        }
        cursor = end;
    }
    false
}

fn is_root_mount(record: &MountEntry, loop_source: Option<&str>) -> bool {
    for path in ["/data/adb", "/adb"] {
        if path_is_or_under(&record.root, path)
            || path_is_or_under(&record.target, path)
            || path_is_or_under(&record.source, path)
        {
            return true;
        }
    }
    if matches!(
        record.source.as_str(),
        "magisk" | "KSU" | "APatch" | "kpatch"
    ) {
        return true;
    }
    if loop_source.is_some_and(|source| record.source == source) {
        return true;
    }
    ["/data/adb", "/adb"]
        .iter()
        .any(|path| options_reference_path(&record.super_options, path))
}

/// Returns the mount points that expose root-manager or module files, deepest
/// first so nested mounts are detached before their parents.
pub fn root_mount_targets(contents: &str) -> Vec<String> {
    let records = parse_mountinfo(contents);
    let loop_source = records
        .iter()
        .find(|record| {
            record.target == "/data/adb/modules" && record.source.starts_with("/dev/block/loop")
        })
        .map(|record| record.source.clone());
    let mut targets: Vec<(u64, String)> = records
        .into_iter()
        .filter(|record| is_root_mount(record, loop_source.as_deref()))
        .map(|record| (record.id, record.target))
        .collect();
    targets.sort_by(|left, right| {
        right
            .1
            .len()
            .cmp(&left.1.len())
            .then_with(|| right.0.cmp(&left.0))
    });
    targets.into_iter().map(|(_, target)| target).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_module_and_root_backed_mounts_only() {
        let mountinfo = concat!(
            "101 25 0:40 / /system rw,relatime - ext4 /dev/block/system ro\n",
            "102 25 0:41 / /system rw,relatime - overlay overlay rw,lowerdir=/data/adb/modules/example\n",
            "103 25 0:42 / /data/adb/modules/example rw,relatime - ext4 /dev/block/loop1 rw\n",
            "104 25 0:43 / /data/adb rw,relatime - tmpfs tmpfs rw\n",
            "105 25 0:44 / /vendor rw,relatime - ext4 /dev/block/vendor ro\n",
            "106 25 0:45 / /data/adb/modules rw,relatime - ext4 /dev/block/loop7 rw\n",
        );
        assert_eq!(
            root_mount_targets(mountinfo),
            vec![
                "/data/adb/modules/example",
                "/data/adb/modules",
                "/data/adb",
                "/system",
            ]
        );
    }

    #[test]
    fn decodes_escaped_mount_paths() {
        let mountinfo =
            "201 25 0:50 / /data/adb/modules/a\\040b rw,relatime - ext4 /dev/block/loop2 rw\n";
        assert_eq!(
            root_mount_targets(mountinfo),
            vec!["/data/adb/modules/a b".to_owned()]
        );
    }

    #[test]
    fn ignores_super_options_that_do_not_reference_root_paths() {
        let mountinfo =
            "301 25 0:60 / /system rw,relatime - overlay overlay rw,lowerdir=/system/foo\n";
        assert!(root_mount_targets(mountinfo).is_empty());
    }
}
