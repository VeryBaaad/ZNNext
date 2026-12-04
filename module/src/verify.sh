abort_verify() {
  ui_print "*********************************************************"
  ui_print "! $1"
  ui_print "! This zip may be corrupted, please try downloading again"
  abort "*********************************************************"
}

TMPDIR_FOR_VERIFY="$TMPDIR/.vunzip"
mkdir -p "$TMPDIR_FOR_VERIFY" || abort_verify "Unable to create verification directory"

reject_zip_symlink_entries() {
  zip=$1
  zip_list=$(unzip -l "$zip" 2>/dev/null) || abort_verify "Unable to list archive entries"
  bad_path=$(printf '%s\n' "$zip_list" | awk '
    /^[[:space:]]*---+/ { sep++; next }
    sep == 1 {
      sub(/^[[:space:]]*[0-9]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+/, "")
      if ($0 ~ /^\// || $0 ~ /(^|\/)\.\.(\/|$)/ || $0 ~ /\\/) { print; exit }
    }
  ')
  if [ -n "$bad_path" ]; then
    abort_verify "Unsafe path in archive: $bad_path"
  fi
  if zipinfo_out=$(unzip -Z -l "$zip" 2>/dev/null); then
    symlink_line=$(printf '%s\n' "$zipinfo_out" | grep -E '^l[-rwxstST]{9}[[:space:]+@.]' | head -n 1)
    if [ -n "$symlink_line" ]; then
      case "$symlink_line" in
        *" webroot/"* | *" webroot") abort_verify "Symlink not allowed in webroot" ;;
        *) abort_verify "Symlink not allowed in archive" ;;
      esac
    fi
  fi
}

reject_stage_symlinks() {
  stage_dir=$1
  stage_label=$2
  [ -e "$stage_dir" ] || [ -L "$stage_dir" ] || return 0
  [ -L "$stage_dir" ] && abort_verify "Symlink not allowed in $stage_label"
  found_link=$(find "$stage_dir" -type l 2>/dev/null | head -n 1)
  if [ -n "$found_link" ]; then
    abort_verify "Symlink not allowed in $stage_label"
  fi
}

verify_sha256() {
  v_file=$1
  v_hash=$2
  v_label=$3
  [ -L "$v_file" ] && abort_verify "Symlink not allowed: $v_label"
  [ -f "$v_file" ] || abort_verify "$v_label not exists"
  [ -L "$v_hash" ] && abort_verify "Symlink not allowed: $v_label.sha256"
  [ -f "$v_hash" ] || abort_verify "$v_label.sha256 not exists"
  v_expected=$(awk 'NR == 1 { sub(/\r$/, ""); h = $0 } END { if (NR == 1 && h ~ /^[0-9a-f]{64}$/) print h }' "$v_hash")
  [ -n "$v_expected" ] || abort_verify "Invalid checksum format for $v_label"
  (printf '%s  %s\n' "$v_expected" "$v_file" | sha256sum -c -s -) || abort_verify "Failed to verify $v_label"
}

reject_zip_symlink_entries "$ZIPFILE"

# extract <zip> <file> <target dir> <junk paths>
extract() {
  zip=$1
  file=$2
  dir=$3
  junk_paths=$4
  [ -z "$junk_paths" ] && junk_paths=false
  opts="-o"
  [ "$junk_paths" = true ] && opts="-oj"

  file_path=""
  hash_path=""
  if [ "$junk_paths" = true ]; then
    file_path="$dir/$(basename "$file")"
    hash_path="$TMPDIR_FOR_VERIFY/$(basename "$file").sha256"
  else
    file_path="$dir/$file"
    hash_path="$TMPDIR_FOR_VERIFY/$file.sha256"
  fi

  rm -f "$file_path" "$hash_path"
  unzip "$opts" "$zip" "$file" -d "$dir" >&2 || abort_verify "Unable to extract $file"
  [ -L "$file_path" ] && abort_verify "Symlink not allowed: $file"
  [ -f "$file_path" ] || abort_verify "$file not exists"

  unzip "$opts" "$zip" "$file.sha256" -d "$TMPDIR_FOR_VERIFY" >&2 ||
    abort_verify "Unable to extract $file.sha256"
  [ -L "$hash_path" ] && abort_verify "Symlink not allowed: $file.sha256"
  [ -f "$hash_path" ] || abort_verify "$file.sha256 not exists"

  verify_sha256 "$file_path" "$hash_path" "$file"
  ui_print "- Verified $file" >&1
}

file="META-INF/com/google/android/update-binary"
file_path="$TMPDIR_FOR_VERIFY/$file"
hash_path="$file_path.sha256"
rm -rf "$TMPDIR_FOR_VERIFY/META-INF"
unzip -o "$ZIPFILE" "META-INF/com/google/android/*" -d "$TMPDIR_FOR_VERIFY" >&2 ||
  abort_verify "Unable to extract $file"
reject_stage_symlinks "$TMPDIR_FOR_VERIFY/META-INF" "META-INF/com/google/android"
verify_sha256 "$file_path" "$hash_path" "$file"
ui_print "- Verified $file" >&1
