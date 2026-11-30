#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

format_cpp_in() {
  local dir=$1
  local include_re=$2
  local exclude_re=${3:-}
  (
    cd "$dir"
    local -a files=()
    while IFS= read -r -d '' file; do
      [ -f "$file" ] && [ ! -L "$file" ] || continue
      if [[ $file =~ $include_re ]]; then
        if [ -n "$exclude_re" ] && [[ $file =~ $exclude_re ]]; then
          continue
        fi
        files+=("$file")
      fi
    done < <(git ls-files -z --cached --others --exclude-standard)
    if [ "${#files[@]}" -gt 0 ]; then
      printf '%s\0' "${files[@]}" | xargs -0 clang-format -style=Google -i
    fi
  )
}

YAMLFMT=""
if command -v yamlfmt >/dev/null 2>&1; then
  YAMLFMT="yamlfmt"
elif command -v go >/dev/null 2>&1; then
  GO_BIN="$(go env GOBIN 2>/dev/null || true)"
  GO_PATH="$(go env GOPATH 2>/dev/null || true)"
  if [ -n "$GO_BIN" ] && [ -x "$GO_BIN/yamlfmt" ]; then
    YAMLFMT="$GO_BIN/yamlfmt"
  elif [ -n "$GO_PATH" ] && [ -x "$GO_PATH/bin/yamlfmt" ]; then
    YAMLFMT="$GO_PATH/bin/yamlfmt"
  fi
fi

if [ -n "$YAMLFMT" ]; then
  (cd "$ROOT_DIR/.github" && "$YAMLFMT" .)
  (cd "$ROOT_DIR" && "$YAMLFMT" module.yaml)
fi

(cd "$ROOT_DIR/.github/scripts/mazoku-devkey" && cargo fmt)
(cd "$ROOT_DIR/daemon" && cargo fmt)
(cd "$ROOT_DIR/module/sign" && cargo fmt)
(cd "$ROOT_DIR/loader/src/external/srx_hook" && cargo fmt)
(cd "$ROOT_DIR/loader/src/external/srx_inline_hook" && cargo fmt)

format_cpp_in \
  "$ROOT_DIR/loader" \
  '^(src|tests)/.*\.(cpp|h|hpp|c)$' \
  '^src/(include/zygisk_next_api\.h|external/(lzma/|shadowhook/sh_linker\.c))'

(cd "$ROOT_DIR/webui" && npx prettier --write "src/**/*.{vue,ts,js,css}")

format_cpp_in \
  "$ROOT_DIR/kpm" \
  '^src/.*\.(cpp|h|hpp|c)$'

if command -v shfmt >/dev/null 2>&1; then
  (
    cd "$ROOT_DIR"
    sh_files=()
    while IFS= read -r -d '' file; do
      [ -f "$file" ] && [ ! -L "$file" ] || continue
      sh_files+=("$file")
    done < <(git ls-files -z --cached --others --exclude-standard -- '*.sh')
    if [ "${#sh_files[@]}" -gt 0 ]; then
      printf '%s\0' "${sh_files[@]}" | xargs -0 shfmt -w -i 2 -ci -s
    fi
  )
fi
