#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
cd "$repo_dir"
compiler=${CXX:-c++}
flags=(-std=c++20 -Wall -Wextra -Werror -pthread '-DZNN_ANDROID_ABI="x86_64"' -Iloader/src)
fixture=loader/tests/plugin_fixture.cpp
"$compiler" "${flags[@]}" -fPIC -shared "$fixture" -o "$test_dir/valid.so"
"$compiler" "${flags[@]}" -fPIC -shared '-DFIXTURE_ID="fallback"' "$fixture" -o "$test_dir/fallback.so"
"$compiler" "${flags[@]}" -fPIC -shared -DFIXTURE_NO_METADATA "$fixture" -o "$test_dir/no-metadata.so"
"$compiler" "${flags[@]}" -fPIC -shared -DFIXTURE_NO_BACKEND "$fixture" -o "$test_dir/no-backend.so"
"$compiler" "${flags[@]}" -fPIC -shared -DFIXTURE_NO_BIND "$fixture" -o "$test_dir/no-bind.so"
"$compiler" "${flags[@]}" -Iloader/tests/stubs loader/tests/plugin_contract_test.cpp loader/src/hook/engine.cpp -ldl -o "$test_dir/test"
"$test_dir/test" "$test_dir/valid.so" "$test_dir/fallback.so" "$test_dir/no-metadata.so" "$test_dir/no-backend.so" "$test_dir/no-bind.so"
