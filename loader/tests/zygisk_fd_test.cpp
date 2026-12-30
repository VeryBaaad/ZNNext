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

#include <dirent.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cassert>
#include <cerrno>
#include <cstdio>
#include <initializer_list>

#include "host_internal.h"

#ifdef __ANDROID__
extern "C" uint64_t android_fdsan_get_owner_tag(int) __attribute__((weak));
#endif

extern "C" int __android_log_print(int, const char*, const char*, ...) {
  return 0;
}

namespace znn::zygisk {
void install_jni_hooks(JNIEnv*) {}
void native_registry_hook(JNIEnv*, const char*, JNINativeMethod*, int) {}
bool restore_jni_bootstrap_hooks(JNIEnv*) { return true; }
}  // namespace znn::zygisk

namespace {
using namespace znn::zygisk;

int fd_count() {
  DIR* dir = opendir("/proc/self/fd");
  assert(dir);
  int count = 0;
  while (const auto* item = readdir(dir)) {
    if (item->d_name[0] != '.') ++count;
  }
  closedir(dir);
  return count;
}

int open_dir() { return open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC); }

int open_socket() {
  int pair[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
  close(pair[1]);
  return pair[0];
}

void leave_open(void* impl, const void*) {
  auto& api = static_cast<ModuleRecord*>(impl)->table.v4;
  assert(api.getModuleDir(impl) >= 0);
  assert(api.connectCompanion(impl) >= 0);
}

ModuleRecord& setup() {
  auto& host = state();
  host = HostState{};
  host.modules_loaded = true;
  host.module_count = 1;
  host.deps.get_module_dir = [](void*, uint32_t) { return open_dir(); };
  host.deps.connect_companion = [](void*, uint32_t) { return open_socket(); };
  auto& module = host.modules[0];
  module.table.base.impl = &module;
  auto pre = [](void* impl, void* args) { leave_open(impl, args); };
  ModuleAbi abi{5, &module, pre, leave_open, pre, leave_open};
  assert(register_module(&module.table, &abi));
  return module;
}

void callback_cleanup() {
  const int baseline = fd_count();
  for (int round = 0; round < 64; ++round) {
    setup();
    AppFrame frame;
    auto app = frame.make_v5();
    dispatch_pre_app(nullptr, &app, false);
    assert(fd_count() == baseline);
    dispatch_post_app(nullptr, &app);
    assert(fd_count() == baseline);

    setup();
    ServerArgs server{};
    dispatch_pre_server(nullptr, &server);
    assert(fd_count() == baseline);
    dispatch_post_server(nullptr, &server);
    assert(fd_count() == baseline);
  }
}

void descriptor_reuse() {
  const int baseline = fd_count();
  auto& module = setup();
  static int directory, connection, duplicate, flags;
  module.abi.preAppSpecialize = [](void* impl, void*) {
    auto& api = static_cast<ModuleRecord*>(impl)->table.v4;
    directory = api.getModuleDir(impl);
    assert(directory >= 0);
    close(directory);
    assert(open_dir() == directory);

    connection = api.connectCompanion(impl);
    assert(connection >= 0);
    close(connection);
    assert(open_socket() == connection);

    const int original = api.getModuleDir(impl);
    assert(original >= 0);
    duplicate = dup(original);
    assert(duplicate >= 0);
    flags = fcntl(duplicate, F_GETFL);
    assert(flags >= 0);
  };
  AppArgsV5 args{};
  dispatch_pre_app(nullptr, &args, false);
  assert(fcntl(duplicate, F_GETFL) == flags);
  assert(close(duplicate) == 0);
  assert(close(directory) == 0);
  assert(close(connection) == 0);
  assert(fd_count() == baseline);
}

void descriptor_limit() {
  const int baseline = fd_count();
  auto& module = setup();
  module.abi.preAppSpecialize = [](void* impl, void*) {
    auto& api = static_cast<ModuleRecord*>(impl)->table.v4;
    const int first_free = open_dir();
    assert(first_free >= 0 && close(first_free) == 0);
    struct rlimit saved{};
    assert(getrlimit(RLIMIT_NOFILE, &saved) == 0);
    auto limited = saved;
    limited.rlim_cur = first_free + 1;
    assert(setrlimit(RLIMIT_NOFILE, &limited) == 0);
    assert(api.getModuleDir(impl) == -1 && errno == EMFILE);
    assert(setrlimit(RLIMIT_NOFILE, &saved) == 0);
    assert(fcntl(first_free, F_GETFD) == -1 && errno == EBADF);
    assert(api.getModuleDir(impl) == first_free);
  };
  AppArgsV5 args{};
  dispatch_pre_app(nullptr, &args, false);
  assert(fd_count() == baseline);
}

#ifdef __ANDROID__
void directory_ownership_transfer() {
  if (!android_fdsan_get_owner_tag) return;
  const int baseline = fd_count();
  auto& module = setup();
  static DIR* stream;
  module.abi.preAppSpecialize = [](void* impl, void*) {
    auto& api = static_cast<ModuleRecord*>(impl)->table.v4;
    const int fd = api.getModuleDir(impl);
    assert(fd >= 0);
    stream = fdopendir(fd);
    assert(stream && android_fdsan_get_owner_tag(fd));
  };
  AppArgsV5 args{};
  dispatch_pre_app(nullptr, &args, false);
  assert(fcntl(dirfd(stream), F_GETFD) >= 0);
  assert(closedir(stream) == 0);
  assert(fd_count() == baseline);
}
#endif

enum class MergeCase {
  NoChanges,
  PendingException,
  LengthError,
  Oversize,
  AllocationError,
  ReadError,
  CopyError,
  AppendError,
  Success,
};

void merge_existing_list(MergeCase scenario) {
  static _jintArray original, replacement;
  static MergeCase test;
  static bool pending;
  static int copied, appended, released;
  constexpr int kLength = 257;
  test = scenario;
  pending = test == MergeCase::PendingException;
  copied = appended = released = 0;

  auto& module = setup();
  module.abi.preAppSpecialize = [](void* impl, void*) {
    if (test == MergeCase::NoChanges) return;
    auto& api = static_cast<ModuleRecord*>(impl)->table.v4;
    assert(api.exemptFd(43));
  };

  JNINativeInterface calls{};
  calls.ExceptionCheck = [](JNIEnv*) -> jboolean { return pending; };
  calls.ExceptionClear = [](JNIEnv*) {
    assert(pending && test != MergeCase::PendingException);
    pending = false;
  };
  calls.GetArrayLength = [](JNIEnv*, jarray array) -> jsize {
    assert(array == &original && !pending && test != MergeCase::NoChanges);
    pending = test == MergeCase::LengthError;
    return test == MergeCase::Oversize ? 65537 : kLength;
  };
  calls.NewIntArray = [](JNIEnv*, jsize count) -> jintArray {
    assert(!pending && count == kLength + 1);
    pending = test == MergeCase::AllocationError;
    return pending ? nullptr : &replacement;
  };
  calls.GetIntArrayRegion = [](JNIEnv*, jintArray array, jsize start,
                               jsize count, jint* out) {
    assert(array == &original && !pending && start == copied && count > 0);
    pending = test == MergeCase::ReadError && start > 0;
    if (!pending) {
      for (int i = 0; i < count; ++i) out[i] = 100 + start + i;
    }
  };
  calls.SetIntArrayRegion = [](JNIEnv*, jintArray array, jsize start,
                               jsize count, const jint* data) {
    assert(array == &replacement && !pending && start == copied);
    if (start == kLength) {
      assert(count == 1 && data[0] == 43);
      pending = test == MergeCase::AppendError;
      ++appended;
      return;
    }
    assert(start + count <= kLength);
    for (int i = 0; i < count; ++i) assert(data[i] == 100 + start + i);
    pending = test == MergeCase::CopyError;
    copied += count;
  };
  calls.DeleteLocalRef = [](JNIEnv*, jobject array) {
    assert(array == &replacement);
    ++released;
  };
  JNIEnv env{&calls};
  AppFrame frame;
  frame.has_fds_to_ignore = true;
  frame.fds_to_ignore = &original;
  auto args = frame.make_v5();
  dispatch_pre_app(&env, &args, true);
  assert(state().exempt_count == 0);
  assert(pending == (test == MergeCase::PendingException));
  assert(frame.fds_to_ignore ==
         (test == MergeCase::Success ? &replacement : &original));
  assert(released ==
         (test == MergeCase::ReadError || test == MergeCase::CopyError ||
          test == MergeCase::AppendError));
  assert(appended ==
         (test == MergeCase::AppendError || test == MergeCase::Success));
  if (test == MergeCase::Success) assert(copied == kLength);
}

void exemptions(bool has_ignore_array) {
  const int baseline = fd_count();
  auto& module = setup();
  static int keep, replaced;
  module.abi.preAppSpecialize = [](void* impl, void*) {
    auto& api = static_cast<ModuleRecord*>(impl)->table.v4;
    keep = api.getModuleDir(impl);
    assert(keep >= 0 && api.exemptFd(keep));
    assert(api.exemptFd(keep));
    replaced = api.connectCompanion(impl);
    assert(replaced >= 0 && api.exemptFd(replaced));
    close(replaced);
    assert(api.getModuleDir(impl) == replaced);
  };
  static _jintArray merged;
  JNINativeInterface functions{};
  functions.NewIntArray = [](JNIEnv*, jsize length) {
    assert(length == 1);
    return &merged;
  };
  functions.ExceptionCheck = [](JNIEnv*) -> jboolean { return JNI_FALSE; };
  functions.SetIntArrayRegion = [](JNIEnv*, jintArray array, jsize start,
                                   jsize length, const jint* data) {
    assert(array == &merged && start == 0 && length == 1 && data[0] == keep);
  };
  JNIEnv env{&functions};
  AppFrame frame;
  frame.has_fds_to_ignore = has_ignore_array;
  auto args = frame.make_v5();
  dispatch_pre_app(&env, &args, has_ignore_array);
  assert(frame.fds_to_ignore == (has_ignore_array ? &merged : nullptr));
  assert(state().exempt_count == 0);
  assert(fcntl(replaced, F_GETFD) == -1 && errno == EBADF);
  assert(close(keep) == 0);
  assert(fd_count() == baseline);
}

}  // namespace

int main() {
  callback_cleanup();
  descriptor_reuse();
  descriptor_limit();
#ifdef __ANDROID__
  directory_ownership_transfer();
#endif
  exemptions(false);
  exemptions(true);
  for (auto test :
       {MergeCase::NoChanges, MergeCase::PendingException,
        MergeCase::LengthError, MergeCase::Oversize, MergeCase::AllocationError,
        MergeCase::ReadError, MergeCase::CopyError, MergeCase::AppendError,
        MergeCase::Success}) {
    merge_existing_list(test);
  }
  std::puts("Zygisk host FD lifecycle tests passed");
  return 0;
}
