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

#include <pthread.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>
#include <yukiplt.hpp>

#include "hook/backend.h"
#include "hook/plt_direct_patch.h"
#include "hook/plt_elf_scan.h"
#include "log.h"

namespace znn::hook::backend {
namespace {

constexpr size_t kMaxImageCandidates = 64;

enum class BindingState : uint8_t {
  kActive,
  kUnhooking,
  kRecovery,
};

struct Binding {
  uintptr_t caller_base = 0;
  uintptr_t target_base = 0;
  uintptr_t load_bias = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t file_offset = 0;
  yukiplt::NamedImage image;
  std::string symbol;
  void* replacement = nullptr;
  alignas(void*) void* original = nullptr;
  alignas(void*) void* extra_originals[kMaxImageCandidates] = {};
  yukiplt::HookHandle handle;
  std::vector<yukiplt::SlotReport> reports;
  yukiplt::OperationDiagnostic install{};
  yukiplt::OperationDiagnostic restore{};
  bool direct_compat_exec = false;
  std::vector<uintptr_t> compat_slots;
  BindingState state = BindingState::kActive;
};

pthread_mutex_t g_meta_mutex = PTHREAD_MUTEX_INITIALIZER;
std::once_flag g_init_once;
bool g_init_ok = false;
std::atomic<bool> g_fork_child_dirty{false};

std::vector<std::unique_ptr<Binding>>& bindings() {
  static auto* instance = new std::vector<std::unique_ptr<Binding>>();
  return *instance;
}

std::set<std::string>& pending() {
  static auto* instance = new std::set<std::string>();
  return *instance;
}

void resetForkChildStateLocked() {
  if (!g_fork_child_dirty.exchange(false, std::memory_order_acq_rel)) return;
  pending().clear();
  auto& list = bindings();
  for (auto it = list.begin(); it != list.end();) {
    if ((*it)->state == BindingState::kUnhooking) {
      if ((*it)->direct_compat_exec) {
        if (plt_direct::anySlotEquals((*it)->compat_slots,
                                      (*it)->replacement)) {
          (*it)->state = BindingState::kActive;
          ++it;
        } else {
          it = list.erase(it);
        }
      } else if ((*it)->handle.valid()) {
        (*it)->state = BindingState::kRecovery;
        ++it;
      } else {
        it = list.erase(it);
      }
    } else {
      ++it;
    }
  }
}

struct MetaLock {
  MetaLock() {
    pthread_mutex_lock(&g_meta_mutex);
    resetForkChildStateLocked();
  }
  ~MetaLock() { pthread_mutex_unlock(&g_meta_mutex); }
  MetaLock(const MetaLock&) = delete;
  MetaLock& operator=(const MetaLock&) = delete;
};

void metaAtforkPrepare() { pthread_mutex_lock(&g_meta_mutex); }
void metaAtforkParent() { pthread_mutex_unlock(&g_meta_mutex); }
void metaAtforkChild() {
  g_fork_child_dirty.store(true, std::memory_order_relaxed);
  pthread_mutex_unlock(&g_meta_mutex);
}

bool sameImage(const yukiplt::NamedImage& left,
               const yukiplt::NamedImage& right) {
  return left.image.load_bias == right.image.load_bias &&
         left.image.phdr_table == right.image.phdr_table &&
         left.image.phdr_count == right.image.phdr_count &&
         left.image.instance_token == right.image.instance_token &&
         left.path == right.path;
}

std::vector<uintptr_t> collectBindingSlots(const Binding& b) {
  if (b.direct_compat_exec) return b.compat_slots;
  std::vector<uintptr_t> addrs;
  addrs.reserve(b.reports.size());
  for (const auto& rep : b.reports) {
    if (rep.address != 0) addrs.push_back(rep.address);
  }
  return addrs;
}

bool sameBindingInstance(const Binding& b, const yukiplt::NamedImage& image) {
  if (!sameImage(b.image, image)) return false;
  const auto slots = collectBindingSlots(b);
  if (slots.empty()) return true;
  return plt_direct::anySlotEquals(slots, b.replacement);
}

std::string makePendingKey(const yukiplt::NamedImage& image,
                           const char* symbol) {
  std::string key = std::to_string(image.image.load_bias);
  key += ':';
  key += std::to_string(reinterpret_cast<uintptr_t>(image.image.phdr_table));
  key += ':';
  key += std::to_string(image.image.phdr_count);
  key += '\x01';
  key += image.path;
  key += '\x01';
  key += symbol;
  return key;
}

yukiplt::Result<yukiplt::NamedImage> findTargetImage(const PltTarget& target) {
  auto containing = yukiplt::find_image_containing(
      reinterpret_cast<const void*>(target.base));
  if (containing ||
      containing.error().code != yukiplt::ErrorCode::kImageNotFound) {
    return containing;
  }
  if (target.load_bias != 0) {
    auto images = yukiplt::find_images(
        {yukiplt::ImageMatch::kLoadBias, nullptr, target.load_bias});
    if (!images) return images.error();
    if (images.value().size() != 1) {
      return yukiplt::Error::Make(yukiplt::ErrorCode::kAmbiguousImage);
    }
    return std::move(images.value().front());
  }
  return containing.error();
}

void tryRecoverPendingHandles() {
  std::vector<Binding*> candidates;
  {
    MetaLock lk;
    for (auto& b : bindings()) {
      if (b->state == BindingState::kRecovery && b->handle.valid()) {
        b->state = BindingState::kUnhooking;
        candidates.push_back(b.get());
      }
    }
  }

  for (Binding* b : candidates) {
    yukiplt::OperationDiagnostic diag{};
    const yukiplt::Error err = yukiplt::unhook_diagnosed(
        b->handle, b->reports.data(), b->reports.size(), &diag);
    MetaLock lk;
    b->restore = diag;
    if (err.ok() || err.code == yukiplt::ErrorCode::kImageInvalidated ||
        !b->handle.valid()) {
      LOGW("yukiplt: recovered retained handle for %s", b->symbol.c_str());
      bindings().erase(
          std::remove_if(bindings().begin(), bindings().end(),
                         [b](const std::unique_ptr<Binding>& item) {
                           return item.get() == b;
                         }),
          bindings().end());
    } else {
      b->state = BindingState::kRecovery;
      LOGE("yukiplt: retained handle for %s is still unrecoverable: %s",
           b->symbol.c_str(), yukiplt::error_name(err.code));
    }
  }
}

yukiplt::HookResult installIntoImage(Binding& binding, const char* symbol,
                                     void* replacement,
                                     void** caller_original) {
  const auto pre_scan = elfscan::inspectSymbolSlots(binding.target_base,
                                                    binding.load_bias, symbol);
  if (pre_scan.has_invalid_relent || pre_scan.android_packed_error) {
    yukiplt::HookResult bad{};
    bad.error = yukiplt::Error::Make(yukiplt::ErrorCode::kCorruptedElf);
    return bad;
  }
  if (!pre_scan.nonzero_addend_slots.empty() ||
      pre_scan.has_unresolved_plt_slots) {
    yukiplt::HookResult unsupported{};
    unsupported.error =
        yukiplt::Error::Make(yukiplt::ErrorCode::kUnsupportedRelocation);
    return unsupported;
  }
  if (pre_scan.valid_elf && !pre_scan.values.empty()) {
    void* const first_val = pre_scan.values.front();
    if (first_val == nullptr) {
      yukiplt::HookResult bad{};
      bad.error = yukiplt::Error::Make(yukiplt::ErrorCode::kNullPointer);
      return bad;
    }
    for (size_t i = 1; i < pre_scan.values.size(); ++i) {
      if (pre_scan.values[i] != first_val) {
        yukiplt::HookResult bad{};
        bad.error =
            yukiplt::Error::Make(yukiplt::ErrorCode::kSlotModifiedExternally);
        return bad;
      }
    }
  }

  yukiplt::CandidateSelection selection{};
  selection.sources = yukiplt::kSourceJmprel | yukiplt::kSourceNativeDynamic |
                      yukiplt::kSourceNativeAndroidPacked;
  selection.types = yukiplt::kTypeNativeFunctions;
  selection.include.path = {yukiplt::TextMatchKind::kExact, binding.image.path};
  selection.include.symbol = {yukiplt::TextMatchKind::kExact, symbol};
  selection.limits.candidates = kMaxImageCandidates;

  yukiplt::OperationDiagnostic expand_diag{};
  auto expanded = yukiplt::expand_function_candidates_diagnosed(
      &binding.image, 1, selection, &expand_diag);
  if (expanded && !expanded.value().empty()) {
    const auto& candidates = expanded.value();
    const size_t count = candidates.size();
    binding.reports.assign(count, yukiplt::SlotReport{});

    std::vector<yukiplt::FunctionHookRequestEx> reqs(count);
    for (size_t i = 0; i < count; ++i) {
      reqs[i].target = candidates[i].selector();
      reqs[i].replacement = replacement;
      reqs[i].out_original =
          (i == 0) ? (caller_original ? caller_original : &binding.original)
                   : &binding.extra_originals[i];
      reqs[i].require_current = false;
      reqs[i].expected_current = 0;
    }

    auto result = yukiplt::hook_function_imports_diagnosed_named(
        binding.image, reqs.data(), count, binding.reports.data(),
        &binding.install);
    if (result.ok() || result.handle.valid() ||
        ((result.error.code != yukiplt::ErrorCode::kUnsupportedRelocation ||
          pre_scan.has_non_jmprel_slots) &&
         result.error.code != yukiplt::ErrorCode::kUnsupportedFormat)) {
      return result;
    }
  } else if (!expanded &&
             expanded.error().code != yukiplt::ErrorCode::kSymbolNotFound &&
             (expanded.error().code !=
                  yukiplt::ErrorCode::kUnsupportedRelocation ||
              pre_scan.has_non_jmprel_slots) &&
             expanded.error().code != yukiplt::ErrorCode::kUnsupportedFormat) {
    yukiplt::HookResult failure;
    failure.error = expanded.error();
    binding.install = expand_diag;
    return failure;
  }

  if (pre_scan.has_non_jmprel_slots) {
    yukiplt::HookResult unsupported{};
    unsupported.error =
        yukiplt::Error::Make(yukiplt::ErrorCode::kUnsupportedRelocation);
    return unsupported;
  }

  binding.reports.assign(1, yukiplt::SlotReport{});
  const yukiplt::HookRequest request{
      symbol, replacement,
      caller_original ? caller_original : &binding.original};
  return yukiplt::hook_batch_nonnull_diagnosed_named(
      binding.image, &request, 1, binding.reports.data(), &binding.install);
}

bool yukipltInit() {
  std::call_once(g_init_once, [] {
    if (yukiplt_c_abi_version() != YUKIPLT_C_ABI_VERSION) {
      LOGE("yukiplt: unexpected C ABI version %u", yukiplt_c_abi_version());
      g_init_ok = false;
      return;
    }
    if (yukiplt_c_has_feature(YUKIPLT_C_FEATURE_MT_FORK) != 0) {
      const yukiplt::ForkConfig cfg{
          sizeof(cfg), YUKIPLT_C_FORK_NATIVE, 5000, nullptr, nullptr, nullptr};
      const yukiplt::Error err = yukiplt::enable_atfork(cfg);
      if (!err.ok()) {
        LOGW("yukiplt: enable_atfork(native) returned %s (%d)",
             yukiplt::error_name(err.code), err.sys_errno);
      }
    }
    if (pthread_atfork(metaAtforkPrepare, metaAtforkParent, metaAtforkChild) !=
        0) {
      LOGW("yukiplt: metadata pthread_atfork registration failed");
    }
    g_init_ok = true;
  });
  return g_init_ok;
}

bool yukipltHook(const PltTarget* target, const char* symbol, void* replacement,
                 void** original) {
  if (!target || target->base == 0 || !symbol || !symbol[0] || !replacement) {
    return false;
  }
  if (original && reinterpret_cast<uintptr_t>(original) % alignof(void*) != 0) {
    LOGE("yukiplt: pltHook %s rejected misaligned original output %p", symbol,
         reinterpret_cast<void*>(original));
    return false;
  }
  if (!yukipltInit()) return false;

  const char* label = (target->linker_path && target->linker_path[0])
                          ? target->linker_path
                          : "(unnamed)";

  try {
    tryRecoverPendingHandles();

    auto image_res = findTargetImage(*target);
    Binding* unhook_target = nullptr;
    yukiplt::NamedImage image{};
    std::string pending_key;

    auto matchesBindingBase = [](const Binding& b, const PltTarget& t) {
      return b.target_base == t.base ||
             (t.caller_base != 0 && (b.caller_base == t.caller_base ||
                                     b.target_base == t.caller_base));
    };

    if (!image_res) {
      MetaLock lk;
      if (original) {
        for (const auto& b : bindings()) {
          if (original == &b->original) return false;
        }
      }
      for (auto& b : bindings()) {
        if (!matchesBindingBase(*b, *target) || b->symbol != symbol) {
          continue;
        }
        if (b->state != BindingState::kActive) {
          LOGE("yukiplt: pltHook %s in %s has an in-flight or recovery state",
               symbol, label);
          return false;
        }
        void* const saved_original = yukiplt::load_original(&b->original);
        if (replacement != saved_original) {
          return false;
        }
        b->state = BindingState::kUnhooking;
        unhook_target = b.get();
        break;
      }
      if (!unhook_target) {
        LOGE("yukiplt: cannot locate image at base %p: %s",
             reinterpret_cast<void*>(target->base),
             yukiplt::error_name(image_res.error().code));
        return false;
      }
    } else {
      image = std::move(image_res.value());
      pending_key = makePendingKey(image, symbol);

      std::vector<Binding*> stale_evictions;
      {
        MetaLock lk;
        if (original) {
          for (const auto& b : bindings()) {
            if (original == &b->original) return false;
          }
        }
        if (target->caller_base != 0 && target->caller_base != target->base) {
          for (auto& b : bindings()) {
            if (b->symbol != symbol || sameBindingInstance(*b, image)) continue;
            if ((b->caller_base == target->caller_base ||
                 b->target_base == target->caller_base) &&
                b->state == BindingState::kActive) {
              void* const saved_original = yukiplt::load_original(&b->original);
              if (replacement == saved_original) {
                b->state = BindingState::kUnhooking;
                unhook_target = b.get();
                break;
              }
            }
          }
        }
        for (auto& b : bindings()) {
          if (unhook_target) break;
          if (b->symbol != symbol) continue;
          if (!sameBindingInstance(*b, image)) {
            if (!matchesBindingBase(*b, *target) ||
                b->state != BindingState::kActive) {
              continue;
            }
            void* const saved_original = yukiplt::load_original(&b->original);
            if (replacement == saved_original) {
              b->state = BindingState::kUnhooking;
              unhook_target = b.get();
              break;
            }
            stale_evictions.push_back(b.get());
            continue;
          }
          if (b->state != BindingState::kActive) {
            LOGE("yukiplt: pltHook %s in %s has an in-flight or recovery state",
                 symbol, label);
            return false;
          }
          void* const saved_original = yukiplt::load_original(&b->original);
          if (replacement != saved_original) {
            LOGE("yukiplt: pltHook %s on %s is already hooked, unhook first",
                 symbol, label);
            return false;
          }
          if (target->caller_base != 0 &&
              target->caller_base != b->caller_base &&
              target->caller_base != b->target_base) {
            LOGE(
                "yukiplt: refusing interior caller_base %p unhook for %s on "
                "%s (expected %p)",
                reinterpret_cast<void*>(target->caller_base), symbol, label,
                reinterpret_cast<void*>(b->target_base));
            return false;
          }
          b->state = BindingState::kUnhooking;
          unhook_target = b.get();
          break;
        }
        for (Binding* stale : stale_evictions) {
          stale->state = BindingState::kUnhooking;
        }
        if (!unhook_target && stale_evictions.empty()) {
          if (!pending().insert(pending_key).second) {
            LOGE("yukiplt: pltHook %s on %s is already being installed", symbol,
                 label);
            return false;
          }
        }
      }
      if (!stale_evictions.empty()) {
        for (Binding* stale : stale_evictions) {
          if (!stale->direct_compat_exec) {
            yukiplt::OperationDiagnostic diag{};
            (void)yukiplt::unhook_diagnosed(stale->handle,
                                            stale->reports.data(),
                                            stale->reports.size(), &diag);
            stale->restore = diag;
          }
        }
        MetaLock lk;
        for (Binding* stale : stale_evictions) {
          if (!stale->direct_compat_exec && stale->handle.valid()) {
            stale->state = BindingState::kRecovery;
          } else {
            bindings().erase(
                std::remove_if(bindings().begin(), bindings().end(),
                               [stale](const std::unique_ptr<Binding>& item) {
                                 return item.get() == stale;
                               }),
                bindings().end());
          }
        }
        if (!unhook_target) {
          for (auto& b : bindings()) {
            if (b->symbol != symbol || !sameBindingInstance(*b, image)) {
              continue;
            }
            if (b->state != BindingState::kActive) {
              LOGE(
                  "yukiplt: pltHook %s in %s has an in-flight or recovery "
                  "state",
                  symbol, label);
              return false;
            }
            void* const saved_original = yukiplt::load_original(&b->original);
            if (replacement != saved_original) {
              LOGE("yukiplt: pltHook %s on %s is already hooked, unhook first",
                   symbol, label);
              return false;
            }
            if (target->caller_base != 0 &&
                target->caller_base != b->caller_base &&
                target->caller_base != b->target_base) {
              return false;
            }
            b->state = BindingState::kUnhooking;
            unhook_target = b.get();
            break;
          }
        }
        if (!unhook_target) {
          if (!pending().insert(pending_key).second) {
            LOGE("yukiplt: pltHook %s on %s is already being installed", symbol,
                 label);
            return false;
          }
        }
      }
    }

    if (unhook_target) {
      if (unhook_target->direct_compat_exec) {
        const bool live = elfscan::isImageStillLive(
            unhook_target->target_base, unhook_target->load_bias,
            unhook_target->dev, unhook_target->inode,
            unhook_target->file_offset);
        void* const saved_original =
            yukiplt::load_original(&unhook_target->original);
        if (live) {
          if (!plt_direct::allSlotsEqual(unhook_target->compat_slots,
                                         unhook_target->replacement)) {
            if (plt_direct::anySlotEquals(unhook_target->compat_slots,
                                          unhook_target->replacement)) {
              MetaLock lk;
              unhook_target->state = BindingState::kActive;
              LOGW("yukiplt: refusing to clobber third-party hook on %s in %s",
                   symbol, label);
              return false;
            }
          } else if (!plt_direct::restoreSlots(
                         unhook_target->compat_slots, saved_original,
                         unhook_target->replacement, true)) {
            MetaLock lk;
            unhook_target->state = BindingState::kActive;
            LOGE("yukiplt: pltHook %s cannot restore compat GOT slot in %s",
                 symbol, label);
            return false;
          }
        }
        MetaLock lk;
        void* const previous = unhook_target->replacement;
        bindings().erase(
            std::remove_if(
                bindings().begin(), bindings().end(),
                [unhook_target](const std::unique_ptr<Binding>& item) {
                  return item.get() == unhook_target;
                }),
            bindings().end());
        if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
        return true;
      }
      yukiplt::OperationDiagnostic diag{};
      const yukiplt::Error err = yukiplt::unhook_diagnosed(
          unhook_target->handle, unhook_target->reports.data(),
          unhook_target->reports.size(), &diag);
      MetaLock lk;
      unhook_target->restore = diag;
      if (!err.ok() && err.code != yukiplt::ErrorCode::kImageInvalidated) {
        if (!unhook_target->handle.valid()) {
          bindings().erase(
              std::remove_if(
                  bindings().begin(), bindings().end(),
                  [unhook_target](const std::unique_ptr<Binding>& item) {
                    return item.get() == unhook_target;
                  }),
              bindings().end());
        } else if (err.code == yukiplt::ErrorCode::kIndeterminate) {
          unhook_target->state = BindingState::kRecovery;
        } else {
          unhook_target->state = BindingState::kActive;
        }
        LOGE("yukiplt: pltHook %s cannot restore slot in %s: %s", symbol, label,
             yukiplt::error_name(err.code));
        return false;
      }
      if (err.code == yukiplt::ErrorCode::kImageInvalidated) {
        LOGW("yukiplt: pltHook %s in %s invalidated, dropping hook", symbol,
             label);
      }
      void* const previous = unhook_target->replacement;
      bindings().erase(
          std::remove_if(bindings().begin(), bindings().end(),
                         [unhook_target](const std::unique_ptr<Binding>& item) {
                           return item.get() == unhook_target;
                         }),
          bindings().end());
      if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
      return true;
    }

    struct PendingGuard {
      const std::string& key;
      ~PendingGuard() {
        MetaLock lk;
        pending().erase(key);
      }
    } pending_guard{pending_key};

    void* const prior_caller_orig =
        original ? yukiplt::load_original(original) : nullptr;

    auto binding = std::make_unique<Binding>();
    binding->caller_base = target->caller_base;
    binding->target_base = target->base;
    binding->load_bias = target->load_bias;
    binding->dev = target->dev;
    binding->inode = target->inode;
    binding->file_offset = target->file_offset;
    binding->image = std::move(image);
    binding->symbol = symbol;
    binding->replacement = replacement;

    auto result = installIntoImage(*binding, symbol, replacement, original);
    binding->handle = std::move(result.handle);
    if (!result.ok() && !binding->handle.valid() &&
        result.error.code == yukiplt::ErrorCode::kPermissionDenied &&
        binding->install.cause == yukiplt::ErrorCause::kVmaPolicy) {
      const auto scan =
          elfscan::inspectSymbolSlots(target->base, target->load_bias, symbol);
      bool consistent = scan.valid_elf && scan.has_compat_exec_slots &&
                        !scan.slots.empty() && !scan.values.empty() &&
                        scan.values.front() != nullptr;
      for (size_t i = 1; consistent && i < scan.values.size(); ++i) {
        if (scan.values[i] != scan.values.front()) consistent = false;
      }
      if (consistent) {
        void* const compat_orig = scan.values.front();
        __atomic_store_n(&binding->original, compat_orig, __ATOMIC_RELEASE);
        if (original) __atomic_store_n(original, compat_orig, __ATOMIC_RELEASE);
        if (plt_direct::patchScannedSlots(scan, replacement, true)) {
          binding->direct_compat_exec = true;
          binding->compat_slots = scan.slots;
          binding->state = BindingState::kActive;
          MetaLock lk;
          bindings().push_back(std::move(binding));
          return true;
        }
        if (original) {
          __atomic_store_n(original, prior_caller_orig, __ATOMIC_RELEASE);
        }
      }
    }
    const bool published =
        binding->install.stage >= yukiplt::OperationStage::kCommit;
    if (published && original != nullptr) {
      void* captured =
          (!binding->reports.empty() && binding->reports[0].value_before != 0)
              ? reinterpret_cast<void*>(binding->reports[0].value_before)
              : yukiplt::load_original(original);
      __atomic_store_n(&binding->original, captured, __ATOMIC_RELEASE);
    }

    bool any_zero_or_mismatch = false;
    void* resolved = yukiplt::load_original(&binding->original);
    if (result.ok()) {
      if (!resolved) {
        any_zero_or_mismatch = true;
      } else {
        for (const auto& rep : binding->reports) {
          if (rep.value_before == 0 ||
              reinterpret_cast<void*>(rep.value_before) != resolved) {
            any_zero_or_mismatch = true;
            break;
          }
        }
      }
    }

    if (!result.ok() || any_zero_or_mismatch) {
      bool retain_for_recovery = false;
      if (binding->handle.valid()) {
        const yukiplt::Error cleanup = yukiplt::unhook_diagnosed(
            binding->handle, binding->reports.data(), binding->reports.size(),
            &binding->restore);
        if (!cleanup.ok() &&
            cleanup.code != yukiplt::ErrorCode::kImageInvalidated &&
            binding->handle.valid()) {
          retain_for_recovery = true;
          LOGE("yukiplt: pltHook %s in %s cleanup failed, retained handle",
               symbol, label);
        }
      }
      if (!retain_for_recovery && original) {
        __atomic_store_n(original, prior_caller_orig, __ATOMIC_RELEASE);
      }
      if (retain_for_recovery) {
        binding->state = BindingState::kRecovery;
        MetaLock lk;
        bindings().push_back(std::move(binding));
      }
      if (any_zero_or_mismatch) {
        LOGE("yukiplt: pltHook %s in %s resolved null or inconsistent slot",
             symbol, label);
      } else {
        LOGE("yukiplt: pltHook %s in %s failed: %s (cause=%s)", symbol, label,
             yukiplt::error_name(result.error.code),
             yukiplt::error_cause_name(binding->install.cause));
      }
      return false;
    }

    binding->state = BindingState::kActive;
    {
      MetaLock lk;
      bindings().push_back(std::move(binding));
    }
    return true;
  } catch (...) {
    LOGE("yukiplt: pltHook %s in %s threw an exception", symbol, label);
    return false;
  }
}

const PltBackendVtable kYukiPltVtable = {
    kBackendAbiVersion, kCapSupportsUnhook, "yukiplt", yukipltInit, yukipltHook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::PltBackendVtable*
znn_plt_backend_query() {
  return &znn::hook::backend::kYukiPltVtable;
}
