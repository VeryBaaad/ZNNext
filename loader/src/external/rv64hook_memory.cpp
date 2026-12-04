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

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-pragmas"

#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <utility>

#include "core/memory.h"
#include "libc/libc.h"
#include "process/self.h"
#include "rv64hook_internal.h"

namespace rv64hook {

namespace detail {
thread_local bool t_memory_protect_failed = false;
}  // namespace detail

extern "C" void __rv64hook_libc_memcpy_vext(void* dest, const void* src,
                                            size_t count) {
  __rv64hook_libc_memcpy_gc(dest, src, count);
}

namespace {

struct MemoryHeader {
  uint32_t magic;
  uint32_t chunk_count;
  Memory* allocator;
};

class MemorySpace {
 public:
  uintptr_t address;
  size_t size;

  inline MemorySpace(uintptr_t addr, size_t sz) : address(addr), size(sz) {}

  inline bool operator<(const MemorySpace& o) const {
    if (size != o.size) return size > o.size;
    return address < o.address;
  }
  inline bool operator==(const MemorySpace& o) const {
    return address == o.address;
  }
};

constexpr uint32_t kMemoryMagic = 0xCAFEBEEF;
constexpr size_t kHeapSize = 1 * 1024 * 1024;
constexpr size_t kSmallHeapSize = 256 * 1024;
constexpr size_t kAlignment = sizeof(MemoryHeader);

static_assert(kAlignment % sizeof(void*) == 0, "Bad kAlignment");

size_t rv64ChunkSize() {
  const long ps = sysconf(_SC_PAGESIZE);
  return (ps > 0 && (ps & (ps - 1)) == 0) ? static_cast<size_t>(ps) : 4096u;
}

size_t chunkBitmapBytes(size_t heap_size, size_t chunk_size) {
  const size_t chunks = heap_size / chunk_size;
  return (chunks + 7u) / 8u;
}

std::map<const ScopedWritableAllocatedMemory*, std::pair<uintptr_t, size_t>>
    g_scoped_spans;
std::map<uintptr_t, uint32_t> g_span_write_refs;

MemoryHeader* GetMemoryHeader(void* ptr) {
  if (!ptr) [[unlikely]] {
    return nullptr;
  }
  auto* header = &reinterpret_cast<MemoryHeader*>(ptr)[-1];
  if (header->magic != kMemoryMagic || header->chunk_count == 0 ||
      !header->allocator) [[unlikely]] {
    return nullptr;
  }
  return header;
}

}  // namespace

Memory* Memory::default_allocator_ = nullptr;
Memory* Memory::root_allocator_ = nullptr;

void* Memory::Alloc(size_t size) {
  const size_t chunk_size = rv64ChunkSize();
  if (size == 0 || size >= kHeapSize / 2 || kHeapSize < chunk_size)
      [[unlikely]] {
    return nullptr;
  }

  for (auto* allocator = default_allocator_; allocator;
       allocator = allocator->next_) {
    auto* ptr = allocator->DoAlloc(size);
    if (ptr) return ptr;
  }

  auto* heap = AllocOSMemory(kHeapSize);
  if (!heap) return nullptr;
  void* table = calloc(1, chunkBitmapBytes(kHeapSize, chunk_size));
  if (!table) {
    FreeOSMemory(heap, kHeapSize);
    return nullptr;
  }
  auto* allocator = new Memory(heap, kHeapSize, table);
  allocator->next_ = default_allocator_;
  default_allocator_ = allocator;

  return allocator->DoAlloc(size);
}

void* Memory::Alloc(size_t size, uintptr_t start, uintptr_t end) {
  if (size == 0 || size >= kSmallHeapSize / 2) [[unlikely]] {
    return nullptr;
  }

  const size_t page_size = rv64ChunkSize();
  start = __builtin_align_up(start, page_size);
  end = __builtin_align_down(end, page_size);
  if (end <= start) return nullptr;

  for (auto* allocator = root_allocator_; allocator;
       allocator = allocator->next_) {
    auto heap_start = reinterpret_cast<uintptr_t>(allocator->heap_);
    if (heap_start < start) continue;
    if (heap_start + allocator->heap_size_ > end) continue;
    auto* ptr = allocator->DoAlloc(size);
    if (ptr) return ptr;
  }

  auto* allocator = Memory::NewAllocator(start, end, page_size, kSmallHeapSize);
  if (allocator) {
    allocator->next_ = root_allocator_;
    root_allocator_ = allocator;
    return allocator->DoAlloc(size);
  }

  return nullptr;
}

void* Memory::Realloc(void* ptr, size_t size) {
  auto* header = GetMemoryHeader(ptr);
  if (!header) [[unlikely]] {
    return nullptr;
  }
  return header->allocator->DoRealloc(ptr, size);
}

void Memory::Free(void* ptr) {
  auto* header = GetMemoryHeader(ptr);
  if (!header) [[unlikely]] {
    return;
  }
  header->allocator->DoFree(ptr);
}

bool Memory::Copy(void* addr, const void* src, size_t size) {
  if (size == 0) return true;
  if (!addr || !src) return false;
  int prot = 0;
  bool exec = false;
  const uintptr_t dst_addr = reinterpret_cast<uintptr_t>(addr);
  if (znn::process::findMemoryProtection(dst_addr, size, &prot, &exec) &&
      exec) {
    return znn::process::writeCodeBytes(dst_addr, src, size, prot, false);
  }
  libc_memcpy(addr, src, size);
  return true;
}

int Memory::AllocChunk(uint8_t* chunk_table, size_t total_chunks,
                       size_t chunk_count) {
  if (!chunk_table || chunk_count == 0 || chunk_count > total_chunks) {
    return -1;
  }
  int start_chunk = -1;
  size_t count = 0;
  for (size_t i = 0; i < total_chunks; ++i) {
    size_t byte_index = i / 8;
    size_t bit_index = i % 8;
    if (!(chunk_table[byte_index] & (1u << bit_index))) {
      if (start_chunk == -1) {
        start_chunk = static_cast<int>(i);
      }
      count++;
      if (count == chunk_count) {
        break;
      }
    } else {
      start_chunk = -1;
      count = 0;
    }
  }

  if (count == chunk_count && start_chunk >= 0) {
    for (size_t i = static_cast<size_t>(start_chunk);
         i < static_cast<size_t>(start_chunk) + chunk_count; ++i) {
      size_t byte_index = i / 8;
      size_t bit_index = i % 8;
      chunk_table[byte_index] |= static_cast<uint8_t>(1u << bit_index);
    }
    return start_chunk;
  }
  return -1;
}

void* Memory::DoAlloc(size_t size) {
  const size_t chunk_size = rv64ChunkSize();
  if (!heap_ || !chunk_table_ || size == 0 || size > heap_size_ - kAlignment)
      [[unlikely]] {
    return nullptr;
  }

  const size_t expected_chunk_count =
      __builtin_align_up(size + kAlignment, chunk_size) / chunk_size;

  const int chunk =
      AllocChunk(chunk_table_, heap_size_ / chunk_size, expected_chunk_count);
  if (chunk < 0) return nullptr;

  uint8_t* block = heap_ + (static_cast<size_t>(chunk) * chunk_size);
  const size_t block_bytes = expected_chunk_count * chunk_size;

  detail::t_memory_protect_failed = false;
  ProtectOSMemory(block, block_bytes, true);
  if (detail::t_memory_protect_failed) {
    for (size_t i = static_cast<size_t>(chunk);
         i < static_cast<size_t>(chunk) + expected_chunk_count; ++i) {
      chunk_table_[i / 8] &= static_cast<uint8_t>(~(1u << (i % 8)));
    }
    return nullptr;
  }

  auto* header = reinterpret_cast<MemoryHeader*>(block);
  header->magic = kMemoryMagic;
  header->chunk_count = static_cast<uint32_t>(expected_chunk_count);
  header->allocator = this;
  ProtectOSMemory(block, block_bytes, false);
  if (detail::t_memory_protect_failed) {
    for (size_t i = static_cast<size_t>(chunk);
         i < static_cast<size_t>(chunk) + expected_chunk_count; ++i) {
      chunk_table_[i / 8] &= static_cast<uint8_t>(~(1u << (i % 8)));
    }
    return nullptr;
  }

  allocated_chunks_ += expected_chunk_count;
  return header + 1;
}

void* Memory::DoRealloc(void* ptr, size_t size) {
  const size_t chunk_size = rv64ChunkSize();
  if (!heap_ || !chunk_table_ || size > heap_size_ - kAlignment) return nullptr;
  auto* header = &reinterpret_cast<MemoryHeader*>(ptr)[-1];

  const size_t expected_chunk_count =
      __builtin_align_up(size + kAlignment, chunk_size) / chunk_size;
  if (header->chunk_count >= expected_chunk_count) [[unlikely]] {
    return ptr;
  }

  auto* new_ptr = DoAlloc(size);
  if (!new_ptr) return nullptr;
  {
    detail::t_memory_protect_failed = false;
    ScopedWritableAllocatedMemory write_new(new_ptr);
    if (!detail::t_memory_protect_failed) {
      memcpy(new_ptr, ptr, header->chunk_count * chunk_size - kAlignment);
    }
  }
  if (detail::t_memory_protect_failed) {
    DoFree(new_ptr);
    return nullptr;
  }
  DoFree(ptr);
  return new_ptr;
}

void Memory::DoFree(void* ptr) {
  const size_t chunk_size = rv64ChunkSize();
  if (!heap_ || !chunk_table_) return;
  auto* header = &reinterpret_cast<MemoryHeader*>(ptr)[-1];
  const size_t chunk_count = header->chunk_count;
  const size_t start_chunk =
      static_cast<size_t>(reinterpret_cast<uint8_t*>(header) - heap_) /
      chunk_size;

  {
    detail::t_memory_protect_failed = false;
    ScopedWritableAllocatedMemory write_block(ptr);
    if (!detail::t_memory_protect_failed) {
      header->chunk_count = 0;
    }
  }

  for (size_t i = start_chunk; i < start_chunk + chunk_count; ++i) {
    chunk_table_[i / 8] &= static_cast<uint8_t>(~(1u << (i % 8)));
  }
  allocated_chunks_ -= chunk_count;
  const bool should_release = (allocated_chunks_ == 0);

  if (should_release) [[unlikely]] {
    auto unlink_from = [this](Memory** head) -> bool {
      for (auto** allocator = head; *allocator;
           allocator = &allocator[0]->next_) {
        if (*allocator != this) continue;
        *allocator = next_;
        return true;
      }
      return false;
    };
    if (!unlink_from(&root_allocator_) && !unlink_from(&default_allocator_)) {
      return;
    }
    FreeOSMemory(heap_, heap_size_);
    free(chunk_table_);
    chunk_table_ = nullptr;
    heap_ = nullptr;
    delete this;
  }
}

Memory::~Memory() {}

Memory* Memory::NewAllocator(uintptr_t start, uintptr_t end, size_t min_size,
                             size_t recommended_size) {
  const size_t chunk_size = rv64ChunkSize();
  auto* maps = fopen("/proc/self/maps", "re");
  if (!maps) return nullptr;
  char* buf = nullptr;
  size_t len = 0;

  uintptr_t previous_end = std::max<uintptr_t>(0x8000, min_size);
  uintptr_t mem_start = 0, mem_end = 0;
  std::set<MemorySpace> spaces;

  for (char* tmp = nullptr; getline(&buf, &len, maps) != -1;
       previous_end = mem_end) {
    mem_start = strtoul(buf, &tmp, 16);
    if (!tmp || *tmp != '-') continue;
    mem_end = strtoul(tmp + 1, &tmp, 16);
    if (mem_start <= previous_end) continue;
    const uintptr_t gap_start = std::max(previous_end, start);
    const uintptr_t bound = std::min(mem_start, end);
    if (bound <= gap_start) continue;
    const size_t space_size = bound - gap_start;
    if (space_size < min_size) continue;
    spaces.emplace(gap_start, space_size);
  }
  if (end > previous_end) {
    const uintptr_t gap_start = std::max(previous_end, start);
    if (end > gap_start) {
      const size_t space_size = end - gap_start;
      if (space_size >= min_size) {
        spaces.emplace(gap_start, space_size);
      }
    }
  }

  free(buf);
  fclose(maps);

  for (const auto& space : spaces) {
    if (space.address > end) continue;
    auto size = __builtin_align_down(std::min(space.size, recommended_size),
                                     chunk_size);
    if (size < chunk_size) continue;
    auto base =
        space.address + std::min(space.size, end - space.address) - size;
    base = __builtin_align_down(base, chunk_size);
    if (base < start || base + size > end) continue;
    auto* heap = AllocOSMemory(size, reinterpret_cast<void*>(base));
    if (!heap) [[unlikely]] {
      continue;
    }
    void* table = calloc(1, chunkBitmapBytes(size, chunk_size));
    if (!table) {
      FreeOSMemory(heap, size);
      continue;
    }
    return new Memory(heap, size, table);
  }
  return nullptr;
}

void* Memory::AllocOSMemory(size_t size, void* start) {
  auto* ptr = mmap(start, size, PROT_READ | PROT_WRITE,
                   start ? MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE
                         : MAP_PRIVATE | MAP_ANONYMOUS,
                   -1, 0);
  if (ptr == MAP_FAILED) return nullptr;
  if (start && ptr != start) {
    munmap(ptr, size);
    return nullptr;
  }
  if (mprotect(ptr, size, PROT_READ | PROT_EXEC) != 0) {
    munmap(ptr, size);
    return nullptr;
  }
  return ptr;
}

void Memory::FreeOSMemory(void* ptr, size_t size) {
  if (ptr) munmap(ptr, size);
}

void Memory::ProtectOSMemory(void* ptr, size_t size, bool writable) {
  if (!ptr) return;
  asm volatile("" ::: "memory");
  if (writable) {
    if (::mprotect(ptr, size, PROT_READ | PROT_WRITE) != 0 &&
        ::mprotect(ptr, size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
      detail::t_memory_protect_failed = true;
    }
  } else {
    if (::mprotect(ptr, size, PROT_READ | PROT_EXEC) != 0) {
      detail::t_memory_protect_failed = true;
    }
  }
  asm volatile("" ::: "memory");
}

ScopedWritableAllocatedMemory::ScopedWritableAllocatedMemory(void* ptr) {
  auto* header = GetMemoryHeader(ptr);
  if (!header) [[unlikely]] {
    return;
  }
  allocator_ = header->allocator;
  const uintptr_t base = reinterpret_cast<uintptr_t>(header);
  const size_t bytes =
      static_cast<size_t>(header->chunk_count) * rv64ChunkSize();
  uint32_t& refs = g_span_write_refs[base];
  if (refs == 0) {
    Memory::ProtectOSMemory(reinterpret_cast<void*>(base), bytes, true);
    if (detail::t_memory_protect_failed) {
      g_span_write_refs.erase(base);
      allocator_ = nullptr;
      return;
    }
  }
  ++refs;
  g_scoped_spans[this] = {base, bytes};
}

ScopedWritableAllocatedMemory::ScopedWritableAllocatedMemory(Memory* allocator)
    : allocator_(allocator) {}

ScopedWritableAllocatedMemory::~ScopedWritableAllocatedMemory() {
  const auto it = g_scoped_spans.find(this);
  if (it == g_scoped_spans.end()) return;
  const uintptr_t base = it->second.first;
  const size_t bytes = it->second.second;
  g_scoped_spans.erase(it);

  const auto ref_it = g_span_write_refs.find(base);
  if (ref_it == g_span_write_refs.end()) return;
  if (--(ref_it->second) == 0) {
    g_span_write_refs.erase(ref_it);
    Memory::ProtectOSMemory(reinterpret_cast<void*>(base), bytes, false);
  }
}

}  // namespace rv64hook

#pragma clang diagnostic pop
