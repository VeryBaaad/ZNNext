cmake_minimum_required(VERSION 3.22.1)
project(zn_loader)

set(ZNN_LEGACY_ABIS armeabi mips mips64)
if (ANDROID_ABI IN_LIST ZNN_LEGACY_ABIS)
    set(ZNN_LEGACY ON)
    set(CMAKE_CXX_STANDARD 17)
    add_compile_options($<$<COMPILE_LANGUAGE:CXX>:-Wno-c++1z-extensions>)
else ()
    set(ZNN_LEGACY OFF)
    set(CMAKE_CXX_STANDARD 20)
endif ()
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_subdirectory(external)

if (LSPLT_STANDALONE)
    find_package(cxx REQUIRED CONFIG)
endif ()

set(ZNN_PLUGIN_SUPPORT_SOURCES
    process/self.cpp
    process/code_cleanup.cpp
    process/deny.cpp
    process/mount_deny.cpp
    process/maps.cpp
    process/dup_maps.cpp
    process/bti.cpp
    process/code_patch.cpp
    process/code_protect.cpp
    process/code_write.cpp
    process/mem_query.cpp
    process/got_patch.cpp
    hook/plt_elf_maps.cpp
    hook/plt_elf_scan.cpp
    hook/plt_elf_aps2.cpp
)
if (ZNN_LEGACY)
    list(APPEND ZNN_PLUGIN_SUPPORT_SOURCES utils/legacy_compat.cpp)
endif ()
add_library(zn_plugin_support STATIC ${ZNN_PLUGIN_SUPPORT_SOURCES})
set_target_properties(zn_plugin_support PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_options(zn_plugin_support PRIVATE -fexceptions -funwind-tables)
target_include_directories(zn_plugin_support PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
if (TARGET cxx::cxx)
    target_link_libraries(zn_plugin_support PUBLIC cxx::cxx)
endif ()

add_library(elfutil STATIC
    utils/elf_util.cpp
    utils/elf_maps.cpp
    utils/elf_zip.cpp
    utils/elf_nodelete.cpp
    utils/atexit_scrub.cpp
    utils/elf_compat.cpp
    utils/elf_runtime.cpp
    utils/elf_symbols.cpp
    utils/debugdata.cpp
    utils/debugdata_archive.cpp
)
set_target_properties(elfutil PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(elfutil PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(elfutil PUBLIC zn_plugin_support archive_static xz_embedded lzma)
if (TARGET cxx::cxx)
    target_link_libraries(elfutil PUBLIC cxx::cxx)
endif ()

set(ZNN_COMMON_RUNTIME_LIBS log zn_plugin_support)
if (NOT ZNN_LEGACY)
    list(APPEND ZNN_COMMON_RUNTIME_LIBS c++abi unwind)
endif ()

set(ZNN_LOADER_SOURCES
    entry.cpp
    utils/cxx_cleanup.cpp
    utils/atfork_handlers.cpp
    config/hooks.cpp
    config/debugdata.cpp
    utils/dlext.cpp
    hook/engine.cpp
    hook/inline.cpp
    hook/plugin_atfork.cpp
    hook/plt.cpp
    api/hook.cpp
    api/symbols.cpp
    api/companion.cpp
    api/runtime.cpp
    api/table.cpp
    hyos/state.cpp
    hyos/hooks.cpp
    hyos/runtime.cpp
    ipc/channel.cpp
    module/plan.cpp
    module/linker.cpp
    module/loader.cpp
    zygisk/bridge.cpp
    zygisk/native_trampoline.cpp
)

add_library(zn_loader SHARED ${ZNN_LOADER_SOURCES})
target_compile_definitions(zn_loader PRIVATE ZNN_ANDROID_ABI="${ANDROID_ABI}")

set(ZNN_CSOLOADER_ABIS arm64-v8a armeabi-v7a x86 x86_64)
if (ANDROID_ABI IN_LIST ZNN_CSOLOADER_ABIS)
    add_subdirectory(external/csoloader)
    target_compile_options(csoloader PRIVATE
        "SHELL:-include stdint.h"
        "SHELL:-include stddef.h"
    )
    # Keep CSOLoader's supported relocation and TLS handling, while leaving
    # unsupported dlfcn calls such as dlsym(RTLD_DEFAULT) to the system linker.
    target_compile_definitions(zn_loader PRIVATE ZNN_HAS_CSOLOADER)
    target_link_libraries(zn_loader PRIVATE csoloader)
endif ()

if (ZNN_YUKI_HELPER_ASM AND EXISTS "${ZNN_YUKI_HELPER_ASM}")
    if (ANDROID_ABI STREQUAL "arm64-v8a" OR
        ANDROID_ABI STREQUAL "armeabi-v7a" OR
        ANDROID_ABI STREQUAL "x86" OR
        ANDROID_ABI STREQUAL "x86_64" OR
        ANDROID_ABI STREQUAL "riscv64")
        target_compile_definitions(zn_loader PRIVATE ZNN_HAS_YUKILINKER)
    endif ()
    enable_language(ASM)
    set_source_files_properties("${ZNN_YUKI_HELPER_ASM}" PROPERTIES LANGUAGE ASM)
    target_sources(zn_loader PRIVATE "${ZNN_YUKI_HELPER_ASM}")
endif ()

target_include_directories(zn_loader PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../../zygisk/include
)

target_link_libraries(zn_loader PRIVATE elfutil ${ZNN_COMMON_RUNTIME_LIBS})
set(ZNN_LOADER_VERSION_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/loader.map")
if (NOT (ANDROID_ABI STREQUAL "mips" OR ANDROID_ABI STREQUAL "mips64"))
    target_link_options(zn_loader PRIVATE
        -Wl,-z,max-page-size=16384
        -Wl,-z,common-page-size=16384
    )
endif ()
target_link_options(zn_loader PRIVATE
    -Wl,--wrap=__cxa_atexit
    -Wl,--wrap=pthread_key_create
    -Wl,--exclude-libs,ALL
    "-Wl,--version-script=${ZNN_LOADER_VERSION_SCRIPT}"
)
if (NOT ZNN_LEGACY)
    target_link_options(zn_loader PRIVATE -Wl,--eh-frame-hdr)
endif ()
set_property(TARGET zn_loader APPEND PROPERTY LINK_DEPENDS "${ZNN_LOADER_VERSION_SCRIPT}")
target_compile_options(zn_loader PRIVATE -Wall -Wextra -fvisibility=hidden -fvisibility-inlines-hidden -fexceptions -funwind-tables)
# These trampolines must tail-call dlclose before their DSO is unmapped.
set_source_files_properties(
    zygisk/native_trampoline.cpp
    PROPERTIES COMPILE_OPTIONS "-O2;-fno-lto"
)
target_compile_options(elfutil PRIVATE -fexceptions -funwind-tables)

add_custom_target(zn_all DEPENDS zn_loader)
