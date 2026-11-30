cmake_minimum_required(VERSION 3.22.1)
project(zn_loader)

option(ZNN_ENABLE_RUST_BACKENDS "Build Rust FFI hook backends" ON)
option(ZNN_ENABLE_FRIDA_GUM "Download and build Frida Gum hook backend" ON)
option(ZNN_EH_FRAME_HDR "Emit .eh_frame_hdr in loader and plugin shared libraries" ON)

set(ZNN_LEGACY_ABIS armeabi mips mips64)
if (ANDROID_ABI IN_LIST ZNN_LEGACY_ABIS)
    set(ZNN_LEGACY ON)
    set(CMAKE_CXX_STANDARD 14)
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

set(ZNN_INLINE_BACKENDS)
set(ZNN_PLT_BACKENDS)
if (ANDROID_ABI STREQUAL "arm64-v8a")
    set(ZNN_INLINE_BACKENDS
        DOBBY SHADOWHOOK SRXINLINEHOOK SANDHOOK AND64INLINEHOOK FRIDA_GUM HOOKZZ URHOOK WHALE BAAADHOOK YUKIIHOOK)
    set(ZNN_PLT_BACKENDS
        LSPLT PLTI BYTEHOOK XHOOK PLTHOOK URHOOK BAAADHOOK YUKIPLT PROFILO SRXHOOK)
elseif (ANDROID_ABI STREQUAL "armeabi-v7a")
    set(ZNN_INLINE_BACKENDS DOBBY SHADOWHOOK SANDHOOK FRIDA_GUM HOOKZZ WHALE BAAADHOOK YUKIIHOOK)
    set(ZNN_PLT_BACKENDS LSPLT PLTI BYTEHOOK XHOOK PLTHOOK BAAADHOOK YUKIPLT PROFILO)
elseif (ANDROID_ABI STREQUAL "x86")
    set(ZNN_INLINE_BACKENDS DOBBY FRIDA_GUM WHALE BAAADHOOK)
    set(ZNN_PLT_BACKENDS LSPLT PLTI BYTEHOOK XHOOK PLTHOOK BAAADHOOK YUKIPLT PROFILO)
elseif (ANDROID_ABI STREQUAL "x86_64")
    set(ZNN_INLINE_BACKENDS DOBBY SRXINLINEHOOK FRIDA_GUM HOOKZZ WHALE BAAADHOOK)
    set(ZNN_PLT_BACKENDS LSPLT PLTI BYTEHOOK XHOOK PLTHOOK BAAADHOOK YUKIPLT PROFILO SRXHOOK)
elseif (ANDROID_ABI STREQUAL "riscv64")
    set(ZNN_INLINE_BACKENDS RV64HOOK BAAADHOOK)
    set(ZNN_PLT_BACKENDS LSPLT PLTI BAAADHOOK YUKIPLT)
elseif (ANDROID_ABI STREQUAL "armeabi")
    set(ZNN_INLINE_BACKENDS FRIDA_GUM SANDHOOK)
    set(ZNN_PLT_BACKENDS XHOOK)
elseif (ANDROID_ABI STREQUAL "mips" OR ANDROID_ABI STREQUAL "mips64")
    set(ZNN_INLINE_BACKENDS)
    set(ZNN_PLT_BACKENDS)
else ()
    message(FATAL_ERROR "unsupported Android ABI: ${ANDROID_ABI}")
endif ()

if (NOT (ZNN_ENABLE_RUST_BACKENDS AND TARGET srx_inline_hook_ffi))
    list(REMOVE_ITEM ZNN_INLINE_BACKENDS SRXINLINEHOOK)
endif ()
if (NOT (ZNN_ENABLE_FRIDA_GUM AND TARGET frida_gum_build))
    list(REMOVE_ITEM ZNN_INLINE_BACKENDS FRIDA_GUM)
endif ()
if (NOT (ZNN_ENABLE_RUST_BACKENDS AND TARGET srx_hook_ffi))
    list(REMOVE_ITEM ZNN_PLT_BACKENDS SRXHOOK)
endif ()

foreach (backend IN LISTS ZNN_INLINE_BACKENDS)
    set(ZNN_HAS_INLINE_${backend} TRUE)
endforeach ()
foreach (backend IN LISTS ZNN_PLT_BACKENDS)
    set(ZNN_HAS_PLT_${backend} TRUE)
endforeach ()

set(ZNN_PLUGIN_SUPPORT_SOURCES
    process/self.cpp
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

set(ZNN_PLUGIN_TARGETS)
set(ZNN_BACKENDS_OUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/plugins_raw")

function(znn_add_backend_plugin kind target_suffix engine_name source_file)
    cmake_parse_arguments(ARG "EXCEPTIONS" "" "SOURCES;LIBS;INCLUDES;DEPS" ${ARGN})
    set(target_name "zn_${kind}_${target_suffix}")
    add_library(${target_name} SHARED ${source_file} hook/plugin_bind.cpp ${ARG_SOURCES})
    set_target_properties(${target_name} PROPERTIES
        OUTPUT_NAME "zn_${kind}_${engine_name}"
        LIBRARY_OUTPUT_DIRECTORY "${ZNN_BACKENDS_OUT_DIR}"
    )
    target_compile_definitions(${target_name} PRIVATE ZNN_ANDROID_ABI="${ANDROID_ABI}")
    if (kind STREQUAL "inline")
        target_compile_definitions(${target_name} PRIVATE ZNN_BUILD_INLINE_PLUGIN=1)
        set(version_script "${CMAKE_CURRENT_SOURCE_DIR}/hook/inline_plugin.map")
    else ()
        target_compile_definitions(${target_name} PRIVATE ZNN_BUILD_PLT_PLUGIN=1)
        set(version_script "${CMAKE_CURRENT_SOURCE_DIR}/hook/plt_plugin.map")
    endif ()
    target_include_directories(${target_name} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${ARG_INCLUDES}
    )
    target_link_libraries(${target_name} PRIVATE ${ARG_LIBS} ${ZNN_COMMON_RUNTIME_LIBS})
    if (ARG_DEPS)
        add_dependencies(${target_name} ${ARG_DEPS})
    endif ()
    if (NOT (ANDROID_ABI STREQUAL "mips" OR ANDROID_ABI STREQUAL "mips64"))
        target_link_options(${target_name} PRIVATE
            -Wl,-z,max-page-size=16384
            -Wl,-z,common-page-size=16384
        )
    endif ()
    target_link_options(${target_name} PRIVATE
        -Wl,-z,nodelete
        -Wl,--exclude-libs,ALL
        "-Wl,--version-script=${version_script}"
    )
    set_property(TARGET ${target_name} APPEND PROPERTY LINK_DEPENDS "${version_script}")
    target_compile_options(${target_name} PRIVATE -Wall -Wextra -fvisibility=hidden -fvisibility-inlines-hidden)
    if (NOT ZNN_LEGACY)
        target_compile_options(${target_name} PRIVATE -funwind-tables)
        if (ZNN_EH_FRAME_HDR)
            target_link_options(${target_name} PRIVATE -Wl,--eh-frame-hdr)
        endif ()
    endif ()
    if (ARG_EXCEPTIONS)
        target_compile_options(${target_name} PRIVATE -fexceptions -funwind-tables)
    endif ()
    set(ZNN_PLUGIN_TARGETS ${ZNN_PLUGIN_TARGETS} ${target_name} PARENT_SCOPE)
endfunction()

# Inline hook plugins
if (ZNN_HAS_INLINE_DOBBY)
    znn_add_backend_plugin(inline dobby dobby hook/backend/dobby.cpp LIBS dobby)
    target_link_options(zn_inline_dobby PRIVATE -Wl,--wrap=mmap -Wl,--wrap=mprotect)
endif ()
if (ZNN_HAS_INLINE_SHADOWHOOK)
    znn_add_backend_plugin(inline shadowhook shadowhook hook/backend/shadowhook.cpp
        LIBS shadowhook
        INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}/external/shadowhook/src/shadowhook/src/main/cpp/include)
endif ()
if (ZNN_HAS_INLINE_SRXINLINEHOOK)
    znn_add_backend_plugin(inline srxinlinehook srxinlinehook hook/backend/srx_inline_hook.cpp
        LIBS srx_inline_hook_ffi
        DEPS srx_inline_hook_ffi_archive)
    if (ANDROID_ABI STREQUAL "x86_64")
        target_link_options(zn_inline_srxinlinehook PRIVATE -Wl,--wrap=mmap)
    endif ()
endif ()
if (ZNN_HAS_INLINE_SANDHOOK)
    znn_add_backend_plugin(inline sandhook sandhook hook/backend/sandhook.cpp
        LIBS sandhook
        INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}/external/sandhook/nativehook/src/main/cpp
        EXCEPTIONS)
endif ()
if (ZNN_HAS_INLINE_AND64INLINEHOOK)
    znn_add_backend_plugin(inline and64inlinehook and64inlinehook hook/backend/and64inlinehook.cpp
        LIBS and64inlinehook)
endif ()
if (ZNN_HAS_INLINE_FRIDA_GUM)
    znn_add_backend_plugin(inline frida_gum frida-gum hook/backend/frida-gum.cpp
        LIBS frida-gum
        DEPS frida_gum_build)
endif ()
if (ZNN_HAS_INLINE_HOOKZZ)
    znn_add_backend_plugin(inline hookzz hookzz hook/backend/hookzz.cpp LIBS hookzz)
endif ()
if (ZNN_HAS_INLINE_URHOOK)
    znn_add_backend_plugin(inline urhook urhook hook/backend/urhook.cpp
        LIBS urhook
        INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}/external/urhook/src/include
        EXCEPTIONS)
endif ()
if (ZNN_HAS_INLINE_WHALE)
    znn_add_backend_plugin(inline whale whale hook/backend/whale.cpp
        LIBS whale
        INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}/external/whale)
endif ()
if (ZNN_HAS_INLINE_BAAADHOOK)
    znn_add_backend_plugin(inline baaadhook baaadhook hook/backend/baaadhook_inline.cpp LIBS baaadhook)
endif ()
if (ZNN_HAS_INLINE_YUKIIHOOK)
    znn_add_backend_plugin(inline yukiihook yukiihook hook/backend/yukiihook.cpp LIBS yukiihook)
endif ()
if (ZNN_HAS_INLINE_RV64HOOK)
    znn_add_backend_plugin(inline rv64hook rv64hook hook/backend/rv64hook.cpp LIBS rv64hook-static)
endif ()

# PLT hook plugins
if (ZNN_HAS_PLT_LSPLT)
    set(ZNN_LSPLT_JNI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/external/lsplt/lsplt/src/main/jni")
    znn_add_backend_plugin(plt lsplt lsplt hook/backend/lsplt.cpp
        SOURCES
            hook/backend/lsplt_elf_compat.cpp
            "${ZNN_LSPLT_JNI_DIR}/lsplt.cc"
        INCLUDES
            "${ZNN_LSPLT_JNI_DIR}/include"
            "${ZNN_LSPLT_JNI_DIR}")
    target_compile_options(zn_plt_lsplt PRIVATE -Wno-unused-parameter)
endif ()
if (ZNN_HAS_PLT_PLTI)
    znn_add_backend_plugin(plt plti plti hook/backend/plti.cpp LIBS plti)
    target_link_options(zn_plt_plti PRIVATE
        -Wl,--wrap=elfutil_get_vma_boundaries
        -Wl,--wrap=elfutil_get_addr_protection)
endif ()
if (ZNN_HAS_PLT_BYTEHOOK)
    set(ZNN_BYTEHOOK_INCLUDES
        ${CMAKE_CURRENT_SOURCE_DIR}/external/bytehook/bytehook/src/main/cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/external/bytehook/bytehook/src/main/cpp/include
        ${CMAKE_CURRENT_SOURCE_DIR}/external/bytehook/bytehook/src/main/cpp/third_party/bsd)
    if (ANDROID_ABI STREQUAL "arm64-v8a" OR ANDROID_ABI STREQUAL "armeabi-v7a")
        list(APPEND ZNN_BYTEHOOK_INCLUDES
            ${CMAKE_CURRENT_SOURCE_DIR}/external/shadowhook/src/shadowhook/src/main/cpp/include)
    endif ()
    znn_add_backend_plugin(plt bytehook bytehook hook/backend/bytehook.cpp
        LIBS bytehook
        INCLUDES ${ZNN_BYTEHOOK_INCLUDES})
    if (ANDROID_ABI STREQUAL "arm64-v8a" OR ANDROID_ABI STREQUAL "armeabi-v7a")
        target_compile_definitions(zn_plt_bytehook PRIVATE ZNN_BYTEHOOK_USES_SHADOWHOOK=1)
    endif ()
endif ()
if (ZNN_HAS_PLT_XHOOK)
    znn_add_backend_plugin(plt xhook xhook hook/backend/xhook.cpp
        LIBS xhook
        INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}/external/xhook/libxhook/jni)
endif ()
if (ZNN_HAS_PLT_PLTHOOK)
    znn_add_backend_plugin(plt plthook plthook hook/backend/plthook.cpp
        LIBS plthook
        INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}/external/plthook)
endif ()
if (ZNN_HAS_PLT_URHOOK)
    znn_add_backend_plugin(plt urhook urhook hook/backend/urhook.cpp
        LIBS urhook
        INCLUDES ${CMAKE_CURRENT_SOURCE_DIR}/external/urhook/src/include
        EXCEPTIONS)
endif ()
if (ZNN_HAS_PLT_BAAADHOOK)
    znn_add_backend_plugin(plt baaadhook baaadhook hook/backend/baaadhook_plt.cpp LIBS baaadhook)
endif ()
if (ZNN_HAS_PLT_YUKIPLT)
    znn_add_backend_plugin(plt yukiplt yukiplt hook/backend/yukiplt.cpp
        LIBS yukiplt
        EXCEPTIONS)
endif ()
if (ZNN_HAS_PLT_PROFILO)
    znn_add_backend_plugin(plt profilo profilo hook/backend/profilo.cpp
        LIBS profilo
        EXCEPTIONS)
endif ()
if (ZNN_HAS_PLT_SRXHOOK)
    znn_add_backend_plugin(plt srxhook srxhook hook/backend/srx_hook.cpp
        LIBS srx_hook_ffi
        DEPS srx_hook_ffi_archive)
endif ()

set(ZNN_PLUGIN_FILES)
foreach (plugin_target IN LISTS ZNN_PLUGIN_TARGETS)
    list(APPEND ZNN_PLUGIN_FILES "$<TARGET_FILE:${plugin_target}>")
endforeach ()
string(JOIN "\n" ZNN_PLUGIN_MANIFEST_CONTENT ${ZNN_PLUGIN_FILES})
if (ZNN_PLUGIN_MANIFEST_CONTENT)
    string(APPEND ZNN_PLUGIN_MANIFEST_CONTENT "\n")
endif ()
file(GENERATE
    OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/plugins_manifest.txt"
    CONTENT "${ZNN_PLUGIN_MANIFEST_CONTENT}"
)

set(ZNN_LOADER_SOURCES
    entry.cpp
    config/hooks.cpp
    config/debugdata.cpp
    utils/dlext.cpp
    hook/engine.cpp
    hook/inline.cpp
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
    module/loader.cpp
)

add_library(zn_loader SHARED ${ZNN_LOADER_SOURCES})
target_compile_definitions(zn_loader PRIVATE ZNN_ANDROID_ABI="${ANDROID_ABI}")
foreach (backend IN LISTS ZNN_INLINE_BACKENDS)
    target_compile_definitions(zn_loader PRIVATE ZNN_HAS_INLINE_${backend}=1)
endforeach ()
foreach (backend IN LISTS ZNN_PLT_BACKENDS)
    target_compile_definitions(zn_loader PRIVATE ZNN_HAS_PLT_${backend}=1)
endforeach ()
target_include_directories(zn_loader PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/include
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
    -Wl,-z,nodelete
    -Wl,--exclude-libs,ALL
    "-Wl,--version-script=${ZNN_LOADER_VERSION_SCRIPT}"
)
if (NOT ZNN_LEGACY AND ZNN_EH_FRAME_HDR)
    target_link_options(zn_loader PRIVATE -Wl,--eh-frame-hdr)
endif ()
set_property(TARGET zn_loader APPEND PROPERTY LINK_DEPENDS "${ZNN_LOADER_VERSION_SCRIPT}")
target_compile_options(zn_loader PRIVATE -Wall -Wextra -fvisibility=hidden -fvisibility-inlines-hidden -fexceptions -funwind-tables)
target_compile_options(elfutil PRIVATE -fexceptions -funwind-tables)

add_custom_target(zn_all DEPENDS zn_loader ${ZNN_PLUGIN_TARGETS})
