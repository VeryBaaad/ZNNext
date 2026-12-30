cmake_minimum_required(VERSION 3.22.1)
project(zn_zygisk LANGUAGES CXX)

set(ZNN_LEGACY_ABIS armeabi mips mips64)

if (ANDROID_ABI IN_LIST ZNN_LEGACY_ABIS)
  set(ZNN_LEGACY ON)
  set(CMAKE_CXX_STANDARD 14)
  add_compile_options($<$<COMPILE_LANGUAGE:CXX>:-Wno-c++1z-extensions>)
else()
  set(ZNN_LEGACY OFF)
  set(CMAKE_CXX_STANDARD 20)
endif()
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if (NOT ZNN_LEGACY)
  find_package(cxx REQUIRED CONFIG)
endif()

add_library(zygisk SHARED
  host.cpp
  api.cpp
  module_fds.cpp
  jni.cpp
  cxx_cleanup.cpp
)
target_include_directories(zygisk PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/../include
)
target_compile_options(zygisk PRIVATE -Wall -Wextra -fvisibility=hidden -fno-exceptions -fno-rtti)
target_link_libraries(zygisk PRIVATE log)
if (TARGET cxx::cxx)
  target_link_libraries(zygisk PRIVATE cxx::cxx c++abi unwind)
endif()
target_link_options(zygisk PRIVATE
  -Wl,--wrap=__cxa_atexit -Wl,--wrap=pthread_key_create)
if (NOT ANDROID_ABI STREQUAL "mips" AND NOT ANDROID_ABI STREQUAL "mips64")
  target_link_options(zygisk PRIVATE -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384)
endif()
set_target_properties(zygisk PROPERTIES OUTPUT_NAME zygisk)
