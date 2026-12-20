cmake_minimum_required(VERSION 3.22)
project(znn_yukilinker_backend LANGUAGES CXX)

set(YUKILINKER_BUILD_BOOTSTRAP OFF CACHE BOOL "" FORCE)
set(YUKILINKER_CFI OFF CACHE BOOL "" FORCE)
set(YUKILINKER_SANITIZER "" CACHE STRING "" FORCE)
add_subdirectory(../external/yukilinker yukilinker)

find_package(cxx REQUIRED CONFIG)
target_link_libraries(yukilinker_runtime PUBLIC cxx::cxx)
get_target_property(YUKILINKER_CXX_INCLUDE_DIRS cxx::cxx INTERFACE_INCLUDE_DIRECTORIES)
target_include_directories(yukilinker_exception_bridge PRIVATE ${YUKILINKER_CXX_INCLUDE_DIRS})

add_library(znn_yukilinker_backend SHARED backend.cpp)
target_compile_features(znn_yukilinker_backend PRIVATE cxx_std_17)
target_compile_options(znn_yukilinker_backend PRIVATE
  -fPIC -fno-exceptions -fno-rtti -fvisibility=hidden -fno-stack-protector)
target_link_libraries(znn_yukilinker_backend PRIVATE
  c++abi unwind YukiLinker::runtime log dl)
target_link_options(znn_yukilinker_backend PRIVATE
  "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/exports.map"
  -Wl,--exclude-libs,ALL -Wl,--gc-sections)
set_property(TARGET znn_yukilinker_backend APPEND PROPERTY
  LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/exports.map")
