# The connector's native tests: src/tunnel.cpp and the pinned session against a
# host in memory (test_host.hpp), without Python and without the server. Built
# on its own, for the sanitizers:
#
#   cmake -S plugin_connector/snitun/tests/native -B build/snitun-asan -G Ninja -DWH_SNITUN_SANITIZE=address
#   cmake --build build/snitun-asan && build/snitun-asan/test_tunnel
#
# WH_SNITUN_SANITIZE: address (with UBSan), thread, or empty.
cmake_minimum_required(VERSION 3.26)
project(wirehawk_plugin_snitun_tests LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()

set(WH_SNITUN_SANITIZE "" CACHE STRING "address (with UBSan), thread, or empty")
set(WH_PLUGIN_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../..")
# wirehawk/connector.h from the source tree: these tests are built from a checkout.
set(WH_CORE_INCLUDE_DIR "${WH_PLUGIN_DIR}/../../core/include" CACHE PATH "the directory with wirehawk/connector.h")
if(NOT EXISTS "${WH_CORE_INCLUDE_DIR}/wirehawk/connector.h")
  message(FATAL_ERROR "no wirehawk/connector.h in ${WH_CORE_INCLUDE_DIR}: set WH_CORE_INCLUDE_DIR")
endif()

include("${WH_PLUGIN_DIR}/cmake/SnitunDeps.cmake")

find_package(Threads REQUIRED)
add_executable(test_tunnel test_tunnel.cpp "${WH_PLUGIN_DIR}/src/tunnel.cpp" ${WH_SNITUN_SESSION_SOURCES})
target_include_directories(test_tunnel PRIVATE
  "${WH_PLUGIN_DIR}/src" "${WH_CORE_INCLUDE_DIR}" "${WH_SNITUN_CLIENT_INCLUDE_DIR}")
target_compile_options(test_tunnel PRIVATE -Wall -Wextra -Werror -g -fno-omit-frame-pointer)
target_link_libraries(test_tunnel PRIVATE Threads::Threads)
if(WH_SNITUN_SANITIZE STREQUAL "address")
  target_compile_options(test_tunnel PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=undefined)
  target_link_options(test_tunnel PRIVATE -fsanitize=address,undefined)
elseif(WH_SNITUN_SANITIZE STREQUAL "thread")
  target_compile_options(test_tunnel PRIVATE -fsanitize=thread)
  target_link_options(test_tunnel PRIVATE -fsanitize=thread)
elseif(NOT WH_SNITUN_SANITIZE STREQUAL "")
  message(FATAL_ERROR "WH_SNITUN_SANITIZE: address, thread or empty, not '${WH_SNITUN_SANITIZE}'")
endif()

enable_testing()
add_test(NAME test_tunnel COMMAND test_tunnel)
