cmake_minimum_required(VERSION 3.26)
project(wirehawk_core LANGUAGES C CXX)

if(WIN32)
  message(FATAL_ERROR "wirehawk does not support Windows yet (Linux and macOS only); "
                      "see https://github.com/social-home-io/wirehawk")
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(WIREHAWK_SANITIZE "Build with ASan/UBSan" OFF)
option(WIREHAWK_FUZZ "Build libFuzzer harnesses" OFF)
option(WIREHAWK_PYTHON "Build the Python extension" ON)
option(WIREHAWK_NATIVE_TESTS "Build native C++ test programs (tests/native/*.cpp)" OFF)
option(WIREHAWK_WERROR "Treat warnings in wirehawk's own code as errors" OFF)

if(WIREHAWK_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()
if(WIREHAWK_FUZZ)
  # Coverage-instrument the engine itself (harnesses add -fsanitize=fuzzer).
  add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

# A finished build of this directory with WIREHAWK_PYTHON=OFF: link its
# libraries instead of compiling everything again for each CPython (wheels.yml).
file(TO_CMAKE_PATH "$ENV{WIREHAWK_NATIVE_DIR}" WH_NATIVE_DIR)
if(WH_NATIVE_DIR AND WIREHAWK_PYTHON)
  if(WIREHAWK_SANITIZE OR WIREHAWK_FUZZ)
    message(FATAL_ERROR "unset WIREHAWK_NATIVE_DIR: its libraries aren't instrumented")
  endif()
  message(STATUS "Linking the engine built in ${WH_NATIVE_DIR}")
  find_package(Threads REQUIRED)
  include("${WH_NATIVE_DIR}/wirehawk-native.cmake")
else()
  include(cmake/WirehawkDeps.cmake)
endif()

# Warnings for our own code (third-party headers come in as SYSTEM includes).
function(wh_warnings target)
  target_compile_options(${target} PRIVATE -Wall -Wextra)
  if(WIREHAWK_WERROR)
    target_compile_options(${target} PRIVATE -Werror)
  endif()
endfunction()

if(NOT TARGET wh_core)
  file(GLOB_RECURSE WH_CORE_SOURCES CONFIGURE_DEPENDS src/native/*.cpp)
  add_library(wh_core STATIC ${WH_CORE_SOURCES})
  # include: wirehawk/connector.h, which the core implements and connector plugins compile against.
  target_include_directories(wh_core PUBLIC src/native include)
  target_link_libraries(wh_core PUBLIC wh_deps wh_llhttp wh_ada wh_asio)
  set_target_properties(wh_core PROPERTIES CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
  wh_warnings(wh_core)
  set(WH_NATIVE_TARGETS wh_core wh_deps wh_llhttp wh_ada wh_asio)
  if(TARGET wh_uring)
    list(APPEND WH_NATIVE_TARGETS wh_uring)
  endif()
  export(TARGETS ${WH_NATIVE_TARGETS} FILE "${CMAKE_BINARY_DIR}/wirehawk-native.cmake")
endif()

if(WIREHAWK_PYTHON)
  # One extension per CPython version (full C API, no stable ABI / abi3).
  find_package(Python 3.12 COMPONENTS Interpreter Development.Module REQUIRED)
  execute_process(COMMAND "${Python_EXECUTABLE}" -m nanobind --cmake_dir
    OUTPUT_STRIP_TRAILING_WHITESPACE OUTPUT_VARIABLE nanobind_ROOT)
  find_package(nanobind CONFIG REQUIRED)
  file(GLOB WH_BIND_SOURCES CONFIGURE_DEPENDS src/bindings/*.cpp src/bindings/*/*.cpp)
  # NOMINSIZE: for speed (-O3) instead of size, as the bindings run for each request. 0.2 MB more.
  nanobind_add_module(_core NB_STATIC LTO NOMINSIZE ${WH_BIND_SOURCES})
  target_include_directories(_core PRIVATE src/bindings)
  target_link_libraries(_core PRIVATE wh_core)
  wh_warnings(_core)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # Keep AWS-LC & friends private so they never clash with the OpenSSL
    # that Python's own ssl module loads into the same process.
    target_link_options(_core PRIVATE -Wl,--exclude-libs,ALL)
    target_link_libraries(_core PRIVATE wh_uring)
    target_compile_definitions(_core PRIVATE WH_HAVE_LIBURING)
  endif()
  install(TARGETS _core LIBRARY DESTINATION wirehawk)
  # What connector plugins compile against (connectors/README.md): the
  # wheel ships core/include as wirehawk/include, and a plugin finds it there
  # through its build requirement on wirehawk-core.
  if(IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/include")
    install(DIRECTORY include/ DESTINATION wirehawk/include)
  endif()
endif()

if(WIREHAWK_NATIVE_TESTS)
  file(GLOB WH_NATIVE_TESTS CONFIGURE_DEPENDS tests/native/*.cpp)
  # The connector interface is for 64-bit platforms (src/native/connector/host.hpp).
  if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(WH_CONNECTOR_HOST ON)
  else()
    set(WH_CONNECTOR_HOST OFF)
    list(FILTER WH_NATIVE_TESTS EXCLUDE REGEX "/test_connector_[a-z_]*\\.cpp$")
  endif()
  foreach(src ${WH_NATIVE_TESTS})
    get_filename_component(name ${src} NAME_WE)
    add_executable(${name} ${src})
    target_link_libraries(${name} PRIVATE wh_core)
    wh_warnings(${name})
  endforeach()
  enable_testing()
  if(WH_CONNECTOR_HOST)
    # The connector interface (include/wirehawk/connector.h). The version and lifetime cases of
    # tests/native/connector_abi/negotiate.c against wirehawk's own host: the driver and the plugins are
    # C programs that see nothing of the core but the header, the plugins built on their own as shared
    # libraries, one against the frozen 1.0 header and one against a made-up 1.1 (stub_1_1.h). The host
    # of that 1.1 stays a stub. check.sh runs the same driver against the stub host of both versions.
    set(WH_ABI ${CMAKE_CURRENT_SOURCE_DIR}/tests/native/connector_abi)
    add_library(connector_real_host MODULE ${WH_ABI}/real_host.cpp)
    target_link_libraries(connector_real_host PRIVATE wh_core)
    wh_warnings(connector_real_host)
    add_library(connector_stub_host_1_1 MODULE ${WH_ABI}/stub_host.c)
    target_compile_definitions(connector_stub_host_1_1 PRIVATE STUB_MINOR=1)
    target_include_directories(connector_stub_host_1_1 PRIVATE include)
    add_library(connector_stub_plugin_1_0 MODULE ${WH_ABI}/stub_plugin.c)
    target_compile_definitions(connector_stub_plugin_1_0 PRIVATE STUB_MINOR=0)
    target_include_directories(connector_stub_plugin_1_0 PRIVATE ${WH_ABI}/frozen_1_0)
    add_library(connector_stub_plugin_1_1 MODULE ${WH_ABI}/stub_plugin.c)
    target_compile_definitions(connector_stub_plugin_1_1 PRIVATE STUB_MINOR=1)
    target_include_directories(connector_stub_plugin_1_1 PRIVATE include)
    add_executable(test_connector_negotiate ${WH_ABI}/negotiate.c)
    target_include_directories(test_connector_negotiate PRIVATE include)
    target_link_libraries(test_connector_negotiate PRIVATE ${CMAKE_DL_LIBS})
    target_compile_definitions(test_connector_negotiate PRIVATE
      NEGOTIATE_HOST_1_0="$<TARGET_FILE:connector_real_host>"
      NEGOTIATE_HOST_1_1="$<TARGET_FILE:connector_stub_host_1_1>"
      NEGOTIATE_PLUGIN_1_0="$<TARGET_FILE:connector_stub_plugin_1_0>"
      NEGOTIATE_PLUGIN_1_1="$<TARGET_FILE:connector_stub_plugin_1_1>")
    add_dependencies(test_connector_negotiate connector_real_host connector_stub_host_1_1
      connector_stub_plugin_1_0 connector_stub_plugin_1_1)
    set_target_properties(connector_stub_host_1_1 connector_stub_plugin_1_0 connector_stub_plugin_1_1
      test_connector_negotiate PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
    # The driver is C, but the host it loads is C++: linked as C++ so that a sanitizer build has the
    # C++ runtime of the sanitizer in the executable, where a loaded module looks for it.
    set_target_properties(test_connector_negotiate PROPERTIES LINKER_LANGUAGE CXX)
    # The header without a host, with every compiler the machine has: see the script.
    add_test(NAME connector_abi COMMAND sh ${WH_ABI}/check.sh ${CMAKE_CURRENT_BINARY_DIR}/connector_abi)
  endif()
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_options(test_unix_listener PRIVATE -Wl,--wrap=fchmodat)
    # Counts the system calls on the wakeup descriptor.
    target_link_options(test_completion_queue PRIVATE -Wl,--wrap=read -Wl,--wrap=write)
    # Lets the allocations of the QUIC libraries fail (test_quic_alloc_fail.hpp).
    foreach(name test_h3_server_nomem test_h3_client_nomem)
      target_link_options(${name} PRIVATE -Wl,--wrap=ngtcp2_mem_default -Wl,--wrap=nghttp3_mem_default)
    endforeach()
  endif()
endif()

if(WIREHAWK_FUZZ)
  add_subdirectory(../fuzz ${CMAKE_BINARY_DIR}/fuzz)
endif()
