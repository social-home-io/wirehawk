cmake_minimum_required(VERSION 3.26)
project(wirehawk_core LANGUAGES C CXX)

if(WIN32)
  message(FATAL_ERROR "wirehawk does not support Windows yet (Linux and macOS only); "
                      "see https://github.com/social-home-io/wirehawk")
endif()

set(CMAKE_CXX_STANDARD 20)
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
  target_include_directories(wh_core PUBLIC src/native)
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
  file(GLOB WH_BIND_SOURCES CONFIGURE_DEPENDS src/bindings/*.cpp)
  # NOMINSIZE: for speed (-O3) instead of size, as the bindings run for each request. 0.2 MB more.
  nanobind_add_module(_core NB_STATIC LTO NOMINSIZE ${WH_BIND_SOURCES})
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
  # What connector plugins compile against (plugin_connector/README.md): the
  # wheel ships core/include as wirehawk/include, and a plugin finds it there
  # through its build requirement on wirehawk-core.
  if(IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/include")
    install(DIRECTORY include/ DESTINATION wirehawk/include)
  endif()
endif()

if(WIREHAWK_NATIVE_TESTS)
  file(GLOB WH_NATIVE_TESTS CONFIGURE_DEPENDS tests/native/*.cpp)
  foreach(src ${WH_NATIVE_TESTS})
    get_filename_component(name ${src} NAME_WE)
    add_executable(${name} ${src})
    target_link_libraries(${name} PRIVATE wh_core)
    wh_warnings(${name})
  endforeach()
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_options(test_unix_listener PRIVATE -Wl,--wrap=fchmodat)
    # Counts the system calls on the wakeup descriptor.
    target_link_options(test_completion_queue PRIVATE -Wl,--wrap=read -Wl,--wrap=write)
  endif()
endif()

if(WIREHAWK_FUZZ)
  add_subdirectory(../fuzz ${CMAKE_BINARY_DIR}/fuzz)
endif()
