cmake_minimum_required(VERSION 3.26)
project(wirehawk_core LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(WIREHAWK_SANITIZE "Build with ASan/UBSan" OFF)
option(WIREHAWK_FUZZ "Build libFuzzer harnesses" OFF)
option(WIREHAWK_PYTHON "Build the Python extension" ON)

if(WIREHAWK_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

include(cmake/WirehawkDeps.cmake)

file(GLOB_RECURSE WH_CORE_SOURCES CONFIGURE_DEPENDS src/native/*.cpp)
add_library(wh_core STATIC ${WH_CORE_SOURCES})
target_include_directories(wh_core PUBLIC src/native)
target_link_libraries(wh_core PUBLIC wh_deps wh_llhttp wh_ada wh_asio)
set_target_properties(wh_core PROPERTIES CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
if(MSVC)
  target_compile_options(wh_core PRIVATE /W4 /permissive- /Zc:__cplusplus)
  target_compile_definitions(wh_core PUBLIC _WIN32_WINNT=0x0A00 NOMINMAX WIN32_LEAN_AND_MEAN)
else()
  target_compile_options(wh_core PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

if(WIREHAWK_PYTHON)
  find_package(Python 3.12 COMPONENTS Interpreter Development.Module ${SKBUILD_SABI_COMPONENT} REQUIRED)
  execute_process(COMMAND "${Python_EXECUTABLE}" -m nanobind --cmake_dir
    OUTPUT_STRIP_TRAILING_WHITESPACE OUTPUT_VARIABLE nanobind_ROOT)
  find_package(nanobind CONFIG REQUIRED)
  file(GLOB WH_BIND_SOURCES CONFIGURE_DEPENDS src/bindings/*.cpp)
  nanobind_add_module(_core NB_STATIC STABLE_ABI FREE_THREADED LTO ${WH_BIND_SOURCES})
  target_link_libraries(_core PRIVATE wh_core)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # Keep AWS-LC & friends private so they never clash with the OpenSSL
    # that Python's own ssl module loads into the same process.
    target_link_options(_core PRIVATE -Wl,--exclude-libs,ALL)
  endif()
  install(TARGETS _core LIBRARY DESTINATION wirehawk)
endif()

if(WIREHAWK_FUZZ)
  add_subdirectory(../fuzz ${CMAKE_BINARY_DIR}/fuzz)
endif()
