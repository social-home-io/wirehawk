cmake_minimum_required(VERSION 3.26)
project(wirehawk_plugin_snitun LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# An editable install would break the wirehawk package for the whole
# environment: scikit-build-core's editable finder comes before wirehawk-core's
# and answers "wirehawk" and "wirehawk.plugins", which this folder has only as
# directories, with empty namespace packages (seen with scikit-build-core 1.2.1).
if("${SKBUILD_STATE}" STREQUAL "editable")
  message(FATAL_ERROR
    "wirehawk-plugin-snitun cannot be an editable install: `import wirehawk` would then find an "
    "empty namespace package in place of wirehawk-core. Install it without -e:\n"
    "  pip install --no-build-isolation ./plugin_connector/snitun")
endif()

include(cmake/SnitunDeps.cmake)

# One wheel per platform for every CPython from 3.12 on: the binding uses only
# the limited C API (wheel.py-api in pyproject.toml). scikit-build-core leaves
# SKBUILD_SABI_COMPONENT empty where the stable ABI doesn't exist (free-threaded
# CPython), and the module is then built for that one interpreter.
find_package(Python 3.12 REQUIRED COMPONENTS Interpreter Development.Module ${SKBUILD_SABI_COMPONENT})

# The include directory that wirehawk-core ships for connector plugins,
# <site-packages>/wirehawk/include, holding wirehawk/connector.h. It is taken
# from the installed files of the distribution, so it is also found when
# wirehawk-core itself is an editable install.
execute_process(
  COMMAND "${Python_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/cmake/core_include_dir.py"
  OUTPUT_VARIABLE WIREHAWK_CORE_INCLUDE_DIR
  OUTPUT_STRIP_TRAILING_WHITESPACE
  COMMAND_ERROR_IS_FATAL ANY)
if(NOT WIREHAWK_CORE_INCLUDE_DIR)
  message(FATAL_ERROR "the installed wirehawk-core ships no include directory (wirehawk/include)")
endif()
message(STATUS "wirehawk-core include directory: ${WIREHAWK_CORE_INCLUDE_DIR}")

# The module is three things: the binding (src/module.cpp), the connector
# (src/tunnel.cpp) and the protocol, snitun::Session, compiled from the pinned
# sources of snitun_client: its session needs C++20 and nothing else. Its
# client, which brings Asio and a crypto library, is not built: the server
# provides sockets, timers and crypto through wirehawk/connector.h.
set(WH_SNITUN_SOURCES src/module.cpp src/tunnel.cpp ${WH_SNITUN_SESSION_SOURCES})
if(NOT "${SKBUILD_SABI_VERSION}" STREQUAL "")
  python_add_library(_native MODULE ${WH_SNITUN_SOURCES} USE_SABI ${SKBUILD_SABI_VERSION})
  # Not WITH_SOABI: built with CPython 3.15 that gives ".abi3-<platform>.so", which 3.12 to 3.14
  # don't find, in a wheel whose tag promises them. Every version finds this one.
  set_target_properties(_native PROPERTIES SUFFIX ".abi3.so")
else()
  python_add_library(_native MODULE ${WH_SNITUN_SOURCES} WITH_SOABI)
endif()
target_compile_options(_native PRIVATE -Wall -Wextra)
target_include_directories(_native PRIVATE "${WIREHAWK_CORE_INCLUDE_DIR}" "${WH_SNITUN_CLIENT_INCLUDE_DIR}")
# Nothing but PyInit__native is exported: not what gets linked in statically,
# and not the inline functions of the C++ library either, which hidden
# visibility leaves alone (tests/test_snitun_packaging.py checks the list).
if(APPLE)
  target_link_options(_native PRIVATE -Wl,-exported_symbol,_PyInit__native)
else()
  target_link_options(_native PRIVATE
    -Wl,--exclude-libs,ALL "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/cmake/exports.map")
  set_property(TARGET _native APPEND PROPERTY LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/exports.map")
endif()

install(TARGETS _native LIBRARY DESTINATION wirehawk/plugins/snitun)
