# The one native dependency of wirehawk-plugin-snitun: the snitun_client library.
#
# The pin: the version of a release tag and the SHA-256 of that tag's source
# archive. Nothing else names it. scripts/check_native_deps.py
# (native-deps.yml) watches it for updates, and scripts/check_version.py
# --release refuses a release while either value is empty.
set(WH_SNITUN_CLIENT_VERSION "2026.12.26")
set(WH_SNITUN_CLIENT_SHA256 "84fe75a986e0c9a2de346c004a83d773940a10cf08d338cfe5b0765b42ae148e")

# Same contract as wh_dep_url() in core/cmake/WirehawkDeps.cmake, repeated here
# because the plugin's sdist is built from this folder alone: with
# WIREHAWK_DEPS_CACHE set, the archive is downloaded into that directory once
# (hash-verified) and read from it afterwards, so a build can run offline.
file(TO_CMAKE_PATH "$ENV{WIREHAWK_DEPS_CACHE}" WH_DEPS_CACHE)

function(wh_dep_url out name url sha256)
  if(WH_DEPS_CACHE)
    set(_f "${WH_DEPS_CACHE}/${name}")
    if(NOT EXISTS "${_f}")
      file(MAKE_DIRECTORY "${WH_DEPS_CACHE}")
      file(DOWNLOAD "${url}" "${_f}.part" EXPECTED_HASH SHA256=${sha256} TLS_VERIFY ON STATUS _st)
      list(GET _st 0 _code)
      if(NOT _code EQUAL 0)
        file(REMOVE "${_f}.part")
        message(FATAL_ERROR "download of ${url} failed: ${_st}")
      endif()
      file(RENAME "${_f}.part" "${_f}")
    endif()
    set(${out} "${_f}" PARENT_SCOPE)
  else()
    set(${out} "${url}" PARENT_SCOPE)
  endif()
endfunction()

if(WH_SNITUN_CLIENT_VERSION STREQUAL "" OR WH_SNITUN_CLIENT_SHA256 STREQUAL "")
  message(FATAL_ERROR "snitun_client is not pinned: set its version and SHA-256 in cmake/SnitunDeps.cmake")
endif()
include(FetchContent)
# snitun_client tags its releases with the bare version, a date
# (year.month.day without leading zeros, no "v"). scripts/check_native_deps.py
# compares the tag in this URL with the version above.
wh_dep_url(_u snitun_client-${WH_SNITUN_CLIENT_VERSION}.tar.gz
  https://github.com/pvizeli/snitun_client/archive/refs/tags/${WH_SNITUN_CLIENT_VERSION}.tar.gz ${WH_SNITUN_CLIENT_SHA256})
FetchContent_Declare(snitun_client
  URL "${_u}"
  URL_HASH SHA256=${WH_SNITUN_CLIENT_SHA256}
  DOWNLOAD_EXTRACT_TIMESTAMP FALSE
  SOURCE_SUBDIR _only_fetched_not_configured_)
# Fetched and verified, not configured: its own build would look for Asio and a
# crypto library, which only its client needs. The session is these files.
FetchContent_MakeAvailable(snitun_client)
set(WH_SNITUN_CLIENT_INCLUDE_DIR "${snitun_client_SOURCE_DIR}/include")
set(WH_SNITUN_SESSION_SOURCES
  "${snitun_client_SOURCE_DIR}/src/session/session.cpp"
  "${snitun_client_SOURCE_DIR}/src/session/session_channels.cpp"
  "${snitun_client_SOURCE_DIR}/src/session/session_input.cpp"
  "${snitun_client_SOURCE_DIR}/src/session/session_output.cpp"
  "${snitun_client_SOURCE_DIR}/src/session/types.cpp")
foreach(_source IN LISTS WH_SNITUN_SESSION_SOURCES)
  if(NOT EXISTS "${_source}")
    message(FATAL_ERROR "snitun_client ${WH_SNITUN_CLIENT_VERSION} has no ${_source}: adjust cmake/SnitunDeps.cmake")
  endif()
endforeach()
