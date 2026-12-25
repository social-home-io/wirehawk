# The one native dependency of wirehawk-plugin-snitun: the snitun_client library.
#
# ==========================================================================
# FILL IN at the first release of snitun_client: the version of its tag and
# the SHA-256 of the tag's source archive. Nothing else names the pin.
# While either value is empty, the plugin is built without the library and
# scripts/check_version.py --release refuses every wirehawk release.
# scripts/check_native_deps.py (native-deps.yml) watches the pin for updates.
# ==========================================================================
set(WH_SNITUN_CLIENT_VERSION "")
set(WH_SNITUN_CLIENT_SHA256 "")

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
  set(WH_SNITUN_CLIENT_PINNED OFF)
  message(STATUS "snitun_client is not pinned (cmake/SnitunDeps.cmake): building without it")
else()
  set(WH_SNITUN_CLIENT_PINNED ON)
  include(FetchContent)
  # The tag is assumed to be "v<version>"; adjust the URL here if the first
  # release spells it differently (scripts/check_native_deps.py compares the two).
  wh_dep_url(_u snitun_client-${WH_SNITUN_CLIENT_VERSION}.tar.gz
    https://github.com/pvizeli/snitun_client/archive/refs/tags/v${WH_SNITUN_CLIENT_VERSION}.tar.gz ${WH_SNITUN_CLIENT_SHA256})
  FetchContent_Declare(snitun_client
    URL "${_u}"
    URL_HASH SHA256=${WH_SNITUN_CLIENT_SHA256}
    DOWNLOAD_EXTRACT_TIMESTAMP FALSE
    SOURCE_SUBDIR _only_fetched_not_configured_)
  # Fetched and verified, not configured: the connector decides how it uses
  # ${snitun_client_SOURCE_DIR}.
  FetchContent_MakeAvailable(snitun_client)
endif()
