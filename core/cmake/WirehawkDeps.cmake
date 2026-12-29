# Third-party native dependencies for wirehawk-core.
#
# Every dependency is pinned to an exact release and verified by SHA-256.
# Heavy libraries (TLS, HTTP/2, QUIC, compression) are built with
# ExternalProject into a private prefix and linked statically; small
# source-only libraries (llhttp, ada, asio) are compiled into the module.
# c-ares (DNS) is built the same way as the heavy libraries.
#
# Set WIREHAWK_DEPS_CACHE to a directory holding the archives (same file
# names as below) to build offline.
#
# DOWNLOAD_EXTRACT_TIMESTAMP is FALSE everywhere: with the times of the archive, the sources of a new
# version can be older than the objects of the last build. An incremental build would then compile
# nothing and link the old library with the new headers.

include(ExternalProject)
include(FetchContent)

set(WH_DEPS_PREFIX "${CMAKE_BINARY_DIR}/deps" CACHE PATH "Install prefix for vendored deps")
file(TO_CMAKE_PATH "$ENV{WIREHAWK_DEPS_CACHE}" WH_DEPS_CACHE)  # Windows: backslashes break URL parsing

function(wh_dep_url out name url sha256)
  # With WIREHAWK_DEPS_CACHE set, archives are downloaded into the cache
  # (hash-verified) on first use and read from it afterwards, so CI caches
  # and repeated local builds fetch each archive once.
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

# --------------------------------------------------------------------------
# Versions + hashes
# --------------------------------------------------------------------------
set(WH_AWSLC_VERSION   5.19.0)
set(WH_AWSLC_SHA256    c11806b5b53c781916d31e1e966ba68ee76d5c3ec30e0b11fab25702736a2929)
set(WH_NGHTTP2_VERSION 1.72.0)
set(WH_NGHTTP2_SHA256  443b05d6cae9ffe934257d350c6fb93a68d0a082503f09030a08f4b32d798dcd)
set(WH_NGHTTP3_VERSION 1.20.0)
set(WH_NGHTTP3_SHA256  ecc01ef634268eddc7a6e817466aa919cb9b7695606ab2aaf5f19d67da38fdd7)
set(WH_NGTCP2_VERSION  1.27.1)
set(WH_NGTCP2_SHA256   dc5dce3e5ac1085af046f0d2f1fd8ef8a1e84d697fdad785893c334aba3ed9f8)
set(WH_LLHTTP_VERSION  9.5.0)
set(WH_LLHTTP_SHA256   956d68fbe263eecd774aadc4e8880fdb380526f712745ab4ee1402d251a3b362)
set(WH_ADA_VERSION     4.1.1)
set(WH_ADA_SHA256      d87de673260243306f2a20d3a761de7cca8119b9491ac6b4ccdb3c88d731ef5c)
set(WH_URING_VERSION 2.15)
set(WH_URING_SHA256 8d052f2622dcb3678cbaee5ff582a87572672a6c0a56533cdda5b65cb636120a)
set(WH_ASIO_VERSION    1.40.0)
set(WH_ASIO_SHA256     804a4650416f63be74d429ce1ce72d39df9409ed8af4ab23346193561ff5bb97)
set(WH_ZLIBNG_VERSION  2.3.3)
set(WH_ZLIBNG_SHA256   f9c65aa9c852eb8255b636fd9f07ce1c406f061ec19a2e7d508b318ca0c907d1)
set(WH_BROTLI_VERSION  1.2.1)
set(WH_BROTLI_SHA256   98d35d11a78dc453aebb7d10c3748f3f73ff78c8267c0dc697b8631f67bf7e8f)
set(WH_ZSTD_VERSION    1.6.0)
set(WH_ZSTD_SHA256     2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8)
set(WH_CARES_VERSION   1.34.9)
set(WH_CARES_SHA256    9364b70a12eb59a06830fb488d9357f90100dff0d98b23ea3593a183d43e6f2f)

# nghttp2, nghttp3 and ngtcp2 deliberately strip -DNDEBUG from their
# per-build-type flags, so their internal assert()s would stay live in a
# Release extension and abort the whole Python process. Define NDEBUG through
# the base flags (which they leave alone) unless this is a Debug or sanitizer
# build, where the assertions are wanted.
set(WH_DEP_C_FLAGS "${CMAKE_C_FLAGS}")
set(WH_DEP_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug" AND NOT WIREHAWK_SANITIZE AND NOT WIREHAWK_FUZZ)
  string(APPEND WH_DEP_C_FLAGS " -DNDEBUG")
  string(APPEND WH_DEP_CXX_FLAGS " -DNDEBUG")
endif()

set(WH_EP_COMMON_ARGS
  -DCMAKE_BUILD_TYPE=Release
  -DCMAKE_INSTALL_PREFIX=${WH_DEPS_PREFIX}
  -DCMAKE_INSTALL_LIBDIR=lib
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON
  -DBUILD_SHARED_LIBS=OFF
  -DBUILD_TESTING=OFF
  -DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}
  -DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER}
  -DCMAKE_C_FLAGS=${WH_DEP_C_FLAGS}
  -DCMAKE_CXX_FLAGS=${WH_DEP_CXX_FLAGS}
  -DCMAKE_OSX_ARCHITECTURES=${CMAKE_OSX_ARCHITECTURES}
  -DCMAKE_OSX_DEPLOYMENT_TARGET=${CMAKE_OSX_DEPLOYMENT_TARGET}
  -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded$<$<CONFIG:Debug>:Debug>DLL
  -DCMAKE_POLICY_DEFAULT_CMP0091=NEW
  -DCMAKE_POLICY_VERSION_MINIMUM=3.5
)

macro(wh_lib var name)
  set(${var} "${WH_DEPS_PREFIX}/lib/${CMAKE_STATIC_LIBRARY_PREFIX}${name}${CMAKE_STATIC_LIBRARY_SUFFIX}")
endmacro()

if(MSVC)
  wh_lib(WH_LIB_SSL ssl)
  wh_lib(WH_LIB_CRYPTO crypto)
  wh_lib(WH_LIB_NGHTTP2 nghttp2)
  wh_lib(WH_LIB_ZLIBNG zlibstatic-ng)
  wh_lib(WH_LIB_ZSTD zstd_static)
else()
  wh_lib(WH_LIB_SSL ssl)
  wh_lib(WH_LIB_CRYPTO crypto)
  wh_lib(WH_LIB_NGHTTP2 nghttp2)
  wh_lib(WH_LIB_ZLIBNG z-ng)
  wh_lib(WH_LIB_ZSTD zstd)
endif()
wh_lib(WH_LIB_NGHTTP3 nghttp3)
wh_lib(WH_LIB_NGTCP2 ngtcp2)
wh_lib(WH_LIB_NGTCP2_CRYPTO ngtcp2_crypto_boringssl)
wh_lib(WH_LIB_BROTLIENC brotlienc)
wh_lib(WH_LIB_BROTLIDEC brotlidec)
wh_lib(WH_LIB_BROTLICOMMON brotlicommon)
wh_lib(WH_LIB_CARES cares)  # (Windows would name it cares_static; not ported)

file(MAKE_DIRECTORY "${WH_DEPS_PREFIX}/include")

# ---- AWS-LC (TLS + crypto, OpenSSL/BoringSSL compatible API) ---------------
wh_dep_url(_u aws-lc-${WH_AWSLC_VERSION}.tar.gz
  https://github.com/aws/aws-lc/archive/refs/tags/v${WH_AWSLC_VERSION}.tar.gz ${WH_AWSLC_SHA256})
ExternalProject_Add(ep_awslc
  URL ${_u} URL_HASH SHA256=${WH_AWSLC_SHA256}
  DOWNLOAD_EXTRACT_TIMESTAMP FALSE
  CMAKE_ARGS ${WH_EP_COMMON_ARGS}
    -DBUILD_TOOL=OFF -DBUILD_LIBSSL=ON -DDISABLE_GO=ON -DDISABLE_PERL=ON
    -DENABLE_DIST_PKG=OFF
  BUILD_BYPRODUCTS ${WH_LIB_SSL} ${WH_LIB_CRYPTO}
)

# ---- nghttp2 ---------------------------------------------------------------
wh_dep_url(_u nghttp2-${WH_NGHTTP2_VERSION}.tar.gz
  https://github.com/nghttp2/nghttp2/releases/download/v${WH_NGHTTP2_VERSION}/nghttp2-${WH_NGHTTP2_VERSION}.tar.gz ${WH_NGHTTP2_SHA256})
ExternalProject_Add(ep_nghttp2
  URL ${_u} URL_HASH SHA256=${WH_NGHTTP2_SHA256}
  DOWNLOAD_EXTRACT_TIMESTAMP FALSE
  CMAKE_ARGS ${WH_EP_COMMON_ARGS}
    -DENABLE_LIB_ONLY=ON -DBUILD_STATIC_LIBS=ON -DENABLE_DOC=OFF
    -DENABLE_FAILMALLOC=OFF -DWITH_LIBXML2=OFF -DWITH_JEMALLOC=OFF
  BUILD_BYPRODUCTS ${WH_LIB_NGHTTP2}
)

# ---- nghttp3 ---------------------------------------------------------------
wh_dep_url(_u nghttp3-${WH_NGHTTP3_VERSION}.tar.gz
  https://github.com/ngtcp2/nghttp3/releases/download/v${WH_NGHTTP3_VERSION}/nghttp3-${WH_NGHTTP3_VERSION}.tar.gz ${WH_NGHTTP3_SHA256})
ExternalProject_Add(ep_nghttp3
  URL ${_u} URL_HASH SHA256=${WH_NGHTTP3_SHA256}
  DOWNLOAD_EXTRACT_TIMESTAMP FALSE
  CMAKE_ARGS ${WH_EP_COMMON_ARGS}
    -DENABLE_LIB_ONLY=ON -DENABLE_STATIC_LIB=ON -DENABLE_SHARED_LIB=OFF
  BUILD_BYPRODUCTS ${WH_LIB_NGHTTP3}
)

# ---- ngtcp2 (QUIC) with the BoringSSL crypto backend, backed by AWS-LC -----
wh_dep_url(_u ngtcp2-${WH_NGTCP2_VERSION}.tar.gz
  https://github.com/ngtcp2/ngtcp2/releases/download/v${WH_NGTCP2_VERSION}/ngtcp2-${WH_NGTCP2_VERSION}.tar.gz ${WH_NGTCP2_SHA256})
ExternalProject_Add(ep_ngtcp2
  DEPENDS ep_awslc
  URL ${_u} URL_HASH SHA256=${WH_NGTCP2_SHA256}
  DOWNLOAD_EXTRACT_TIMESTAMP FALSE
  LIST_SEPARATOR |
  CMAKE_ARGS ${WH_EP_COMMON_ARGS}
    -DENABLE_LIB_ONLY=ON -DENABLE_STATIC_LIB=ON -DENABLE_SHARED_LIB=OFF
    -DENABLE_OPENSSL=OFF -DENABLE_GNUTLS=OFF -DENABLE_WOLFSSL=OFF
    -DENABLE_PICOTLS=OFF -DENABLE_BORINGSSL=ON
    -DBORINGSSL_INCLUDE_DIR=${WH_DEPS_PREFIX}/include
    -DBORINGSSL_LIBRARIES=${WH_LIB_SSL}|${WH_LIB_CRYPTO}
  BUILD_BYPRODUCTS ${WH_LIB_NGTCP2} ${WH_LIB_NGTCP2_CRYPTO}
)

# ---- zlib-ng (native zng_ API, no symbol clash with system zlib) -----------
wh_dep_url(_u zlib-ng-${WH_ZLIBNG_VERSION}.tar.gz
  https://github.com/zlib-ng/zlib-ng/archive/refs/tags/${WH_ZLIBNG_VERSION}.tar.gz ${WH_ZLIBNG_SHA256})
ExternalProject_Add(ep_zlibng
  URL ${_u} URL_HASH SHA256=${WH_ZLIBNG_SHA256}
  DOWNLOAD_EXTRACT_TIMESTAMP FALSE
  CMAKE_ARGS ${WH_EP_COMMON_ARGS}
    -DZLIB_COMPAT=OFF -DZLIB_ENABLE_TESTS=OFF -DZLIBNG_ENABLE_TESTS=OFF
    -DWITH_GTEST=OFF -DWITH_GZFILEOP=OFF
  BUILD_BYPRODUCTS ${WH_LIB_ZLIBNG}
)

# ---- brotli ----------------------------------------------------------------
wh_dep_url(_u brotli-${WH_BROTLI_VERSION}.tar.gz
  https://github.com/google/brotli/archive/refs/tags/v${WH_BROTLI_VERSION}.tar.gz ${WH_BROTLI_SHA256})
ExternalProject_Add(ep_brotli
  URL ${_u} URL_HASH SHA256=${WH_BROTLI_SHA256}
  DOWNLOAD_EXTRACT_TIMESTAMP FALSE
  CMAKE_ARGS ${WH_EP_COMMON_ARGS}
    -DBROTLI_DISABLE_TESTS=ON -DBROTLI_BUILD_TOOLS=OFF
  BUILD_BYPRODUCTS ${WH_LIB_BROTLIENC} ${WH_LIB_BROTLIDEC} ${WH_LIB_BROTLICOMMON}
)

# ---- zstd ------------------------------------------------------------------
wh_dep_url(_u zstd-${WH_ZSTD_VERSION}.tar.gz
  https://github.com/facebook/zstd/releases/download/v${WH_ZSTD_VERSION}/zstd-${WH_ZSTD_VERSION}.tar.gz ${WH_ZSTD_SHA256})
ExternalProject_Add(ep_zstd
  URL ${_u} URL_HASH SHA256=${WH_ZSTD_SHA256}
  DOWNLOAD_EXTRACT_TIMESTAMP FALSE
  SOURCE_SUBDIR build/cmake
  CMAKE_ARGS ${WH_EP_COMMON_ARGS}
    -DZSTD_BUILD_PROGRAMS=OFF -DZSTD_BUILD_SHARED=OFF -DZSTD_BUILD_STATIC=ON
    -DZSTD_BUILD_TESTS=OFF -DZSTD_LEGACY_SUPPORT=OFF -DZSTD_MULTITHREAD_SUPPORT=OFF
  BUILD_BYPRODUCTS ${WH_LIB_ZSTD}
)

# ---- c-ares (opt-in native DNS resolver, wirehawk.client.NativeResolver) ---
# Without thread support: every channel is driven by exactly one I/O thread
# (client/dns.cpp), so c-ares needs no locks of its own, and a fork() child
# cannot inherit one held by a parent thread.
wh_dep_url(_u c-ares-${WH_CARES_VERSION}.tar.gz
  https://github.com/c-ares/c-ares/releases/download/v${WH_CARES_VERSION}/c-ares-${WH_CARES_VERSION}.tar.gz ${WH_CARES_SHA256})
ExternalProject_Add(ep_cares
  URL ${_u} URL_HASH SHA256=${WH_CARES_SHA256}
  DOWNLOAD_EXTRACT_TIMESTAMP FALSE
  CMAKE_ARGS ${WH_EP_COMMON_ARGS}
    -DCARES_STATIC=ON -DCARES_SHARED=OFF -DCARES_STATIC_PIC=ON -DCARES_INSTALL=ON
    -DCARES_BUILD_TOOLS=OFF -DCARES_BUILD_TESTS=OFF -DCARES_BUILD_CONTAINER_TESTS=OFF
    -DCARES_THREADS=OFF -DCARES_SYMBOL_HIDING=ON
  BUILD_BYPRODUCTS ${WH_LIB_CARES}
)

# ---- Source-only deps ------------------------------------------------------
wh_dep_url(_u llhttp-${WH_LLHTTP_VERSION}.tar.gz
  https://github.com/nodejs/llhttp/archive/refs/tags/release/v${WH_LLHTTP_VERSION}.tar.gz ${WH_LLHTTP_SHA256})
FetchContent_Declare(llhttp_src URL ${_u} URL_HASH SHA256=${WH_LLHTTP_SHA256}
  DOWNLOAD_EXTRACT_TIMESTAMP FALSE)
wh_dep_url(_u ada-${WH_ADA_VERSION}-singleheader.zip
  https://github.com/ada-url/ada/releases/download/v${WH_ADA_VERSION}/singleheader.zip ${WH_ADA_SHA256})
FetchContent_Declare(ada_src URL ${_u} URL_HASH SHA256=${WH_ADA_SHA256}
  DOWNLOAD_EXTRACT_TIMESTAMP FALSE)
string(REPLACE "." "-" _wh_asio_tag "${WH_ASIO_VERSION}")
wh_dep_url(_u asio-${WH_ASIO_VERSION}.tar.gz
  https://github.com/chriskohlhoff/asio/archive/refs/tags/asio-${_wh_asio_tag}.tar.gz ${WH_ASIO_SHA256})
FetchContent_Declare(asio_src URL ${_u} URL_HASH SHA256=${WH_ASIO_SHA256}
  DOWNLOAD_EXTRACT_TIMESTAMP FALSE)
FetchContent_Populate(llhttp_src)
FetchContent_Populate(ada_src)
FetchContent_Populate(asio_src)
FetchContent_GetProperties(llhttp_src SOURCE_DIR WH_LLHTTP_DIR)
FetchContent_GetProperties(ada_src SOURCE_DIR WH_ADA_DIR)
FetchContent_GetProperties(asio_src SOURCE_DIR WH_ASIO_DIR)

add_library(wh_llhttp STATIC
  ${WH_LLHTTP_DIR}/src/api.c ${WH_LLHTTP_DIR}/src/http.c ${WH_LLHTTP_DIR}/src/llhttp.c)
target_include_directories(wh_llhttp PUBLIC ${WH_LLHTTP_DIR}/include)
set_target_properties(wh_llhttp PROPERTIES POSITION_INDEPENDENT_CODE ON C_VISIBILITY_PRESET hidden)

add_library(wh_ada STATIC ${WH_ADA_DIR}/ada.cpp)
target_include_directories(wh_ada PUBLIC ${WH_ADA_DIR})
target_compile_features(wh_ada PUBLIC cxx_std_20)
set_target_properties(wh_ada PROPERTIES POSITION_INDEPENDENT_CODE ON CXX_VISIBILITY_PRESET hidden)

add_library(wh_asio INTERFACE)
target_include_directories(wh_asio SYSTEM INTERFACE ${WH_ASIO_DIR}/asio/include)
# Not ASIO_NO_TYPEID: with it asio does not check whether a socket's executor is its own loop's. It
# then posts the completion of an operation that needs no waiting through the type-erased executor,
# which allocates, and when that fails for memory the operation is destroyed twice (asio 1.40;
# tests/native/test_immediate_nomem.cpp). Without the define the operation is queued as it is,
# which allocates nothing.
target_compile_definitions(wh_asio INTERFACE ASIO_STANDALONE ASIO_NO_DEPRECATED ASIO_DISABLE_VISIBILITY)

# ---- Imported targets for the ExternalProject libraries --------------------
add_library(wh_deps INTERFACE)
add_dependencies(wh_deps ep_awslc ep_nghttp2 ep_nghttp3 ep_ngtcp2 ep_zlibng ep_brotli ep_zstd ep_cares)
target_include_directories(wh_deps SYSTEM INTERFACE ${WH_DEPS_PREFIX}/include)
target_compile_definitions(wh_deps INTERFACE NGHTTP2_STATICLIB NGHTTP3_STATICLIB
  NGTCP2_STATICLIB ZSTD_STATIC_LINKING_ONLY CARES_STATICLIB)
target_link_libraries(wh_deps INTERFACE
  ${WH_LIB_NGTCP2_CRYPTO} ${WH_LIB_NGTCP2} ${WH_LIB_NGHTTP3} ${WH_LIB_NGHTTP2}
  ${WH_LIB_SSL} ${WH_LIB_CRYPTO}
  ${WH_LIB_BROTLIENC} ${WH_LIB_BROTLIDEC} ${WH_LIB_BROTLICOMMON}
  ${WH_LIB_ZSTD} ${WH_LIB_ZLIBNG} ${WH_LIB_CARES})
if(WIN32)
  target_link_libraries(wh_deps INTERFACE ws2_32 mswsock crypt32 advapi32 bcrypt)
elseif(APPLE)
  # c-ares: res_* helpers of libresolv (system DNS configuration).
  target_link_libraries(wh_deps INTERFACE resolv)
else()
  find_package(Threads REQUIRED)
  target_link_libraries(wh_deps INTERFACE Threads::Threads)
endif()

# Linux file reads only. Do not switch Asio's socket reactor to io_uring:
# even on a recent kernel a sandbox may refuse to create rings at runtime.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  wh_dep_url(_u liburing-${WH_URING_VERSION}.tar.gz
    https://github.com/axboe/liburing/archive/refs/tags/liburing-${WH_URING_VERSION}.tar.gz ${WH_URING_SHA256})
  find_program(WH_MAKE NAMES gmake make REQUIRED)
  ExternalProject_Add(ep_uring URL ${_u} URL_HASH SHA256=${WH_URING_SHA256}
    DOWNLOAD_EXTRACT_TIMESTAMP FALSE BUILD_IN_SOURCE ON
    CONFIGURE_COMMAND <SOURCE_DIR>/configure --cc=${CMAKE_C_COMPILER}
    BUILD_COMMAND ${WH_MAKE} -C src liburing.a LIBURING_CFLAGS=-fPIC
    INSTALL_COMMAND ""
    BUILD_BYPRODUCTS <SOURCE_DIR>/src/liburing.a)
  ExternalProject_Get_Property(ep_uring SOURCE_DIR)
  add_library(wh_uring INTERFACE)
  add_dependencies(wh_uring ep_uring)
  add_dependencies(wh_deps ep_uring)  # built with the others, also without a user
  target_include_directories(wh_uring SYSTEM INTERFACE ${SOURCE_DIR}/src/include)
  target_link_libraries(wh_uring INTERFACE ${SOURCE_DIR}/src/liburing.a)
endif()
