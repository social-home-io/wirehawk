#!/bin/sh
# Checks connector.h without a host. With every compiler found (gcc, clang):
# 1. the header alone as C11, C17, C++17 and C++20, with the warnings of a strict build as errors;
# 2. the byte test connector (plugin_connector/_testbyte/, which only a checkout of the repository
#    has) against it, compile only; tests/test_connector_bytes.py runs it;
# 3. the version and lifetime cases (negotiate.c): the stub host and the stub plugin are built on their
#    own as shared libraries, once against the frozen 1.0 header and once against a made-up 1.1 that
#    adds a second entry at the end of both tables, the plugin as C and as C++, and the driver runs
#    every combination under ASan and UBSan.
# Usage: check.sh [build directory]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
inc="$here/../../../include"
frozen="$here/frozen_1_0"
testbyte="$here/../../../../plugin_connector/_testbyte/byte_test_connector.c"
out=${1:-$(mktemp -d)}
warn="-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wstrict-aliasing -Werror"
san="-g -fsanitize=address,undefined -fno-sanitize-recover=undefined"
lib="-fPIC -shared -fvisibility=hidden"
# Apple's clang has no leak check, and its ASan refuses to start when asked for one.
leaks=1
[ "$(uname -s)" = Darwin ] && leaks=0

# Version 1.0 is not released yet: until it is, the frozen copy follows the header. From the release on
# it never changes again, and this check goes.
if grep -q '^#define WH_CONNECTOR_MINOR 0$' "$inc/wirehawk/connector.h"; then
  cmp "$inc/wirehawk/connector.h" "$frozen/wirehawk/connector.h" ||
    { echo "frozen_1_0/wirehawk/connector.h differs from the header"; exit 1; }
fi

ran=0
for pair in "gcc g++" "clang clang++"; do
  set -- $pair
  cc=$1 cxx=$2
  command -v "$cc" >/dev/null 2>&1 && command -v "$cxx" >/dev/null 2>&1 || { echo "skipped: $cc"; continue; }
  d="$out/$cc"; mkdir -p "$d"
  for std in c11 c17; do
    "$cc" -std=$std $warn -Wstrict-prototypes -I"$inc" -c "$here/header_only.c" -o "$d/h_$std.o"
  done
  for std in c++17 c++20; do
    "$cxx" -std=$std $warn -I"$inc" -c "$here/header_only.cpp" -o "$d/h_$std.o"
  done
  if [ -f "$testbyte" ]; then
    "$cc" -std=c11 $warn -I"$inc" -c "$testbyte" -o "$d/byte_test_connector.o"
    echo "== $cc: byte test connector compiled"
  fi

  for lang in c cxx; do
    if [ $lang = c ]; then p="$cc -std=c11 $warn"; else p="$cxx -std=c++20 -x c++ -Wall -Wextra -Werror"; fi
    "$cc" -std=c11 $warn $san $lib -DSTUB_MINOR=0 -I"$frozen" "$here/stub_host.c" -o "$d/host_1_0.so"
    "$cc" -std=c11 $warn $san $lib -DSTUB_MINOR=1 -I"$inc" "$here/stub_host.c" -o "$d/host_1_1.so"
    $p $san $lib -DSTUB_MINOR=0 -I"$frozen" "$here/stub_plugin.c" -o "$d/plugin_1_0_$lang.so"
    $p $san $lib -DSTUB_MINOR=1 -I"$inc" "$here/stub_plugin.c" -o "$d/plugin_1_1_$lang.so"
    "$cc" -std=c11 $warn $san -I"$inc" "$here/negotiate.c" -ldl -o "$d/negotiate"
    echo "== $cc, plugins as $lang"
    ASAN_OPTIONS=detect_leaks=$leaks "$d/negotiate" "$d/host_1_0.so" "$d/host_1_1.so" "$d/plugin_1_0_$lang.so" "$d/plugin_1_1_$lang.so"
  done
  ran=$((ran + 1))
done
[ "$ran" -gt 0 ] || { echo "no compiler found"; exit 1; }
echo "checked with $ran compiler(s)"
