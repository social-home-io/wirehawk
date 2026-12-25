#!/usr/bin/env bash
# Usage: static_files_bench.sh [python]...
# Requests/s of static files by size (wrk, HTTP/1.1 keep-alive). Several interpreters, each with its own build
# of wirehawk, take turns, so that they can be compared: static_files_bench.sh main/.venv/bin/python .venv/bin/python
# ROUNDS (5), CONNS (32), SIZES ("2K 100K 300K 1M 10M"), DEPTHS ("0": the number of directories above a file) and FILE_THREADS (the default of ExecutionConfig) come from the environment.
set -euo pipefail
ROUNDS=${ROUNDS:-5} CONNS=${CONNS:-32}
[ $# -gt 0 ] || set -- "$(dirname "$0")/../.venv/bin/python"
tree=$(mktemp -d) pids=() port=18090
trap 'kill "${pids[@]}" 2>/dev/null; rm -rf "$tree"' EXIT
read -ra sizes <<<"${SIZES:-2K 100K 300K 1M 10M}"
read -ra depths <<<"${DEPTHS:-0}"
files=() dir=""
for ((depth = 0; depth <= $(printf '%s\n' "${depths[@]}" | sort -n | tail -1); depth++)); do
  mkdir -p "$tree/$dir"
  if [[ " ${depths[*]} " == *" $depth "* ]]; then
    for size in "${sizes[@]}"; do
      head -c "$size" /dev/urandom >"$tree/$dir$size"
      files+=("$dir$size")
    done
  fi
  dir+="directory/"
done
for py in "$@"; do
  "$py" - "$tree" $((port + ${#pids[@]})) >/dev/null <<'PY' &
import os, sys
from wirehawk.web import Application, ExecutionConfig, ListenConfig, ServerConfig, SyncServer

app = Application()
app.add_static("/", sys.argv[1])
threads = os.environ.get("FILE_THREADS")
execution = ExecutionConfig(file_threads=int(threads)) if threads else ExecutionConfig()
SyncServer(app, ServerConfig(listen=[ListenConfig(port=int(sys.argv[2]))], execution=execution)).run()
PY
  pids+=($!)
done
rate() { wrk -t4 -c"$CONNS" -d1s "http://127.0.0.1:$1/$2" | awk '/Requests\/sec/ {print int($2)}'; }
for n in "${!pids[@]}"; do
  curl -s -o /dev/null --retry 50 --retry-delay 1 --retry-connrefused "http://127.0.0.1:$((port + n))/${files[0]}"
done
for file in "${files[@]}"; do
  for n in "${!pids[@]}"; do rate $((port + n)) "$file" >/dev/null; : >"$tree/$file.$n"; done  # warm-up
  for ((round = 0; round < ROUNDS; round++)); do
    for ((i = 0; i < $#; i++)); do
      n=$(((i + round) % $#))
      rate $((port + n)) "$file" >>"$tree/$file.$n"
    done
  done
  slashes=${file//[!\/]/}
  for n in "${!pids[@]}"; do
    printf '%-5s depth %d  build %d  median %6d  runs %s\n' "${file##*/}" ${#slashes} $((n + 1)) \
      "$(sort -n "$tree/$file.$n" | sed -n "$((ROUNDS / 2 + 1))p")" "$(paste -sd' ' "$tree/$file.$n")"
  done
done
