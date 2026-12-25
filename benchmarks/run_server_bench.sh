#!/usr/bin/env bash
# Usage: run_server_bench.sh [duration] [connections]
# Throughput (wrk, HTTP/1.1 keep-alive) plus memory: idle RSS, peak RSS (VmHWM) under load.
# IMPLS and PATHS choose the servers and the routes of servers.py (which also reads WH_DISCONNECT).
set -euo pipefail
cd "$(dirname "$0")"
PY=${PY:-../.venv/bin/python}
DUR=${1:-10s}
CONNS=${2:-128}
PORT=18080
rss() { awk '/^VmRSS/ {print int($2/1024)}' /proc/$1/status; }
hwm() { awk '/^VmHWM/ {print int($2/1024)}' /proc/$1/status; }
printf "%-20s %-6s %12s %10s %10s\n" impl path "req/s" "idle MiB" "peak MiB"
for impl in ${IMPLS:-aiohttp wirehawk-async wirehawk-sync wirehawk-threaded}; do
  $PY servers.py "$impl" $PORT >/dev/null 2>&1 &
  pid=$!
  for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$PORT/" && break; sleep 0.1; done
  idle=$(rss $pid)
  for path in ${PATHS:-/ /json}; do
    wrk -t4 -c"$CONNS" -d2s "http://127.0.0.1:$PORT$path" >/dev/null 2>&1   # warm-up
    rps=$(wrk -t4 -c"$CONNS" -d"$DUR" "http://127.0.0.1:$PORT$path" | awk '/Requests\/sec/ {print $2}')
    printf "%-20s %-6s %12s %10s %10s\n" "$impl" "$path" "$rps" "$idle" "$(hwm $pid)"
  done
  kill $pid; wait $pid 2>/dev/null || true
done
