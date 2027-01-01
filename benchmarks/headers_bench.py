"""Median thread CPU microseconds per lookup in ``Headers``, without network I/O."""

from collections.abc import Callable
from statistics import median
from time import thread_time
from timeit import Timer

from wirehawk.http import Headers

CURL = ["Host", "User-Agent", "Accept"]
BROWSER = [
    *("Host", "Connection", "Cache-Control", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"),
    *("Upgrade-Insecure-Requests", "User-Agent", "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User"),
    *("Sec-Fetch-Dest", "Referer", "Accept-Encoding", "Accept-Language", "Cookie"),
]
PROXY = [
    *("X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Forwarded-Port", "X-Real-IP"),
    *("X-Request-ID", "Via", "Forwarded"),
]


def measure(call: Callable[[], object]) -> float:
    timer = Timer(call, timer=thread_time)
    count = 1
    while timer.timeit(count) < 0.03:
        count *= 2
    return median(timer.repeat(7, count)) * 1e6 / count


def run(label: str, names: list[str]) -> None:
    headers = Headers([(name, "value") for name in names])
    last = names[-1].lower()
    calls: tuple[Callable[[], object], ...] = (
        lambda: headers.get(last),
        lambda: headers.get("authorization"),
        lambda: headers[last],
        lambda: "authorization" in headers,
        lambda: headers.get_all(last),
        lambda: headers.__setitem__(last, "value"),
    )
    print(f"{label:<16} {len(names):>6}", *(f"{measure(call):>9.3f}" for call in calls))


if __name__ == "__main__":
    print("from             fields  get last  get miss   [] last   in miss   get_all     [] = ")
    run("curl", CURL)
    run("browser", BROWSER)
    run("browser, proxy", BROWSER + PROXY)
    run("65 fields", ["Host", *(f"X-Extra-{i:02}" for i in range(64))])
