"""Median thread CPU microseconds per form or query, without network I/O."""

from collections.abc import Callable
from statistics import median
from time import thread_time
from timeit import Timer

from wirehawk.client.encoding import RequestBodyEncoder
from wirehawk.http import encode_query
from wirehawk.json import default_codec
from wirehawk.testing import make_mocked_sync_request
from wirehawk.web import FormData


def measure(call: Callable[[], object]) -> float:
    timer = Timer(call, timer=thread_time)
    count = 1
    while timer.timeit(count) < 0.03:
        count *= 2
    return median(timer.repeat(7, count)) * 1e6 / count


def run(label: str, fields: dict[str, str]) -> None:
    encoder = RequestBodyEncoder(default_codec)
    query = encode_query(fields)
    body = query.encode("ascii")
    request = make_mocked_sync_request("GET", "/?" + query)
    # query_all parses the query on every call. The query property caches it.
    calls = (
        lambda: encoder.encode(data=fields),
        lambda: encode_query(fields),
        lambda: FormData.parse(body, "application/x-www-form-urlencoded"),
        lambda: request.query_all("field0"),
    )
    print(f"{label:<8} {len(fields):>6} {len(body):>8}", *(f"{measure(call):>12.2f}" for call in calls))


if __name__ == "__main__":
    print("input    fields    bytes         data       params   form parse    query_all")
    for size in (2, 20):
        run("plain", {f"field{i}": f"value{i}" for i in range(size)})
        run("escaped", {f"field{i}": f"value {i} + abc" for i in range(size)})
    run("plain", {"field0": "abc12345" * 8192})
    run("escaped", {"field0": "abc +xyz" * 8192})
