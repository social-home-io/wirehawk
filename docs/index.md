# Wirehawk

Fast HTTP for Python. Build clients and servers with sync or async code.

**HTTP/1.1 · 2 · 3** **WebSockets** **mTLS**

::::{grid} 1 1 2 2
:gutter: 2

:::{grid-item-card} {octicon}`paper-airplane` HTTP client
:link: client
:link-type: doc

Send JSON, reuse connections and stream downloads.
:::

:::{grid-item-card} {octicon}`server` HTTP server
:link: server
:link-type: doc

Write handlers, register routes and accept WebSockets.
:::
::::

:::{container} story-banner
[*Read the comic →* The story of Wirehawk](story.md)
:::

## Try a round trip

Use Python 3.12 or newer on Linux or Apple silicon macOS. Install both packages
for this example, or see [Installation](installation.md) for client-only setups.

```bash
python -m pip install "wirehawk[server]"
```

### Start the server

Save this as `app.py` and run `python app.py`. The server listens on
`127.0.0.1:8080` by default. The route captures the last part of the path as `name`.

```python
from wirehawk.web import Application, AsyncRequest, Response, json_response

app = Application()


@app.get("/hello/{name}")
async def hello(request: AsyncRequest) -> Response:
    return json_response({"hello": request.match_info["name"]})


app.run()
```

### Make a request

In a second terminal, run either example in the same Python environment.

::::{tab-set}

:::{tab-item} Sync
:sync: sync

```python
import wirehawk

response = wirehawk.get("http://127.0.0.1:8080/hello/Ada")
response.raise_for_status()
print(response.json())  # {'hello': 'Ada'}
```

:::

:::{tab-item} Async
:sync: async

```python
import asyncio

import wirehawk


async def main():
    response = await wirehawk.aget("http://127.0.0.1:8080/hello/Ada")
    response.raise_for_status()
    print(response.json())  # {'hello': 'Ada'}


asyncio.run(main())
```
:::
::::

The blocking client can talk to an async handler. For repeated requests, use a
[pooled client](client.md): `SyncClient` (blocking) or `AsyncClient`
(asyncio), with the same method names in both. To exercise the handler inside pytest, use the
[test fixtures](testing.md). Press Ctrl+C in the first terminal to stop the server.

```{toctree}
:hidden:
:caption: Getting started

installation
client
server
websockets
asgi
wsgi
testing
aiohttp-migration
```

```{toctree}
:hidden:
:caption: Reference

destinations
requests
proxying
connectors
snitun
views
authentication
signed-links
signed-requests
cors
protection
security-events
security-profile
logging
defaults
```

```{toctree}
:hidden:
:caption: Project

story
performance
development
releases
GitHub <https://github.com/social-home-io/wirehawk>
```
