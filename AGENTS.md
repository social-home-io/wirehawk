# Guidelines for coding agents

These rules apply to every change in this repository, whether it is written by a person,
Claude Code, Codex or another agent. `CLAUDE.md` imports this file.

## Sync and async API parity

wirehawk offers its public API in a sync and an async form. Keep it that way: every public
feature must be usable from both blocking and `asyncio` code. "Public" means everything
exported via `__all__` from `wirehawk`, `wirehawk.client`, `wirehawk.web`,
`wirehawk.websocket` and `wirehawk.testing`, plus the pytest fixtures, including iteration,
streaming and context-manager behaviour.

- A pull request that adds or changes a feature in one form adds or changes it in the other.
  Arguments, defaults, errors and behaviour must be the same in both forms.
- One class per form. Every public feature that behaves differently in blocking and
  `asyncio` code gets its own sync class and its own async class. Don't serve both forms
  from one class through suffixes or prefixes (`write_sync()`, `aread()`) or through
  methods whose behaviour depends on the argument type.
- Method names are identical within a pair. The async class awaits them (`await
  response.read()`, `async for chunk in response.iter_bytes()`, `async with`), the sync
  class blocks. Parameters, defaults, return values (the matching class of the same
  form), exceptions and behaviour are the same as well.
- Class names carry the form explicitly on both sides: the async class has the `Async`
  prefix, the sync class the `Sync` prefix (`AsyncClient` / `SyncClient`, `AsyncRequest` /
  `SyncRequest`, `AsyncWebSocket` / `SyncWebSocket`). This holds for the client, the server,
  WebSockets and the testing helpers alike, and for pytest fixtures
  (`wirehawk_async_client` / `wirehawk_sync_client`). A form-specific class never has the
  plain name.

  Use the prefixes only to mark the form. A class that works with both forms gets a
  descriptive name without `Async` or `Sync`.
- Classes without form-dependent methods stay shared and keep plain names: configuration
  dataclasses, `Application`, the complete responses that server handlers return
  (`Response`, `FileResponse`, `EventSourceResponse`; the server sends them), exceptions,
  `WSMessage` and the like. Put the form-neutral parts of a pair into a common base. Never
  make one form a subclass of the other: an async override of a sync method (or the
  reverse) breaks typing.
- Callbacks (lifecycle hooks, event hooks, `on_response_prepare` and the like) accept
  `async def` in the async form and plain `def` in the sync form.
- Pairs:

  | Area | Async | Sync |
  |---|---|---|
  | Client | `AsyncClient`, `AsyncResponse` | `SyncClient`, `SyncResponse` |
  | Server requests | `AsyncRequest` (`async def` handlers) | `SyncRequest` (`def` handlers, also in threaded mode) |
  | Class-based views | `AsyncView` | `SyncView` |
  | Middleware | `AsyncMiddleware` (also wraps `def` handlers in the default mode) | `SyncMiddleware` (threaded mode) |
  | Streaming responses | `AsyncStreamResponse` | `SyncStreamResponse` |
  | Server | `AsyncServer` | `SyncServer` |
  | WebSockets | `AsyncWebSocket` | `SyncWebSocket` |
  | Testing | `AsyncTestServer`, `AsyncTestClient`, `wirehawk_async_client` | `SyncTestServer`, `SyncTestClient`, `wirehawk_sync_client` |

- Breaking changes are acceptable while wirehawk is pre-1.0. When an API moves to this
  scheme, rename it without aliases or deprecation shims, and list the renames in a
  migration note in `docs/`.
- Tests cover both forms, and so do the typing checks in `tests/typing/`. The site
  documents both, or says once that a feature works the same in both.
- If a feature genuinely cannot work in one form, document the reason in `docs/` and the
  pull request. Make it fail as early as it can be detected: at application or server start
  where possible (as `Server` does for handlers and middlewares that don't fit the dispatch
  mode), otherwise at the first call, with a `TypeError` that names the alternative.

Known gaps (close them in their own pull requests; don't copy them):

- APIs that don't follow the naming above yet: form-specific classes with a plain name
  (`Client`, `Request`, `View`, `Middleware`, `StreamResponse`, `TestClient`, the
  `wirehawk_client` fixture) and classes that serve both forms (the client `Response` with
  `aread()`, `aiter_*()` and `aclose()`, `AsyncClient.aclose()`, `Server` with
  `start_threaded()` / `stop_threaded()`, `TestServer` with `start_sync()` /
  `close_sync()`). They move to the pairs above.
- `StreamResponse.prepare()` / `write()` exist only for async handlers. Sync handlers can
  only stream by returning an iterable `content=`.
- The module-level helpers in `wirehawk.client.api` (`wirehawk.get()` & co.) are sync only.
- The `wirehawk_server` fixture is async only.

## Documentation

- `docs/` is the source of truth for user and contributor documentation. Update the
  relevant pages in the same change as any API, behaviour, default, platform support,
  installation, testing or development workflow change. Review examples for both
  sync and async users and explain any migration steps.
- Keep repository and package READMEs to short summaries and links. Put guides,
  examples and reference material in `docs/` only. If the root summary changes,
  regenerate `meta/README.md` with `python scripts/sync_readme.py`.
- Add new pages to the navigation in `docs/index.md`. Install `docs/requirements.txt`
  with pip and run `python -m sphinx -W -b html docs build/docs` after documentation
  changes. Check new examples against the current implementation.

## Tests

- Every change comes with tests: new features, behaviour changes and refactors that touch
  behaviour. A pull request without tests needs a stated reason (documentation only, CI only).
- Every bug fix comes with a regression test that fails before the fix and passes after it,
  so the bug cannot come back unnoticed. If a test is genuinely impossible (a race that
  can't be triggered reliably, a platform the CI doesn't run), say so in the pull request and
  cover as much of it as you can.
- Write the tests first, watch them fail, then make the change.
- Tests live in `tests/` (typing checks in `tests/typing/`) and `pytest-plugin/tests/`.
- Test the risky paths, not only the happy path: error handling, limits, malformed input,
  cancellation and concurrency, and both the sync and the async form (see above).

## Setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pip install -e ./core -e ./client -e ./server -e ./pytest-plugin
```

## Before pushing

Run what CI runs (`.github/workflows/ci.yml`):

```bash
ruff check . && ruff format --check .
mypy -p wirehawk.client -p wirehawk.web -p wirehawk.http -p wirehawk.tls -p wirehawk.websocket -p wirehawk.testing
mypy tests/typing
python scripts/check_version.py
python scripts/sync_readme.py --check
python -m pytest -q --timeout=300 --cov=wirehawk --cov-report=term-missing:skip-covered \
    --cov-precision=6 --cov-fail-under=99
```

Native changes (`core/src`, bindings):

- Rebuild the extension (`pip install -e ./core` with the editable setup above).
- Regenerate the stubs with `python scripts/gen_core_stubs.py`. CI checks them with `--check`.
- CI also runs the C++ tests under ASan/UBSan and a fuzz smoke test. The `sanitizers` and `fuzz-smoke` jobs in `ci.yml` show how to run them locally.

## Style

- Configuration is typed dataclasses, `@dataclass(slots=True)`, mostly `frozen=True` and
  `kw_only=True`.
- Small per-request and per-connection objects use `__slots__`. Large public classes such
  as `Client` and `Application` don't have them; don't add `__slots__` to them.
- Everything is fully typed: `mypy.ini` has `strict = True`.
- Names stay close to aiohttp (server) and requests/httpx (client) where that fits.
- Name branches by kind (`feat/`, `fix/`, `docs/`, `perf/`, `security/`, `ci/`, `chore/`,
  `deps/`, `breaking/`) so release-drafter labels the pull request; see
  `.github/release-drafter.yml`.
