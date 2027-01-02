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
  from one class through suffixes or prefixes (`write_sync()`, `aread()`), or through one
  method that blocks or returns an awaitable depending on how it is called. Accepting a
  `def` or `async def` callable, or an iterable or async iterable, as an argument is fine
  and does not make a class form-dependent (route handlers, hooks, `content=`).
- The form is how the caller drives an object (blocking or `await`), not the server's
  `ExecutionMode`. For handlers, views and middleware it is how they are written (`def` or
  `async def`). Both classes of a pair support every mode unless the docs say otherwise;
  middleware is the documented exception (`SyncMiddleware` only in threaded mode,
  `AsyncMiddleware` only outside it).
- Method names are identical within a pair. The async class awaits them (`await
  response.read()`, `async for chunk in response.iter_bytes()`, `async with`), the sync
  class blocks. Parameters, defaults, return values (the matching class of the same
  form), exceptions and behaviour are the same as well. The one exception is an async
  class that an `asyncio` transport drives (`AsyncAdoptedStream`): it has the method names
  of `asyncio.Protocol`, and `docs/` says why.
- Names carry the form explicitly on both sides: the async class has the `Async` prefix,
  the sync class the `Sync` prefix (`AsyncClient` / `SyncClient`, `AsyncRequest` /
  `SyncRequest`, `AsyncWebSocket` / `SyncWebSocket`). This holds for the client, the server,
  WebSockets and the testing helpers alike. Factory functions, protocols, fixture factories
  and fixtures follow the same rule where the form matters (`make_mocked_async_request` /
  `make_mocked_sync_request`, `wirehawk_async_client` / `wirehawk_sync_client`,
  `wirehawk_async_server` / `wirehawk_sync_server`).
- The common base of a pair has the plain name, and both forms inherit from it: `Client`
  is the base of `AsyncClient` and `SyncClient`, `Request` of `AsyncRequest` and
  `SyncRequest`, `StreamResponse` of `AsyncStreamResponse` and `SyncStreamResponse`. The
  base holds everything that doesn't depend on the form (attributes, properties,
  configuration, pure helpers) and is the type to use in annotations that accept either
  form. It declares no blocking or awaitable methods; those live only in the two
  subclasses. A base that is unusable without its form-specific methods (`Client`,
  `Server`, `TestClient`, `WebSocket`) raises a `TypeError` that names both forms when it
  is instantiated, so old code fails at once. `StreamResponse(content=...)` stays
  instantiable: with `content=` it is a complete response for both forms. Never make one
  form a subclass of the other: an async override of a sync method (or the reverse)
  breaks typing.
- Classes without form-dependent methods are not split and keep plain names:
  configuration dataclasses, `Application`, `Router`, `MockRouter`, exceptions,
  `WSMessage`, and the complete responses that server handlers return
  (`wirehawk.web.Response`, `FileResponse`, `EventSourceResponse`; the server sends
  them). Those responses derive from the `StreamResponse` base, never from
  `AsyncStreamResponse` or `SyncStreamResponse`. A class that works with both forms gets a
  descriptive name; use the prefixes only to mark the form.
- Methods that exist only for the dispatcher or an interceptor are private (leading
  underscore), so they never count as public API.
- Callbacks (lifecycle hooks, event hooks, `verify`, `claim`, `check_subject`, the client's
  `auth=` and `address_filter` and the like) keep both forms: each accepts `async def` in
  the async form, where it is awaited, and plain `def` in the sync form. A new callback
  supports both from the start.
  - The sync form (`SyncClient`, `ExecutionMode.THREADED`) refuses an `async def` one with a
    `TypeError` at construction or at the start, never with a coroutine that nobody awaits.
    A coroutine is true, so check the result of a deciding callback for `bool`.
  - Only functions that compute a value from their arguments and have nothing to wait for
    stay plain `def` in both forms: clocks, the access log `formatter`, `message` of
    `SignedRequests`, `match` of a mock route, `default` of the JSON codec, `loop_factory`.
    Those that a user may take for a callback (`formatter`, `message`, `match`) refuse
    `async def` at construction.
  - Docs show each callback in both forms and tell users not to mix them: `async def`
    callbacks with `async def` handlers, plain `def` ones with `def` handlers.
- Pairs:

  | Area | Base | Async | Sync |
  |---|---|---|---|
  | Client | `Client`, `Response` | `AsyncClient`, `AsyncResponse` | `SyncClient`, `SyncResponse` |
  | Server requests | `Request` | `AsyncRequest` (`async def` handlers) | `SyncRequest` (`def` handlers, also in threaded mode) |
  | Class-based views | `View` | `AsyncView` | `SyncView` |
  | Middleware | `Middleware` | `AsyncMiddleware` (also wraps `def` handlers in the default mode) | `SyncMiddleware` (threaded mode) |
  | Bans | `BanMiddleware` | `AsyncBanMiddleware` | `SyncBanMiddleware` |
  | Streaming responses | `StreamResponse` | `AsyncStreamResponse` | `SyncStreamResponse` |
  | Server | `Server` | `AsyncServer` | `SyncServer` |
  | WebSockets | `WebSocket` | `AsyncWebSocket` | `SyncWebSocket` |
  | Adopted streams | `AdoptedStream` | `AsyncAdoptedStream` (an `asyncio.Protocol`) | `SyncAdoptedStream` |
  | Request bodies | `BodyReader`, `MultipartReader`, `BodyPartReader` | `AsyncBodyReader`, `AsyncMultipartReader`, `AsyncBodyPartReader` | `SyncBodyReader`, `SyncMultipartReader`, `SyncBodyPartReader` |
  | Testing | `TestServer`, `TestClient` | `AsyncTestServer`, `AsyncTestClient`, `make_mocked_async_request`, `wirehawk_async_client` | `SyncTestServer`, `SyncTestClient`, `make_mocked_sync_request`, `wirehawk_sync_client` |

  The table is not exhaustive; every new pair follows the same scheme.

- Breaking changes are acceptable while wirehawk is pre-1.0. When an API moves to this
  scheme, rename it without aliases or deprecation shims. Until 1.0, don't add migration
  notes or rename tables to `docs/`: describe the current API only. Release notes and the
  pull request record what changed.
- Tests cover both forms, and so do the typing checks in `tests/typing/`. The site
  documents both, or says once that a feature works the same in both.
- If a feature genuinely cannot work in one form, document the reason in `docs/` and the
  pull request. Make it fail as early as it can be detected: at application or server start
  where possible (as `AsyncServer` and `SyncServer` do for handlers and middlewares that don't
  fit the execution mode), otherwise at the first call, with a `TypeError` that names the
  alternative.

## Feature and flag design

When adding or changing features and flags, consider how people will configure, use and
operate them in production. Apply the points below where they fit the change.

- Make the common case short and convenient, with a default that is safe to keep. Advanced
  needs may take more configuration.
- Document what each option does, its default and how it interacts with related options.
  Reject combinations that contradict each other during setup, with an error that says what
  to change.
- Leave room for requirements to grow. Prefer an enum or a configuration dataclass when
  there are, or are likely to be, more than two choices (see [Typed data](#typed-data)).
  A `bool` is fine for a real on/off switch.
- Keep it as simple as today's needs allow. Don't add hooks, options or abstractions for
  needs nobody has yet.
- Consider how the feature behaves in the deployments it targets, such as behind a proxy,
  with several workers or during a restart. Decide what happens when something it depends
  on is slow, full or unavailable, and make failures visible to operators.
- Show realistic examples that users can adapt for production.

## Typed data

Use types that make the meaning of data clear in public APIs and internal code.

- Prefer typed dataclasses for records with named fields. See [Style](#style) for
  dataclass options. Use objects with methods to manage state and enforce invariants.
- Prefer `enum.StrEnum` for a closed set of string choices and `enum.Enum` for other
  fixed choices. Use `IntEnum` or `Flag` where numeric or bitwise behaviour matters.
  Use uppercase member names and preserve the exact values expected by protocols,
  configuration files and JSON.
- Pass and compare enum members. A plain string can compare equal to a `StrEnum`
  member, so tests for emitted values should also check the type or member identity.
- Keep open-ended values such as paths and custom HTTP methods as strings. Use bytes
  for raw data and mappings for user-defined keys. Convert validated input to domain
  types at the boundary. On hot paths, measure the cost of conversions and allocations.

## Hardened server configuration

Whenever you add or change a server security feature, review `HardenedServerConfig`
in the same pull request.

- If a stricter default suits internet-facing servers in general, adopt it in
  `HardenedServerConfig`. Explicit settings still win, and the defaults of the ordinary
  `ServerConfig` stay as they are.
- Leave choices that depend on the deployment or the application (proxy trust, public
  origin, authentication, CORS, login limits and bans) to the user. Don't guess them.
- Keep `docs/security-profile.md` and `tests/test_hardened_config.py` in line with the
  profile, including its overrides and the unchanged `ServerConfig` defaults.
- If the feature stays out of the profile, give the reason in the pull request, and in
  `docs/security-profile.md` if users have to decide or configure something themselves.

## Documentation

- `docs/` is the source of truth for user and contributor documentation. Update the
  relevant pages in the same change as any API, behaviour, default, platform support,
  installation, testing or development workflow change. Review examples for both
  sync and async users. Document the current behaviour, not how it differs from older
  versions (see the pre-1.0 rule above).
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
- **Debug to root cause before any fix** — no symptom patches; add a
  regression test.
- **Verify before you claim it** — run the command in the same turn and quote
  the real output; never claim a pass you didn't observe (a subagent's
  "success" report is not evidence).

## Performance

- Consider runtime cost across the client, server and core in both sync and async code.
  Pay particular attention to work done per connection, request, header, body chunk or
  WebSocket message.
- Keep the cost of disabled features close to zero. Move decisions to setup when possible.
- Avoid repeated parsing, unnecessary allocations and copies. Batch calls across the
  Python/C++ boundary when that reduces conversions or GIL transitions.
- For meaningful changes to a hot path, measure before and after on the same machine
  with the same representative workload. Use or extend the scripts in `benchmarks/` where
  practical. Include the commands, results and tradeoffs in the PR, even for neutral
  results or regressions. Documentation, cold paths and trivial edits need no benchmark.
- A faster common case does not pay for a slower one elsewhere. Compare with `main` in every
  case the change can reach: both forms, sizes on each side of a limit, hits and misses, the
  worst case, and input that repeats as well as input that differs each time. Look at the wall
  time and at the CPU time of the caller and of the process.
- If any case is slower than before, the change is not done. Find the cause by measuring, try
  another design and measure again, until no case is slower and no better design is in sight.
  Repeat runs in alternation to tell a regression from noise. If a slower case can't be
  avoided, show the numbers and the reason, and let the maintainer decide before the merge.
- When profiling identifies expensive Python work, move it into the C++ core
  (`core/src`) if the measured benefit justifies the complexity. Orchestration and
  application callbacks usually belong in Python.
- Preserve behavior, security checks, resource limits and sync/async parity. Follow
  the testing requirements above for optimizations too.

## Setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt -r tests/requirements-asgi.txt -r tests/requirements-wsgi.txt
pip install -e ./core -e ./client -e ./server -e ./asgi -e ./wsgi -e ./pytest-plugin
pip install --no-build-isolation ./connectors/snitun  # connector plugin, not editable; its tests skip without it
```

## Before pushing

Run what CI runs (`.github/workflows/ci.yml`):

```bash
ruff check . && ruff format --check .
git ls-files '*.c' '*.cpp' '*.h' '*.hpp' | xargs clang-format --dry-run --Werror  # -i formats
mypy -p wirehawk.client -p wirehawk.web -p wirehawk.asgi -p wirehawk.wsgi -p wirehawk.http -p wirehawk.tls -p wirehawk.websocket -p wirehawk.testing -p wirehawk.plugins -p wirehawk.plugins.snitun
mypy tests/typing
python scripts/check_version.py
python scripts/sync_readme.py --check
python -m pytest -q -n 4 --cov=wirehawk --cov-report=term-missing:skip-covered \
    --cov-precision=6 --cov-fail-under=99
```

Native changes (`core/src`, bindings):

- Never rely on the state of a moved-from object. In particular, a moved-from
  `std::function` can stay callable on libc++. Use `std::exchange(x, {})` or reset
  the source explicitly. CI runs `test_h2_server` with libc++ on macOS.
- CI runs clang-tidy (`.clang-tidy`) when the C++ code changes; `docs/development.md` shows how to
  run it locally. Fix what it finds. For a false positive, add a `NOLINTNEXTLINE` with the name of
  the check and the reason.
- Rebuild the extension (`pip install -e ./core` with the editable setup above).
- Regenerate the stubs with `python scripts/gen_core_stubs.py`. CI checks them with `--check`.
- CI also runs the C++ tests under ASan/UBSan and ThreadSanitizer and the macOS tests (all only when the C++ core changes), and a fuzz smoke test. The `sanitizers`, `thread-sanitizer` and `fuzz-smoke` jobs in `ci.yml` show how to run them locally.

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
