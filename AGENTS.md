# Guidelines for coding agents

These rules apply to every change in this repository, whether it is written by a person,
Claude Code, Codex or another agent. `CLAUDE.md` imports this file.

## Sync and async API parity

wirehawk offers every API in a sync and an async form. Keep both of them present.

- Every public feature must be usable from both sync and async code: the client
  (`Client` / `AsyncClient`), the server (sync `def` and `async def` handlers,
  `SyncRequest` and `Request`, threaded and async dispatch), WebSockets (`SyncWebSocket` /
  `AsyncWebSocket`), hooks, middlewares, views and the testing helpers.
- A change that adds or changes a feature in one form adds or changes it in the other in
  the same pull request, with the same names, arguments, defaults, errors and semantics.
  The only differences are `await` and the type of the blocking primitive.
- Tests and typing checks (`tests/typing/`) cover both forms. The README documents both,
  or says once that a feature works the same in both.
- A feature that cannot work in one of the forms needs a documented reason in the README
  and the pull request. It must fail with a clear error at registration or construction
  time, never on the first request.

## Before pushing

Run what the CI lint job and test jobs run. The README's "Development" section has the full list:

```bash
ruff check . && ruff format --check .
mypy -p wirehawk.client -p wirehawk.web -p wirehawk.http -p wirehawk.tls -p wirehawk.websocket -p wirehawk.testing
mypy tests/typing
python scripts/check_version.py
python scripts/sync_readme.py --check   # edit README.md, then run it without --check
python -m pytest -q --timeout=300
```

If a change touches the native bindings, regenerate the stubs with
`python scripts/gen_core_stubs.py`.

## Style

- Config is set with typed dataclasses. Code is fully typed, and classes use `__slots__`.
- Names stay close to aiohttp (server) and requests/httpx (client) where that fits.
- Write the tests first, then the change.
- Name branches `feat/<topic>` or `fix/<topic>` so release-drafter can label them.
