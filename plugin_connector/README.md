# Connector plugins

A connector plugin brings connections into a wirehawk server that did not
arrive on one of its own sockets, for example the channels of a tunnel. The
server's core hands the plugin a table of C functions; the plugin feeds the
bytes of each connection through it, and the core runs TLS, HTTP and
WebSockets on top as it does for every other connection. A plugin is its own distribution and
its own wheel, imported as `wirehawk.plugins.<name>`.

## Maintainers

Every connector plugin in this folder has a named maintainer, a person who
answers for its protocol, its tests and its bug reports. A plugin without a
named maintainer is not accepted.

| Connector | Maintainer |
|---|---|
| `snitun` | Pascal Vizeli |

The table is kept by hand. Add your row in the pull request that adds the
plugin.

## Writing a plugin

A plugin compiles against one file, `wirehawk/connector.h`. The `wirehawk-core`
wheel ships it in `wirehawk/include/`, and a plugin lists `wirehawk-core` as a
build requirement to get it. Nothing else of the core is an interface.

A third party has two ways.

### Contribute it here

The plugin lives in `plugin_connector/<name>/`, is built, tested and released
by wirehawk's release workflow, and carries the same version as the other
wirehawk distributions. For that it needs:

- a named maintainer in the table above;
- the distribution name `wirehawk-plugin-<name>` and the import name
  `wirehawk.plugins.<name>`;
- only its own folder `wirehawk/plugins/<name>/` in the wheel.
  `wirehawk/__init__.py` and `wirehawk/plugins/__init__.py` belong to
  `wirehawk-core`;
- no I/O of its own: no second Asio, and no second TLS or crypto library.
  Sockets, timers and crypto come from the table;
- a `Sync` and an `Async` class for everything that blocks or awaits, as
  `AGENTS.md` describes;
- native and Python tests, each feature in both forms, and a fuzz harness for
  every parser of untrusted input;
- a page in `docs/`;
- native dependencies pinned by version and SHA-256 in
  `plugin_connector/<name>/cmake/`, where `scripts/check_native_deps.py` reads
  them;
- a licence compatible with MPL-2.0;
- exact pins (`==`) on the wirehawk distributions it requires, its
  `pyproject.toml` listed in `scripts/_versioning.py`, and its jobs in
  `.github/workflows/wheels.yml`. `snitun/` shows all of it.

### Release it from your own repository

Nothing in this repository changes, and no maintainer entry is needed. The
plugin:

- lists `wirehawk-core` as a build requirement and compiles against
  `wirehawk/connector.h` from it;
- ships `wirehawk/plugins/<name>/` and nothing above it, under a distribution
  name of your own;
- declares the range of `wirehawk-core` versions it supports. The table
  carries its own version, and the core refuses a plugin it cannot serve with
  an error that names both versions.

## `snitun`

`snitun/` is the SniTun connector, distribution `wirehawk-plugin-snitun`,
under the MPL-2.0. Install it with `pip install "wirehawk[server,snitun]"`;
`docs/snitun.md` is its page, with what an application still does itself
(credentials, reconnecting, the certificate).

Its Python tests run it on a real server against the reference SniTun server
(`snitun/tests/requirements.txt` and `requirements-snitun.txt`;
`docs/development.md` has the commands). Its native tests
(`snitun/tests/native`) run the connector against a host in memory under ASan/UBSan and TSan; the
protocol's parser is `snitun_client`'s and is fuzzed there.

Development build, after the editable installs of `docs/development.md`:

```bash
pip install --no-build-isolation ./plugin_connector/snitun
```

`--no-build-isolation` makes the build use the `wirehawk-core` of your
environment. Without it pip looks for the build requirement
`wirehawk-core==0.0.0.dev0` on PyPI, where the placeholder version does not
exist.

The plugin is installed as a copy, not with `-e`, and its build refuses an
editable install. Run the command again after a change. The reason is the
finder that scikit-build-core adds for an editable install: it comes before
the one of `wirehawk-core` and answers `wirehawk` and `wirehawk.plugins`,
which a plugin has only as directories, with empty namespace packages, so
`import wirehawk` no longer finds the real package. A plugin of your own that
is built with scikit-build-core has the same limit. One whose editable
install is a path entry, as hatchling's is, does not.
