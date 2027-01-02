# Versioning and releases

All eight distributions are released together with one
[CalVer](https://calver.org/) version, `YYYY.M.D` without zero padding: the
UTC release date, e.g. `2026.12.19`. A further release on the same day adds a
fourth number, `YYYY.M.D.PATCH` (`2026.12.19.1`, `2026.12.19.2`, ...). Betas
append `bN` (`2026.12.19b1`). All of these are valid PEP 440 versions and sort
correctly on PyPI. The distributions pin each other exactly
(`wirehawk-client` requires `wirehawk-core==` the same version, and so on).
The last one is the connector plugin `wirehawk-plugin-snitun`
(`connectors/snitun`): it requires `wirehawk-server==` the same version,
and has `wirehawk-core==` that version as a build requirement, for the header
it compiles against.

The version committed to the repository is the placeholder `0.0.0.dev0`:
the real version only ever comes from the release tag. The root `VERSION` file
is the single source; `scripts/bump_version.py` writes it into
`core/python/wirehawk/_version.py` (read by scikit-build-core at build time),
the `pyproject.toml` files of the pure-Python distributions and of the plugin,
and the exact pins, and
`scripts/check_version.py` (run in CI) fails if any location disagrees.

Cutting a release:

1. Merge pull requests with a label per kind of change (`breaking`,
   `feature`/`enhancement`, `bugfix`, `security`, `performance`,
   `dependencies`, `documentation`, `ci`/`maintenance`; `skip-changelog` to
   leave one out). Most labels are set automatically from the branch name
   (`feat/...`, `fix/...`, `perf/...`), a Conventional Commits title
   (`feat: ...`, `fix!: ...`) and the changed paths; see
   `.github/release-drafter.yml` and `.github/labels.yml`.
2. On every push to `main`, release-drafter updates a draft GitHub release
   with notes grouped by label, named and tagged `YYYY.M.D`: today's date, or
   the next `.PATCH` if today was already released
   (`scripts/bump_version.py --next`).
3. Review the draft and publish it (tick "pre-release" and change the tag to
   e.g. `2026.12.19b1` for a beta).
4. Publishing runs `.github/workflows/wheels.yml`: it takes the version from
   the tag, rejects it unless it is CalVer with a real date, not in the future and newer
   than every earlier release tag, writes it into every package in each build
   job (not committed), builds the `wirehawk-core` wheels with cibuildwheel
   (running the test suite against each), the sdists and pure-Python wheels,
   then the `wirehawk-plugin-snitun` wheels against the core and server wheels
   of the same run, and uploads everything to PyPI with trusted publishing
   (environment `pypi`).
   Running it again for the same tag is fine, but a version has only one tag:
   if `v2026.12.19` (the historical spelling) exists, `2026.12.19` is
   rejected, and the other way around.
   Manual runs of that workflow build `0.0.0.dev0` artefacts and never upload.

A release is refused, before anything is built, while a connector plugin
cannot be published: a native dependency in `connectors/<name>/cmake/`
has no version or no SHA-256. `python scripts/check_version.py --release`
reports it. The plugins have no
release of their own and the `wirehawk` package has an extra for each, so
the other distributions are not released without them.

## The plugin's wheels

`wirehawk-plugin-snitun` has one wheel per platform, tagged `cp312-abi3`: its
binding uses CPython's limited C API, so the wheel built with CPython 3.12
serves every later version, and the workflow tests it with each. Every
distribution on PyPI needs its own trusted publisher; for this one it is the
repository `social-home-io/wirehawk`, workflow `wheels.yml`, environment
`pypi`, the same as for the others.

Before the first release that includes it, `wirehawk-asgi` or `wirehawk-wsgi`, create the PyPI project's trusted
publisher for it (a "pending publisher" is enough). The base packages are uploaded
first: if the plugin's upload then fails for want of the publisher, that
release has `wirehawk[snitun]` pointing at a distribution PyPI does not have,
until the publisher exists and the failed job has been run again.

The wheel tests run the plugin's whole suite on every supported CPython, with
the reference SniTun server installed in each test environment
(`connectors/snitun/tests/requirements.txt`, then
`requirements-snitun.txt` next to it, as the test-command in the plugin's
`pyproject.toml` does) and `WH_SNITUN_REFERENCE_REQUIRED=1`: where that server
cannot be installed or run, the job fails and does not skip. The server
declares Python 3.13 or later; on 3.12 it is installed with
`--ignore-requires-python`, and the suite passing there is what shows that it
still runs. If a later pin stops working on 3.12, that job fails.

Setting a version by hand (local builds; not to be committed):

```bash
python scripts/bump_version.py 2026.12.19     # or 2026.12.19.1, 2026.12.19b1
python scripts/bump_version.py --next --print # next CalVer from today's date and git tags
python scripts/bump_version.py 0.0.0.dev0     # back to the committed placeholder
python scripts/check_version.py               # every location agrees with VERSION
```
