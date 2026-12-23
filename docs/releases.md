# Versioning and releases

All five distributions are released together with one
[CalVer](https://calver.org/) version, `YYYY.M.D` without zero padding: the
UTC release date, e.g. `2026.12.19`. A further release on the same day adds a
fourth number, `YYYY.M.D.PATCH` (`2026.12.19.1`, `2026.12.19.2`, ...). Betas
append `bN` (`2026.12.19b1`). All of these are valid PEP 440 versions and sort
correctly on PyPI. The distributions pin each other exactly
(`wirehawk-client` requires `wirehawk-core==` the same version, and so on).

The version committed to the repository is the placeholder `0.0.0.dev0`:
the real version only ever comes from the release tag. The root `VERSION` file
is the single source; `scripts/bump_version.py` writes it into
`core/python/wirehawk/_version.py` (read by scikit-build-core at build time),
the pure-Python `pyproject.toml` files and the exact pins, and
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
   and uploads them to PyPI with trusted publishing (environment `pypi`).
   Running it again for the same tag is fine, but a version has only one tag:
   if `v2026.12.19` (the historical spelling) exists, `2026.12.19` is
   rejected, and the other way around.
   Manual runs of that workflow build `0.0.0.dev0` artefacts and never upload.

Setting a version by hand (local builds; not to be committed):

```bash
python scripts/bump_version.py 2026.12.19     # or 2026.12.19.1, 2026.12.19b1
python scripts/bump_version.py --next --print # next CalVer from today's date and git tags
python scripts/bump_version.py 0.0.0.dev0     # back to the committed placeholder
python scripts/check_version.py               # every location agrees with VERSION
```
