# Security policy

## What we accept

A security report must be reproducible and show that an attacker can do at least one of these:

- **Crash** a process that uses Wirehawk.
- **Execute code** remotely.
- **Get access** to something they should not have access to, such as data, files, credentials or
  a protected route.

Everything else is not handled as a security issue. That includes theoretical problems, missing
hardening, scanner output without a working example, and high load or slow responses without a crash.
Please open a normal [issue](https://github.com/social-home-io/wirehawk/issues) for a bug or an
improvement of that kind.

## What a report needs

- The Wirehawk version, the Python version and the platform. Please check that the problem exists in the
  [latest release](https://github.com/social-home-io/wirehawk/releases/latest): fixes are made only for that.
- A minimal script or exact steps that reproduce the problem, with the configuration used.
- What happens, and what an attacker gains from it.

We close reports that we can't reproduce. You can add the missing details later.

## How to report

Report it privately through
[GitHub's vulnerability reporting](https://github.com/social-home-io/wirehawk/security/advisories/new).
Please don't open a public issue or pull request for it before a fix is released.
