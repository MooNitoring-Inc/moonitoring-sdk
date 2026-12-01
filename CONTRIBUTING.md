# Contributing

Thank you for helping. Issues and pull requests are welcome.

## Developer Certificate of Origin

Every commit must be signed off: by adding a `Signed-off-by` line you certify the
[Developer Certificate of Origin 1.1](https://developercertificate.org), that you wrote the change or have the right to
submit it under the project's licence, the [Apache License 2.0](LICENSE).

```sh
git commit -s -m "What the change does"
```

The line carries your real name and an e-mail address you use: `Signed-off-by: Ada Lovelace <ada@example.com>`. A pull
request whose commits are not all signed off cannot be merged.

## Before you open a pull request

- **One change per pull request**, with a title written for the release notes.
- **Tests for what you change**, above all for anything a sign-in refuses: a security check without a test is not
  finished.
- **The checks pass locally** (see [README](README.md#development)): formatting, lint and tests of each language you
  touched.
- **Nothing secret, internal or personal** in code, tests or fixtures: no real client secret, token, private key,
  internal host or project id. Test keys are generated for the tests.

Security issues are never reported in a pull request: see [SECURITY.md](SECURITY.md).
