# Agent notes

- **This repository is public.** Never add server code of MooNitoring's systems, secrets, keys, tokens, client ids,
  internal hosts (`run.app`, private addresses), Google Cloud project ids, service accounts or code to pass IAP. The
  public host names of each environment (`access.moonitoring.com`, `stage-access.moonitoring.com`) are the only hosts
  in the code. Test keys are the synthetic ones of `testdata/`.
- **Read the docs first**: `moonitoring-docs`, `docs/03-engineering-standards/repository-standards.md` ("The Public
  SDK") and `docs/04-architecture/identity-and-access.md`. Where this file disagrees with the docs, the docs win.
- **One package per service and language** in `repo/`: `package-<service>-<language>`. The packages of one service
  offer the same functions and refuse the same answers; a change to one is made to all of them, with its tests.
  `package-auth-nuxt` is built on `package-auth-ts`, the TypeScript core: the protocol changes there.
- **`package-auth-ts` uses Web standard APIs only** (fetch, Web Crypto, `URL`): never a Node built-in. Its type check
  has no Node types and `test/strictWorker.node.test.ts` runs it in workerd without `nodejs_compat`.
- **Production by default.** Stage only when named; never read the environment from a variable inside a library.
- **Every refusal has a test** against the fake issuer of its package: `tests/common/mod.rs` (Rust),
  `tests/conftest.py` (Python), `test/mockProvider.ts` (TypeScript), `test/fakeIssuer.ts` (Nuxt).
- **Secrets never reach `Debug`, `repr`, logs or error messages.** Rust wraps them in `Secret` (zeroized on drop).
- **Commits are signed off** (`git commit -s`, DCO). No co-author lines for tools.
- `LICENSE` and `NOTICE` are copied into the Python, TypeScript and Nuxt packages for their registries: keep the
  copies identical.
- **Releases** only from a tag `<package>-vX.Y.Z` on `main` through `publish.yml`; never publish from a computer once
  the trusted publishers are configured, and never add a registry token to the repository.
- **Checks before a pull request**: see the README's Development table; CI runs them all.
