# Test keys

Synthetic P-256 keys generated for the tests of every package. They sign nothing real and are never used
outside the tests: `issuer` is the fake issuer's key, `other` a key the issuer never published.

# Shared cases

What every package must read, accept and refuse the same way; each package has a test that runs every case.

| File | What |
| --- | --- |
| `refusals.json` | answers of the token and revocation endpoints and the typed error each one is |
| `organization-ids.json` | the Organization ids accepted (UUIDs) and refused |
| `access-tokens.json` | the access tokens of a sign-in without an ID token: which give the sign-in its subject, which are refused |
| `key-cache.json` | how the issuer's keys are kept: refreshed before a grant, the last good keys used when a refetch fails |
| `headers.json` | the header names an app may give, fixed or from its header source, and those refused |
