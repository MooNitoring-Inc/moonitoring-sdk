# Security

**Please do not report a vulnerability in a public issue, pull request or discussion.**

Report it privately, in either way:

- through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**;
- by e-mail to [security@moonitoring.com](mailto:security@moonitoring.com).

Tell us:

- which package and version (`moonitoring-auth` for Rust or Python, `@moonitoring/auth`, `@moonitoring/auth-nuxt`);
- what an attacker can do, and the steps or code that show it;
- whether you have seen it exploited.

We acknowledge a report within three working days and keep you informed until it is fixed. We publish an advisory
with the fixed versions and, if you wish, credit you for the report.

## Supported versions

Only the latest minor version of each package receives security fixes until the first `1.0` release.

## Scope

This repository holds only the client side of the protocols: the libraries your application links. A vulnerability
in a MooNitoring service itself, such as `access.moonitoring.com`, is reported the same way; say so in the report.
