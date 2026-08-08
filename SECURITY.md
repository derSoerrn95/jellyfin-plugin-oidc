# Security Policy

## Supported versions

The latest released version is the only supported version.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub, using
[**Report a vulnerability**](https://github.com/derSoerrn95/jellyfin-plugin-oidc/security/advisories/new)
on this repository's Security tab. That opens a draft advisory visible only to
you and the maintainers.

Please do not open a public issue, a pull request, or a discussion for a
security problem.

Useful things to include, as far as you can:

- the plugin version and Jellyfin version,
- which identity provider, and any provider settings that matter,
- what an attacker gains, and what access they need to start,
- the steps to reproduce it.

Expect an acknowledgement within a week. If you get no reply at all, open a
public issue saying only that you are waiting on a private report — no details.

## Disclosure

Please hold off on public disclosure until a stable release carrying the fix
has been out for 30 days.

## A note on automated findings

Scanners and LLMs are welcome as a starting point, but reproduce the issue
against a running instance before reporting it. Reports that consist only of
tool output, with no verification that the code path is reachable, are not
actionable and will be closed.
