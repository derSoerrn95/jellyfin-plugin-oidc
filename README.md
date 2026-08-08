<h1 align="center">Jellyfin OIDC Plugin</h1>

<p align="center">

<img alt="Logo" src="https://raw.githubusercontent.com/derSoerrn95/jellyfin-plugin-oidc/main/img/logo.png"/>
<br/>
<br/>
<a href="https://github.com/derSoerrn95/jellyfin-plugin-oidc">
<img alt="GPL 3.0 License" src="https://img.shields.io/github/license/derSoerrn95/jellyfin-plugin-oidc.svg"/>
</a>
<a href="https://github.com/derSoerrn95/jellyfin-plugin-oidc/actions/workflows/dotnet-test.yml">
<img alt="GitHub Actions Build Status" src="https://github.com/derSoerrn95/jellyfin-plugin-oidc/actions/workflows/dotnet-test.yml/badge.svg"/>
</a>
<a href="https://github.com/derSoerrn95/jellyfin-plugin-oidc/actions/workflows/publish-unstable.yml">
<img alt="Unstable Build Status" src="https://github.com/derSoerrn95/jellyfin-plugin-oidc/actions/workflows/publish-unstable.yml/badge.svg"/>
</a>
<a href="https://github.com/derSoerrn95/jellyfin-plugin-oidc/releases">
<img alt="Current Release" src="https://img.shields.io/github/release/derSoerrn95/jellyfin-plugin-oidc.svg"/>
</a>
<a href="https://github.com/derSoerrn95/jellyfin-plugin-oidc/releases.atom">
<img alt="Release RSS Feed" src="https://img.shields.io/badge/rss-releases-ffa500?logo=rss" />
</a>
<a href="https://github.com/derSoerrn95/jellyfin-plugin-oidc/commits/main.atom">
<img alt="Main Commits RSS Feed" src="https://img.shields.io/badge/rss-commits-ffa500?logo=rss" />
</a>
</p>

> [!NOTE]
> This is [derSoerrn95/jellyfin-plugin-oidc](https://github.com/derSoerrn95/jellyfin-plugin-oidc),
> a fork of [eddymoulton/jellyfin-plugin-oidc](https://github.com/eddymoulton/jellyfin-plugin-oidc),
> which its author stopped maintaining.
>
> Issues, discussions and releases live in this repository — please do not raise them upstream.

This plugin allows users to sign in through an SSO provider (such as Google, Microsoft, or your own provider). This enables one-click signin.

https://user-images.githubusercontent.com/17993169/149681516-f93b43f5-fa5c-4c1f-a909-e5414878a864.mp4

Existing users may link new SSO accounts, or remove existing links using self-service at `/SSOViews/linking`.

## Current State

This is 100% alpha software! PRs are welcome to improve the code.

**This is for Jellyfin >=10.11 and only on the Web UI or clients supporting [Quick Connect](https://jellyfin.org/docs/general/server/quick-connect)**

## Tested Providers

[Find provider specific documentation in docs/providers.md](docs/providers.md)

- Authelia
- authentik
- Keycloak
  - OIDC
- Pocket ID
- Kanidm
- Google OpenID: Works, but usernames are all numeric

The above providers are all reported to work. Only authentik and dex (which the integration tests run against) are exercised regularly here.

## Installing

### Stable (recommended)

Add the stable package repository to your Jellyfin plugin repositories (**Dashboard → Plugins → Repositories → +**):

```
https://raw.githubusercontent.com/derSoerrn95/jellyfin-plugin-oidc/manifest-stable/manifest.json
```

Then install **OIDC Authentication** from the plugin catalog.

### Unstable builds

If you're impatient/brave/feel like helping us test things out, you can opt into unstable builds, which are built automatically from every change on the `main` branch and versioned `N.YYMM.run.0`.

Add the unstable repository instead of (or alongside) the stable one:

```
https://raw.githubusercontent.com/derSoerrn95/jellyfin-plugin-oidc/manifest-unstable/manifest.json
```

Unstable builds may have new features unavailable in stable, but **be warned**: things change frequently, may break, and you could lose data. They are not intended for production use.

### Branch builds

Builds for individual feature branches are uploaded as artifacts on each branch's GitHub Actions run (named `oidc-<branch>-<sha>.zip`) and must be installed manually. They are not published to any repository.

See [Building & Releasing](docs/building.md) for instructions on how to build from source.

## Limitations

Accounts are linked to the provider's `sub` claim, so renaming a user at your provider keeps their Jellyfin account.

By default, an SSO login will **not** take over an existing Jellyfin account that happens to share its username — it creates a new account, or refuses if the name is taken. To attach an SSO identity to an account that already exists, use the self-service linking page at `/SSOViews/linking`.

The old behaviour is available per provider as **Adopt existing accounts by username**. Only enable it if usernames at your provider are assigned by an administrator and cannot be chosen or re-used by the account holder — otherwise anyone who can set their own username can take over the matching Jellyfin account, including an administrator's.

~~There is no GUI to sign in. You have to make it yourself! The buttons should redirect to something like this: [https://myjellyfin.example.com/sso/OID/start/clientid](https://myjellyfin.example.com/sso/OID/start/clientid) replacing `clientid` with the provider client ID.~~

There is also no logout callback. Logging out of Jellyfin will log you out of Jellyfin only, instead of the SSO provider as well.

# Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

For building from source and releasing, see [docs/building.md](docs/building.md).

# Credits and Thanks

This repository continues [eddymoulton's jellyfin-plugin-oidc](https://github.com/eddymoulton/jellyfin-plugin-oidc), which is itself a fork of [9p4's jellyfin-plugin-sso](https://github.com/9p4/jellyfin-plugin-sso). Thanks to both for the groundwork.

Upstream trimmed the original plugin down to a minimal OIDC-only implementation; this fork keeps that scope and picks up maintenance.

## Transitive thanks

Credit to those who helped make jellyfin-plugin-sso possible too.

> Much thanks to the [Jellyfin LDAP plugin](https://github.com/jellyfin/jellyfin-plugin-ldapauth) for offering a base for me to start on my plugin.
>
> I use the [Duende IdentityModel OIDC Client](https://github.com/DuendeSoftware/foss) library for the OpenID side of things.
>
> Thanks to these projects, without which I would have been pulling my hair out implementing these protocols from scratch.
