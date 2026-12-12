![Laravel Rust OIDC](banners/laravel-rust-oidc.png)

# Laravel Rust OIDC

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-oidc?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-oidc/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-oidc/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-oidc/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-oidc?style=flat-square)](LICENSE.md)

Sign users in with any OpenID Connect provider (Keycloak, Okta, Auth0, Entra, Authentik...) in a [Laravel for Rust](https://laravel.com/rust/docs) app: it reads the provider's discovery document, registers it as the `oidc` social login provider, links each identity (issuer + subject) to a user in an `oidc_identities` table, and ships redirect, callback and logout handlers.

A Rust take on [jeffersongoncalves/laravel-oidc](https://github.com/jeffersongoncalves/laravel-oidc) and the flow of [filament-oidc](https://github.com/jeffersongoncalves/filament-oidc). The framework's social login runs the OAuth part (state, PKCE, code exchange); the profile comes from the provider's userinfo endpoint. Same design as [laravel-go-oidc](https://github.com/jeffersongoncalves/laravel-go-oidc).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
jeffersongoncalves-laravel-rust-oidc = "0.1"
```

```rust
use laravel_rust_oidc::{OidcServiceProvider, callback, logout, redirect};

providers.add(
    OidcServiceProvider::<User>::new()
        .auto_create(|profile| async move { /* create the user */ Ok(None) })
        .allow(|user: &User| user.active)
        .logout_from_idp("/")                 // also end the provider session
        .field_mapping("email", "mail"),      // non-standard claims
);

// In the `web` group:
route.get("/auth/oidc/redirect", redirect);
route.get("/auth/oidc/callback", callback::<User>);
route.post("/auth/oidc/logout", logout::<User>);
```

| Env | |
|---|---|
| `OIDC_ISSUER_URL` | the provider, discovered at `/.well-known/openid-configuration` |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | the OAuth client |
| `OIDC_REDIRECT_URI` | default `/auth/oidc/callback` |
| `OIDC_ALLOW_INSECURE_URLS` | accept `http://` issuers, local development only |

`User` is your `#[model]` with `#[derive(Authenticatable)]`, an `i64` key and an `email` column. The login asks for `openid email profile`.

## Usage

Discovery runs on the first login and is cached; until it succeeds the routes answer `503` (`404` when OIDC isn't configured), so the app boots even when the provider is down. Pin it with `.discovery(Discovery { .. })` to skip the request.

The callback finds the user (linked identity first, then a user whose email the provider **verified**, then `auto_create`, which dispatches `UserCreated`), checks `allow`, links the identity with its claims and encrypted tokens, logs the user in with a remember cookie, dispatches `UserAuthenticated` and redirects to the intended URL or `home`. A refused login goes to `login_url` with the reason flashed under `status`.

```rust
use laravel_rust_oidc::*;

discover("https://sso.example.com/realms/main", false).await?; // Discovery
find::<User>(issuer, subject).await?;
resolve::<User>(issuer, &profile).await?;
link(&user, issuer, &profile).await?;
identities(&user).await?;          // identity.claims, identity.access_token (decrypted)
```

## Errors

Cancelled logins, invalid state and provider errors redirect to `login_url`. Discovery refuses plain-HTTP URLs, a document whose issuer isn't the configured one, and missing endpoints.

## Testing

```bash
cargo test
```

## License

MIT. See [LICENSE.md](LICENSE.md).
