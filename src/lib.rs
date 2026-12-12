//! Sign users in with any OpenID Connect provider (Keycloak, Okta, Auth0, Entra, Authentik...) in
//! a Laravel for Rust app: it reads the provider's discovery document, registers it as the `oidc`
//! social login provider, links each identity (issuer + subject) to a user in an
//! `oidc_identities` table, and ships redirect, callback and logout handlers.
//!
//! A Rust take on jeffersongoncalves/laravel-oidc and the flow of filament-oidc. The framework's
//! social login runs the OAuth part (state, PKCE, code exchange); the profile comes from the
//! provider's userinfo endpoint.

use std::collections::BTreeMap;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use laravel::auth::social::{self, Driver, Email, Profile, Tokens};
use laravel::auth::{Auth, Authenticatable};
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::crypt::Encrypted;
use laravel::db::{Json, col};
use laravel::foundation::ServiceProvider;
use laravel::http::Redirect;
use laravel::http::client::PendingRequest;
use laravel::model::{Model, create, model};
use laravel::session::Session;
use laravel::time::Timestamp;
use serde::Deserialize;
use serde_json::Value;

/// The social login provider name: routes `/auth/oidc/...`, variables `OIDC_CLIENT_ID`,
/// `OIDC_CLIENT_SECRET` and `OIDC_REDIRECT_URI`.
pub const PROVIDER: &str = "oidc";

/// The part of the provider's `/.well-known/openid-configuration` this crate uses.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
}

fn discovery_error(message: impl std::fmt::Display) -> laravel::Error {
    laravel::Error::msg(format!("oidc: discovery failed: {message}"))
}

fn check_url(raw: &str, allow_insecure: bool) -> laravel::Result<()> {
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://").filter(|_| allow_insecure));
    match rest {
        Some(rest) if !rest.is_empty() && !rest.starts_with('/') => Ok(()),
        Some(_) => Err(discovery_error(format!("{raw:?} is not a URL"))),
        None => Err(discovery_error(format!(
            "{raw:?} must use https (OIDC_ALLOW_INSECURE_URLS for local development)"
        ))),
    }
}

/// Fetches and checks the discovery document of `issuer`. Plain-HTTP URLs are refused unless
/// `allow_insecure` (local development only).
///
/// # Errors
///
/// When the request fails, the document isn't valid JSON, its issuer isn't `issuer`, or an
/// endpoint is missing or insecure.
pub async fn discover(issuer: &str, allow_insecure: bool) -> laravel::Result<Discovery> {
    let issuer = issuer.trim_end_matches('/');
    check_url(issuer, allow_insecure)?;
    let response = PendingRequest::new()
        .accept_json()
        .timeout(std::time::Duration::from_secs(5))
        .get(format!("{issuer}/.well-known/openid-configuration"))
        .ensure_successful()
        .send()
        .await
        .map_err(discovery_error)?;
    let found: Discovery = response.json().map_err(discovery_error)?;
    if found.issuer.trim_end_matches('/') != issuer {
        return Err(discovery_error(format!(
            "the document's issuer {:?} isn't {issuer:?}",
            found.issuer
        )));
    }
    for url in [
        &found.authorization_endpoint,
        &found.token_endpoint,
        &found.userinfo_endpoint,
    ] {
        check_url(url, allow_insecure)?;
    }
    Ok(found)
}

/// The provider configuration.
#[derive(Debug, Clone, Default)]
pub struct OidcConfig {
    /// `OIDC_ISSUER_URL`.
    pub issuer_url: String,
    /// `OIDC_CLIENT_ID`, also sent on logout.
    pub client_id: String,
    /// `OIDC_ALLOW_INSECURE_URLS`: accept `http://` issuers. Never in production.
    pub allow_insecure: bool,
    /// Maps profile fields (`id`, `nickname`, `name`, `email`, `avatar`) to non-standard claims.
    pub field_mappings: BTreeMap<String, String>,
    /// The discovery document, fetched on the first login (or pinned on the provider).
    pub discovery: Arc<OnceLock<Discovery>>,
}

fn config() -> OidcConfig {
    laravel::config::config()
        .get::<OidcConfig>()
        .cloned()
        .unwrap_or_default()
}

/// The discovery document: the pinned or cached one, else fetched now.
///
/// # Errors
///
/// `404` when OIDC isn't configured, `503` when discovery fails.
pub async fn discovered() -> laravel::Result<Discovery> {
    let config = config();
    if let Some(found) = config.discovery.get() {
        return Ok(found.clone());
    }
    if config.issuer_url.is_empty() || config.client_id.is_empty() {
        return Err(laravel::abort(404));
    }
    let found = discover(&config.issuer_url, config.allow_insecure)
        .await
        .map_err(|e| laravel::abort_with(503, e.to_string()))?;
    Ok(config.discovery.get_or_init(|| found).clone())
}

/// The `oidc` social login driver: endpoints from discovery, profile from userinfo.
struct OidcDriver {
    discovery: Arc<OnceLock<Discovery>>,
    field_mappings: BTreeMap<String, String>,
}

impl OidcDriver {
    fn endpoint(&self, pick: fn(&Discovery) -> &String) -> String {
        self.discovery.get().map(pick).cloned().unwrap_or_default()
    }
}

impl Driver for OidcDriver {
    fn authorize_url(&self) -> String {
        self.endpoint(|d| &d.authorization_endpoint)
    }

    fn token_url(&self) -> String {
        self.endpoint(|d| &d.token_endpoint)
    }

    fn scopes(&self) -> &[&str] {
        &["openid", "email", "profile"]
    }

    async fn user(&self, tokens: &Tokens<'_>) -> Result<Profile, social::Error> {
        let mut profile = tokens
            .user_info(self.endpoint(|d| &d.userinfo_endpoint))
            .await?;
        for (field, claim) in &self.field_mappings {
            let Some(value) = profile
                .raw
                .get(claim)
                .and_then(Value::as_str)
                .map(str::to_owned)
            else {
                continue;
            };
            match field.as_str() {
                "id" => profile.id = value,
                "nickname" => profile.nickname = Some(value),
                "name" => profile.name = Some(value),
                // A remapped email carries no verification.
                "email" => {
                    profile.email = Some(Email {
                        address: value,
                        verified: false,
                    });
                }
                "avatar" => profile.avatar = Some(value),
                _ => {}
            }
        }
        Ok(profile)
    }
}

/// Links an OIDC identity (issuer + subject) to a user. `authenticatable_type` is the user's
/// table.
#[model(table = "oidc_identities")]
pub struct Identity {
    pub id: i64,
    pub authenticatable_type: String,
    pub authenticatable_id: String,
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub claims: Option<Json<Value>>,
    #[serde(skip)]
    pub id_token: Option<String>,
    #[serde(skip)]
    pub access_token: Option<Encrypted<String>>,
    #[serde(skip)]
    pub refresh_token: Option<Encrypted<String>>,
    pub expires_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// A user model identities can link to: an `i64` key and an `email` column.
pub trait OidcUser: Model + Authenticatable<Id = i64> {}

impl<U: Model + Authenticatable<Id = i64>> OidcUser for U {}

async fn user_by<U: OidcUser>(
    column: &str,
    value: impl Into<laravel::db::Value<'static>>,
) -> laravel::Result<Option<U>> {
    laravel::db::table(U::META.table)
        .filter(col(column).eq(value.into()))
        .first::<U>()
        .await
}

/// Dispatched after a user signed in through OIDC.
#[derive(Debug, Clone)]
pub struct UserAuthenticated {
    pub user_id: i64,
    pub identity: Identity,
}

/// Dispatched after `auto_create` made a user for a new identity.
#[derive(Debug, Clone)]
pub struct UserCreated {
    pub user_id: i64,
    pub profile: social::User,
}

/// The user linked to the identity `issuer` + `subject`, `None` when none is.
///
/// # Errors
///
/// Fails when a query fails.
pub async fn find<U: OidcUser>(issuer: &str, subject: &str) -> laravel::Result<Option<U>> {
    let Some(identity) = Identity::query()
        .filter(
            Identity::issuer.eq(issuer.to_owned())
                & Identity::subject.eq(subject.to_owned())
                & Identity::authenticatable_type.eq(U::META.table),
        )
        .first()
        .await?
    else {
        return Ok(None);
    };
    let Ok(id) = identity.authenticatable_id.parse::<i64>() else {
        return Ok(None);
    };
    user_by::<U>(U::META.key.name(), id).await
}

/// Finds the user of a profile from `issuer`: the linked identity first, then a user whose email
/// the provider verified, then (with `auto_create`) a new one, dispatching [`UserCreated`].
///
/// # Errors
///
/// Fails when a query, `auto_create` or an event listener fails.
pub async fn resolve<U: OidcUser>(
    issuer: &str,
    profile: &social::User,
) -> laravel::Result<Option<U>> {
    if let Some(user) = find::<U>(issuer, &profile.id).await? {
        return Ok(Some(user));
    }
    // ponytail: only provider-verified emails link accounts (filament-oidc trusted any email).
    if let Some(email) = profile.verified_email()
        && let Some(user) = user_by::<U>("email", email.to_owned()).await?
    {
        return Ok(Some(user));
    }
    let Some(create) = login_config::<U>().create_user else {
        return Ok(None);
    };
    let user = create(profile.clone()).await?;
    if let Some(user) = &user {
        laravel::event::dispatch(UserCreated {
            user_id: user.auth_id(),
            profile: profile.clone(),
        })
        .await?;
    }
    Ok(user)
}

/// Creates or updates the identity of `profile` from `issuer` for `user`, with its claims and
/// tokens (the access and refresh tokens encrypted).
///
/// # Errors
///
/// Fails when a query fails.
pub async fn link<U: OidcUser>(
    user: &U,
    issuer: &str,
    profile: &social::User,
) -> laravel::Result<Identity> {
    let email = profile.email.as_ref().map(|e| e.address.clone());
    let access = Some(profile.token.access.clone()).filter(|t| !t.is_empty());
    let refresh = profile.token.refresh.clone().filter(|t| !t.is_empty());
    let claims = Some(Json(profile.raw.clone())).filter(|c| !c.0.is_null());
    let mine = Identity::issuer.eq(issuer.to_owned()) & Identity::subject.eq(profile.id.clone());
    let updated = Identity::query()
        .filter(mine.clone())
        .update()
        .authenticatable_type(U::META.table.to_owned())
        .authenticatable_id(user.auth_id().to_string())
        .email(email.clone())
        .name(profile.name.clone())
        .claims(claims.clone())
        .access_token(access.clone())
        .refresh_token(refresh.clone())
        .expires_at(profile.token.expires_at)
        .await?;
    if updated == 0 {
        return create!(Identity {
            authenticatable_type: U::META.table.to_owned(),
            authenticatable_id: user.auth_id().to_string(),
            issuer: issuer.to_owned(),
            subject: profile.id.clone(),
            email,
            name: profile.name.clone(),
            claims,
            access_token: access,
            refresh_token: refresh,
            expires_at: profile.token.expires_at,
        })
        .await;
    }
    Identity::query()
        .filter(mine)
        .first()
        .await?
        .ok_or_else(|| laravel::abort(404))
}

/// The identities linked to a user.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn identities<U: OidcUser>(user: &U) -> laravel::Result<Vec<Identity>> {
    Identity::query()
        .filter(
            Identity::authenticatable_type.eq(U::META.table)
                & Identity::authenticatable_id.eq(user.auth_id().to_string()),
        )
        .order_by(Identity::id)
        .get()
        .await
}

type CreateFn<U> = Arc<
    dyn Fn(social::User) -> Pin<Box<dyn Future<Output = laravel::Result<Option<U>>> + Send>>
        + Send
        + Sync,
>;
type AllowFn<U> = Arc<dyn Fn(&U) -> bool + Send + Sync>;

/// The login options for users of type `U`, set on [`OidcServiceProvider`].
pub struct OidcLogin<U> {
    /// Creates a user for an unknown identity (PHP's `auto_create_users`); `None` = no.
    pub create_user: Option<CreateFn<U>>,
    /// Refuses a resolved user; `None` allows everyone.
    pub allow: Option<AllowFn<U>>,
    /// Where a login lands without an intended URL, default `/dashboard`.
    pub home: String,
    /// Where a refused login goes back, default `/login`, with the reason flashed under `status`.
    pub login_url: String,
    /// After logout, end the provider session too (its `end_session_endpoint`) and come back to
    /// this path; `None` = only log out locally and go to `/`.
    pub logout_from_idp: Option<String>,
}

impl<U> Clone for OidcLogin<U> {
    fn clone(&self) -> Self {
        Self {
            create_user: self.create_user.clone(),
            allow: self.allow.clone(),
            home: self.home.clone(),
            login_url: self.login_url.clone(),
            logout_from_idp: self.logout_from_idp.clone(),
        }
    }
}

impl<U> Default for OidcLogin<U> {
    fn default() -> Self {
        Self {
            create_user: None,
            allow: None,
            home: "/dashboard".to_owned(),
            login_url: "/login".to_owned(),
            logout_from_idp: None,
        }
    }
}

fn login_config<U: OidcUser>() -> OidcLogin<U> {
    laravel::config::config()
        .get::<OidcLogin<U>>()
        .cloned()
        .unwrap_or_default()
}

/// Flashed under `status` when a login is refused.
pub const MESSAGE_FAILED: &str = "We couldn't sign you in with your identity provider.";
pub const MESSAGE_NOT_REGISTERED: &str = "No account matches that identity.";
pub const MESSAGE_FORBIDDEN: &str = "You can't access this application.";

/// `GET /auth/oidc/redirect`: sends the user to the provider.
///
/// # Errors
///
/// As [`discovered`].
pub async fn redirect() -> laravel::Result<Redirect> {
    discovered().await?;
    social::redirect(PROVIDER)
}

/// `GET /auth/oidc/callback`: resolves and links the identity, logs the user in, dispatches
/// [`UserAuthenticated`] and redirects to the intended URL or `home`. A refused login goes to
/// `login_url` with the reason flashed.
///
/// # Errors
///
/// As [`discovered`], or a database, session or listener failure.
pub async fn callback<U: OidcUser>(auth: Auth<U>, session: Session) -> laravel::Result<Redirect> {
    let issuer = discovered().await?.issuer;
    let options = login_config::<U>();
    let fail = |message: &str| {
        session.flash("status", message);
        Ok(Redirect::to(options.login_url.clone()))
    };
    let profile = match social::user(PROVIDER).await {
        Ok(profile) => profile,
        Err(social::Error::Denied | social::Error::InvalidState | social::Error::Provider(_)) => {
            return fail(MESSAGE_FAILED);
        }
        Err(e) => return Err(e.into()),
    };
    let Some(user) = resolve::<U>(&issuer, &profile).await? else {
        return fail(MESSAGE_NOT_REGISTERED);
    };
    if options.allow.as_ref().is_some_and(|allow| !allow(&user)) {
        return fail(MESSAGE_FORBIDDEN);
    }
    let identity = link(&user, &issuer, &profile).await?;
    auth.login(&user).remember(true).await?;
    laravel::event::dispatch(UserAuthenticated {
        user_id: user.auth_id(),
        identity,
    })
    .await?;
    let to = session
        .pull::<String>("url.intended")
        .unwrap_or_else(|| options.home.clone());
    Ok(Redirect::to(to))
}

/// `POST /auth/oidc/logout`: logs the user out and, with `logout_from_idp`, ends the provider
/// session too.
///
/// # Errors
///
/// When logging out fails.
pub async fn logout<U: OidcUser>(auth: Auth<U>) -> laravel::Result<Redirect> {
    auth.logout().await?;
    let Some(after) = login_config::<U>().logout_from_idp else {
        return Ok(Redirect::to("/"));
    };
    let config = config();
    let Some(end) = config
        .discovery
        .get()
        .and_then(|d| d.end_session_endpoint.clone())
    else {
        return Ok(Redirect::to(after));
    };
    let back = if after.starts_with("http://") || after.starts_with("https://") {
        after
    } else {
        laravel::url::to(&after)
    };
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &config.client_id)
        .append_pair("post_logout_redirect_uri", &back)
        .finish();
    Ok(Redirect::to(format!("{end}?{query}")))
}

/// Registers the `oidc` provider, the `oidc_identities` migration and the login options for
/// users of type `U`. Add the routes to your `web` group:
///
/// ```ignore
/// route.get("/auth/oidc/redirect", laravel_rust_oidc::redirect);
/// route.get("/auth/oidc/callback", laravel_rust_oidc::callback::<User>);
/// route.post("/auth/oidc/logout", laravel_rust_oidc::logout::<User>);
/// ```
pub struct OidcServiceProvider<U> {
    login: OidcLogin<U>,
    field_mappings: BTreeMap<String, String>,
    discovery: Option<Discovery>,
    _user: PhantomData<fn() -> U>,
}

impl<U: OidcUser> Default for OidcServiceProvider<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: OidcUser> OidcServiceProvider<U> {
    #[must_use]
    pub fn new() -> Self {
        Self {
            login: OidcLogin::default(),
            field_mappings: BTreeMap::new(),
            discovery: None,
            _user: PhantomData,
        }
    }

    /// Creates users for unknown identities with `create`.
    #[must_use]
    pub fn auto_create<F, Fut>(mut self, create: F) -> Self
    where
        F: Fn(social::User) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<Option<U>>> + Send + 'static,
    {
        self.login.create_user = Some(Arc::new(move |profile| Box::pin(create(profile))));
        self
    }

    /// Refuses resolved users for whom `allow` is false.
    #[must_use]
    pub fn allow(mut self, allow: impl Fn(&U) -> bool + Send + Sync + 'static) -> Self {
        self.login.allow = Some(Arc::new(allow));
        self
    }

    /// Where a login lands without an intended URL.
    #[must_use]
    pub fn home(mut self, home: impl Into<String>) -> Self {
        self.login.home = home.into();
        self
    }

    /// Where a refused login goes back.
    #[must_use]
    pub fn login_url(mut self, url: impl Into<String>) -> Self {
        self.login.login_url = url.into();
        self
    }

    /// Ends the provider session on logout, coming back to `after`.
    #[must_use]
    pub fn logout_from_idp(mut self, after: impl Into<String>) -> Self {
        self.login.logout_from_idp = Some(after.into());
        self
    }

    /// Reads profile `field` (`id`, `nickname`, `name`, `email`, `avatar`) from `claim`.
    #[must_use]
    pub fn field_mapping(mut self, field: impl Into<String>, claim: impl Into<String>) -> Self {
        self.field_mappings.insert(field.into(), claim.into());
        self
    }

    /// Pins the discovery document instead of fetching it.
    #[must_use]
    pub fn discovery(mut self, discovery: Discovery) -> Self {
        self.discovery = Some(discovery);
        self
    }
}

impl<U: OidcUser> ServiceProvider for OidcServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        let discovery = Arc::new(OnceLock::new());
        if let Some(pinned) = &self.discovery {
            let _ = discovery.set(pinned.clone());
        }
        config.set(OidcConfig {
            issuer_url: env.get("OIDC_ISSUER_URL").unwrap_or_default(),
            client_id: env.get("OIDC_CLIENT_ID").unwrap_or_default(),
            allow_insecure: env.get("OIDC_ALLOW_INSECURE_URLS").unwrap_or(false),
            field_mappings: self.field_mappings.clone(),
            discovery,
        });
        config.set(self.login.clone());
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
        app.social().extend(PROVIDER, |config: &Config| {
            let oidc = config.get::<OidcConfig>().cloned().unwrap_or_default();
            OidcDriver {
                discovery: oidc.discovery,
                field_mappings: oidc.field_mappings,
            }
        });
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");
