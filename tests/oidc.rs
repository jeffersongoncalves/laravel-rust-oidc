use laravel::auth::social::{self, SocialFake};
use laravel::auth::{Authenticatable, Authenticated, RememberToken};
use laravel::config::Env;
use laravel::hash::PasswordHash;
use laravel::http::client;
use laravel::model::{self, create, model};
use laravel::testing::prelude::*;
use laravel_rust_oidc::{
    Discovery, OidcServiceProvider, UserAuthenticated, UserCreated, callback, discover, find,
    identities, logout, redirect,
};
use serde_json::json;

const IDP: &str = "https://idp.test";

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: Option<PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

async fn dashboard(user: Authenticated<User>) -> String {
    format!("hi {}", user.id)
}

fn pinned() -> Discovery {
    Discovery {
        issuer: IDP.to_owned(),
        authorization_endpoint: format!("{IDP}/authorize"),
        token_endpoint: format!("{IDP}/token"),
        userinfo_endpoint: format!("{IDP}/userinfo"),
        end_session_endpoint: Some(format!("{IDP}/logout")),
    }
}

fn new_app(db: &str, provider: OidcServiceProvider<User>) -> Application {
    let database = format!("sqlite://target/oidc-{db}.sqlite?mode=rwc");
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            ("APP_URL", "http://localhost"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("SESSION_DRIVER", "memory"),
            ("DB_CONNECTION", "primary"),
            ("DATABASE_URL", database.as_str()),
            ("OIDC_ISSUER_URL", IDP),
            ("OIDC_CLIENT_ID", "app"),
            ("OIDC_CLIENT_SECRET", "secret"),
        ]))
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|route, _| {
            route.web(|route| {
                route.get("/auth/oidc/redirect", redirect);
                route.get("/auth/oidc/callback", callback::<User>);
                route.post("/auth/oidc/logout", logout::<User>);
                route.get("/dashboard", dashboard);
            });
        })
        .refresh_database()
        .create()
}

async fn users_table(app: &Application) -> laravel::Result<()> {
    app.scope(async || {
        laravel::db::default_connection()?
            .schema()
            .create("users", |table| {
                table.id();
                table.string("name");
                table.string("email").unique();
                table.string("password").nullable();
                table.remember_token();
            })
            .await
    })
    .await
}

async fn fake(app: &Application, email: &str) -> SocialFake {
    app.scope(async || {
        social::fake().with(
            "oidc",
            social::User::fake("sub-1")
                .name("Ana")
                .verified_email(email)
                .raw(json!({ "sub": "sub-1", "groups": ["admins"] })),
        )
    })
    .await
}

#[tokio::test]
async fn discover_refuses_insecure_and_foreign_issuers() -> laravel::Result<()> {
    new_app("discover", OidcServiceProvider::new())
        .scope(async || {
            let doc = |issuer: &str| {
                json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{issuer}/authorize"),
                    "token_endpoint": format!("{issuer}/token"),
                    "userinfo_endpoint": format!("{issuer}/userinfo"),
                })
            };
            let _http = client::fake()
                .with("idp.test/*", doc(IDP))
                .with("other.test/*", doc(IDP))
                .with("plain.test/*", doc("http://plain.test"));
            assert!(
                discover("http://plain.test", false).await.is_err(),
                "http accepted"
            );
            assert!(discover("http://plain.test", true).await.is_ok());
            let found = discover("https://idp.test/", false).await?;
            assert_eq!(found.token_endpoint, "https://idp.test/token");
            assert!(
                discover("https://other.test", false).await.is_err(),
                "foreign issuer accepted"
            );
            Ok(())
        })
        .await
}

#[tokio::test]
async fn login_creates_links_and_logs_out() -> laravel::Result<()> {
    let app = new_app(
        "login",
        OidcServiceProvider::new()
            .discovery(pinned())
            .auto_create(|profile: social::User| async move {
                let email = profile.verified_email().unwrap_or_default().to_owned();
                Ok(Some(
                    create!(User {
                        name: profile.name.unwrap_or_default(),
                        email: email,
                    })
                    .await?,
                ))
            })
            .logout_from_idp("/"),
    );
    users_table(&app).await?;
    let events = app.scope(async || laravel::event::fake()).await;

    let social = fake(&app, "ana@example.com").await;
    let login = app.get("/auth/oidc/callback").await;
    login.assert_redirect_to("/dashboard");
    drop(social);
    app.get("/dashboard")
        .with_cookies_from(&login)
        .await
        .assert_ok();
    events.assert_dispatched_where::<UserCreated>(|e| e.profile.id == "sub-1");
    events.assert_dispatched_where::<UserAuthenticated>(|e| e.identity.subject == "sub-1");

    app.scope(async || {
        let user = find::<User>(IDP, "sub-1").await?.expect("linked");
        assert_eq!(user.email, "ana@example.com");
        let ids = identities(&user).await?;
        assert_eq!(ids.len(), 1);
        assert_eq!(
            ids[0].access_token.as_deref().map(String::as_str),
            Some("fake-token")
        );
        assert_eq!(
            ids[0].claims.as_ref().unwrap().0["groups"],
            json!(["admins"])
        );
        Ok::<(), laravel::Error>(())
    })
    .await?;

    // Same subject, new email at the provider: still the same user, no second account.
    let social = fake(&app, "ana@new.example.com").await;
    let again = app.get("/auth/oidc/callback").await;
    again.assert_redirect_to("/dashboard");
    drop(social);
    app.scope(async || {
        assert_eq!(User::query().count().await?, 1);
        Ok::<(), laravel::Error>(())
    })
    .await?;

    let out = app
        .post("/auth/oidc/logout")
        .with_cookies_from(&again)
        .await;
    let location = out.headers()["location"].to_str().unwrap().to_owned();
    assert!(
        location.starts_with("https://idp.test/logout?"),
        "{location}"
    );
    assert!(location.contains("client_id=app"), "{location}");
    Ok(())
}

#[tokio::test]
async fn unknown_identity_without_auto_create() -> laravel::Result<()> {
    let app = new_app("unknown", OidcServiceProvider::new().discovery(pinned()));
    users_table(&app).await?;
    let social = fake(&app, "x@example.com").await;
    app.get("/auth/oidc/callback")
        .await
        .assert_redirect_to("/login");
    drop(social);
    let _denied = app.scope(async || social::fake().denied("oidc")).await;
    app.get("/auth/oidc/callback")
        .await
        .assert_redirect_to("/login");
    Ok(())
}
