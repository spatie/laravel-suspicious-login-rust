use laravel::{
    Application,
    auth::{Auth, Authenticatable, RememberToken},
    config::database::ConnectionConfig,
    db,
    foundation::ApplicationBuilder,
    hash::PasswordHash,
    model::{self, create, model},
};
use spatie_suspicious_login::{LoginUser, migrate};

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

impl LoginUser for User {
    fn suspicious_login_email(&self) -> Option<&str> {
        Some(&self.email)
    }
}

pub fn builder() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_config(|config, _| {
            let mut connection = ConnectionConfig::new("sqlite::memory:");
            connection.max_connections = 1;
            config.database.default = "test".into();
            config.database.add_connection("test", connection.clone());
            config.database.add_connection("security", connection);
            config.queue.default = "sync".into();
            config
                .queue
                .add_connection("security", laravel::config::queue::ConnectionConfig::Sync);
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|routing, _| {
            routing.web(|routes| {
                routes.get("/me", |auth: Auth<User>| async move {
                    Ok::<_, laravel::Error>(auth.user().await?.map_or("guest".into(), |u| u.email))
                });
            });
        })
        .booted(|_| async {
            db::transaction(async |tx| migrate(tx).await).await?;
            db::default_connection()?
                .schema()
                .create("users", |table| {
                    table.id();
                    table.string("email").unique();
                    table.string("password");
                    table.remember_token();
                })
                .await?;
            create!(User {
                email: "reader@example.test",
                password: "secret-password"
            })
            .await?;
            create!(User {
                email: "other@example.test",
                password: "secret-password"
            })
            .await?;
            Ok(())
        })
}
