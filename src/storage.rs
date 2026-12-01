use std::future::Future;

use laravel::db::{AnyTransaction, Builder, col};
use laravel::model::{Model, model};

use crate::LoginAttempt;

/// A native model selected at provider registration. Custom implementations can add fields,
/// lifecycle hooks, table and connection options using `#[model]` as usual.
pub trait AttemptModel: Model<Key = String> {
    /// Insert through the native model create builder, including application hooks/defaults.
    ///
    /// # Errors
    /// Propagates serialization, database and model-hook failures.
    fn insert_attempt(attempt: &LoginAttempt)
    -> impl Future<Output = laravel::Result<Self>> + Send;
    /// Persist a block through the native model update, preserving lifecycle hooks.
    ///
    /// # Errors
    /// Propagates database and model-hook failures.
    fn mark_blocked(&mut self) -> impl Future<Output = laravel::Result<()>> + Send;
    /// Return the native model query, preserving its connection and table.
    fn attempts_query() -> Builder<Self>;
    /// Read the observation from the model, including persisted blocked status.
    ///
    /// # Errors
    /// Returns an error if the stored observation cannot be decoded.
    fn attempt(&self) -> laravel::Result<LoginAttempt>;
}

/// Default native model. The indexed columns support history and pruning; the full record
/// is serialized in `data`. Use a custom `AttemptModel` to add your own columns or connection.
#[model(table = "suspicious_login_attempts")]
pub struct AttemptRecord {
    /// Attempt key.
    pub id: String,
    /// Account type.
    pub user_type: String,
    /// Account key if known.
    pub user_id: Option<String>,
    /// Non-secret login identifier.
    pub identifier: Option<String>,
    /// Whether authentication succeeded.
    pub successful: bool,
    /// Whether policy rejected the authenticated session.
    pub blocked: bool,
    /// Observation timestamp in Unix seconds; not a model-managed timestamp.
    pub observed_at: i64,
    /// Serialized observation.
    pub data: String,
}

impl AttemptModel for AttemptRecord {
    async fn insert_attempt(attempt: &LoginAttempt) -> laravel::Result<Self> {
        Self::create()
            .id(&attempt.id)
            .user_type(&attempt.user_type)
            .user_id(attempt.user_id.clone())
            .identifier(attempt.identifier.clone())
            .successful(attempt.successful)
            .blocked(attempt.blocked)
            .observed_at(attempt.created_at)
            .data(serde_json::to_string(attempt)?)
            .await
    }
    async fn mark_blocked(&mut self) -> laravel::Result<()> {
        self.update().blocked(true).await?;
        Ok(())
    }
    fn attempts_query() -> Builder<Self> {
        Self::query()
    }
    fn attempt(&self) -> laravel::Result<LoginAttempt> {
        let mut attempt: LoginAttempt = serde_json::from_str(&self.data)?;
        attempt.blocked = self.blocked;
        Ok(attempt)
    }
}

/// Create the default history schema from an application-owned migration.
///
/// # Errors
/// Propagates schema creation failures, including an existing table.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    migrate_table(tx, "suspicious_login_attempts").await
}

/// Create the required columns for a custom model. Applications may add extra columns in
/// their migration. Run it on the model's selected connection, never automatically on boot.
///
/// # Errors
/// Propagates schema creation failures, including an existing table.
pub async fn migrate_table(tx: &mut AnyTransaction<'_>, table: &str) -> laravel::Result<()> {
    tx.schema()
        .create(table, |table| {
            table.string("id").primary();
            table.string("user_type");
            table.string("user_id").nullable();
            table.string("identifier").nullable();
            table.boolean("successful");
            table.boolean("blocked");
            table.big_integer("observed_at").index();
            table.text("data");
            table.index(["user_type", "user_id", "observed_at"]);
            table.index(["successful", "observed_at"]);
        })
        .await?;
    Ok(())
}

pub(crate) async fn history<M: AttemptModel>(
    attempt: &LoginAttempt,
) -> laravel::Result<Vec<LoginAttempt>> {
    let records = M::attempts_query()
        .use_write_connection()
        .filter(col("id").ne(&attempt.id))
        .filter(col("observed_at").le(attempt.created_at))
        .filter(col("user_type").eq(&attempt.user_type))
        .filter(col("user_id").eq(attempt.user_id.as_deref()))
        .order_by(col("observed_at").asc())
        .order_by(col("id").asc())
        .get()
        .await?;
    records.iter().map(M::attempt).collect()
}

pub(crate) async fn failures<M: AttemptModel>(
    attempt: &LoginAttempt,
    seconds: i64,
) -> laravel::Result<Vec<LoginAttempt>> {
    let records = M::attempts_query()
        .use_write_connection()
        .filter(col("successful").eq(false))
        .filter(col("observed_at").ge(attempt.created_at.saturating_sub(seconds)))
        .filter(col("observed_at").le(attempt.created_at))
        .get()
        .await?;
    records.iter().map(M::attempt).collect()
}
