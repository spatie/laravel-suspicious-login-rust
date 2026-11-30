use std::any::type_name;

use laravel::auth::Authenticatable;
use laravel::db::{self, AnyTransaction, FromRow, col, values};

use crate::LoginAttempt;

/// Create the login history table from an application migration. Uses the selected DB driver.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("suspicious_login_attempts", |table| {
            table.string("id").primary();
            table.string("user_type");
            table.string("user_id").nullable();
            table.string("identifier").nullable();
            table.boolean("successful");
            table.boolean("trusted");
            table.big_integer("created_at").index();
            table.text("data");
            table.index(["user_type", "user_id", "trusted"]);
            table.index(["user_type", "identifier", "created_at"]);
        })
        .await?;
    Ok(())
}

#[derive(FromRow)]
struct Stored {
    data: String,
    trusted: bool,
}

impl Stored {
    fn decode(self) -> laravel::Result<LoginAttempt> {
        let mut attempt: LoginAttempt = serde_json::from_str(&self.data)?;
        attempt.trusted = self.trusted;
        Ok(attempt)
    }
}

pub(crate) async fn insert(attempt: &LoginAttempt) -> laravel::Result<()> {
    db::table("suspicious_login_attempts")
        .insert(values! {
            id: &attempt.id,
            user_type: &attempt.user_type,
            user_id: attempt.user_id.as_deref(),
            identifier: attempt.identifier.as_deref(),
            successful: attempt.successful,
            trusted: attempt.trusted,
            created_at: attempt.created_at,
            data: serde_json::to_string(attempt)?,
        })
        .await?;
    Ok(())
}

pub(crate) async fn trusted_history(attempt: &LoginAttempt) -> laravel::Result<Vec<LoginAttempt>> {
    let rows: Vec<Stored> = db::table("suspicious_login_attempts")
        .use_write_connection()
        .select(["data", "trusted"])
        .filter(col("user_type").eq(&attempt.user_type))
        .filter(col("user_id").eq(attempt.user_id.as_deref()))
        .filter(col("successful").eq(true))
        .filter(col("trusted").eq(true))
        .filter(col("created_at").le(attempt.created_at))
        .get()
        .await?;
    rows.into_iter().map(Stored::decode).collect()
}

pub(crate) async fn recent_failures(attempt: &LoginAttempt) -> laravel::Result<u64> {
    let Some(identifier) = &attempt.identifier else {
        return Ok(0);
    };
    db::table("suspicious_login_attempts")
        .use_write_connection()
        .filter(col("user_type").eq(&attempt.user_type))
        .filter(col("identifier").eq(identifier))
        .filter(col("successful").eq(false))
        .filter(col("created_at").ge(attempt.created_at.saturating_sub(900)))
        .filter(col("created_at").le(attempt.created_at))
        .count()
        .await
}

/// Read a user's successful history, sorted by time then ID (ties are not insertion ordered).
/// Failed attempts have no known user ID.
pub async fn attempts_for<U: Authenticatable>(id: &U::Id) -> laravel::Result<Vec<LoginAttempt>> {
    let rows: Vec<Stored> = db::table("suspicious_login_attempts")
        .use_write_connection()
        .select(["data", "trusted"])
        .filter(col("user_type").eq(type_name::<U>()))
        .filter(col("user_id").eq(serde_json::to_string(id)?))
        .order_by(col("created_at").asc())
        .order_by(col("id").asc())
        .get()
        .await?;
    rows.into_iter().map(Stored::decode).collect()
}

/// Explicitly trust a successful attempt after application-level review/verification.
///
/// Returns whether a successful attempt matched. Authorize this operation in the application;
/// never expose it as an unauthenticated endpoint. Failed credentials cannot become trusted.
pub async fn trust(id: &str) -> laravel::Result<bool> {
    Ok(db::table("suspicious_login_attempts")
        .filter(col("id").eq(id))
        .filter(col("successful").eq(true))
        .update(values! { trusted: true })
        .await?
        > 0)
}

/// Delete attempts at or before the inclusive Unix-second cutoff; returns rows removed.
pub async fn prune(cutoff: i64) -> laravel::Result<u64> {
    db::table("suspicious_login_attempts")
        .filter(col("created_at").le(cutoff))
        .delete()
        .await
}
