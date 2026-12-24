//! Standardised API errors. Internal database details are logged, never returned.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use guard_core::ApiErrorBody;
use guard_db::DbError;
use serde_json::{json, Value};

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
    pub details: Option<Value>,
}

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }
    pub fn details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
    pub fn bad_request(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }
    pub fn unauthorized(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code, message)
    }
    pub fn forbidden(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, message)
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }
    pub fn conflict(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }
    pub fn too_many(message: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", message)
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", message)
    }
    pub fn plan_required(feature: &str) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "plan_required",
            format!("{feature} requires a higher plan. Upgrade with Quadton to enable it."),
        )
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ApiErrorBody {
            error: guard_core::ApiErrorDetail {
                code: self.code,
                message: self.message,
                details: self.details,
            },
        };
        (self.status, Json(body)).into_response()
    }
}

impl From<DbError> for ApiError {
    fn from(err: DbError) -> Self {
        match err {
            DbError::NotFound => ApiError::not_found("Resource not found."),
            DbError::Validation(m) => ApiError::bad_request("validation_failed", m),
            DbError::Migrate(e) => {
                tracing::error!(error = %e, "migration error");
                ApiError::internal("The service is starting up. Try again shortly.")
            }
            DbError::Sqlx(e) => {
                tracing::error!(error = %e, "database error");
                ApiError::internal("An internal database error occurred.")
            }
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        tracing::error!(error = %err, "database error");
        ApiError::internal("An internal database error occurred.")
    }
}

/// Small helper to parse a JSON body with a clear validation error.
pub fn bad_json(detail: Value) -> ApiError {
    ApiError::bad_request("invalid_request", "The request could not be processed.").details(detail)
}

pub fn ensure(condition: bool, code: &str, message: &str) -> ApiResult<()> {
    if condition {
        Ok(())
    } else {
        Err(ApiError::bad_request(code, message))
    }
}

pub fn require_confirm(value: Option<&Value>, expected: &str) -> ApiResult<()> {
    let ok = value
        .and_then(|v| v.as_str())
        .is_some_and(|s| s == expected);
    if ok {
        Ok(())
    } else {
        Err(ApiError::bad_request(
            "confirmation_required",
            format!(
                "Destructive action requires confirmation: send {{\"confirm\":\"{expected}\"}}."
            ),
        ))
    }
}

#[allow(dead_code)]
pub fn example_error(code: &str, message: &str) -> Value {
    json!({ "error": { "code": code, "message": message } })
}
