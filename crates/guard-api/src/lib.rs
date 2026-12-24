//! Guard API library: the router is exported so integration tests can mount it
//! on an ephemeral port or call it with `tower::ServiceExt::oneshot`.

pub mod ai;
pub mod auth;
pub mod discord;
pub mod error;
pub mod middleware;
pub mod routes;
pub mod state;
pub mod ws;

pub use state::{AppState, SharedState, VERSION};
