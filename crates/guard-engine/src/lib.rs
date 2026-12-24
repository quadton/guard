//! Guard security intelligence engine.
//!
//! Every detector is a pure, deterministic function over typed inputs. The bot
//! owns the small stateful trackers (join windows, message history, audit
//! action counters) and feeds them to these evaluators. This keeps detection
//! logic fully unit-testable without Discord, a database or the network.

pub mod antibot;
pub mod automation;
pub mod automod;
pub mod captcha;
pub mod impersonation;
pub mod incidents;
pub mod intel;
pub mod moderation;
pub mod nuke;
pub mod phishing;
pub mod raid;
pub mod risk;
pub mod spam;
pub mod text;
pub mod url;
pub mod wordlists;

pub use guard_core::{Category, Detection, Evidence, ResponseAction, RiskBand, Severity};
