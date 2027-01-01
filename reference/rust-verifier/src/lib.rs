//! Independent reference verifier for the Bedstone v0.3 protocol, written from `specs/v0.3.md`.
//! Section numbers in comments refer to that document.

pub mod bundle;
pub mod changes;
pub mod checkpoint;
pub mod crypto;
pub mod error;
pub mod explain;
pub mod fields;
pub mod gates;
pub mod history;
pub mod jcs;
pub mod json;
pub mod manifest;
pub mod policy;
pub mod state;
pub mod timeline;
pub mod vector;
pub mod verify;
pub mod webauthn;

pub use bundle::{Bundle, Replica, apply_delta, verify_bundle};
pub use changes::{changes, policy_matches_source};
pub use checkpoint::verify_checkpoint;
pub use error::{Class, Code, Error, Result};
pub use explain::explain;
pub use gates::evaluate_stage_gates;
pub use history::{blame, diff};
pub use manifest::Manifest;
pub use state::State;
pub use timeline::timeline;
pub use verify::{verify_candidate, verify_repository};
