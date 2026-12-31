//! Independent reference verifier for the Bedstone v0.2 protocol.

pub mod bundle;
pub mod checkpoint;
pub mod diff;
pub mod digest;
pub mod error;
pub mod explain;
pub mod gates;
pub mod jcs;
mod json_inspect;
pub mod keys;
pub mod manifest;
pub mod signature;
pub mod state;
pub mod vector;

pub use bundle::Bundle;
pub use checkpoint::{verify_checkpoint, verify_state_extends_pin};
pub use error::{Code, Error, Result};
pub use explain::{ExplainInput, explain};
pub use gates::evaluate_stage_gates;
pub use state::{Mode, State, verify_repository};
