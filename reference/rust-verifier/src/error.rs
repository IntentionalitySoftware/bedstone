use std::fmt;

use serde_json::Value;

/// The closed set of protocol error codes (`$defs.BedstoneErrorCode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    SelfAuthorization,
    InsufficientRole,
    BindingMismatch,
    UserVerificationRequired,
    DeviceBoundKeyRequired,
    KeyExpired,
    KeyRevoked,
    QuorumNotMet,
    HeadMismatch,
    DigestMismatch,
    InvalidManifest,
    CorruptProjection,
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// A gate that blocked a promotion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnmetGate {
    pub scope: String,
    pub required: u64,
    pub achieved: u64,
    pub distinct_from_author: bool,
}

/// Structured context attached to a gated `QuorumNotMet`.
#[derive(Clone, Debug, PartialEq)]
pub struct PromotionBlock {
    pub stage_digest: String,
    pub evaluated_policy: String,
    pub unmet_gates: Vec<UnmetGate>,
    pub next_actions: Vec<Value>,
}

/// A fail-closed verification failure.
#[derive(Clone, Debug, PartialEq)]
pub struct Error {
    pub code: Code,
    pub message: String,
    pub promotion: Option<Box<PromotionBlock>>,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub fn err<T>(code: Code, message: impl Into<String>) -> Result<T> {
    Err(Error {
        code,
        message: message.into(),
        promotion: None,
    })
}

/// Fails with `code` unless `condition` holds.
pub fn ensure(condition: bool, code: Code, message: impl Into<String>) -> Result<()> {
    if condition {
        Ok(())
    } else {
        err(code, message)
    }
}
