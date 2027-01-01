use std::fmt;

use serde_json::{Map, Value, json};

/// What kind of statement an error code makes (§1.3, §20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// The artifact is invalid in this repository.
    ProtocolRejection,
    /// The verifier lacks something it needs in order to decide.
    EvidenceMissing,
    /// A statement about a bundle or a host's tables, not about an artifact.
    SyncIntegrity,
    /// This runtime cannot evaluate the artifact.
    Environment,
    /// A host will not take the artifact now.
    HostRefusal,
}

macro_rules! codes {
    ($($name:ident => $class:ident,)*) => {
        /// The closed set of error codes (§20).
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Code { $($name,)* }

        impl Code {
            pub const ALL: &'static [Code] = &[$(Code::$name,)*];

            pub fn class(self) -> Class {
                match self { $(Code::$name => Class::$class,)* }
            }
        }
    };
}

codes! {
    InvalidManifest => ProtocolRejection,
    DigestMismatch => ProtocolRejection,
    BindingMismatch => ProtocolRejection,
    SignatureInvalid => ProtocolRejection,
    DuplicateArtifact => ProtocolRejection,
    PolicyRefStale => ProtocolRejection,
    HeadMismatch => ProtocolRejection,
    ClockSkew => ProtocolRejection,
    RefModeMismatch => ProtocolRejection,
    InsufficientRole => ProtocolRejection,
    KeyExpired => ProtocolRejection,
    KeyRevoked => ProtocolRejection,
    KeyTypeNotAllowed => ProtocolRejection,
    UserVerificationRequired => ProtocolRejection,
    DeviceBoundKeyRequired => ProtocolRejection,
    QuorumNotMet => ProtocolRejection,
    DelegationInvalid => ProtocolRejection,
    DelegationExpired => ProtocolRejection,
    DelegationRevoked => ProtocolRejection,
    DelegationScopeExceeded => ProtocolRejection,
    ReferenceUnresolved => EvidenceMissing,
    BlobUnavailable => EvidenceMissing,
    CheckpointRequired => EvidenceMissing,
    NotFound => EvidenceMissing,
    CursorStale => SyncIntegrity,
    BundleTruncated => SyncIntegrity,
    CorruptProjection => SyncIntegrity,
    UnsupportedAlgorithm => Environment,
    Unauthorized => HostRefusal,
    Forbidden => HostRefusal,
    StageCollected => HostRefusal,
    RepositoryErased => HostRefusal,
    PayloadTooLarge => HostRefusal,
    RateLimited => HostRefusal,
    CapacityExceeded => HostRefusal,
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// A typed failure. `message` is for people; `detail` holds the members §20 names.
#[derive(Clone, Debug, PartialEq)]
pub struct Error {
    pub code: Code,
    pub message: String,
    pub detail: Map<String, Value>,
}

impl Error {
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: Map::new(),
        }
    }

    pub fn with(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.detail.insert(name.to_owned(), value.into());
        self
    }

    /// The `expected` form of a failed conformance vector: the code and its normative detail.
    pub fn to_json(&self) -> Value {
        let mut out = json!({"ok": false, "errorCode": self.code.to_string()});
        for (name, value) in &self.detail {
            out[name] = value.clone();
        }
        out
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub fn err<T>(code: Code, message: impl Into<String>) -> Result<T> {
    Err(Error::new(code, message))
}

/// Fails with `code` unless `condition` holds.
pub fn ensure(condition: bool, code: Code, message: &str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        err(code, message)
    }
}

/// Fails with `InvalidManifest` unless `condition` holds.
pub fn valid(condition: bool, message: &str) -> Result<()> {
    ensure(condition, Code::InvalidManifest, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thirty_five_codes_in_their_classes() {
        let count = |class| Code::ALL.iter().filter(|c| c.class() == class).count();
        assert_eq!(Code::ALL.len(), 35);
        assert_eq!(count(Class::ProtocolRejection), 20);
        assert_eq!(count(Class::EvidenceMissing), 4);
        assert_eq!(count(Class::SyncIntegrity), 3);
        assert_eq!(count(Class::Environment), 1);
        assert_eq!(count(Class::HostRefusal), 7);
    }
}
