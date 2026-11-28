use thiserror::Error;

/// Failures of the sandbox service itself.
///
/// A guest that traps, runs out of fuel, or is denied a capability does not
/// produce this error. Those outcomes are returned as an [`crate::ExecuteResponse`]
/// so callers can tell a policy decision apart from a malformed request.
#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Internal(String),
}

/// Raised by a host function when the active policy refuses the call.
///
/// The string always starts with `policy denied` so both engines can classify it.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("policy denied: {0}")]
pub struct PolicyDenied(pub String);

impl From<PolicyDenied> for SandboxError {
    fn from(value: PolicyDenied) -> Self {
        SandboxError::Invalid(value.to_string())
    }
}
