//! Refusal classes: the macOS helper's words (docs/design/macos-setup-helper.md §8).

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// A mutating verb without root.
    Denied,
    /// The target exists and the helper did not create it, or it is disabled.
    Exists,
    /// No operator UID, or not the receipt's operator.
    OperatorMismatch,
    /// The caller's account cannot be an operator, or the program file is wrong.
    CallerRefused,
    InvalidRequest,
    /// `agents.prepare` has not completed, or the package's group is missing.
    NotInstalled,
    /// A drop-in, the receipt or an account no longer matches what the helper recorded.
    Tampered,
    /// The receipt has a schema this helper does not know.
    HelperTooOld,
    /// Another helper run holds the lock.
    Busy,
    Internal,
}

impl Refusal {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Denied => "denied",
            Self::Exists => "exists",
            Self::OperatorMismatch => "operator_mismatch",
            Self::CallerRefused => "caller_refused",
            Self::InvalidRequest => "invalid_request",
            Self::NotInstalled => "not_installed",
            Self::Tampered => "tampered",
            Self::HelperTooOld => "helper_too_old",
            Self::Busy => "busy",
            Self::Internal => "internal",
        }
    }

    pub fn because(self, message: impl Into<String>) -> Error {
        Error {
            refusal: self,
            message: message.into(),
        }
    }
}

/// The class goes to the caller; the message only to stderr.
#[derive(Debug)]
pub struct Error {
    pub refusal: Refusal,
    pub message: String,
}

impl Error {
    /// The same refusal, with what to do about it.
    pub fn adding(mut self, text: &str) -> Self {
        self.message = format!("{}; {text}", self.message);
        self
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// `map_err` helper for I/O failures: class `internal`, with the operation named.
pub fn io(what: impl std::fmt::Display) -> impl FnOnce(std::io::Error) -> Error {
    move |error| Refusal::Internal.because(format!("{what}: {error}"))
}
