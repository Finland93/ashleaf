//! Parsers for data from outside (rule 14).
//!
//! All input is hostile: lengths and version are checked before anything else.
//! The parser does no cryptography and sees no keys; it only checks the structure and returns
//! field offsets. Runs in an `isolatedProcess` service.
//!
//! Pairing messages (review 02 section 5, 04 section 3.1), the inner frame and
//! assembly of a chunked signed message (A23).

// SECURITY-REVIEW: unsafe forbidden everywhere except the JNI module; every unsafe block is marked.
#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

pub mod attest;
pub mod frame;
mod jni;
pub mod pairing;
pub mod record;
pub mod signed;

/// The only supported frame version.
pub const FRAME_VERSION: u8 = 1;

/// Parse errors. The values match the JNI return codes (as negatives). Carries no data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Length = 1,
    Version = 2,
    Role = 3,
    Kind = 4,
    Type = 5,
    Padding = 6,
    Body = 7,
    Counter = 8,
    /// The chunks of a chunked message do not form one canonical message (order, msg_id, count).
    Parts = 9,
}

impl Error {
    pub const fn jni_code(self) -> i32 {
        match self {
            Error::Length => -1,
            Error::Version => -2,
            Error::Role => -3,
            Error::Kind => -4,
            Error::Type => -5,
            Error::Padding => -6,
            Error::Body => -7,
            Error::Counter => -8,
            Error::Parts => -9,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::FRAME_VERSION;
    use crate::frame;

    #[test]
    fn supported_frame_version_is_one() {
        assert_eq!(FRAME_VERSION, 1);
        assert_eq!(frame::VERSION, FRAME_VERSION);
    }
}
