//! Wire protocol shared by the Detectline Messenger client (`dlm`) and relay (`dlm-relay`).
//!
//! Everything the relay and the client say to each other is defined here: the messages, how they
//! are padded into frames, account IDs and the exact bytes that get signed. Keeping it in one crate
//! means the two sides can't drift apart.

pub mod encoding;
pub mod frame;
pub mod id;
pub mod msg;
pub mod sign;

pub use frame::{decode_frame, encode_frame, FrameError};
pub use id::{AccountId, IdError};
pub use msg::{Bundle, ClientMsg, ErrorCode, OneTimeKey, ServerMsg};

/// Bumped whenever the wire format changes in a way older peers can't understand.
pub const PROTOCOL_VERSION: u16 = 1;

/// Every frame is padded to a multiple of this many bytes, so its size says little about its content.
pub const PAD_BLOCK: usize = 1024;

/// The largest frame either side accepts, padding included.
pub const MAX_FRAME: usize = 64 * 1024;

/// The largest end-to-end ciphertext a client may send in one message (base64, as sent).
pub const MAX_CIPHERTEXT: usize = 48 * 1024;

/// The most one-time keys a client may publish at once.
pub const MAX_ONE_TIME_KEYS: usize = 100;
