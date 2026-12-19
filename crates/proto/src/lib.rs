//! Wire protocol shared by the Detectline Messenger client (`dlm`) and relay (`dlm-relay`).

pub mod encoding;
pub mod frame;
pub mod id;
pub mod msg;
pub mod sign;

pub use frame::{decode_frame, encode_frame, FrameError};
pub use id::{AccountId, IdError};
pub use msg::{Bundle, ClientMsg, ErrorCode, OneTimeKey, ServerMsg};

pub const PROTOCOL_VERSION: u16 = 2;

pub const PAD_BLOCK: usize = 1024;

pub const MAX_FRAME: usize = 64 * 1024;

pub const MAX_CIPHERTEXT: usize = 48 * 1024;

pub const MAX_ONE_TIME_KEYS: usize = 100;

pub const MAX_STREAM_DATA: usize = 2048;

pub const MAX_DEVICES: usize = 5;

/// Largest encrypted file chunk, in bytes.
pub const MAX_CHUNK: usize = 32 * 1024 + 16;

/// Most chunks in one file: a little over 25 MiB.
pub const MAX_CHUNKS: usize = 820;
