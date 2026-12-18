//! Frames: how a message travels in one WebSocket binary message.
//!
//! ```text
//! | length: u32 big-endian | JSON message (length bytes) | zero padding |
//! ```
//!
//! The whole frame is padded up to a multiple of [`PAD_BLOCK`], so an observer who can see frame
//! sizes (or a relay that measures them) learns only a coarse bucket, not the length of the text.

use crate::{MAX_FRAME, PAD_BLOCK};
use serde::de::DeserializeOwned;
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame is larger than {MAX_FRAME} bytes")]
    TooLarge,
    #[error("frame is malformed")]
    Malformed,
    #[error("frame is not padded to a multiple of {PAD_BLOCK} bytes")]
    Unpadded,
    #[error("message could not be read: {0}")]
    Json(#[from] serde_json::Error),
}

/// Serializes a message and pads it into a frame.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, FrameError> {
    let json = serde_json::to_vec(msg)?;
    let used = 4 + json.len();
    let total = used.div_ceil(PAD_BLOCK) * PAD_BLOCK;
    if total > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    let mut frame = Vec::with_capacity(total);
    frame.extend_from_slice(&(json.len() as u32).to_be_bytes());
    frame.extend_from_slice(&json);
    frame.resize(total, 0);
    Ok(frame)
}

/// Reads a frame back into a message. Rejects frames that aren't padded the way the protocol says,
/// so a buggy or hostile peer can't make the other side leak sizes by answering in kind.
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<T, FrameError> {
    if frame.len() > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    if frame.is_empty() || frame.len() % PAD_BLOCK != 0 {
        return Err(FrameError::Unpadded);
    }
    let len =
        u32::from_be_bytes(frame[..4].try_into().map_err(|_| FrameError::Malformed)?) as usize;
    let body = frame.get(4..4 + len).ok_or(FrameError::Malformed)?;
    if frame[4 + len..].iter().any(|&b| b != 0) {
        return Err(FrameError::Malformed);
    }
    Ok(serde_json::from_slice(body)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::ClientMsg;

    #[test]
    fn frames_are_padded_to_the_block_size() {
        let short = encode_frame(&ClientMsg::Ping).unwrap();
        assert_eq!(short.len(), PAD_BLOCK);
        let text = "x".repeat(3000);
        let long = encode_frame(&serde_json::json!({ "t": text })).unwrap();
        assert_eq!(long.len() % PAD_BLOCK, 0);
        assert!(long.len() >= 3000);
    }

    #[test]
    fn round_trip() {
        let frame = encode_frame(&ClientMsg::Ping).unwrap();
        assert!(matches!(
            decode_frame::<ClientMsg>(&frame).unwrap(),
            ClientMsg::Ping
        ));
    }

    #[test]
    fn rejects_bad_frames() {
        let mut frame = encode_frame(&ClientMsg::Ping).unwrap();
        assert!(matches!(
            decode_frame::<ClientMsg>(&frame[..100]),
            Err(FrameError::Unpadded)
        ));
        *frame.last_mut().unwrap() = 1;
        assert!(matches!(
            decode_frame::<ClientMsg>(&frame),
            Err(FrameError::Malformed)
        ));
        let mut lying = vec![0u8; PAD_BLOCK];
        lying[..4].copy_from_slice(&5000u32.to_be_bytes());
        assert!(matches!(
            decode_frame::<ClientMsg>(&lying),
            Err(FrameError::Malformed)
        ));
        assert!(matches!(
            encode_frame(&serde_json::json!({ "t": "x".repeat(MAX_FRAME) })),
            Err(FrameError::TooLarge)
        ));
    }
}
