// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Server side of RFC 7959 Block1: reassembles uploads from devices.
//!
//! Follows Wakaama's rules: block 0 starts (or restarts) an upload, each
//! next block must start where the received data ends, a block before that
//! is a retransmission, and anything else is 4.08 Request Entity Incomplete.

use std::{collections::HashMap, net::SocketAddr, time::Duration};

use coap_lite::block_handler::BlockValue;
use tokio::time::Instant;

/// Largest body accepted in one upload.
pub const MAX_UPLOAD_BODY: usize = 64 * 1024;

/// Uploads kept at the same time. Above this, expired uploads are dropped,
/// then the least recently used one.
const MAX_UPLOADS: usize = 64;

/// What to answer to one Block1 block.
#[derive(Debug, PartialEq)]
pub enum BlockStep {
    /// 2.31 Continue, echoing the block.
    Continue(BlockValue),
    /// The upload is complete: forward the body; the response echoes the
    /// last block.
    Complete(Vec<u8>, BlockValue),
    /// 4.08: a block is missing or the upload is unknown.
    Incomplete,
    /// 4.13: the body would exceed [`MAX_UPLOAD_BODY`].
    TooLarge,
}

/// An upload is identified by device and request (method and path).
pub type UploadKey = (SocketAddr, String);

struct Upload {
    body: Vec<u8>,
    touched: Instant,
}

/// Uploads in progress.
pub struct Uploads {
    ttl: Duration,
    uploads: HashMap<UploadKey, Upload>,
}

impl Uploads {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            uploads: HashMap::new(),
        }
    }

    /// Adds one block to its upload.
    pub fn accept(
        &mut self,
        key: UploadKey,
        block: &BlockValue,
        payload: &[u8],
        now: Instant,
    ) -> BlockStep {
        let offset = usize::from(block.num) * block.size();
        if offset + payload.len() > MAX_UPLOAD_BODY {
            self.uploads.remove(&key);
            return BlockStep::TooLarge;
        }
        if block.num == 0 {
            self.start(key.clone(), now);
        }
        let ttl = self.ttl;
        let Some(upload) = self
            .uploads
            .get_mut(&key)
            .filter(|upload| now - upload.touched < ttl)
        else {
            return BlockStep::Incomplete;
        };
        upload.touched = now;
        if offset < upload.body.len() {
            // Retransmission of a block we have.
            return BlockStep::Continue(block.clone());
        }
        if offset > upload.body.len() {
            return BlockStep::Incomplete;
        }
        upload.body.extend_from_slice(payload);
        if block.more {
            return BlockStep::Continue(block.clone());
        }
        let body = self
            .uploads
            .remove(&key)
            .map(|u| u.body)
            .unwrap_or_default();
        BlockStep::Complete(body, block.clone())
    }

    fn start(&mut self, key: UploadKey, now: Instant) {
        if !self.uploads.contains_key(&key) && self.uploads.len() >= MAX_UPLOADS {
            self.make_room(now);
        }
        let upload = Upload {
            body: Vec::new(),
            touched: now,
        };
        self.uploads.insert(key, upload);
    }

    fn make_room(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.uploads.retain(|_, upload| now - upload.touched < ttl);
        if self.uploads.len() < MAX_UPLOADS {
            return;
        }
        let oldest = self
            .uploads
            .iter()
            .min_by_key(|(_, upload)| upload.touched)
            .map(|(key, _)| key.clone());
        if let Some(key) = oldest {
            self.uploads.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: Duration = Duration::from_secs(247);

    fn key(port: u16) -> UploadKey {
        (
            SocketAddr::from(([10, 0, 0, 1], port)),
            "POST rd".to_owned(),
        )
    }

    fn block(num: usize, more: bool) -> BlockValue {
        BlockValue::new(num, more, 16).unwrap()
    }

    #[test]
    fn blocks_in_order_complete_the_upload() {
        let mut uploads = Uploads::new(TTL);
        let now = Instant::now();

        assert_eq!(
            uploads.accept(key(1), &block(0, true), &[1; 16], now),
            BlockStep::Continue(block(0, true))
        );
        assert_eq!(
            uploads.accept(key(1), &block(1, false), &[2; 4], now),
            BlockStep::Complete([[1u8; 16].as_slice(), &[2; 4]].concat(), block(1, false))
        );
    }

    #[test]
    fn missing_block_is_incomplete() {
        let mut uploads = Uploads::new(TTL);
        let now = Instant::now();
        uploads.accept(key(1), &block(0, true), &[1; 16], now);

        assert_eq!(
            uploads.accept(key(1), &block(2, true), &[3; 16], now),
            BlockStep::Incomplete
        );
    }

    #[test]
    fn block_without_upload_start_is_incomplete() {
        let mut uploads = Uploads::new(TTL);
        assert_eq!(
            uploads.accept(key(1), &block(3, true), &[1; 16], Instant::now()),
            BlockStep::Incomplete
        );
    }

    #[test]
    fn retransmitted_block_is_acknowledged_again_without_duplicating_data() {
        let mut uploads = Uploads::new(TTL);
        let now = Instant::now();
        uploads.accept(key(1), &block(0, true), &[1; 16], now);
        uploads.accept(key(1), &block(1, true), &[2; 16], now);

        assert_eq!(
            uploads.accept(key(1), &block(1, true), &[2; 16], now),
            BlockStep::Continue(block(1, true))
        );
        let BlockStep::Complete(body, _) = uploads.accept(key(1), &block(2, false), &[3; 1], now)
        else {
            panic!("upload must complete");
        };
        assert_eq!(body.len(), 33);
    }

    #[test]
    fn block_zero_restarts_the_upload() {
        let mut uploads = Uploads::new(TTL);
        let now = Instant::now();
        uploads.accept(key(1), &block(0, true), &[1; 16], now);
        uploads.accept(key(1), &block(1, true), &[2; 16], now);

        uploads.accept(key(1), &block(0, true), &[9; 16], now);
        let BlockStep::Complete(body, _) = uploads.accept(key(1), &block(1, false), &[8; 2], now)
        else {
            panic!("upload must complete");
        };
        assert_eq!(body, [[9u8; 16].as_slice(), &[8; 2]].concat());
    }

    #[test]
    fn expired_upload_is_incomplete() {
        let mut uploads = Uploads::new(TTL);
        let now = Instant::now();
        uploads.accept(key(1), &block(0, true), &[1; 16], now);

        assert_eq!(
            uploads.accept(key(1), &block(1, false), &[2; 1], now + TTL),
            BlockStep::Incomplete
        );
    }

    #[test]
    fn oversized_upload_is_too_large() {
        let mut uploads = Uploads::new(TTL);
        let last = BlockValue::new(MAX_UPLOAD_BODY / 1024, true, 1024).unwrap();
        assert_eq!(
            uploads.accept(key(1), &last, &[0; 1024], Instant::now()),
            BlockStep::TooLarge
        );
    }

    #[test]
    fn upload_count_is_bounded() {
        let mut uploads = Uploads::new(TTL);
        let now = Instant::now();
        for port in 0..(MAX_UPLOADS as u16 + 3) {
            let at = now + Duration::from_millis(u64::from(port));
            uploads.accept(key(port), &block(0, true), &[1; 16], at);
        }

        assert_eq!(uploads.uploads.len(), MAX_UPLOADS);
        assert!(!uploads.uploads.contains_key(&key(0)), "oldest dropped");
    }
}
