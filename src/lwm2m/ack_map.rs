// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Downlink exchanges waiting for the device's answer.
//!
//! The client service stack registers each exchange here; the server's
//! receive loop completes it when the device's ACK, RST or separate response
//! arrives.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc,
    },
};

use coap_lite::{MessageClass, Packet};
use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};
use tokio::sync::{oneshot, Mutex};

use super::token_array;

/// Exchanges keyed by (device address, Message ID). Matching on Message ID
/// keeps a late duplicate ACK of an earlier block from completing the
/// current one; the address keeps another peer from completing an exchange.
/// Separate responses (RFC 7252 §5.2.2) carry a new Message ID and are
/// matched by (device address, token) instead.
///
/// It also hands out the Message IDs of all messages we originate (requests
/// and NON responses), so client and server never use one MID twice.
#[derive(Clone)]
pub struct AckMap {
    acks: Arc<Mutex<HashMap<(SocketAddr, u16), PendingAck>>>,
    responses: Arc<Mutex<ResponseWaiters>>,
    mids: Arc<AtomicU16>,
}

impl Default for AckMap {
    fn default() -> Self {
        Self {
            acks: Arc::default(),
            responses: Arc::default(),
            // Random start (as in Wakaama), so MIDs from before a restart are
            // not reused within the device's dedup window.
            mids: Arc::new(AtomicU16::new(UnwrapErr(SysRng).next_u32() as u16)),
        }
    }
}

/// Exchanges waiting for a separate response, by (device address, token).
type ResponseWaiters = HashMap<(SocketAddr, [u8; 8]), oneshot::Sender<Packet>>;

/// An exchange waiting for its ACK. A piggybacked response must also carry
/// the request token (RFC 7252 §5.3.2).
struct PendingAck {
    token: [u8; 8],
    tx: oneshot::Sender<Packet>,
}

impl AckMap {
    /// The next Message ID for a message we originate, skipping 0.
    pub fn next_mid(&self) -> u16 {
        loop {
            let mid = self.mids.fetch_add(1, Ordering::Relaxed);
            if mid != 0 {
                return mid;
            }
        }
    }

    /// Registers an exchange; the receiver gets the device's ACK. It reports
    /// an error if the device rejects the message with RST.
    pub async fn expect_ack(
        &self,
        addr: SocketAddr,
        mid: u16,
        token: [u8; 8],
    ) -> oneshot::Receiver<Packet> {
        let (tx, rx) = oneshot::channel();
        self.acks
            .lock()
            .await
            .insert((addr, mid), PendingAck { token, tx });
        rx
    }

    /// Removes an exchange that stopped waiting (timeout or send error).
    pub async fn forget_ack(&self, addr: SocketAddr, mid: u16) {
        self.acks.lock().await.remove(&(addr, mid));
    }

    /// Hands a device ACK to its exchange. An empty ACK (separate response
    /// follows) carries no token and is matched by Message ID only.
    /// Spurious, duplicate or foreign ACKs find no matching exchange; then
    /// this returns false.
    pub async fn complete_ack(&self, addr: SocketAddr, ack: Packet) -> bool {
        let key = (addr, ack.header.message_id);
        let token = token_array(ack.get_token());
        let empty = ack.header.code == MessageClass::Empty;
        let mut acks = self.acks.lock().await;
        if !acks
            .get(&key)
            .is_some_and(|pending| empty || pending.token == token)
        {
            return false;
        }
        acks.remove(&key)
            .is_some_and(|pending| pending.tx.send(ack).is_ok())
    }

    /// Fails the exchange the device rejected with RST (matched by Message
    /// ID only: a RST carries no token).
    pub async fn reset(&self, addr: SocketAddr, mid: u16) -> bool {
        self.acks.lock().await.remove(&(addr, mid)).is_some()
    }

    /// Registers an exchange for a separate response with `token`.
    pub async fn expect_response(
        &self,
        addr: SocketAddr,
        token: [u8; 8],
    ) -> oneshot::Receiver<Packet> {
        let (tx, rx) = oneshot::channel();
        self.responses.lock().await.insert((addr, token), tx);
        rx
    }

    /// Removes an exchange that no longer waits for a separate response.
    pub async fn forget_response(&self, addr: SocketAddr, token: [u8; 8]) {
        self.responses.lock().await.remove(&(addr, token));
    }

    /// Hands a separate response to its exchange; false if none waits.
    pub async fn complete_response(&self, addr: SocketAddr, response: Packet) -> bool {
        let key = (addr, token_array(response.get_token()));
        let waiter = self.responses.lock().await.remove(&key);
        waiter.is_some_and(|tx| tx.send(response).is_ok())
    }

    /// True if no exchange is waiting.
    pub async fn is_empty(&self) -> bool {
        self.acks.lock().await.is_empty() && self.responses.lock().await.is_empty()
    }

    /// Message IDs of the exchanges waiting for `addr`.
    pub async fn waiting_mids(&self, addr: SocketAddr) -> Vec<u16> {
        let acks = self.acks.lock().await;
        acks.keys()
            .filter(|(peer, _)| *peer == addr)
            .map(|(_, mid)| *mid)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_ids_start_at_random_value_and_are_shared_by_clones() {
        let first: Vec<u16> = (0..4).map(|_| AckMap::default().next_mid()).collect();
        // After a restart, reused MIDs would be dropped as duplicates.
        assert!(first.windows(2).any(|w| w[0] != w[1]));

        let acks = AckMap::default();
        let clone = acks.clone();
        let a = acks.next_mid();
        assert_ne!(clone.next_mid(), a, "client and server share one counter");
    }
}
