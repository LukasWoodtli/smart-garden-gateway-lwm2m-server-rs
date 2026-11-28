// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Downlink exchanges waiting for the device's answer.
//!
//! The client service stack registers each exchange here; the server's
//! receive loop completes it when the device's ACK or RST arrives.

use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use coap_lite::Packet;
use tokio::sync::{oneshot, Mutex};

use super::token_array;

/// Exchanges keyed by (device address, Message ID). Matching on Message ID
/// keeps a late duplicate ACK of an earlier block from completing the
/// current one; the address keeps another peer from completing an exchange.
#[derive(Clone, Default)]
pub struct AckMap {
    acks: Arc<Mutex<HashMap<(SocketAddr, u16), PendingAck>>>,
}

/// An exchange waiting for its ACK. A piggybacked response must also carry
/// the request token (RFC 7252 §5.3.2).
struct PendingAck {
    token: [u8; 8],
    tx: oneshot::Sender<Packet>,
}

impl AckMap {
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

    /// Hands a device ACK to its exchange. Spurious, duplicate or foreign
    /// ACKs find no matching exchange; then this returns false.
    pub async fn complete_ack(&self, addr: SocketAddr, ack: Packet) -> bool {
        let key = (addr, ack.header.message_id);
        let token = token_array(ack.get_token());
        let mut acks = self.acks.lock().await;
        if !acks.get(&key).is_some_and(|pending| pending.token == token) {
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

    /// True if no exchange is waiting.
    pub async fn is_empty(&self) -> bool {
        self.acks.lock().await.is_empty()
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
