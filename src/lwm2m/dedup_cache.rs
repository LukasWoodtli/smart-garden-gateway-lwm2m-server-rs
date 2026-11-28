// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! RFC 7252 §4.5 response cache as a tower layer.
//!
//! Replays the stored reply for a retransmitted (peer, Message ID) instead of
//! re-running the handler. Each peer has its own bounded list of entries, so
//! a busy device cannot evict the entries of the others. Errors are not
//! cached.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
    time::Duration,
};

use tokio::time::Instant;
use tower::{Layer, Service};

use super::server::{InboundMessage, Reply};

/// Entries kept per peer. A device sends far fewer requests within one
/// exchange lifetime; older entries are dropped first.
const ENTRIES_PER_PEER: usize = 32;

/// Peers kept at the same time. Above this, peers whose entries all expired
/// are dropped, then the peer with the oldest newest entry.
const MAX_PEERS: usize = 1024;

struct Entry {
    mid: u16,
    stored: Instant,
    reply: Reply,
}

/// Cached replies per peer.
struct DedupCache {
    ttl: Duration,
    peers: HashMap<SocketAddr, VecDeque<Entry>>,
}

impl DedupCache {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            peers: HashMap::new(),
        }
    }

    fn get(&self, addr: SocketAddr, mid: u16, now: Instant) -> Option<Reply> {
        self.peers
            .get(&addr)?
            .iter()
            .find(|entry| entry.mid == mid && now - entry.stored < self.ttl)
            .map(|entry| entry.reply.clone())
    }

    fn insert(&mut self, addr: SocketAddr, mid: u16, reply: Reply, now: Instant) {
        if !self.peers.contains_key(&addr) && self.peers.len() >= MAX_PEERS {
            self.drop_stale_peers(now);
        }
        let entries = self.peers.entry(addr).or_default();
        entries.retain(|entry| entry.mid != mid && now - entry.stored < self.ttl);
        if entries.len() >= ENTRIES_PER_PEER {
            entries.pop_front();
        }
        entries.push_back(Entry {
            mid,
            stored: now,
            reply,
        });
    }

    fn drop_stale_peers(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.peers
            .retain(|_, entries| entries.back().is_some_and(|e| now - e.stored < ttl));
        if self.peers.len() < MAX_PEERS {
            return;
        }
        let oldest = self
            .peers
            .iter()
            .min_by_key(|(_, entries)| entries.back().map(|e| e.stored))
            .map(|(addr, _)| *addr);
        if let Some(addr) = oldest {
            self.peers.remove(&addr);
        }
    }
}

/// Tower layer adding the response cache. All services built from one
/// layer share its cache.
#[derive(Clone)]
pub struct DedupCacheLayer {
    cache: Arc<Mutex<DedupCache>>,
}

impl DedupCacheLayer {
    pub fn new(ttl: Duration) -> Self {
        Self {
            cache: Arc::new(Mutex::new(DedupCache::new(ttl))),
        }
    }
}

impl<S> Layer<S> for DedupCacheLayer {
    type Service = DedupCacheService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        DedupCacheService {
            inner,
            cache: Arc::clone(&self.cache),
        }
    }
}

#[derive(Clone)]
pub struct DedupCacheService<S> {
    inner: S,
    cache: Arc<Mutex<DedupCache>>,
}

impl<S> Service<InboundMessage> for DedupCacheService<S>
where
    S: Service<InboundMessage, Response = Reply>,
    S::Error: Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Reply;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Reply, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, msg: InboundMessage) -> Self::Future {
        let (addr, mid) = (msg.addr, msg.packet.header.message_id);
        if let Some(reply) = lock(&self.cache).get(addr, mid, Instant::now()) {
            return Box::pin(async move { Ok(reply) });
        }
        let handling = self.inner.call(msg);
        let cache = Arc::clone(&self.cache);
        Box::pin(async move {
            let reply = handling.await?;
            lock(&cache).insert(addr, mid, reply.clone(), Instant::now());
            Ok(reply)
        })
    }
}

/// The cache holds plain data, so a poisoned lock is used anyway.
fn lock(cache: &Mutex<DedupCache>) -> std::sync::MutexGuard<'_, DedupCache> {
    cache.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: Duration = Duration::from_secs(247);

    fn peer(n: u16) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, 1], n))
    }

    #[test]
    fn stored_reply_is_found_until_it_expires() {
        let mut cache = DedupCache::new(TTL);
        let now = Instant::now();
        cache.insert(peer(1), 7, Reply::default(), now);

        assert!(cache.get(peer(1), 7, now + TTL / 2).is_some());
        assert!(cache.get(peer(1), 7, now + TTL).is_none());
        assert!(cache.get(peer(1), 8, now).is_none());
        assert!(cache.get(peer(2), 7, now).is_none());
    }

    #[test]
    fn busy_peer_only_evicts_its_own_entries() {
        let mut cache = DedupCache::new(TTL);
        let now = Instant::now();
        cache.insert(peer(1), 1, Reply::default(), now);
        for mid in 0..(ENTRIES_PER_PEER as u16 + 10) {
            cache.insert(peer(2), mid, Reply::default(), now);
        }

        assert!(cache.get(peer(1), 1, now).is_some());
        assert!(cache.get(peer(2), 0, now).is_none(), "oldest entry dropped");
        assert_eq!(cache.peers[&peer(2)].len(), ENTRIES_PER_PEER);
    }

    #[test]
    fn peer_count_is_bounded() {
        let mut cache = DedupCache::new(TTL);
        let now = Instant::now();
        for n in 0..(MAX_PEERS as u16 + 5) {
            let stored = now + Duration::from_millis(u64::from(n));
            cache.insert(peer(n), 1, Reply::default(), stored);
        }

        assert_eq!(cache.peers.len(), MAX_PEERS);
        assert!(
            !cache.peers.contains_key(&peer(0)),
            "least recent peer dropped"
        );
    }
}
