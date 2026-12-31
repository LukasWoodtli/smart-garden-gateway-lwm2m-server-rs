// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! CoAP block-wise transfer (RFC 7959) as a tower layer.
//!
//! Sits below the dedup layers, so retransmitted blocks are answered from the
//! response cache and never touch the reassembly state. Block1 uploads are
//! reassembled by [`Uploads`] (Wakaama's rules): intermediate blocks get
//! 2.31 Continue, a missing block 4.08, an oversized upload 4.13 with Size1.
//! The final block forwards the reassembled body to the inner service and its
//! response carries the Block1 echo option (§2.3).
//!
//! coap-lite's `BlockHandler` does the rest: oversized payloads without
//! Block1 get 4.13, large responses are fragmented into Block2 sequences, and
//! Block2 follow-ups are served from its cache — all without calling the
//! inner service.

use std::{
    collections::hash_map::DefaultHasher,
    future::Future,
    hash::{Hash, Hasher},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll},
};

use coap_lite::{
    block_handler::{BlockHandler, BlockHandlerConfig, BlockValue},
    CoapOption, CoapRequest, MessageClass, Packet, ResponseType as Status,
};
use tokio::time::Instant;
use tower::{Layer, Service};
use tracing::{error, warn};

use super::block1::{BlockStep, UploadKey, Uploads, MAX_UPLOAD_BODY};
use super::server::{
    is_bootstrap_request, InboundMessage, OutboundMessage, Reply, COAP_EXCHANGE_LIFETIME,
    MAX_MESSAGE_SIZE,
};

/// The block handler subtracts the message overhead from [`MAX_MESSAGE_SIZE`]
/// and rounds down to a power of two, which yields 512-byte blocks (SZX=5), the
/// Python server's block size.
pub fn block_handler_config() -> BlockHandlerConfig {
    BlockHandlerConfig {
        max_total_message_size: MAX_MESSAGE_SIZE,
        cache_expiry_duration: COAP_EXCHANGE_LIFETIME,
    }
}

/// Tower service implementing the server side of RFC 7959 block-wise
/// transfers. All clones share one `BlockHandler`, so concurrent packets from
/// the same peer contribute to the same assembly buffer and response cache.
pub struct BlockService<S> {
    inner: S,
    block_handler: Arc<Mutex<BlockHandler<SocketAddr>>>,
    uploads: Arc<Mutex<Uploads>>,
}

impl<S: Clone> Clone for BlockService<S> {
    fn clone(&self) -> Self {
        BlockService {
            inner: self.inner.clone(),
            block_handler: Arc::clone(&self.block_handler),
            uploads: Arc::clone(&self.uploads),
        }
    }
}

impl<S> BlockService<S> {
    pub fn new(inner: S, config: BlockHandlerConfig) -> Self {
        let uploads = Uploads::new(config.cache_expiry_duration);
        BlockService {
            inner,
            block_handler: Arc::new(Mutex::new(BlockHandler::new(config))),
            uploads: Arc::new(Mutex::new(uploads)),
        }
    }
}

type ReplyFuture<E> = Pin<Box<dyn Future<Output = Result<Reply, E>> + Send>>;

impl<S> BlockService<S>
where
    S: Service<InboundMessage, Response = Reply>,
    S::Error: Send + 'static,
    S::Future: Send + 'static,
{
    /// Handles one block of a Block1 upload.
    fn call_block1(&mut self, msg: InboundMessage, block: BlockValue) -> ReplyFuture<S::Error> {
        let addr = msg.addr;
        let key = upload_key(&msg.packet, addr);
        let step = lock(&self.uploads).accept(key, &block, &msg.packet.payload, Instant::now());
        let reply = match step {
            BlockStep::Continue(echo) => {
                block_reply(&msg.packet, addr, Status::Continue, Some(echo))
            }
            BlockStep::Incomplete => {
                warn!(%addr, num = block.num, "Block1 block out of order");
                block_reply(&msg.packet, addr, Status::RequestEntityIncomplete, None)
            }
            BlockStep::TooLarge => {
                block_reply(&msg.packet, addr, Status::RequestEntityTooLarge, None)
            }
            BlockStep::Complete(body, echo) => return self.forward_upload(msg, body, echo),
        };
        Box::pin(async move { Ok(reply) })
    }

    /// Forwards a reassembled upload; the response echoes the last block.
    fn forward_upload(
        &mut self,
        msg: InboundMessage,
        body: Vec<u8>,
        echo: BlockValue,
    ) -> ReplyFuture<S::Error> {
        let mut packet = msg.packet;
        packet.clear_option(CoapOption::Block1);
        packet.payload = body;
        let request = CoapRequest::from_packet(packet.clone(), msg.addr);
        let inner_fut = self.inner.call(InboundMessage {
            addr: msg.addr,
            packet,
        });
        let block_handler = Arc::clone(&self.block_handler);
        Box::pin(async move {
            let mut reply = inner_fut.await?;
            reply.response = reply
                .response
                .map(|resp| finish_response(resp, request, &block_handler, Some(echo)));
            Ok(reply)
        })
    }
}

fn request_block1(packet: &Packet) -> Option<BlockValue> {
    packet
        .get_first_option_as::<BlockValue>(CoapOption::Block1)
        .and_then(|x| x.ok())
}

/// Uploads are told apart by device, method and path.
fn upload_key(packet: &Packet, addr: SocketAddr) -> UploadKey {
    let path: Vec<String> = packet
        .get_option(CoapOption::UriPath)
        .map(|segments| {
            segments
                .iter()
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect()
        })
        .unwrap_or_default();
    (addr, format!("{:?} {}", packet.header.code, path.join("/")))
}

/// A response to `request` without payload, optionally echoing a Block1
/// option. A 4.13 tells the device the largest upload we take (Size1).
fn block_reply(
    request: &Packet,
    addr: SocketAddr,
    status: Status,
    block1: Option<BlockValue>,
) -> Reply {
    let mut coap_request = CoapRequest::from_packet(request.clone(), addr);
    let Some(response) = coap_request.response.as_mut() else {
        return Reply::default();
    };
    response.set_status(status);
    if let Some(block) = block1 {
        response.message.add_option_as(CoapOption::Block1, block);
    }
    add_size1_if_too_large(&mut response.message);
    let response = response
        .message
        .to_bytes()
        .ok()
        .map(|bytes| OutboundMessage {
            addr,
            bytes,
            encrypted: !is_bootstrap_request(request),
        });
    Reply::from(response)
}

/// RFC 7959 §2.9.3: a 4.13 carries the largest body accepted, as Size1.
fn add_size1_if_too_large(response: &mut Packet) {
    if response.header.code != MessageClass::Response(Status::RequestEntityTooLarge) {
        return;
    }
    let size = (MAX_UPLOAD_BODY as u32).to_be_bytes();
    let first = size.iter().position(|b| *b != 0).unwrap_or(size.len() - 1);
    response.add_option(CoapOption::Size1, size[first..].to_vec());
}

impl<S> Service<InboundMessage> for BlockService<S>
where
    S: Service<InboundMessage, Response = Reply>,
    S::Error: Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Reply;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, msg: InboundMessage) -> Self::Future {
        // Separate responses from the device are not requests to reassemble.
        if !matches!(msg.packet.header.code, MessageClass::Request(_)) {
            return Box::pin(self.inner.call(msg));
        }
        if let Some(block) = request_block1(&msg.packet) {
            return self.call_block1(msg, block);
        }
        let addr = msg.addr;
        let block_handler = Arc::clone(&self.block_handler);
        let mut request = CoapRequest::from_packet(msg.packet, addr);

        // true → consumed by the block handler (4.13 Too Large, a block
        // error, or a cached Block2 chunk sits in request.response).
        // false → pass on.
        let handled = {
            let mut h = lock(&block_handler);
            h.intercept_request(&mut request)
                .unwrap_or_else(|e| request.apply_from_error(e))
        };

        if handled {
            let encrypted = !is_bootstrap_request(&request.message);
            let response = request
                .response
                .map(|mut r| {
                    add_size1_if_too_large(&mut r.message);
                    r
                })
                .and_then(|r| r.message.to_bytes().ok())
                .map(|bytes| OutboundMessage {
                    addr,
                    bytes,
                    encrypted,
                });
            return Box::pin(async move { Ok(Reply::from(response)) });
        }

        let inner_fut = self.inner.call(InboundMessage {
            addr,
            packet: request.message.clone(),
        });

        Box::pin(async move {
            let mut reply = inner_fut.await?;
            reply.response = reply
                .response
                .map(|resp| finish_response(resp, request, &block_handler, None));
            Ok(reply)
        })
    }
}

/// Responses from this size on may be split into Block2 chunks.
const ETAG_MIN_PAYLOAD: usize = 512;

/// RFC 7959 §2.4: Block2 chunks carry an ETag, so the device can tell
/// whether all of them belong to the same version. Set before the block
/// handler caches the response, so every chunk carries it.
fn add_etag_if_large(response: &mut Packet) {
    if response.payload.len() < ETAG_MIN_PAYLOAD || response.get_option(CoapOption::ETag).is_some()
    {
        return;
    }
    let mut hasher = DefaultHasher::new();
    response.payload.hash(&mut hasher);
    let etag = hasher.finish().to_be_bytes()[..4].to_vec();
    response.add_option(CoapOption::ETag, etag);
}

/// Locks shared block state (block handler or uploads). A panic in one
/// request must not stop block-wise transfers for good, so a poisoned lock
/// is used anyway: the state is per peer and expires on its own.
fn lock<T>(state: &Mutex<T>) -> MutexGuard<'_, T> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Lets the block handler cache and fragment an oversized response (Block2),
/// then re-attaches the Block1 ack.
fn finish_response(
    resp_msg: OutboundMessage,
    mut request: CoapRequest<SocketAddr>,
    block_handler: &Mutex<BlockHandler<SocketAddr>>,
    block1_ack: Option<BlockValue>,
) -> OutboundMessage {
    let Ok(resp_packet) = Packet::from_bytes(&resp_msg.bytes) else {
        return resp_msg;
    };
    let Some(r) = request.response.as_mut() else {
        return resp_msg;
    };
    r.message = resp_packet;
    add_etag_if_large(&mut r.message);

    {
        let mut h = lock(block_handler);
        if let Err(e) = h.intercept_response(&mut request) {
            error!("BlockHandler intercept_response error: {e:?}");
        }
    }

    if let (Some(ack), Some(r)) = (block1_ack, request.response.as_mut()) {
        r.message.add_option_as(CoapOption::Block1, ack);
    }

    match request.response.and_then(|r| r.message.to_bytes().ok()) {
        Some(bytes) => OutboundMessage { bytes, ..resp_msg },
        None => resp_msg,
    }
}

/// Tower layer wrapping a service with [`BlockService`]. Config fields are
/// stored individually because [`BlockHandlerConfig`] is not `Clone`.
#[derive(Clone, Copy)]
pub struct BlockLayer {
    max_total_message_size: usize,
    cache_expiry_duration: std::time::Duration,
}

impl BlockLayer {
    pub fn new(config: BlockHandlerConfig) -> Self {
        BlockLayer {
            max_total_message_size: config.max_total_message_size,
            cache_expiry_duration: config.cache_expiry_duration,
        }
    }
}

impl<S> Layer<S> for BlockLayer {
    type Service = BlockService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        BlockService::new(
            inner,
            BlockHandlerConfig {
                max_total_message_size: self.max_total_message_size,
                cache_expiry_duration: self.cache_expiry_duration,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lwm2m::server::ServerError;
    use coap_lite::{MessageClass, MessageType, RequestType, ResponseType};
    use std::time::Duration;

    /// Inner service that returns 2.01 Created and captures the request
    /// payload it received.
    #[derive(Clone, Default)]
    struct CreatedService(Arc<Mutex<Vec<u8>>>);

    impl Service<InboundMessage> for CreatedService {
        type Response = Reply;
        type Error = ServerError;
        type Future = Pin<Box<dyn Future<Output = Result<Reply, ServerError>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, msg: InboundMessage) -> Self::Future {
            let captured = Arc::clone(&self.0);
            Box::pin(async move {
                *captured.lock().unwrap() = msg.packet.payload.clone();
                let mut req = CoapRequest::from_packet(msg.packet, msg.addr);
                let response = req.response.as_mut().map(|resp| {
                    resp.set_status(ResponseType::Created);
                    resp.message.clear_all_options();
                    OutboundMessage {
                        addr: msg.addr,
                        bytes: resp.message.to_bytes().unwrap(),
                        encrypted: true,
                    }
                });
                Ok(Reply::from(response))
            })
        }
    }

    fn make_post(payload: &[u8], block1: Option<BlockValue>, mid: u16) -> InboundMessage {
        make_post_to("test", payload, block1, mid)
    }

    fn make_post_to(
        path: &str,
        payload: &[u8],
        block1: Option<BlockValue>,
        mid: u16,
    ) -> InboundMessage {
        let mut packet = Packet::new();
        packet.header.code = MessageClass::Request(RequestType::Post);
        packet.header.message_id = mid;
        packet.header.set_type(MessageType::Confirmable);
        packet.add_option(CoapOption::UriPath, path.as_bytes().to_vec());
        packet.payload = payload.to_vec();
        if let Some(b) = block1 {
            packet.add_option_as(CoapOption::Block1, b);
        }
        InboundMessage {
            addr: "192.0.2.1:5683".parse().unwrap(),
            packet,
        }
    }

    fn make_service(max_msg_size: usize) -> BlockService<CreatedService> {
        BlockService::new(
            CreatedService::default(),
            BlockHandlerConfig {
                max_total_message_size: max_msg_size,
                cache_expiry_duration: Duration::from_secs(120),
            },
        )
    }

    fn response_code(resp: &OutboundMessage) -> String {
        Packet::from_bytes(&resp.bytes)
            .unwrap()
            .header
            .get_code()
            .to_string()
    }

    #[tokio::test]
    async fn non_block_request_passes_through() {
        let mut svc = make_service(1152);
        let resp = svc
            .call(make_post(b"</3>;ver=1.0", None, 1))
            .await
            .unwrap()
            .response
            .unwrap();
        assert_eq!(response_code(&resp), "2.01");
    }

    #[tokio::test]
    async fn too_large_without_block1_returns_413_with_hint() {
        let mut svc = make_service(32);
        let resp = svc
            .call(make_post(&b"A".repeat(64), None, 2))
            .await
            .unwrap()
            .response
            .unwrap();
        assert_eq!(response_code(&resp), "4.13");

        let p = Packet::from_bytes(&resp.bytes).unwrap();
        assert!(p
            .get_first_option_as::<BlockValue>(CoapOption::Block1)
            .and_then(|x| x.ok())
            .is_some());
        assert_eq!(size1_of(&p), Some(MAX_UPLOAD_BODY));
    }

    fn size1_of(packet: &Packet) -> Option<usize> {
        let bytes = packet.get_option(CoapOption::Size1)?.front()?.clone();
        Some(bytes.iter().fold(0, |acc, b| (acc << 8) | usize::from(*b)))
    }

    #[tokio::test]
    async fn missing_block1_block_is_answered_incomplete() {
        let inner = CreatedService::default();
        let captured = Arc::clone(&inner.0);
        let mut svc = BlockService::new(inner, block_handler_config());
        let first = BlockValue::new(0, true, 16).unwrap();
        let third = BlockValue::new(2, false, 16).unwrap();

        svc.call(make_post(&[1; 16], Some(first), 60))
            .await
            .unwrap();
        let resp = svc
            .call(make_post(&[3; 4], Some(third), 61))
            .await
            .unwrap()
            .response
            .unwrap();

        assert_eq!(response_code(&resp), "4.08");
        assert!(captured.lock().unwrap().is_empty(), "nothing forwarded");
    }

    #[tokio::test]
    async fn oversized_upload_is_answered_with_size1() {
        let mut svc = BlockService::new(CreatedService::default(), block_handler_config());
        let last = BlockValue::new(MAX_UPLOAD_BODY / 1024, true, 1024).unwrap();

        let resp = svc
            .call(make_post(&[0; 1024], Some(last), 62))
            .await
            .unwrap()
            .response
            .unwrap();

        assert_eq!(response_code(&resp), "4.13");
        let p = Packet::from_bytes(&resp.bytes).unwrap();
        assert_eq!(size1_of(&p), Some(MAX_UPLOAD_BODY));
    }

    #[tokio::test]
    async fn intermediate_block1_returns_continue() {
        let mut svc = make_service(64);
        let blk = BlockValue::new(0, true, 16).unwrap();
        let resp = svc
            .call(make_post(b"0123456789abcdef", Some(blk), 3))
            .await
            .unwrap()
            .response
            .unwrap();
        assert_eq!(response_code(&resp), "2.31");
    }

    #[tokio::test]
    async fn final_block_response_echoes_block1_option() {
        let mut svc = make_service(64);

        let blk0 = BlockValue::new(0, true, 16).unwrap();
        let resp0 = svc
            .call(make_post(b"0123456789abcdef", Some(blk0), 10))
            .await
            .unwrap()
            .response
            .unwrap();
        assert_eq!(response_code(&resp0), "2.31");

        let blk1 = BlockValue::new(1, false, 16).unwrap();
        let resp1 = svc
            .call(make_post(b"ghijklmnopqrstuv", Some(blk1), 11))
            .await
            .unwrap()
            .response
            .unwrap();
        assert_eq!(response_code(&resp1), "2.01");

        // RFC 7959 §2.3: the final response must acknowledge block 1, M=0.
        let ack = Packet::from_bytes(&resp1.bytes)
            .unwrap()
            .get_first_option_as::<BlockValue>(CoapOption::Block1)
            .unwrap()
            .unwrap();
        assert_eq!(ack.num, 1);
        assert!(!ack.more);
    }

    #[tokio::test]
    async fn multi_block_payload_is_reassembled_for_inner_service() {
        let inner = CreatedService::default();
        let captured = Arc::clone(&inner.0);
        let mut svc = BlockService::new(
            inner,
            BlockHandlerConfig {
                max_total_message_size: 64,
                cache_expiry_duration: Duration::from_secs(120),
            },
        );

        let chunks: &[&[u8]] = &[
            b"0123456789abcdef",
            b"ghijklmnopqrstuv",
            b"wxyz012345678901",
        ];
        let expected: Vec<u8> = chunks.concat();

        for (i, chunk) in chunks.iter().enumerate() {
            let is_last = i + 1 == chunks.len();
            let blk = BlockValue::new(i, !is_last, 16).unwrap();
            let resp = svc
                .call(make_post(chunk, Some(blk), (i + 1) as u16))
                .await
                .unwrap()
                .response
                .unwrap();
            assert_eq!(response_code(&resp), if is_last { "2.01" } else { "2.31" });
        }

        assert_eq!(*captured.lock().unwrap(), expected);
    }

    #[tokio::test]
    async fn inner_none_response_stays_none() {
        #[derive(Clone)]
        struct NoneService;
        impl Service<InboundMessage> for NoneService {
            type Response = Reply;
            type Error = ServerError;
            type Future = Pin<Box<dyn Future<Output = Result<Reply, ServerError>> + Send>>;
            fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }
            fn call(&mut self, _msg: InboundMessage) -> Self::Future {
                Box::pin(async { Ok(Reply::default()) })
            }
        }

        let mut svc = BlockService::new(NoneService, block_handler_config());
        let resp = svc.call(make_post(b"x", None, 42)).await.unwrap();
        assert!(resp.response.is_none());
    }

    #[tokio::test]
    async fn block_layer_answers_bootstrap_unencrypted() {
        let mut svc = make_service(32);
        let resp = svc
            .call(make_post_to("bs", &b"A".repeat(64), None, 43))
            .await
            .unwrap()
            .response
            .unwrap();
        assert_eq!(response_code(&resp), "4.13");
        assert!(!resp.encrypted);
    }

    #[tokio::test]
    async fn block_layer_answers_other_paths_encrypted() {
        let mut svc = make_service(32);
        let resp = svc
            .call(make_post_to("rd", &b"A".repeat(64), None, 44))
            .await
            .unwrap()
            .response
            .unwrap();
        assert!(resp.encrypted);
    }

    #[tokio::test]
    async fn block_without_upload_start_is_answered_incomplete() {
        let inner = CreatedService::default();
        let captured = Arc::clone(&inner.0);
        let mut svc = BlockService::new(inner, block_handler_config());
        let blk = BlockValue::new(5, true, 1024).unwrap();

        let resp = svc
            .call(make_post(b"x", Some(blk), 45))
            .await
            .unwrap()
            .response
            .unwrap();

        assert_eq!(response_code(&resp), "4.08");
        assert!(captured.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn separate_response_passes_through_unchanged() {
        let inner = CreatedService::default();
        let captured = Arc::clone(&inner.0);
        let mut svc = BlockService::new(inner, block_handler_config());
        let mut msg = make_post(b"response body", None, 46);
        msg.packet.header.code = MessageClass::Response(ResponseType::Content);
        msg.packet
            .add_option_as(CoapOption::Block2, BlockValue::new(0, true, 16).unwrap());

        svc.call(msg).await.unwrap();

        assert_eq!(*captured.lock().unwrap(), b"response body");
    }

    #[tokio::test]
    async fn block_layer_survives_poisoned_lock() {
        let mut svc = make_service(1152);
        let handler = Arc::clone(&svc.block_handler);
        // A panic while the lock is held poisons it.
        let _ = std::thread::spawn(move || {
            let _guard = handler.lock().unwrap();
            panic!("poison the BlockHandler lock");
        })
        .join();

        let resp = svc
            .call(make_post(b"</3>;ver=1.0", None, 47))
            .await
            .unwrap()
            .response
            .unwrap();

        assert_eq!(response_code(&resp), "2.01");
    }

    /// Inner service answering every request with a large 2.05 Content.
    #[derive(Clone)]
    struct LargeContentService {
        body: Vec<u8>,
        calls: Arc<Mutex<usize>>,
    }

    impl Service<InboundMessage> for LargeContentService {
        type Response = Reply;
        type Error = ServerError;
        type Future = Pin<Box<dyn Future<Output = Result<Reply, ServerError>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, msg: InboundMessage) -> Self::Future {
            *self.calls.lock().unwrap() += 1;
            let mut req = CoapRequest::from_packet(msg.packet, msg.addr);
            let response = req.response.as_mut().map(|resp| {
                resp.set_status(ResponseType::Content);
                resp.message.payload = self.body.clone();
                OutboundMessage {
                    addr: msg.addr,
                    bytes: resp.message.to_bytes().unwrap(),
                    encrypted: true,
                }
            });
            Box::pin(std::future::ready(Ok(Reply::from(response))))
        }
    }

    fn make_get(block2: Option<BlockValue>, mid: u16) -> InboundMessage {
        let mut msg = make_post(b"", None, mid);
        msg.packet.header.code = MessageClass::Request(RequestType::Get);
        if let Some(b) = block2 {
            msg.packet.add_option_as(CoapOption::Block2, b);
        }
        msg
    }

    fn block2_of(resp: &OutboundMessage) -> (BlockValue, Vec<u8>) {
        let pkt = Packet::from_bytes(&resp.bytes).unwrap();
        let block = pkt
            .get_first_option_as::<BlockValue>(CoapOption::Block2)
            .expect("Block2 option")
            .unwrap();
        (block, pkt.payload)
    }

    #[tokio::test]
    async fn large_response_is_served_in_block2_chunks() {
        let body: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        let calls = Arc::new(Mutex::new(0));
        let inner = LargeContentService {
            body: body.clone(),
            calls: Arc::clone(&calls),
        };
        let mut svc = BlockService::new(
            inner,
            BlockHandlerConfig {
                max_total_message_size: 128,
                cache_expiry_duration: Duration::from_secs(120),
            },
        );

        let first = svc
            .call(make_get(None, 50))
            .await
            .unwrap()
            .response
            .unwrap();
        let (mut block, mut received) = block2_of(&first);
        assert!(block.more, "first chunk must announce more");

        let mut mid = 51;
        while block.more {
            let next = BlockValue::new(block.num as usize + 1, false, block.size()).unwrap();
            let resp = svc.call(make_get(Some(next), mid)).await.unwrap();
            let (b, chunk) = block2_of(&resp.response.unwrap());
            received.extend(chunk);
            block = b;
            mid += 1;
        }

        assert_eq!(received, body);
        assert_eq!(*calls.lock().unwrap(), 1, "follow-ups served from cache");
    }

    #[tokio::test]
    async fn large_response_is_offered_in_512_byte_blocks() {
        let inner = LargeContentService {
            body: vec![7u8; 1200],
            calls: Arc::new(Mutex::new(0)),
        };
        let mut svc = BlockService::new(inner, block_handler_config());

        let first = svc
            .call(make_get(None, 80))
            .await
            .unwrap()
            .response
            .unwrap();

        let (block, chunk) = block2_of(&first);
        assert_eq!(block.size(), 512);
        assert_eq!(chunk.len(), 512);
    }

    #[tokio::test]
    async fn large_response_blocks_carry_one_etag() {
        let inner = LargeContentService {
            // Above the block size, below coap-lite's 1280-byte packet limit.
            body: vec![7u8; 1200],
            calls: Arc::new(Mutex::new(0)),
        };
        let mut svc = BlockService::new(inner, block_handler_config());

        let first = svc
            .call(make_get(None, 70))
            .await
            .unwrap()
            .response
            .unwrap();
        let (block, _) = block2_of(&first);
        let next = BlockValue::new(1, false, block.size()).unwrap();
        let second = svc.call(make_get(Some(next), 71)).await.unwrap();

        let etag = |resp: &OutboundMessage| {
            Packet::from_bytes(&resp.bytes)
                .unwrap()
                .get_option(CoapOption::ETag)
                .cloned()
        };
        assert!(etag(&first).is_some(), "Block2 response needs an ETag");
        assert_eq!(etag(&first), etag(&second.response.unwrap()));
    }
}
