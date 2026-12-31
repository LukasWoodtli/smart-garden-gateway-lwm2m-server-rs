// SPDX-FileCopyrightText: GARDENA GmbH
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! CoAP client (downlink requests to devices) as a tower service stack.
//!
//! Stack (outer → inner):
//!   [`BlockReadLayer`] — client side of RFC 7959 Block2: fetches the
//!     remaining blocks of a large GET response.
//!   [`BlockWriteLayer`] — client side of RFC 7959 Block1: splits oversized
//!     PUT and POST payloads into per-block exchanges through the inner service.
//!   [`ExchangeService`] — one confirmable request/ACK exchange with RFC 7252
//!     retransmission. ACKs are routed in by the server's receive loop via
//!     the shared [`AckMap`].
//!
//! [`run`] drives the stack: it turns each queued [`PendingOperation`] into
//! an [`Exchange`], calls the service and completes the operation's response
//! channel with the decoded result.

use std::{
    collections::HashMap,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use coap_lite::{
    block_handler::BlockValue, CoapOption, MessageClass, MessageType, Packet,
    RequestType as Method, ResponseType as Status,
};
use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
};
use tokio_util::sync::CancellationToken;
use tower::{util::BoxCloneService, Layer, Service, ServiceBuilder, ServiceExt};
use tracing::{debug, info, warn};

use crate::{
    error::Result,
    ipc::event::EventSender,
    model::{LwM2mCommand, LwM2mError, LwM2mResult, PendingOperation, ResourceValue},
    registry::DeviceRegistry,
};

use super::{
    retransmit::ack_timeouts, server::DispatchRequest, set_tclass, token_array, AckMap,
    TC_ENCRYPTED,
};

/// Retransmissions per request, as in the Python server's Wakaama build
/// (LWM2M_COAP_DEFAULT_MAX_RETRANSMIT=2): three transmissions in total.
const MAX_RETRANSMIT: u32 = 2;

/// Upper bound for downlink exchanges open at the same time, over all
/// devices; each device gets one at a time (RFC 7252 NSTART=1).
const MAX_CONCURRENT_EXCHANGES: usize = 32;

/// How long to wait for a separate response after an empty ACK. Matches the
/// Python server's Wakaama build (LWM2M_COAP_SEPARATE_TIMEOUT=22): the P14
/// mowers need up to 22 s to wake their main node.
const SEPARATE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(22);

/// Initial block size for Block1: 512 bytes (SZX=5), the size the Python
/// server sets at startup (`Wakaama.set_coap_block_size(512)`). The device may
/// negotiate down to a smaller SZX in its Continue responses.
const BLOCK_SZX: u8 = 5;

/// Restarts of a block-wise write after the device answered 4.13 (smaller
/// blocks needed) or 4.08 (transfer state lost).
const BLOCK_RESTARTS: u32 = 2;

/// Restarts of a Block2 read after the resource changed between blocks.
const BLOCK2_RESTARTS: u32 = 1;

/// Upper bound for a response body reassembled from Block2 chunks.
const MAX_BLOCK2_BODY: usize = 64 * 1024;

/// Extra exchanges for one block whose exchange timed out, before the whole
/// block-wise write fails. Lets a long FOTA transfer survive a short outage.
const BLOCK_RESUME_ATTEMPTS: u32 = 2;

/// Minimum payload length that triggers block-wise transfer.
pub const BLOCK_THRESHOLD: usize = 1 << (BLOCK_SZX + 4); // 512

/// Errors produced by the CoAP client service stack.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ClientError {
    /// The request packet could not be encoded.
    #[error("CoAP encode error: {0}")]
    Encode(String),
    /// The UDP send itself failed; the device is treated as unreachable.
    #[error("UDP send failed: {0}")]
    Send(String),
    /// No ACK arrived within all retransmission attempts.
    #[error("No ACK after {MAX_RETRANSMIT} retransmissions")]
    Timeout,
    /// The device rejected the message with a RST.
    #[error("Message rejected by device (RST)")]
    Reset,
    /// The device answered the final Block1 block with 2.31 Continue.
    #[error("Unexpected 2.31 Continue on final block")]
    UnexpectedContinue,
    /// The device acknowledged a different Block1 block than the one sent.
    #[error("Device acknowledged the wrong Block1 block")]
    InvalidBlock1,
    /// A Block2 response carried the wrong block or grew too large.
    #[error("Invalid Block2 response")]
    InvalidBlock2,
}

/// One confirmable request/response exchange with a device.
pub struct Exchange {
    pub addr: SocketAddr,
    /// Request packet. The token must be set; the Message ID is assigned by
    /// [`ExchangeService`] (fresh per block for block-wise transfers).
    pub packet: Packet,
    /// Operation id, carried for logging only.
    pub op_id: u32,
    /// Fired after the first 2.31 Continue ACK in a block-wise write.
    /// Set only for FOTA uploads; None for all other operations.
    pub first_ack_tx: Option<oneshot::Sender<LwM2mResult>>,
}

/// Boxed CoAP client service: one downlink request in, its final ACK out.
pub type CoapClientService = BoxCloneService<Exchange, Packet, ClientError>;

/// Build the CoAP client service stack.
pub fn coap_client_service(socket: Arc<UdpSocket>, acks: AckMap) -> CoapClientService {
    ServiceBuilder::new()
        .boxed_clone()
        .concurrency_limit(MAX_CONCURRENT_EXCHANGES)
        .layer(BlockReadLayer)
        .layer(BlockWriteLayer)
        .service(ExchangeService::new(socket, acks))
}

// ── Exchange service ─────────────────────────────────────────────────────────

/// Tower service performing a single CON request/ACK exchange.
///
/// Retransmission lives here rather than in a `RetryLayer` because RFC 7252
/// §4.2 requires retransmits to be byte-identical (same Message ID) and the
/// ACK wait doubles per attempt — a retry layer would re-enter `call` and
/// allocate a fresh MID.
#[derive(Clone)]
pub struct ExchangeService {
    socket: Arc<UdpSocket>,
    acks: AckMap,
}

impl ExchangeService {
    pub fn new(socket: Arc<UdpSocket>, acks: AckMap) -> Self {
        Self { socket, acks }
    }
}

impl Service<Exchange> for ExchangeService {
    type Response = Packet;
    type Error = ClientError;
    type Future = Pin<Box<dyn Future<Output = std::result::Result<Packet, ClientError>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<std::result::Result<(), ClientError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, mut ex: Exchange) -> Self::Future {
        let socket = Arc::clone(&self.socket);
        let acks = self.acks.clone();
        ex.packet.header.message_id = self.acks.next_mid();

        Box::pin(async move {
            let bytes = ex
                .packet
                .to_bytes()
                .map_err(|e| ClientError::Encode(format!("{e:?}")))?;
            // Registered before the first send: a separate response can
            // overtake its empty ACK.
            let token = token_array(ex.packet.get_token());
            let mut response_rx = acks.expect_response(ex.addr, token).await;
            let result = transmit(&socket, &acks, &ex, &bytes, &mut response_rx).await;
            acks.forget_response(ex.addr, token).await;
            result
        })
    }
}

/// Sends `bytes` with RFC 7252 retransmission until the device answers with
/// an ACK (piggybacked response), an empty ACK followed by a separate
/// response, or a RST.
async fn transmit(
    socket: &UdpSocket,
    acks: &AckMap,
    ex: &Exchange,
    bytes: &[u8],
    response_rx: &mut oneshot::Receiver<Packet>,
) -> std::result::Result<Packet, ClientError> {
    let (addr, mid) = (ex.addr, ex.packet.header.message_id);
    let token = token_array(ex.packet.get_token());
    let coap_msg = if tracing::enabled!(tracing::Level::DEBUG) {
        super::coap_summary(&ex.packet)
    } else {
        String::new()
    };

    for (attempt, ack_timeout) in ack_timeouts(MAX_RETRANSMIT).enumerate() {
        let ack_rx = acks.expect_ack(addr, mid, token).await;

        set_tclass(socket, TC_ENCRYPTED);
        if let Err(e) = socket.send_to(bytes, addr).await {
            acks.forget_ack(addr, mid).await;
            return Err(ClientError::Send(e.to_string()));
        }
        debug!(%addr, attempt, coap = %coap_msg, "CoAP tx");

        tokio::select! {
            ack = tokio::time::timeout(ack_timeout, ack_rx) => match ack {
                Ok(Ok(ack)) if ack.header.code == MessageClass::Empty => {
                    debug!(%addr, op_id = ex.op_id, "Empty ACK, waiting for separate response");
                    return await_separate_response(response_rx).await;
                }
                Ok(Ok(ack)) => return Ok(ack),
                // Sender was dropped by the RST handler.
                Ok(Err(_)) => return Err(ClientError::Reset),
                Err(_) => {
                    // Timeout — remove the stale sender, then retransmit
                    // with exponential backoff.
                    acks.forget_ack(addr, mid).await;
                }
            },
            // The separate response overtook (or replaced) the empty ACK.
            response = &mut *response_rx => {
                acks.forget_ack(addr, mid).await;
                return response.map_err(|_| ClientError::Timeout);
            }
        }
    }
    Err(ClientError::Timeout)
}

async fn await_separate_response(
    response_rx: &mut oneshot::Receiver<Packet>,
) -> std::result::Result<Packet, ClientError> {
    match tokio::time::timeout(SEPARATE_RESPONSE_TIMEOUT, response_rx).await {
        Ok(Ok(response)) => Ok(response),
        _ => Err(ClientError::Timeout),
    }
}

// ── Block-wise write layer ────────────────────────────────────────────────────

/// Tower service implementing the client side of RFC 7959 Block1: PUT and
/// POST payloads above [`BLOCK_THRESHOLD`] are sent as a sequence of exchanges,
/// honoring the device's SZX negotiation in its Continue responses (§2.5).
/// All other requests pass through unchanged.
#[derive(Clone)]
pub struct BlockWriteService<S> {
    inner: S,
}

impl<S> Service<Exchange> for BlockWriteService<S>
where
    S: Service<Exchange, Response = Packet, Error = ClientError> + Clone + Send + 'static,
    S::Future: Send,
{
    type Response = Packet;
    type Error = ClientError;
    type Future = Pin<Box<dyn Future<Output = std::result::Result<Packet, ClientError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), ClientError>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, ex: Exchange) -> Self::Future {
        let carries_payload = matches!(
            ex.packet.header.code,
            MessageClass::Request(Method::Put | Method::Post)
        );
        let is_write = carries_payload && !ex.packet.payload.is_empty();
        if !is_write {
            return Box::pin(self.inner.call(ex));
        }

        // Move the ready inner service into the future (tower clone idiom).
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move { write(&mut inner, ex).await })
    }
}

/// Writes the payload of `ex`, block-wise if it is above the threshold.
/// A device that answers 4.13 gets the payload again in the smaller blocks
/// it asks for (RFC 7959 §2.9.3, as Wakaama does); a device that lost the
/// transfer (4.08) gets it again from block 0.
async fn write<S>(inner: &mut S, mut ex: Exchange) -> std::result::Result<Packet, ClientError>
where
    S: Service<Exchange, Response = Packet, Error = ClientError>,
{
    let (addr, op_id) = (ex.addr, ex.op_id);
    let mut first_ack_tx = ex.first_ack_tx.take();
    let payload = std::mem::take(&mut ex.packet.payload);
    let template = ex.packet;
    let mut block_size = (payload.len() > BLOCK_THRESHOLD).then_some(BLOCK_THRESHOLD);

    let mut restarts = 0;
    loop {
        let ack = match block_size {
            None => {
                let mut packet = template.clone();
                packet.payload = payload.clone();
                send_block(inner, addr, op_id, packet).await?
            }
            Some(size) => {
                let blocks = Blocks {
                    template: &template,
                    payload: &payload,
                    size,
                };
                write_blocks(inner, addr, op_id, blocks, &mut first_ack_tx).await?
            }
        };
        let retry_size = match ack.header.code {
            MessageClass::Response(Status::RequestEntityTooLarge) => {
                block_size_hint(&ack).filter(|hint| block_size.is_none_or(|size| *hint < size))
            }
            MessageClass::Response(Status::RequestEntityIncomplete) => block_size,
            _ => None,
        };
        match retry_size {
            Some(size) if restarts < BLOCK_RESTARTS => {
                restarts += 1;
                info!(%addr, op_id, size, restarts, "Block write: restarting");
                block_size = Some(size);
            }
            _ => return Ok(ack),
        }
    }
}

/// A payload to send in Block1 blocks of `size` bytes.
struct Blocks<'a> {
    template: &'a Packet,
    payload: &'a [u8],
    size: usize,
}

/// Sends all blocks, from block 0. Returns the device's final response, or
/// its error response to a block.
async fn write_blocks<S>(
    inner: &mut S,
    addr: SocketAddr,
    op_id: u32,
    blocks: Blocks<'_>,
    first_ack_tx: &mut Option<oneshot::Sender<LwM2mResult>>,
) -> std::result::Result<Packet, ClientError>
where
    S: Service<Exchange, Response = Packet, Error = ClientError>,
{
    let total = blocks.payload.len();
    let mut block_size = blocks.size;
    let mut offset = 0usize;

    info!(%addr, op_id, block_size, "Block write: {} bytes", total);

    loop {
        let end = (offset + block_size).min(total);
        let more = end < total;
        let block_num = offset / block_size;
        let block1 = BlockValue::new(block_num, more, block_size)
            .map_err(|e| ClientError::Encode(format!("{e:?}")))?;

        let mut packet = blocks.template.clone();
        packet.add_option_as(CoapOption::Block1, block1);
        packet.payload = blocks.payload[offset..end].to_vec();
        debug!(%addr, op_id, block_num, more, bytes = end - offset, "Block1 request");

        let ack = send_block(inner, addr, op_id, packet).await?;

        match ack.header.code {
            MessageClass::Response(Status::Continue) => {
                if !more {
                    // The last block must not elicit Continue — device error.
                    return Err(ClientError::UnexpectedContinue);
                }
                // Signal the FOTA handler that the transfer has started.
                if let Some(tx) = first_ack_tx.take() {
                    let _ = tx.send(Ok(ResourceValue::CoapResponse {
                        class: 2,
                        detail: 31,
                    }));
                }
                // Honor the device's SZX negotiation (RFC 7959 §2.5).
                if let Some(dev_block) = ack
                    .get_first_option_as::<BlockValue>(CoapOption::Block1)
                    .and_then(|x| x.ok())
                {
                    if dev_block.num as usize != block_num {
                        warn!(%addr, op_id, block_num, acked = dev_block.num,
                            "Block write: device acknowledged another block");
                        return Err(ClientError::InvalidBlock1);
                    }
                    if dev_block.size() < block_size {
                        info!(%addr, op_id, old_size = block_size, new_size = dev_block.size(),
                            "Block write: device negotiated smaller block size");
                        block_size = dev_block.size();
                    }
                }
                offset = end;
            }
            MessageClass::Response(status) => {
                let (class, detail) = super::response_type_to_class_detail(status);
                if class == 2 {
                    info!(%addr, op_id, "Block write complete");
                } else {
                    warn!(%addr, op_id, block_num, "Block write rejected: {class}.{detail:02}");
                }
                return Ok(ack);
            }
            // Non-response codes are decoded (to 5.00) by the caller.
            _ => return Ok(ack),
        }
    }
}

/// Block size a 4.13 response asks for: the size of its Block1 option, or
/// the largest block size that fits its Size1 option (RFC 7959 §2.9.3).
fn block_size_hint(ack: &Packet) -> Option<usize> {
    if let Some(Ok(block)) = ack.get_first_option_as::<BlockValue>(CoapOption::Block1) {
        return Some(block.size());
    }
    let size1 = ack
        .get_option(CoapOption::Size1)?
        .front()?
        .iter()
        .fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte));
    (4..=10u32)
        .rev()
        .map(|exp| 1usize << exp)
        .find(|size| *size <= size1)
}

/// Sends one block. A block whose exchange timed out is sent again (with a
/// new Message ID) up to [`BLOCK_RESUME_ATTEMPTS`] times.
async fn send_block<S>(
    inner: &mut S,
    addr: SocketAddr,
    op_id: u32,
    packet: Packet,
) -> std::result::Result<Packet, ClientError>
where
    S: Service<Exchange, Response = Packet, Error = ClientError>,
{
    let mut resumes = 0;
    loop {
        let exchange = Exchange {
            addr,
            packet: packet.clone(),
            op_id,
            first_ack_tx: None,
        };
        match inner.ready().await?.call(exchange).await {
            Err(ClientError::Timeout) if resumes < BLOCK_RESUME_ATTEMPTS => {
                resumes += 1;
                warn!(%addr, op_id, resumes, "Block write: block timed out, sending it again");
            }
            result => return result,
        }
    }
}

/// Tower layer wrapping a service with [`BlockWriteService`].
#[derive(Clone, Copy, Default)]
pub struct BlockWriteLayer;

impl<S> Layer<S> for BlockWriteLayer {
    type Service = BlockWriteService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        BlockWriteService { inner }
    }
}

// ── Block-wise read layer ─────────────────────────────────────────────────────

/// Tower service implementing the client side of RFC 7959 Block2: when the
/// response to a GET announces more blocks, the next blocks are requested
/// one by one, and the caller gets one response with the whole body. Other
/// requests pass through unchanged.
#[derive(Clone)]
pub struct BlockReadService<S> {
    inner: S,
}

impl<S> Service<Exchange> for BlockReadService<S>
where
    S: Service<Exchange, Response = Packet, Error = ClientError> + Clone + Send + 'static,
    S::Future: Send,
{
    type Response = Packet;
    type Error = ClientError;
    type Future = Pin<Box<dyn Future<Output = std::result::Result<Packet, ClientError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), ClientError>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, ex: Exchange) -> Self::Future {
        if ex.packet.header.code != MessageClass::Request(Method::Get) {
            return Box::pin(self.inner.call(ex));
        }
        let (addr, op_id, request) = (ex.addr, ex.op_id, ex.packet.clone());
        let first = self.inner.call(ex);
        // Move the ready inner service into the future (tower clone idiom).
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            let mut response = first.await?;
            let Some(first_block) = block2(&response) else {
                return Ok(response);
            };
            let read = Read {
                addr,
                op_id,
                request: &request,
            };
            for restart in 0..=BLOCK2_RESTARTS {
                if let Some(body) = read_blocks(&mut inner, &read, &mut response).await? {
                    debug!(%addr, op_id, bytes = body.len(), "Block2 read complete");
                    response.clear_option(CoapOption::Block2);
                    response.payload = body;
                    return Ok(response);
                }
                if restart < BLOCK2_RESTARTS {
                    // The resource changed during the read: start again.
                    let block0 = block2_request(&request, 0, first_block.size())?;
                    response = send_block(&mut inner, addr, op_id, block0).await?;
                }
            }
            Err(ClientError::InvalidBlock2)
        })
    }
}

/// A GET whose response is read block by block.
struct Read<'a> {
    addr: SocketAddr,
    op_id: u32,
    request: &'a Packet,
}

/// Collects the body starting with `first` (a block-0 response). Returns
/// None if the ETag changed between blocks (RFC 7959 §2.4): the parts would
/// come from different versions of the resource.
async fn read_blocks<S>(
    inner: &mut S,
    read: &Read<'_>,
    first: &mut Packet,
) -> std::result::Result<Option<Vec<u8>>, ClientError>
where
    S: Service<Exchange, Response = Packet, Error = ClientError>,
{
    let mut block = block2(first)
        .filter(|b| b.num == 0)
        .ok_or(ClientError::InvalidBlock2)?;
    let etag = first.get_option(CoapOption::ETag).cloned();
    let mut body = std::mem::take(&mut first.payload);
    while block.more {
        let next = block.num as usize + 1;
        let follow_up = block2_request(read.request, next, block.size())?;
        let chunk = send_block(inner, read.addr, read.op_id, follow_up).await?;
        block = block2(&chunk)
            .filter(|b| b.num as usize == next)
            .ok_or(ClientError::InvalidBlock2)?;
        if chunk.get_option(CoapOption::ETag).cloned() != etag {
            return Ok(None);
        }
        body.extend_from_slice(&chunk.payload);
        if body.len() > MAX_BLOCK2_BODY {
            return Err(ClientError::InvalidBlock2);
        }
    }
    Ok(Some(body))
}

/// The Block2 option of a 2.05 Content response, if any.
fn block2(response: &Packet) -> Option<BlockValue> {
    if response.header.code != MessageClass::Response(Status::Content) {
        return None;
    }
    response
        .get_first_option_as::<BlockValue>(CoapOption::Block2)
        .and_then(|x| x.ok())
}

/// The original request asking for block `num` (RFC 7959 §2.4).
fn block2_request(
    request: &Packet,
    num: usize,
    size: usize,
) -> std::result::Result<Packet, ClientError> {
    let block = BlockValue::new(num, false, size).map_err(|_| ClientError::InvalidBlock2)?;
    let mut packet = request.clone();
    packet.clear_option(CoapOption::Block2);
    packet.add_option_as(CoapOption::Block2, block);
    Ok(packet)
}

/// Tower layer wrapping a service with [`BlockReadService`].
#[derive(Clone, Copy, Default)]
pub struct BlockReadLayer;

impl<S> Layer<S> for BlockReadLayer {
    type Service = BlockReadService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        BlockReadService { inner }
    }
}

// ── Dispatch driver ──────────────────────────────────────────────────────────

pub async fn run(
    socket: Arc<UdpSocket>,
    registry: DeviceRegistry,
    mut dispatch_rx: mpsc::Receiver<DispatchRequest>,
    event_sender: EventSender,
    acks: AckMap,
    cancel: CancellationToken,
) -> Result<()> {
    let service = coap_client_service(socket, acks);
    let mut queues: HashMap<SocketAddr, mpsc::UnboundedSender<PendingOperation>> = HashMap::new();

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                tracing::info!("CoAP dispatch task shutting down");
                return Ok(());
            }
            Some(req) = dispatch_rx.recv() => {
                let queue = queues.entry(req.addr).or_insert_with(|| {
                    spawn_device_worker(service.clone(), registry.clone(), req.addr, event_sender.clone())
                });
                for op in req.ops {
                    let _ = queue.send(op);
                }
            }
        }
    }
}

/// Starts the worker that sends the operations for one device one after
/// another (RFC 7252 NSTART=1), in the order they were queued.
fn spawn_device_worker(
    service: CoapClientService,
    registry: DeviceRegistry,
    addr: SocketAddr,
    event_sender: EventSender,
) -> mpsc::UnboundedSender<PendingOperation> {
    let (queue, mut ops) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(op) = ops.recv().await {
            dispatch_op(
                service.clone(),
                registry.clone(),
                addr,
                op,
                event_sender.clone(),
            )
            .await;
        }
    });
    queue
}

/// Send one operation through the client service stack and complete its
/// response channel with the outcome.
async fn dispatch_op(
    service: CoapClientService,
    registry: DeviceRegistry,
    addr: SocketAddr,
    mut op: PendingOperation,
    event_sender: EventSender,
) {
    let packet = match build_request(&op.command, op_token(op.id)) {
        Ok(p) => p,
        Err(e) => {
            warn!(op_id = op.id, "Failed to build CoAP request: {e}");
            let _ = op.response_tx.send(Err(LwM2mError::BadRequest));
            return;
        }
    };

    let exchange = Exchange {
        addr,
        packet,
        op_id: op.id,
        first_ack_tx: op.first_ack_tx.take(),
    };

    let result = match service.oneshot(exchange).await {
        Ok(ack) => super::coap_response_to_result(&ack),
        Err(ClientError::Timeout) => {
            warn!(%addr, op_id = op.id, "Device unreachable, operation timed out");
            mark_device_offline(&registry, addr, &event_sender).await;
            Err(LwM2mError::Timeout)
        }
        Err(ClientError::Send(e)) => {
            warn!(%addr, op_id = op.id, "Failed to send: {e}");
            mark_device_offline(&registry, addr, &event_sender).await;
            Err(LwM2mError::Timeout)
        }
        Err(ClientError::Reset)
        | Err(ClientError::UnexpectedContinue)
        | Err(ClientError::InvalidBlock1)
        | Err(ClientError::InvalidBlock2) => Err(LwM2mError::CoapError {
            class: 5,
            detail: 0,
        }),
        Err(ClientError::Encode(e)) => {
            warn!(op_id = op.id, "Failed to encode CoAP packet: {e}");
            Err(LwM2mError::BadRequest)
        }
    };
    let _ = op.response_tx.send(result);
}

/// CoAP token: lower 4 bytes = op id (u32), upper 4 bytes random.
/// Op ids restart at 1, so the random part keeps a late ACK from before a
/// restart from matching a new operation. AtomicU64 is unavailable on 32-bit
/// ARM, so op ids are u32.
fn op_token(op_id: u32) -> [u8; 8] {
    let mut token = [0u8; 8];
    token[..4].copy_from_slice(&op_id.to_le_bytes());
    UnwrapErr(SysRng).fill_bytes(&mut token[4..]);
    token
}

fn build_request(command: &LwM2mCommand, token: [u8; 8]) -> Result<Packet> {
    let mut packet = Packet::new();
    packet.header.set_type(MessageType::Confirmable);
    packet.set_token(token.to_vec());

    match command {
        LwM2mCommand::Read { path } => {
            packet.header.code = MessageClass::Request(Method::Get);
            for id in path {
                packet.add_option(CoapOption::UriPath, id.to_string().into_bytes());
            }
            packet.add_option(
                CoapOption::Accept,
                super::encode_content_format(super::content_format::SENML_CBOR),
            );
        }
        LwM2mCommand::Write {
            path,
            value,
            content_format,
        } => {
            packet.header.code = MessageClass::Request(Method::Put);
            add_uri_path(&mut packet, &path.as_uri_path());
            packet.add_option(
                CoapOption::ContentFormat,
                super::encode_content_format(*content_format),
            );
            packet.payload = value.clone();
        }
        LwM2mCommand::Execute { path, args } => {
            packet.header.code = MessageClass::Request(Method::Post);
            add_uri_path(&mut packet, &path.as_uri_path());
            if let Some(args) = args {
                packet.payload = args.clone();
            }
        }
    }
    Ok(packet)
}

fn add_uri_path(packet: &mut Packet, path: &str) {
    for segment in path.split('/') {
        packet.add_option(CoapOption::UriPath, segment.as_bytes().to_vec());
    }
}

async fn mark_device_offline(
    registry: &DeviceRegistry,
    addr: SocketAddr,
    event_sender: &EventSender,
) {
    if let Some(endpoint) = registry.set_device_offline(addr).await {
        info!(device = %endpoint, activity = "connection-status", "Device is offline");
        event_sender.send_connection_status(&endpoint, false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lwm2m::new_ack_map;
    use std::sync::Mutex as StdMutex;

    const TOKEN: [u8; 8] = [0x2A, 0, 0, 0, 0, 0, 0, 0];

    #[test]
    fn read_request_has_path_and_accept() {
        let read = LwM2mCommand::Read {
            path: vec![32765, 0],
        };
        let packet = build_request(&read, TOKEN).unwrap();
        let segments: Vec<_> = packet
            .get_option(CoapOption::UriPath)
            .unwrap()
            .iter()
            .map(|s| String::from_utf8(s.clone()).unwrap())
            .collect();
        assert_eq!(segments, ["32765", "0"]);
        let accept = packet.get_option(CoapOption::Accept).unwrap();
        assert_eq!(accept.front().unwrap(), &vec![112]);
    }

    fn put_packet(payload: &[u8]) -> Packet {
        let mut packet = Packet::new();
        packet.header.set_type(MessageType::Confirmable);
        packet.header.code = MessageClass::Request(Method::Put);
        packet.set_token(TOKEN.to_vec());
        add_uri_path(&mut packet, "5/0/0");
        packet.add_option(CoapOption::ContentFormat, vec![42]);
        packet.payload = payload.to_vec();
        packet
    }

    fn exchange(packet: Packet, addr: SocketAddr) -> Exchange {
        Exchange {
            addr,
            packet,
            op_id: 42,
            first_ack_tx: None,
        }
    }

    fn any_peer() -> SocketAddr {
        "127.0.0.1:9".parse().unwrap()
    }

    // ── ExchangeService ──────────────────────────────────────────────────────

    async fn exchange_service() -> (ExchangeService, AckMap, UdpSocket) {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let acks = new_ack_map();
        (ExchangeService::new(socket, acks.clone()), acks, peer)
    }

    /// Responder standing in for the server receive loop: waits until the
    /// exchange has registered itself, then routes an ACK (or drops the
    /// sender to simulate a RST).
    fn respond_via_ack_map(acks: AckMap, peer: SocketAddr, status: Option<Status>) {
        tokio::spawn(async move {
            loop {
                if let Some(&mid) = acks.waiting_mids(peer).await.first() {
                    match status {
                        Some(status) => {
                            let mut ack = Packet::new();
                            ack.header.set_type(MessageType::Acknowledgement);
                            ack.header.code = MessageClass::Response(status);
                            ack.header.message_id = mid;
                            ack.set_token(TOKEN.to_vec());
                            acks.complete_ack(peer, ack).await;
                        }
                        // The exchange must report Reset.
                        None => {
                            acks.reset(peer, mid).await;
                        }
                    }
                    return;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
    }

    #[test]
    fn op_token_carries_op_id_and_random_bytes() {
        let first = op_token(0x0102_0304);
        let second = op_token(0x0102_0304);

        assert_eq!(first[..4], 0x0102_0304u32.to_le_bytes());
        assert_eq!(second[..4], first[..4]);
        // Op ids restart at 1; a late ACK from before a restart must not
        // match a new operation with the same id.
        assert_ne!(first[4..], second[4..]);
    }

    /// Device answering with an empty ACK, then (optionally) a separate
    /// 2.05 response, as the P14 mowers do.
    fn respond_separately(acks: AckMap, peer: SocketAddr, send_response: bool) {
        tokio::spawn(async move {
            let mid = loop {
                if let Some(&mid) = acks.waiting_mids(peer).await.first() {
                    break mid;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            };
            let mut empty_ack = Packet::new();
            empty_ack.header.set_type(MessageType::Acknowledgement);
            empty_ack.header.code = MessageClass::Empty;
            empty_ack.header.message_id = mid;
            acks.complete_ack(peer, empty_ack).await;
            if send_response {
                let mut response = Packet::new();
                response.header.set_type(MessageType::Confirmable);
                response.header.code = MessageClass::Response(Status::Content);
                response.set_token(TOKEN.to_vec());
                acks.complete_response(peer, response).await;
            }
        });
    }

    #[tokio::test]
    async fn exchange_returns_separate_response_after_empty_ack() {
        let (mut svc, acks, peer) = exchange_service().await;
        let addr = peer.local_addr().unwrap();
        respond_separately(acks.clone(), addr, true);

        let response = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(b"x"), addr))
            .await
            .unwrap();

        assert_eq!(
            response.header.code,
            MessageClass::Response(Status::Content)
        );
        assert!(acks.is_empty().await);
    }

    #[tokio::test(start_paused = true)]
    async fn exchange_times_out_without_separate_response() {
        let (mut svc, acks, peer) = exchange_service().await;
        let addr = peer.local_addr().unwrap();
        respond_separately(acks.clone(), addr, false);

        let result = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(b"x"), addr))
            .await;

        assert!(matches!(result, Err(ClientError::Timeout)));
        assert!(acks.is_empty().await, "waiters must be removed");
    }

    #[tokio::test]
    async fn exchange_resolves_with_routed_ack() {
        let (mut svc, acks, peer) = exchange_service().await;
        respond_via_ack_map(acks, peer.local_addr().unwrap(), Some(Status::Changed));

        let ack = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(b"x"), peer.local_addr().unwrap()))
            .await
            .unwrap();

        assert_eq!(ack.header.code, MessageClass::Response(Status::Changed));
    }

    #[tokio::test]
    async fn exchange_reports_reset_when_sender_dropped() {
        let (mut svc, acks, peer) = exchange_service().await;
        respond_via_ack_map(acks, peer.local_addr().unwrap(), None);

        let result = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(b"x"), peer.local_addr().unwrap()))
            .await;

        assert!(matches!(result, Err(ClientError::Reset)));
    }

    #[tokio::test(start_paused = true)]
    async fn exchange_times_out_after_identical_retransmits() {
        let (mut svc, acks, peer) = exchange_service().await;
        let addr = peer.local_addr().unwrap();

        let result = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(b"x"), addr))
            .await;
        assert!(matches!(result, Err(ClientError::Timeout)));
        assert!(acks.is_empty().await, "stale sender must be removed");

        // Drain with real time: paused time plus socket IO races the timeout.
        tokio::time::resume();

        // RFC 7252 §4.2: all retransmits must be byte-identical (same MID).
        let mut datagrams = Vec::new();
        let mut buf = [0u8; 128];
        while let Ok(Ok((len, _))) =
            tokio::time::timeout(Duration::from_millis(50), peer.recv_from(&mut buf)).await
        {
            datagrams.push(buf[..len].to_vec());
        }
        assert_eq!(datagrams.len(), MAX_RETRANSMIT as usize + 1);
        assert!(datagrams.windows(2).all(|w| w[0] == w[1]));
    }

    // ── BlockWriteService ────────────────────────────────────────────────────

    /// Inner service standing in for the exchange transport: records every
    /// request packet and answers like a device would.
    #[derive(Clone)]
    struct MockDevice {
        calls: Arc<StdMutex<Vec<Packet>>>,
        /// Block size the device negotiates down to in its Continue responses.
        negotiate: Option<usize>,
        final_status: Status,
        /// Answer every block — including the final one — with 2.31 Continue.
        always_continue: bool,
        /// Indices of calls that get no answer (exchange timeout).
        lost_calls: Vec<usize>,
        /// Acknowledge every block as block 0 (a confused device).
        ack_block_zero: bool,
        /// Largest payload the device accepts; larger ones get 4.13 with a
        /// Block1 size hint.
        max_payload: Option<usize>,
        /// Indices of calls answered with 4.08 (device lost the transfer).
        incomplete_calls: Vec<usize>,
    }

    impl MockDevice {
        fn new(final_status: Status) -> Self {
            Self {
                calls: Arc::new(StdMutex::new(Vec::new())),
                negotiate: None,
                final_status,
                always_continue: false,
                lost_calls: Vec::new(),
                ack_block_zero: false,
                max_payload: None,
                incomplete_calls: Vec::new(),
            }
        }
    }

    impl MockDevice {
        fn error_ack(&self, index: usize, request: &Packet) -> Option<Packet> {
            let mut ack = Packet::new();
            ack.header.set_type(MessageType::Acknowledgement);
            ack.set_token(request.get_token().to_vec());
            if self.incomplete_calls.contains(&index) {
                ack.header.code = MessageClass::Response(Status::RequestEntityIncomplete);
                return Some(ack);
            }
            let max = self.max_payload?;
            if request.payload.len() <= max {
                return None;
            }
            ack.header.code = MessageClass::Response(Status::RequestEntityTooLarge);
            ack.add_option_as(CoapOption::Block1, BlockValue::new(0, true, max).unwrap());
            Some(ack)
        }
    }

    impl Service<Exchange> for MockDevice {
        type Response = Packet;
        type Error = ClientError;
        type Future =
            Pin<Box<dyn Future<Output = std::result::Result<Packet, ClientError>> + Send>>;

        fn poll_ready(
            &mut self,
            _cx: &mut Context<'_>,
        ) -> Poll<std::result::Result<(), ClientError>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, ex: Exchange) -> Self::Future {
            let index = {
                let mut calls = self.calls.lock().unwrap();
                calls.push(ex.packet.clone());
                calls.len() - 1
            };
            if self.lost_calls.contains(&index) {
                return Box::pin(std::future::ready(Err(ClientError::Timeout)));
            }
            if let Some(ack) = self.error_ack(index, &ex.packet) {
                return Box::pin(std::future::ready(Ok(ack)));
            }
            let block1 = ex
                .packet
                .get_first_option_as::<BlockValue>(CoapOption::Block1)
                .and_then(|x| x.ok());

            let mut ack = Packet::new();
            ack.header.set_type(MessageType::Acknowledgement);
            ack.set_token(ex.packet.get_token().to_vec());
            match block1 {
                Some(b) if b.more || self.always_continue => {
                    ack.header.code = MessageClass::Response(Status::Continue);
                    let size = self.negotiate.unwrap_or_else(|| b.size());
                    let num = if self.ack_block_zero {
                        0
                    } else {
                        b.num as usize
                    };
                    ack.add_option_as(
                        CoapOption::Block1,
                        BlockValue::new(num, b.more, size).unwrap(),
                    );
                }
                _ => ack.header.code = MessageClass::Response(self.final_status),
            }
            Box::pin(std::future::ready(Ok(ack)))
        }
    }

    fn block1_of(packet: &Packet) -> Option<BlockValue> {
        packet
            .get_first_option_as::<BlockValue>(CoapOption::Block1)
            .and_then(|x| x.ok())
    }

    #[tokio::test]
    async fn small_put_passes_through_unsplit() {
        let mock = MockDevice::new(Status::Changed);
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockWriteLayer.layer(mock);

        let payload = vec![0xAB; BLOCK_THRESHOLD]; // at threshold: no split
        let ack = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(&payload), any_peer()))
            .await
            .unwrap();

        assert_eq!(ack.header.code, MessageClass::Response(Status::Changed));
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert!(block1_of(&calls[0]).is_none());
        assert_eq!(calls[0].payload, payload);
    }

    #[tokio::test]
    async fn large_put_is_split_and_reassembles() {
        let mock = MockDevice::new(Status::Changed);
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockWriteLayer.layer(mock);

        let payload: Vec<u8> = (0..2400u32).map(|i| i as u8).collect();
        let ack = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(&payload), any_peer()))
            .await
            .unwrap();

        assert_eq!(ack.header.code, MessageClass::Response(Status::Changed));
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 5); // 4 * 512 + 352

        let reassembled: Vec<u8> = calls.iter().flat_map(|p| p.payload.clone()).collect();
        assert_eq!(reassembled, payload);

        for (i, packet) in calls.iter().enumerate() {
            let b = block1_of(packet).expect("every block must carry Block1");
            assert_eq!(usize::from(b.num), i);
            assert_eq!(b.more, i < 4);
            assert_eq!(packet.get_token(), TOKEN);
        }
    }

    #[tokio::test]
    async fn very_large_put_is_split_into_blocks_and_reassembles() {
        let mock = MockDevice::new(Status::Changed);
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockWriteLayer.layer(mock);

        let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        svc.ready()
            .await
            .unwrap()
            .call(exchange(put_packet(&payload), any_peer()))
            .await
            .unwrap();

        let calls = calls.lock().unwrap();
        assert!(calls.iter().all(|p| p.payload.len() <= BLOCK_THRESHOLD));
        let reassembled: Vec<u8> = calls.iter().flat_map(|p| p.payload.clone()).collect();
        assert_eq!(reassembled, payload);
    }

    #[tokio::test]
    async fn block_write_fires_first_ack_after_first_continue() {
        let mut svc = BlockWriteLayer.layer(MockDevice::new(Status::Changed));

        let (tx, mut rx) = oneshot::channel();
        let mut ex = exchange(put_packet(&vec![1u8; 1400]), any_peer());
        ex.first_ack_tx = Some(tx);

        svc.ready().await.unwrap().call(ex).await.unwrap();

        match rx.try_recv() {
            Ok(Ok(ResourceValue::CoapResponse {
                class: 2,
                detail: 31,
            })) => {}
            other => panic!("expected first-ack Continue signal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn block_write_uses_wakaama_block_size() {
        let mock = MockDevice::new(Status::Changed);
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockWriteLayer.layer(mock);

        svc.ready()
            .await
            .unwrap()
            .call(exchange(put_packet(&vec![1u8; 3000]), any_peer()))
            .await
            .unwrap();

        assert_eq!(payload_sizes(&calls), [512, 512, 512, 512, 512, 440]);
    }

    #[tokio::test]
    async fn large_post_is_sent_block_wise() {
        let mock = MockDevice::new(Status::Changed);
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockWriteLayer.layer(mock);
        let mut post = put_packet(&vec![2u8; 1500]);
        post.header.code = MessageClass::Request(Method::Post);

        svc.ready()
            .await
            .unwrap()
            .call(exchange(post, any_peer()))
            .await
            .unwrap();

        assert_eq!(payload_sizes(&calls), [512, 512, 476]);
        assert!(calls
            .lock()
            .unwrap()
            .iter()
            .all(|p| p.header.code == MessageClass::Request(Method::Post)));
    }

    #[tokio::test]
    async fn block_write_honors_szx_negotiation() {
        let mut mock = MockDevice::new(Status::Changed);
        mock.negotiate = Some(128);
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockWriteLayer.layer(mock);

        let payload: Vec<u8> = (0..2048u32).map(|i| (i % 251) as u8).collect();
        svc.ready()
            .await
            .unwrap()
            .call(exchange(put_packet(&payload), any_peer()))
            .await
            .unwrap();

        let calls = calls.lock().unwrap();
        // First block at 512, remaining 1536 bytes in 128-byte blocks.
        assert_eq!(calls[0].payload.len(), 512);
        assert!(calls[1..].iter().all(|p| p.payload.len() <= 128));

        let reassembled: Vec<u8> = calls.iter().flat_map(|p| p.payload.clone()).collect();
        assert_eq!(reassembled, payload);
    }

    #[tokio::test]
    async fn block_write_resumes_after_block_timeout() {
        let mut mock = MockDevice::new(Status::Changed);
        mock.lost_calls = vec![1];
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockWriteLayer.layer(mock);

        let ack = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(&vec![7u8; 1200]), any_peer()))
            .await
            .unwrap();

        assert_eq!(ack.header.code, MessageClass::Response(Status::Changed));
        let nums: Vec<u32> = calls
            .lock()
            .unwrap()
            .iter()
            .map(|p| block1_of(p).unwrap().num as u32)
            .collect();
        assert_eq!(nums, [0, 1, 1, 2], "block 1 is sent again");
    }

    #[tokio::test]
    async fn block_write_fails_after_repeated_block_timeouts() {
        let mut mock = MockDevice::new(Status::Changed);
        mock.lost_calls = (1..=BLOCK_RESUME_ATTEMPTS as usize + 1).collect();
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockWriteLayer.layer(mock);

        let result = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(&vec![7u8; 1200]), any_peer()))
            .await;

        assert!(matches!(result, Err(ClientError::Timeout)));
        assert_eq!(
            calls.lock().unwrap().len(),
            BLOCK_RESUME_ATTEMPTS as usize + 2
        );
    }

    #[tokio::test]
    async fn continue_for_other_block_is_an_error() {
        let mut mock = MockDevice::new(Status::Changed);
        mock.ack_block_zero = true;
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockWriteLayer.layer(mock);

        let result = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(&vec![7u8; 3600]), any_peer()))
            .await;

        assert!(matches!(result, Err(ClientError::InvalidBlock1)));
        assert_eq!(calls.lock().unwrap().len(), 2, "stops at the mismatch");
    }

    fn payload_sizes(calls: &StdMutex<Vec<Packet>>) -> Vec<usize> {
        calls
            .lock()
            .unwrap()
            .iter()
            .map(|p| p.payload.len())
            .collect()
    }

    #[test]
    fn block_size_hint_uses_block1_or_size1() {
        let mut ack = Packet::new();
        ack.header.code = MessageClass::Response(Status::RequestEntityTooLarge);
        assert_eq!(block_size_hint(&ack), None);

        ack.add_option(CoapOption::Size1, 300u16.to_be_bytes().to_vec());
        assert_eq!(block_size_hint(&ack), Some(256));

        ack.add_option_as(CoapOption::Block1, BlockValue::new(0, true, 64).unwrap());
        assert_eq!(block_size_hint(&ack), Some(64));
    }

    #[tokio::test]
    async fn too_large_single_put_is_resent_block_wise() {
        let mut mock = MockDevice::new(Status::Changed);
        mock.max_payload = Some(128);
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockWriteLayer.layer(mock);
        let payload: Vec<u8> = (0..400u32).map(|i| i as u8).collect();

        let ack = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(&payload), any_peer()))
            .await
            .unwrap();

        assert_eq!(ack.header.code, MessageClass::Response(Status::Changed));
        assert_eq!(payload_sizes(&calls), [400, 128, 128, 128, 16]);
        let calls = calls.lock().unwrap();
        let resent: Vec<u8> = calls[1..].iter().flat_map(|p| p.payload.clone()).collect();
        assert_eq!(resent, payload);
    }

    #[tokio::test]
    async fn too_large_block_restarts_with_smaller_blocks() {
        let mut mock = MockDevice::new(Status::Changed);
        mock.max_payload = Some(256);
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockWriteLayer.layer(mock);
        let payload = vec![3u8; 1600];

        svc.ready()
            .await
            .unwrap()
            .call(exchange(put_packet(&payload), any_peer()))
            .await
            .unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(block1_of(&calls[1]).unwrap().num, 0, "restart at block 0");
        assert!(calls[1..].iter().all(|p| p.payload.len() <= 256));
        let resent: usize = calls[1..].iter().map(|p| p.payload.len()).sum();
        assert_eq!(resent, payload.len());
    }

    #[tokio::test]
    async fn request_entity_incomplete_restarts_transfer() {
        let mut mock = MockDevice::new(Status::Changed);
        mock.incomplete_calls = vec![1];
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockWriteLayer.layer(mock);

        let ack = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(&vec![5u8; 3600]), any_peer()))
            .await
            .unwrap();

        assert_eq!(ack.header.code, MessageClass::Response(Status::Changed));
        let calls = calls.lock().unwrap();
        assert_eq!(block1_of(&calls[2]).unwrap().num, 0, "restart at block 0");
    }

    #[tokio::test]
    async fn repeated_request_entity_incomplete_is_returned() {
        let mut mock = MockDevice::new(Status::Changed);
        mock.incomplete_calls = (0..10).collect();
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockWriteLayer.layer(mock);

        let ack = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(&vec![5u8; 3600]), any_peer()))
            .await
            .unwrap();

        assert_eq!(
            ack.header.code,
            MessageClass::Response(Status::RequestEntityIncomplete)
        );
        assert_eq!(calls.lock().unwrap().len(), BLOCK_RESTARTS as usize + 1);
    }

    #[tokio::test]
    async fn continue_on_final_block_is_an_error() {
        let mut mock = MockDevice::new(Status::Changed);
        mock.always_continue = true;
        let mut svc = BlockWriteLayer.layer(mock);

        let result = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(&vec![1u8; 1400]), any_peer()))
            .await;

        assert!(matches!(result, Err(ClientError::UnexpectedContinue)));
    }

    #[tokio::test]
    async fn block_error_response_is_returned_to_caller() {
        let mut svc = BlockWriteLayer.layer(MockDevice::new(Status::NotFound));

        let ack = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(put_packet(&vec![1u8; 1400]), any_peer()))
            .await
            .unwrap();

        // The caller decodes the final response; 4.04 must survive the layer.
        assert_eq!(ack.header.code, MessageClass::Response(Status::NotFound));
        assert!(matches!(
            crate::lwm2m::coap_response_to_result(&ack),
            Err(LwM2mError::CoapError {
                class: 4,
                detail: 4
            })
        ));
    }

    // ── Dispatch driver ──────────────────────────────────────────────────────

    fn read_op(id: u32) -> PendingOperation {
        let (response_tx, _) = oneshot::channel();
        let read = LwM2mCommand::Read {
            path: vec![3, 0, id as u16],
        };
        PendingOperation::new(id, read, response_tx)
    }

    async fn recv_request(device: &UdpSocket, wait: Duration) -> Option<Packet> {
        let mut buf = [0u8; 1500];
        let (len, _) = tokio::time::timeout(wait, device.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        Packet::from_bytes(&buf[..len]).ok()
    }

    fn content_ack(request: &Packet) -> Packet {
        let mut ack = Packet::new();
        ack.header.set_type(MessageType::Acknowledgement);
        ack.header.code = MessageClass::Response(Status::Content);
        ack.header.message_id = request.header.message_id;
        ack.set_token(request.get_token().to_vec());
        ack
    }

    #[tokio::test]
    async fn operations_to_one_device_run_one_at_a_time() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = device.local_addr().unwrap();
        let acks = new_ack_map();
        let (dispatch_tx, dispatch_rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();
        tokio::spawn(run(
            socket,
            DeviceRegistry::new(),
            dispatch_rx,
            EventSender::new(),
            acks.clone(),
            cancel.clone(),
        ));

        let ops = vec![read_op(1), read_op(2)];
        dispatch_tx
            .send(DispatchRequest { addr, ops })
            .await
            .unwrap();

        let first = recv_request(&device, Duration::from_secs(1)).await.unwrap();
        // RFC 7252 NSTART=1: no second request while the first is open.
        assert!(recv_request(&device, Duration::from_millis(300))
            .await
            .is_none());
        acks.complete_ack(addr, content_ack(&first)).await;
        let second = recv_request(&device, Duration::from_secs(1)).await;
        assert!(second.is_some(), "second request follows the first ACK");
        cancel.cancel();
    }

    #[tokio::test]
    async fn client_service_limits_concurrent_exchanges() {
        let (_svc, acks, peer) = exchange_service().await;
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut service = coap_client_service(socket, acks);
        let addr = peer.local_addr().unwrap();

        let mut in_flight = Vec::new();
        for _ in 0..MAX_CONCURRENT_EXCHANGES {
            let svc = service.ready().await.unwrap();
            in_flight.push(svc.call(exchange(put_packet(b"x"), addr)));
        }

        let next = tokio::time::timeout(Duration::from_millis(10), service.ready()).await;
        assert!(next.is_err(), "limit must hold back the next exchange");
        drop(in_flight);
        assert!(service.ready().await.is_ok());
    }

    // ── BlockReadLayer ───────────────────────────────────────────────────────

    /// Inner service standing in for a device that answers GET requests
    /// with `body` in Block2 chunks of `block_size` bytes.
    #[derive(Clone)]
    struct MockBlock2Device {
        body: Vec<u8>,
        block_size: usize,
        calls: Arc<StdMutex<Vec<Packet>>>,
        /// Answer follow-ups with this block number instead of the requested.
        wrong_num: Option<usize>,
        /// ETag of the answer to each call; the resource changes when it does.
        etags: Vec<u8>,
    }

    impl MockBlock2Device {
        fn new(body: Vec<u8>) -> Self {
            Self {
                body,
                block_size: 16,
                calls: Arc::new(StdMutex::new(Vec::new())),
                wrong_num: None,
                etags: Vec::new(),
            }
        }
    }

    impl Service<Exchange> for MockBlock2Device {
        type Response = Packet;
        type Error = ClientError;
        type Future =
            Pin<Box<dyn Future<Output = std::result::Result<Packet, ClientError>> + Send>>;

        fn poll_ready(
            &mut self,
            _cx: &mut Context<'_>,
        ) -> Poll<std::result::Result<(), ClientError>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, ex: Exchange) -> Self::Future {
            let index = {
                let mut calls = self.calls.lock().unwrap();
                calls.push(ex.packet.clone());
                calls.len() - 1
            };
            let etag = self.etags.get(index).copied();
            let requested = ex
                .packet
                .get_first_option_as::<BlockValue>(CoapOption::Block2)
                .and_then(|x| x.ok())
                .map_or(0, |b| b.num as usize);
            let num = match (requested, self.wrong_num) {
                (n, Some(wrong)) if n > 0 => wrong,
                (n, _) => n,
            };
            let start = num * self.block_size;
            let end = (start + self.block_size).min(self.body.len());
            let more = end < self.body.len();

            let mut ack = Packet::new();
            ack.header.set_type(MessageType::Acknowledgement);
            ack.header.code = MessageClass::Response(Status::Content);
            ack.set_token(ex.packet.get_token().to_vec());
            ack.add_option_as(
                CoapOption::Block2,
                BlockValue::new(num, more, self.block_size).unwrap(),
            );
            ack.payload = self.body[start..end].to_vec();
            if let Some(etag) = etag {
                ack.add_option(CoapOption::ETag, vec![etag]);
            }
            Box::pin(std::future::ready(Ok(ack)))
        }
    }

    fn get_packet() -> Packet {
        let mut packet = put_packet(b"");
        packet.header.code = MessageClass::Request(Method::Get);
        packet.clear_option(CoapOption::ContentFormat);
        packet
    }

    #[tokio::test]
    async fn block2_response_is_reassembled() {
        let body: Vec<u8> = (0..50u8).collect();
        let mock = MockBlock2Device::new(body.clone());
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockReadLayer.layer(mock);

        let response = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(get_packet(), any_peer()))
            .await
            .unwrap();

        assert_eq!(response.payload, body);
        assert_eq!(
            response.header.code,
            MessageClass::Response(Status::Content)
        );
        assert!(response
            .get_first_option_as::<BlockValue>(CoapOption::Block2)
            .is_none());
        let calls = calls.lock().unwrap();
        let nums: Vec<usize> = calls[1..]
            .iter()
            .map(|p| {
                p.get_first_option_as::<BlockValue>(CoapOption::Block2)
                    .unwrap()
                    .unwrap()
                    .num as usize
            })
            .collect();
        assert_eq!(nums, [1, 2, 3], "follow-ups request the next blocks");
        assert!(calls
            .iter()
            .all(|p| p.header.code == MessageClass::Request(Method::Get)));
    }

    #[tokio::test]
    async fn block2_with_unexpected_block_number_is_an_error() {
        let mut mock = MockBlock2Device::new(vec![1u8; 50]);
        mock.wrong_num = Some(0);
        let mut svc = BlockReadLayer.layer(mock);

        let result = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(get_packet(), any_peer()))
            .await;

        assert!(matches!(result, Err(ClientError::InvalidBlock2)));
    }

    #[tokio::test]
    async fn block2_read_restarts_when_resource_changes() {
        let body: Vec<u8> = (0..50u8).collect();
        let mut mock = MockBlock2Device::new(body.clone());
        // Block 1 already comes from a new version (ETag 2).
        mock.etags = vec![1, 2, 2, 2, 2, 2];
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockReadLayer.layer(mock);

        let response = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(get_packet(), any_peer()))
            .await
            .unwrap();

        assert_eq!(response.payload, body);
        let nums: Vec<usize> = calls
            .lock()
            .unwrap()
            .iter()
            .map(|p| {
                p.get_first_option_as::<BlockValue>(CoapOption::Block2)
                    .map_or(0, |b| b.unwrap().num as usize)
            })
            .collect();
        assert_eq!(nums, [0, 1, 0, 1, 2, 3], "read starts again at block 0");
    }

    #[tokio::test]
    async fn block2_read_fails_when_resource_keeps_changing() {
        let mut mock = MockBlock2Device::new(vec![1u8; 50]);
        mock.etags = (0..20).collect();
        let mut svc = BlockReadLayer.layer(mock);

        let result = svc
            .ready()
            .await
            .unwrap()
            .call(exchange(get_packet(), any_peer()))
            .await;

        assert!(matches!(result, Err(ClientError::InvalidBlock2)));
    }

    #[tokio::test]
    async fn block2_on_non_get_request_is_passed_through() {
        let mock = MockBlock2Device::new(vec![1u8; 50]);
        let calls = Arc::clone(&mock.calls);
        let mut svc = BlockReadLayer.layer(mock);

        svc.ready()
            .await
            .unwrap()
            .call(exchange(put_packet(b"x"), any_peer()))
            .await
            .unwrap();

        assert_eq!(calls.lock().unwrap().len(), 1);
    }
}
