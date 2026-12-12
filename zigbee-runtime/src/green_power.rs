//! Green Power Proxy Basic integration (GP 1.1, docs-14-0563 "Green Power
//! Basic").
//!
//! The protocol state machine lives in [`zigbee_gp::proxy`]; this module only
//! connects it to the router runtime:
//!
//! * the receive demultiplexer hands NWK protocol-version-3 frames (GPDFs) to
//!   [`Proxy::on_gpdf`] instead of the Zigbee NWK layer;
//! * Green Power cluster frames for the GP endpoint (242, profile 0xA1E0) are
//!   routed to the proxy (GP Pairing, Proxy Commissioning Mode, Response,
//!   Notification Response, Proxy Table Request, client attribute reads), and
//!   overheard GP Notifications of other proxies cancel our own duplicate
//!   tunnelling;
//! * `Device_annce` feeds sink address updates and alias conflict detection;
//! * [`ZigbeeDevice::gp_poll`] transmits due GP Notifications / Commissioning
//!   Notifications / replies through APS, with the NWK alias the proxy selected
//!   (GP 1.1 A.3.6.3.3).
//!
//! The application owns the event loop: it calls [`ZigbeeDevice::gp_poll`]
//! every pass and bounds its receive timeout with
//! [`ZigbeeDevice::gp_next_wait_us`], because the tunnelling delay
//! (Dmin..Dmin+Dmax = 15..115 ms) is far below the runtime's one-second tick.
//!
//! Proxy Table persistence is the product's responsibility through
//! [`crate::gp_store`]; [`ZigbeeDevice::gp_take_dirty`] reports when the table
//! changed.
//!
//! With `green-power-sink` the router is also a GP sink (combo device,
//! [`zigbee_gp::sink`]): GP server commands on the GP endpoint (GP
//! Notification, GP Commissioning Notification, GP Sink Commissioning Mode,
//! GP Sink Table Request, server attribute reads and writes) go to the sink;
//! a GPDF heard directly is processed by the sink as well as by the proxy and
//! is never tunnelled to this node; translated GPD commands are delivered to
//! the configured local application endpoint through the ZCL dispatcher as
//! locally originated, non-unicast commands; the Sink Table shares the GP
//! journal of [`crate::gp_store`].

#[cfg(feature = "green-power-ncp")] pub mod ncp;

#[cfg(feature = "green-power-sink")]
use crate::{
    ClusterRef,
    event_loop::StackEvent,
    gp_sink_keys,
    zcl_dispatch::{LocalClusters, LocalZclCtx},
};
use crate::{ZigbeeDevice, role};
#[cfg(not(feature = "green-power-bidirectional"))]
use core::future::{self, Future};
use heapless::Vec;
use zigbee_aps::{
    ApsAddress,
    ApsAddressMode,
    ApsLayer,
    ApsTxOptions,
    apsde,
    apsme::{self, AddGroupConfirm, RemoveGroupConfirm},
};
#[cfg(all(feature = "green-power-sink", not(feature = "green-power-ncp")))]
use zigbee_gp::frame::Gpdf;
#[cfg(feature = "green-power-bidirectional")]
use zigbee_gp::proxy::{GP_TX_OFFSET_US, MAX_DOWNLINK_FRAME_LEN};
use zigbee_gp::{
    Error as GpError,
    GP_CLUSTER_ID,
    GP_ENDPOINT,
    GP_PROFILE_ID,
    Result as GpResult,
    cluster::GppGpdLink,
    frame::parse as parse_gpdf,
    proxy::{
        self,
        CommandEffects,
        CommissioningEvent,
        CommissioningExit,
        DestAddr,
        GpTx,
        GpdfOutcome,
        GroupChange,
        MAX_GP_COMMAND_LEN,
        MAX_TX_PAYLOAD,
        Proxy,
        TxFrame,
    },
};
#[cfg(feature = "green-power-sink")]
use zigbee_gp::{
    sink::{self, ServerCommand, Sink},
    translation::MAX_TRANSLATED_PAYLOAD,
    types::GpdId,
};
use zigbee_mac::{MacDriver, McpsDataIndication};
use zigbee_nwk::{DeviceType, routing};
use zigbee_types::{MacAddress, ShortAddress};
#[cfg(feature = "green-power-sink")]
use zigbee_zcl::data_types::ZclValue;
use zigbee_zcl::{
    ZclStatus,
    foundation::write_attributes::{self, WriteAttributeStatusRecord},
};

/// Proxy Table capacity of a router built with `green-power`.
pub const GP_PROXY_TABLE_ENTRIES: usize = 8;
/// Scheduled GP Notification / Commissioning Notification transmissions.
pub const GP_TX_QUEUE_DEPTH: usize = 4;

/// Sink Table capacity of a combo (`green-power-sink`): 8, or 16 with
/// `ncp-capacity`.
#[cfg(feature = "green-power-sink")]
pub const GP_SINK_TABLE_ENTRIES: usize = crate::ncp_capacity(8, 16);
/// Queued sink transmissions (GP Pairing, Proxy Commissioning Mode, GP
/// Response, responses, alias `Device_annce`).
#[cfg(feature = "green-power-sink")]
pub const GP_SINK_TX_QUEUE_DEPTH: usize = 4;

/// Bound on transmissions per [`ZigbeeDevice::gp_poll`] call, so one call
/// cannot monopolise the event loop.
const MAX_TX_PER_POLL: usize = 4;

/// ZCL frame control: frame type mask.
const ZCL_FRAME_TYPE: u8 = 0x03;
/// ZCL frame control: global (profile-wide) command frame type.
const ZCL_GLOBAL: u8 = 0x00;
/// ZCL frame control: cluster-specific command frame type.
const ZCL_CLUSTER_SPECIFIC: u8 = 0x01;
/// ZCL frame control: manufacturer-specific bit.
const ZCL_MANUFACTURER_SPECIFIC: u8 = 0x04;
/// ZCL frame control: direction bit (server to client).
const ZCL_SERVER_TO_CLIENT: u8 = 0x08;
/// ZCL frame control: Disable Default Response bit.
const ZCL_DISABLE_DEFAULT_RESPONSE: u8 = 0x10;
/// ZCL Read Attributes command.
const ZCL_READ_ATTRIBUTES: u8 = 0x00;
/// ZCL Read Attributes Response command.
const ZCL_READ_ATTRIBUTES_RESPONSE: u8 = 0x01;
/// ZCL Write Attributes command.
const ZCL_WRITE_ATTRIBUTES: u8 = 0x02;
/// ZCL Write Attributes Response command.
const ZCL_WRITE_ATTRIBUTES_RESPONSE: u8 = 0x04;
/// ZCL Default Response command.
const ZCL_DEFAULT_RESPONSE: u8 = 0x0B;
/// ZCL status `UNSUPPORTED_ATTRIBUTE`.
const ZCL_UNSUPPORTED_ATTRIBUTE: u8 = 0x86;
/// ZCL status `INSUFFICIENT_SPACE`.
const ZCL_INSUFFICIENT_SPACE: u8 = 0x89;

/// ZDO `Device_annce` cluster.
const DEVICE_ANNCE: u16 = 0x0013;

/// The router's Green Power proxy.
pub type GpProxy = Proxy<GP_PROXY_TABLE_ENTRIES, GP_TX_QUEUE_DEPTH>;

/// The combo's Green Power sink.
#[cfg(feature = "green-power-sink")]
pub type GpSink = Sink<GP_SINK_TABLE_ENTRIES, GP_SINK_TX_QUEUE_DEPTH>;

/// A GP command payload or ZCL response of at most one GP command.
type GpCommandPayload = Vec<u8, MAX_GP_COMMAND_LEN>;

/// Extends the wrapping microsecond MAC clock to a millisecond clock that
/// wraps only after 49.7 days, as the proxy's deadline arithmetic needs.
/// Must be sampled at least once per 71-minute microsecond wrap.
#[derive(Debug, Clone, Copy)]
struct GpClock {
    /// The microsecond clock at the last sample.
    last_us:      u32,
    /// The millisecond clock.
    now_ms:       u32,
    /// Microseconds not yet counted as a whole millisecond (below 1 000).
    remainder_us: u32,
}

impl GpClock {
    /// Advance to the microsecond clock `now_us` and return the millisecond
    /// clock.
    const fn advance(&mut self, now_us: u32) -> u32 {
        let elapsed_us = now_us.wrapping_sub(self.last_us);
        // Below 2 000: both parts are below 1 000.
        let carry_us = elapsed_us.rem_euclid(1_000).wrapping_add(self.remainder_us);
        self.last_us = now_us;
        self.now_ms = self.now_ms.wrapping_add(elapsed_us.div_euclid(1_000)).wrapping_add(carry_us.div_euclid(1_000));
        self.remainder_us = carry_us.rem_euclid(1_000);
        self.now_ms
    }

    /// A clock at zero.
    const fn new() -> Self { Self { last_us: 0, now_ms: 0, remainder_us: 0 } }
}

/// A GPDF from the gpTxQueue, due in a GPD's receive window
/// (`green-power-bidirectional`).
#[cfg(feature = "green-power-bidirectional")]
struct GpDownlink {
    /// Start instant ([`zigbee_mac::PlatformServices::monotonic_micros`]).
    at_us: u32,
    /// The MAC frame without FCS.
    frame: Vec<u8, MAX_DOWNLINK_FRAME_LEN>,
}

/// One frame waiting for [`ZigbeeDevice::gp_poll`].
struct OutFrame {
    /// The ZCL TSN, `None` for the next of the GP endpoint.
    tsn:               Option<u8>,
    /// The frame and where it goes.
    tx:                GpTx,
    /// The ZCL frame control.
    zcl_frame_control: u8,
}

/// Green Power runtime state of a router (`green-power` feature).
pub struct State {
    /// The millisecond clock of the proxy and the sink.
    clock:      GpClock,
    /// The Green Power proxy.
    proxy:      GpProxy,
    /// A reply (Proxy Table / Read Attributes Response) for the next
    /// [`ZigbeeDevice::gp_poll`].
    reply:      Option<OutFrame>,
    /// The GP frame being handled was APS-unicast to this node.
    #[cfg(feature = "green-power-sink")]
    rx_unicast: bool,
    /// The combo's sink.
    #[cfg(feature = "green-power-sink")]
    sink:       GpSink,
    /// The last ZCL TSN of the GP endpoint.
    tsn:        u8,
}

impl State {
    /// Drop all network-bound GP state (leave / factory reset). The emptied
    /// table is reported dirty so the product persists the reset.
    pub(crate) fn clear(&mut self) {
        self.proxy.clear();
        self.reply = None;
        #[cfg(feature = "green-power-sink")]
        self.sink.clear();
    }

    /// Empty proxy (and sink) state.
    pub(crate) fn new() -> Self {
        Self {
            clock: GpClock::new(),
            proxy: Proxy::new(proxy::Config::default()),
            reply: None,
            #[cfg(feature = "green-power-sink")]
            rx_unicast: false,
            #[cfg(feature = "green-power-sink")]
            sink: GpSink::new(sink::Config::default()),
            tsn: 0,
        }
    }

    /// The next ZCL TSN of the GP endpoint.
    const fn next_tsn(&mut self) -> u8 {
        self.tsn = self.tsn.wrapping_add(1);
        self.tsn
    }

    /// Record whether the APS frame about to be handled was unicast to this
    /// node (GP Notification Response, Sink Table Response, Default
    /// Response only answer unicast requests).
    #[cfg(feature = "green-power-sink")]
    pub(crate) const fn set_rx_unicast(&mut self, unicast: bool) { self.rx_unicast = unicast; }

    /// Initialize `*dst` in place.
    ///
    /// Out of line on purpose: the device builder writes `ZigbeeDevice` in
    /// place, and constructing this value inside the builder kept a temporary
    /// in the builder's frame, on the deepest boot stack chain (`compose ->
    /// assemble_into -> NwkLayer::write_into`).
    ///
    /// # Safety
    ///
    /// `dst` must be valid for writes and properly aligned.
    #[inline(never)]
    pub(crate) unsafe fn write_into(dst: *mut Self) {
        // SAFETY: the caller guarantees `dst` is writable and aligned.
        unsafe { dst.write(Self::new()) }
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the device's services live in one module each (event loop, persistence, Green Power, host passthrough)"
)]
impl<M: MacDriver, R: role::Device> ZigbeeDevice<M, R> {
    /// Whether this node currently acts as a GP proxy: a joined router.
    const fn gp_active(&self) -> bool {
        let nwk = self.bdb.zdo().nwk();
        nwk.is_joined() && nwk.device_type() != DeviceType::EndDevice
    }

    /// Apply the group and commissioning effects of a GP client command.
    fn gp_apply_effects(&mut self, effects: &CommandEffects) {
        let aps = self.bdb.zdo_mut().aps_mut();
        for change in &effects.groups {
            match *change {
                GroupChange::Join(group) => gp_join_group(aps, group),
                GroupChange::Leave(group) => {
                    // The combo's sink may still need the group.
                    #[cfg(feature = "green-power-sink")]
                    if self.green_power.sink.required_groups().any(|required| required == group) {
                        continue;
                    }
                    gp_leave_group(aps, group);
                },
                _unknown => log::warn!("[GP] unknown group change ignored"),
            }
        }
        match effects.commissioning {
            Some(CommissioningEvent::Entered { originator, window_s }) => {
                log::info!("[GP] proxy commissioning mode entered by 0x{originator:04X}, window {window_s:?} s");
            },
            Some(CommissioningEvent::Replaced { window_s }) => {
                log::info!("[GP] proxy commissioning window replaced, window {window_s:?} s");
            },
            Some(CommissioningEvent::Left(reason)) => {
                log::info!("[GP] proxy commissioning mode left: {reason:?}");
            },
            Some(_unknown) => log::info!("[GP] proxy commissioning mode changed"),
            None => {},
        }
    }

    /// Feed a NWK-authenticated `Device_annce` to the proxy (sink address
    /// update, alias conflict detection, alias `Device_annce` suppression).
    #[inline(never)]
    pub(crate) fn gp_device_annce(&mut self, payload: &[u8]) {
        let Ok(&[_, nwk_low, nwk_high, ieee @ .., _capability]) = <&[u8; 12]>::try_from(payload) else {
            return;
        };
        if !self.gp_active() {
            return;
        }
        let nwk = u16::from_le_bytes([nwk_low, nwk_high]);
        if ieee == [0xFF; 8] {
            self.green_power.proxy.on_alias_device_annce(nwk);
            return;
        }
        // The Dmin..Dmax alias-defence delay (A.3.5.2.1) only has to
        // differ between proxies, not be secret: draw it from the NWK
        // jitter mixer like the broadcast jitter and Parent Announce timer,
        // so no platform entropy harvester or DRBG (software AES on
        // TLSR8258) is linked into router images for it.
        let mac_time_us = self.bdb.zdo().nwk().mac().monotonic_micros();
        let ieee_mix = ieee
            .iter()
            .fold(u32::from(nwk), |mix, &byte| mix.rotate_left(5) ^ u32::from(byte).wrapping_mul(0x9E37_79B9));
        let random = routing::random_sample(mac_time_us ^ ieee_mix);
        let now_ms = self.gp_now_ms();
        self.green_power.proxy.on_device_annce(nwk, ieee, now_ms, random);
    }

    /// Route a Green Power cluster frame addressed to the GP endpoint.
    /// Returns `true` when the frame was for the GP endpoint (handled or
    /// deliberately ignored) and must not reach the application dispatcher.
    #[inline(never)]
    pub(crate) fn gp_handle_aps(
        &mut self,
        indication: &apsde::DataIndication<'_>,
        src_addr: u16,
        nwk_authenticated: bool,
    ) -> bool {
        if indication.profile_id != GP_PROFILE_ID {
            return false;
        }
        let addressed = match (indication.dst_addr_mode, indication.dst_address) {
            (ApsAddressMode::Group, ApsAddress::Group(group)) => {
                self.bdb.zdo().aps().group_member_endpoints(group).contains(&GP_ENDPOINT)
            },
            _ => matches!(indication.dst_endpoint, GP_ENDPOINT | 0xFF),
        };
        if !addressed {
            return false;
        }
        // Nothing but the GP cluster lives on the GP endpoint; every frame
        // addressed to it stops here.
        if indication.cluster_id != GP_CLUSTER_ID
            || !self.gp_active()
            || (self.bdb.zdo().nwk().nib().security_enabled && !nwk_authenticated)
        {
            return true;
        }
        let Some((fc, tsn, command, payload)) = parse_zcl(indication.payload) else {
            return true;
        };
        if fc & ZCL_MANUFACTURER_SPECIFIC != 0 {
            return true;
        }
        let now_ms = self.gp_now_ms();
        let own_nwk = self.bdb.zdo().nwk().nib().network_address.get();
        self.green_power.proxy.set_own_nwk(own_nwk);
        let to_client = fc & ZCL_SERVER_TO_CLIENT != 0;
        match (fc & ZCL_FRAME_TYPE, to_client) {
            (ZCL_CLUSTER_SPECIFIC, true) => {
                let mut reply = None;
                let result = self.green_power.proxy.on_client_command(src_addr, command, payload, now_ms, &mut reply);
                // A window that elapsed before this command is reported
                // ahead of what the command did.
                self.gp_log_commissioning_timeout();
                match result {
                    Ok(effects) => self.gp_apply_effects(&effects),
                    Err(error) => log::warn!("[GP] client cmd 0x{command:02X}: {error:?}"),
                }
                if let Some(tx) = reply {
                    self.green_power.reply = Some(OutFrame {
                        tsn: Some(tsn),
                        tx,
                        zcl_frame_control: ZCL_CLUSTER_SPECIFIC | ZCL_DISABLE_DEFAULT_RESPONSE,
                    });
                }
            },
            (ZCL_CLUSTER_SPECIFIC, false) => {
                // Another proxy's GP Notification: lets us drop a duplicate
                // of the same GPDF still waiting out its tunnelling delay.
                if let Some(cancelled) = self.green_power.proxy.on_server_command(src_addr, command, payload) {
                    log::debug!(
                        "[GP] forward {:?} fc {} cancelled: 0x{:04X} tunnelled it first",
                        cancelled.gpd_id,
                        cancelled.frame_counter,
                        src_addr
                    );
                }
                #[cfg(feature = "green-power-sink")]
                self.gp_sink_server_command(src_addr, fc, tsn, command, payload, now_ms);
            },
            (ZCL_GLOBAL, true) => match command {
                ZCL_READ_ATTRIBUTES => self.gp_read_attributes(src_addr, tsn, payload),
                ZCL_WRITE_ATTRIBUTES => self.gp_write_attributes(src_addr, tsn, payload),
                _ => {},
            },
            // GP server attributes (sink, 0x0000-0x0007).
            #[cfg(feature = "green-power-sink")]
            (ZCL_GLOBAL, false) => match command {
                ZCL_READ_ATTRIBUTES => self.gp_sink_read_attributes(src_addr, tsn, payload),
                ZCL_WRITE_ATTRIBUTES => self.gp_sink_write_attributes(src_addr, tsn, payload),
                _ => {},
            },
            _ => {},
        }
        true
    }

    /// Log a proxy commissioning window that timed out.
    fn gp_log_commissioning_timeout(&mut self) {
        if self.green_power.proxy.take_commissioning_timeout() {
            log::info!("[GP] proxy commissioning mode left: {:?}", CommissioningExit::Timeout);
        }
    }

    /// Request the Proxy Table be persisted again (a failed write).
    pub(crate) const fn gp_mark_dirty(&mut self) { self.green_power.proxy.mark_dirty(); }

    /// Microseconds until [`gp_poll`](Self::gp_poll) has work, `None` when
    /// idle. The event loop bounds its receive timeout with this.
    #[inline]
    pub fn gp_next_wait_us(&mut self) -> Option<u32> {
        if self.green_power.reply.is_some() {
            return Some(0);
        }
        #[cfg(feature = "green-power-sink")]
        if self.green_power.sink.has_tx() {
            return Some(0);
        }
        let deadline = core::cfg_select! {
            feature = "green-power-sink" => {
                match (self.green_power.proxy.next_deadline(), self.green_power.sink.next_deadline()) {
                    (Some(proxy_due), Some(sink_due)) => {
                        if sink_due.wrapping_sub(proxy_due) < 0x8000_0000 {
                            proxy_due
                        } else {
                            sink_due
                        }
                    },
                    (proxy_due, sink_due) => proxy_due.or(sink_due)?,
                }
            },
            _ => self.green_power.proxy.next_deadline()?,
        };
        let now_ms = self.gp_now_ms();
        let remaining_ms = deadline.wrapping_sub(now_ms);
        Some(if remaining_ms >= 0x8000_0000 { 0 } else { remaining_ms.saturating_mul(1_000) })
    }

    /// The millisecond clock of the proxy and the sink. The proxy's view of
    /// the radio (timed transmission) and of the channel is refreshed with
    /// it (`green-power-bidirectional`), so every GPDF and GP command it
    /// handles sees them current.
    fn gp_now_ms(&mut self) -> u32 {
        #[cfg(feature = "green-power-bidirectional")]
        self.gp_sync_bidirectional();
        let now_us = self.bdb.zdo().nwk().mac().monotonic_micros();
        self.green_power.clock.advance(now_us)
    }

    /// Transmit due Green Power frames (tunnelled GP Notifications and
    /// Commissioning Notifications, replies, alias `Device_annce`). Call
    /// every event-loop pass while joined.
    #[inline]
    pub async fn gp_poll(&mut self) {
        if !self.gp_active() {
            self.green_power.reply = None;
            return;
        }
        let own_nwk = self.bdb.zdo().nwk().nib().network_address.get();
        self.green_power.proxy.set_own_nwk(own_nwk);
        for _ in 0..MAX_TX_PER_POLL {
            // The sink's frames share the reply slot (one transmit path).
            #[cfg(feature = "green-power-sink")]
            if self.green_power.reply.is_none() {
                self.green_power.reply = self.gp_sink_next_frame();
            }
            let frame = if let Some(frame) = self.green_power.reply.take() {
                frame
            } else {
                let now_ms = self.gp_now_ms();
                let due = self.gp_proxy_poll(now_ms);
                self.gp_log_commissioning_timeout();
                let Some(tx) = due else {
                    break;
                };
                OutFrame { tsn: None, tx, zcl_frame_control: ZCL_CLUSTER_SPECIFIC | ZCL_DISABLE_DEFAULT_RESPONSE }
            };
            self.gp_transmit(frame).await;
        }
    }

    /// The Green Power proxy (Proxy Table inspection and persistence).
    #[must_use = "the proxy is only borrowed"]
    #[inline]
    pub const fn gp_proxy(&self) -> &GpProxy { &self.green_power.proxy }

    /// Mutable access to the Green Power proxy, e.g. to restore the Proxy
    /// Table from [`crate::gp_store`] after boot.
    #[inline]
    pub const fn gp_proxy_mut(&mut self) -> &mut GpProxy { &mut self.green_power.proxy }

    /// Answer a Read Attributes request for the GP client attributes.
    fn gp_read_attributes(&mut self, src_addr: u16, tsn: u8, request: &[u8]) {
        let proxy = &self.green_power.proxy;
        let payload = gp_read_attributes_payload(request, |id, out| proxy.read_attribute(id, out));
        self.gp_reply(src_addr, tsn, ZCL_READ_ATTRIBUTES_RESPONSE, payload);
    }

    /// Handle a received GPDF (NWK protocol version 3): as `TempMaster`
    /// first send the gpTxQueue GPDF it releases, at its instant, then
    /// process it.
    #[cfg(feature = "green-power-bidirectional")]
    pub(crate) async fn gp_receive(&mut self, indication: &McpsDataIndication) {
        if let Some(downlink) = self.gp_take_downlink(indication) {
            self.gp_send_downlink(downlink).await;
        }
        self.gp_receive_gpdf(indication);
    }

    /// Handle a received GPDF (NWK protocol version 3).
    #[cfg(not(feature = "green-power-bidirectional"))]
    pub(crate) fn gp_receive(&mut self, indication: &McpsDataIndication) -> impl Future<Output = ()> {
        self.gp_receive_gpdf(indication);
        future::ready(())
    }

    /// Handle a received GPDF (NWK protocol version 3). Never reaches the
    /// Zigbee NWK layer.
    #[inline(never)]
    pub(crate) fn gp_receive_gpdf(&mut self, indication: &McpsDataIndication) {
        if !self.gp_active() {
            return;
        }
        let now_ms = self.gp_now_ms();
        let mac_src_ieee = if let MacAddress::Extended(_, ieee) = indication.src_address { Some(ieee) } else { None };
        let frame = match parse_gpdf(indication.payload.as_slice(), indication.payload.mac_sequence(), mac_src_ieee) {
            Ok(frame) => frame,
            Err(error) => {
                log::debug!("[GP] GPDF rejected: {error:?}");
                return;
            },
        };
        let own_nwk = self.bdb.zdo().nwk().nib().network_address.get();
        self.green_power.proxy.set_own_nwk(own_nwk);
        let link = link_from_lqi(indication.lqi);
        let mac = self.bdb.zdo_mut().aps_mut().nwk_mut().mac_mut();
        let outcome = self.green_power.proxy.on_gpdf(mac, &frame, link, now_ms);
        if let GpdfOutcome::Dropped(reason) = outcome {
            log::debug!("[GP] GPDF {:?} dropped: {:?}", frame.header.gpd_id, reason);
        } else {
            log::info!("[GP] GPDF {:?}: {:?}", frame.header.gpd_id, outcome);
        }
        // Combo: the sink processes the GPDF itself (never tunnelled to us).
        #[cfg(feature = "green-power-sink")]
        if Self::gp_sink_enabled() {
            self.gp_sink_sync();
            let sink_mac = self.bdb.zdo_mut().aps_mut().nwk_mut().mac_mut();
            let sink_outcome = self.green_power.sink.on_gpdf(sink_mac, &frame, now_ms);
            gp_log_sink_outcome(frame.header.gpd_id, sink_outcome);
            self.gp_sink_report_gpdf(&frame, sink_outcome, indication.lqi);
            self.gp_sink_apply_groups();
        }
    }

    /// Queue a unicast reply of the GP endpoint (server to client) for the
    /// next [`gp_poll`](Self::gp_poll).
    fn gp_reply(&mut self, src_addr: u16, tsn: u8, command_id: u8, payload: GpCommandPayload) {
        self.green_power.reply = Some(OutFrame {
            tsn:               Some(tsn),
            tx:                GpTx::new(
                None,
                DestAddr::Unicast { nwk: src_addr, ieee: None },
                TxFrame::GpCommand { command_id, payload },
                0,
            ),
            zcl_frame_control: ZCL_SERVER_TO_CLIENT | ZCL_DISABLE_DEFAULT_RESPONSE,
        });
    }

    /// Re-add the GP endpoint to every group the restored Proxy Table needs,
    /// in case the APS group table snapshot is older than the Proxy Table.
    #[inline]
    pub fn gp_restore_groups(&mut self) {
        let aps = self.bdb.zdo_mut().aps_mut();
        for group in self.green_power.proxy.required_groups() {
            gp_join_group(aps, group);
        }
        #[cfg(feature = "green-power-sink")]
        for group in self.green_power.sink.required_groups() {
            gp_join_group(aps, group);
        }
    }

    /// Send a `TempMaster` GPDF at its instant, with the next macDSN, without
    /// CSMA-CA and without an ACK request (GP 1.1 A.1.5.2.1).
    #[cfg(feature = "green-power-bidirectional")]
    async fn gp_send_downlink(&mut self, mut downlink: GpDownlink) {
        use zigbee_mac::pib::{Attribute, Value};
        let mac = self.bdb.zdo_mut().aps_mut().nwk_mut().mac_mut();
        if let Ok(Value::U8(dsn)) = mac.mlme_get(Attribute::MacDsn).await
            && let Some(sequence) = downlink.frame.get_mut(2)
        {
            *sequence = dsn;
            if mac.mlme_set(Attribute::MacDsn, Value::U8(dsn.wrapping_add(1))).await.is_err() {
                log::warn!("[GP] macDSN not advanced after a TempMaster GPDF");
            }
        }
        match mac.transmit_raw_at(&downlink.frame, downlink.at_us).await {
            Ok(()) => log::info!("[GP] TempMaster GPDF sent ({} B)", downlink.frame.len()),
            Err(error) => log::warn!("[GP] TempMaster GPDF not sent: {error:?}"),
        }
    }

    /// Tell the proxy whether it can act as `TempMaster` (the MAC transmits
    /// at an instant) and on which channel it operates.
    #[cfg(feature = "green-power-bidirectional")]
    fn gp_sync_bidirectional(&mut self) {
        let capable = self.bdb.zdo().nwk().mac().timed_tx_supported();
        let channel = self.bdb.zdo().nwk().nib().logical_channel;
        let proxy = &mut self.green_power.proxy;
        if proxy.bidirectional() != capable {
            proxy.set_bidirectional_capable(capable);
        }
        proxy.set_operational_channel(channel);
    }

    /// Whether the Proxy Table (or, with `green-power-sink`, the Sink Table)
    /// changed since the last call (persist it).
    #[inline]
    pub const fn gp_take_dirty(&mut self) -> bool {
        #[cfg(feature = "green-power-sink")]
        if self.green_power.sink.take_dirty() {
            self.green_power.proxy.take_dirty();
            return true;
        }
        self.green_power.proxy.take_dirty()
    }

    /// The gpTxQueue GPDF a received GPDF releases, built before
    /// `Proxy::on_gpdf` advances the GPD's frame counter (a protected trigger
    /// is verified against, and the reply protected with, the Proxy Table
    /// entry) and due gpTxOffset after the end of `indication`.
    #[cfg(feature = "green-power-bidirectional")]
    fn gp_take_downlink(&mut self, indication: &McpsDataIndication) -> Option<GpDownlink> {
        if !self.gp_active() {
            return None;
        }
        let now_ms = self.gp_now_ms();
        if !self.green_power.proxy.bidirectional() {
            return None;
        }
        let mac_src_ieee = if let MacAddress::Extended(_, ieee) = indication.src_address { Some(ieee) } else { None };
        let frame = parse_gpdf(indication.payload.as_slice(), indication.payload.mac_sequence(), mac_src_ieee).ok()?;
        let mut out = [0_u8; MAX_DOWNLINK_FRAME_LEN];
        let mac = self.bdb.zdo_mut().aps_mut().nwk_mut().mac_mut();
        // The MAC sequence number is the macDSN at transmission.
        let len = self.green_power.proxy.take_downlink(mac, &frame, now_ms, 0, &mut out)?;
        Some(GpDownlink {
            at_us: indication.payload.rx_end_us().wrapping_add(GP_TX_OFFSET_US),
            frame: Vec::from_slice(out.get(..len)?).ok()?,
        })
    }

    /// Send one frame through APS (ZCL on the GP endpoint, or an alias
    /// `Device_annce` on the ZDO endpoint).
    async fn gp_transmit(&mut self, frame: OutFrame) {
        let (dst_addr_mode, dst_address) = match frame.tx.dest {
            DestAddr::Group(group) => (ApsAddressMode::Group, ApsAddress::Group(group)),
            DestAddr::Broadcast(addr) | DestAddr::Unicast { nwk: addr, ieee: _ } => {
                (ApsAddressMode::Short, ApsAddress::Short(ShortAddress::new(addr)))
            },
            _unknown => {
                log::warn!("[GP] frame to an unknown destination kind dropped");
                return;
            },
        };
        let mut buffer = [0_u8; 3 + MAX_TX_PAYLOAD];
        let (asdu, endpoint, profile_id, cluster_id) = match frame.tx.frame {
            TxFrame::GpCommand { command_id, payload } => {
                if payload.len() > MAX_TX_PAYLOAD {
                    log::warn!("[GP] {}-byte GP command does not fit a frame", payload.len());
                    return;
                }
                let tsn = match frame.tsn {
                    Some(tsn) => tsn,
                    None => self.green_power.next_tsn(),
                };
                let Some(zcl) = put_zcl_frame(&mut buffer, [frame.zcl_frame_control, tsn, command_id], &payload) else {
                    return;
                };
                (zcl, GP_ENDPOINT, GP_PROFILE_ID, GP_CLUSTER_ID)
            },
            TxFrame::DeviceAnnce { alias } => {
                // A.3.6.3.4.2: ZDO TSN 0, alias, IEEE all-ones, capability
                // all zero (security capability inherited: not set).
                buffer[0] = 0;
                buffer[1..3].copy_from_slice(&alias.to_le_bytes());
                buffer[3..11].copy_from_slice(&[0xFF; 8]);
                buffer[11] = 0;
                (&buffer[..12], 0, 0x0000, DEVICE_ANNCE)
            },
            _unknown => {
                log::warn!("[GP] unknown frame kind dropped");
                return;
            },
        };
        let request =
            apsde::DataRequest::new(dst_addr_mode, dst_address, endpoint, profile_id, cluster_id, endpoint, asdu)
                .with_tx_options(ApsTxOptions::new().with_use_nwk_key(true))
                .with_radius(frame.tx.radius)
                .with_alias_src_addr(frame.tx.alias.map(|(addr, _)| ShortAddress::new(addr)))
                .with_alias_seq(frame.tx.alias.map(|(_, seq)| seq));
        if let Err(status) = self.bdb.zdo_mut().aps_mut().apsde_data_request(&request).await {
            log::warn!("[GP] TX to {:?} failed: {:?}", frame.tx.dest, status);
        }
    }

    /// Apply Write Attributes to the Full Proxy retry controls and answer
    /// unsupported/read-only attributes with their ZCL status.
    fn gp_write_attributes(&mut self, src_addr: u16, tsn: u8, request: &[u8]) {
        let (command_id, payload) = gp_write_attributes_response(&self.green_power.proxy, request);
        self.gp_reply(src_addr, tsn, command_id, payload);
    }
}

#[cfg(feature = "green-power-sink")]
#[expect(
    clippy::multiple_inherent_impl,
    reason = "the Green Power sink is a feature of the Green Power module (`green-power-sink`)"
)]
impl<M: MacDriver, R: role::Device> ZigbeeDevice<M, R> {
    /// The combo's Green Power sink (Sink Table inspection).
    #[must_use = "the sink is only borrowed"]
    #[inline]
    pub const fn gp_sink(&self) -> &GpSink { &self.green_power.sink }

    /// Apply the sink's GPEP group changes; a group the proxy still needs is
    /// kept.
    fn gp_sink_apply_groups(&mut self) {
        while let Some(change) = self.green_power.sink.take_group_change() {
            let aps = self.bdb.zdo_mut().aps_mut();
            match change {
                GroupChange::Join(group) => gp_join_group(aps, group),
                GroupChange::Leave(group) => {
                    if self.green_power.proxy.required_groups().any(|required| required == group) {
                        continue;
                    }
                    gp_leave_group(aps, group);
                },
                _unknown => log::warn!("[GP] unknown sink group change ignored"),
            }
        }
    }

    /// Deliver the sink's translated GPD commands to the local application
    /// endpoint through the ZCL dispatcher, as locally originated (source:
    /// this node, GP endpoint) non-unicast commands, so no ZCL response goes
    /// on air. Returns the first resulting event.
    #[inline(never)]
    pub(crate) fn gp_sink_deliver(&mut self, clusters: &mut [ClusterRef<'_>]) -> Option<StackEvent> {
        let own_nwk = self.bdb.zdo().nwk().nib().network_address.get();
        let mut event = None;
        while let Some(command) = self.green_power.sink.take_command() {
            let translation = &command.translation;
            let mut buffer = [0_u8; 3 + MAX_TRANSLATED_PAYLOAD];
            let header = [
                ZCL_CLUSTER_SPECIFIC | ZCL_DISABLE_DEFAULT_RESPONSE,
                self.green_power.next_tsn(),
                translation.command_id,
            ];
            let Some(zcl) = put_zcl_frame(&mut buffer, header, &translation.payload) else {
                continue;
            };
            log::info!(
                "[GP] sink {:?}: cluster 0x{:04X} cmd 0x{:02X} to endpoint {}",
                command.gpd_id,
                translation.cluster_id,
                translation.command_id,
                command.endpoint
            );
            // SAFETY: the ZCL scratch is only borrowed by the synchronous
            // dispatcher, as in `dispatch_application_zcl`.
            let zcl_scratch = unsafe { &mut *self.scratch.zcl.get() };
            let local = LocalZclCtx::new(
                &self.endpoints,
                LocalClusters {
                    application: clusters,
                    basic:       &mut self.basic_cluster,
                    identify:    &mut self.identify_clusters,
                },
                &mut self.reporting,
                &mut self.remote_reporting,
                &mut self.pending_responses,
                zcl_scratch,
            )
            .with_unicast(false);
            let ctx = core::cfg_select! {
                any(feature = "groups", test) => local.with_group_table(self.bdb.zdo().aps().group_table()),
                _ => local,
            };
            let outcome = ctx.dispatch(command.endpoint, GP_ENDPOINT, translation.cluster_id, own_nwk, zcl);
            if event.is_none() {
                event = outcome.event;
            }
        }
        event
    }

    /// Enter sink commissioning mode (e.g. on a button press), optionally
    /// putting the network's proxies into commissioning mode too.
    ///
    /// # Errors
    ///
    /// [`zigbee_gp::Error::Unsupported`] while this node is not a joined
    /// router or when gpsSecurityLevel asks to involve the Trust Center.
    #[inline]
    pub fn gp_sink_enter_commissioning(&mut self, involve_proxies: bool) -> Result<(), GpError> {
        if !self.gp_active() {
            return Err(GpError::Unsupported);
        }
        self.gp_sink_sync();
        let now_ms = self.gp_now_ms();
        self.green_power.sink.enter_commissioning(now_ms, involve_proxies)?;
        log::info!("[GP] sink commissioning mode entered (proxies {involve_proxies})");
        Ok(())
    }

    /// Leave sink commissioning mode.
    #[inline]
    pub fn gp_sink_exit_commissioning(&mut self) { self.green_power.sink.exit_commissioning(); }

    /// Mutable access to the sink, e.g. to apply the product's
    /// [`sink::Config`] at boot.
    #[inline]
    pub const fn gp_sink_mut(&mut self) -> &mut GpSink { &mut self.green_power.sink }

    /// The sink's next frame. A GP Response that appoints this node
    /// `TempMaster` is also handed to its own proxy: the broadcast does not
    /// come back to the sender.
    fn gp_sink_next_frame(&mut self) -> Option<OutFrame> {
        self.gp_sink_sync();
        let now_ms = self.gp_now_ms();
        let out = self.green_power.sink.poll(now_ms)?;
        Some(OutFrame {
            tsn:               out.tsn,
            tx:                out.tx,
            zcl_frame_control: ZCL_CLUSTER_SPECIFIC | ZCL_SERVER_TO_CLIENT | ZCL_DISABLE_DEFAULT_RESPONSE,
        })
    }

    /// Answer a Read Attributes request for the GP server attributes.
    fn gp_sink_read_attributes(&mut self, src_addr: u16, tsn: u8, request: &[u8]) {
        let sink = &self.green_power.sink;
        let payload = gp_read_attributes_payload(request, |id, out| sink.read_attribute(id, out));
        self.gp_reply(src_addr, tsn, ZCL_READ_ATTRIBUTES_RESPONSE, payload);
    }

    /// Remove a GPD from the Sink Table (GP Pairing with `RemoveGPD` is
    /// broadcast by the next [`gp_poll`](Self::gp_poll)).
    #[inline]
    pub fn gp_sink_remove(&mut self, gpd: &GpdId) -> bool {
        let removed = self.green_power.sink.remove(gpd);
        self.gp_sink_apply_groups();
        removed
    }

    /// A GP server command (client → server) for the sink. Unicast requests
    /// get a ZCL Default Response on error or when it was not disabled
    /// (ZCL 2.5.12).
    fn gp_sink_server_command(&mut self, src_addr: u16, fc: u8, tsn: u8, command: u8, payload: &[u8], now_ms: u32) {
        /// ZCL status `MALFORMED_COMMAND`.
        const ZCL_MALFORMED_COMMAND: u8 = 0x80;
        /// ZCL status `UNSUP_CLUSTER_COMMAND`.
        const ZCL_UNSUP_CLUSTER_COMMAND: u8 = 0x81;
        self.gp_sink_sync();
        let unicast = self.green_power.rx_unicast;
        let command_frame = ServerCommand { src_nwk: src_addr, unicast, tsn, command_id: command, payload };
        let mac = self.bdb.zdo_mut().aps_mut().nwk_mut().mac_mut();
        let status = match self.green_power.sink.on_server_command(mac, &command_frame, now_ms) {
            Ok((status, sink_outcome)) => {
                if let Some(outcome) = sink_outcome {
                    self.gp_sink_command_outcome(src_addr, command, payload, outcome);
                }
                status
            },
            Err(GpError::Unsupported) => {
                log::debug!("[GP] sink cmd 0x{command:02X} not supported");
                ZCL_UNSUP_CLUSTER_COMMAND
            },
            Err(error) => {
                log::debug!("[GP] sink cmd 0x{command:02X}: {error:?}");
                ZCL_MALFORMED_COMMAND
            },
        };
        self.gp_sink_apply_groups();
        if unicast && (status != 0 || fc & ZCL_DISABLE_DEFAULT_RESPONSE == 0) {
            let response = Vec::from_slice(&[command, status]).unwrap_or_default();
            self.gp_reply(src_addr, tsn, ZCL_DEFAULT_RESPONSE, response);
        }
    }

    /// Choose the local application endpoint that receives translated GPD
    /// commands (`None`: GPD commands are only reported as events).
    #[inline]
    pub const fn gp_sink_set_endpoint(&mut self, endpoint: Option<u8>) { self.green_power.sink.set_endpoint(endpoint); }

    /// Give the sink this node's current addresses and channel.
    pub(crate) fn gp_sink_sync(&mut self) {
        let nib = self.bdb.zdo().nwk().nib();
        let (nwk, ieee, pan_id, channel) =
            (nib.network_address.get(), nib.ieee_address, nib.pan_id.get(), nib.logical_channel);
        let bidirectional = self.green_power.proxy.bidirectional();
        let sink = &mut self.green_power.sink;
        gp_sink_keys::sync(sink, &self.bdb, nwk, ieee, pan_id);
        sink.set_operational_channel(channel);
        sink.set_direct_bidirectional(bidirectional);
    }

    /// Next sink event (commissioning, decommissioning, untranslated GPD
    /// commands such as attribute reports).
    #[inline]
    pub fn gp_sink_take_event(&mut self) -> Option<sink::Event> { self.green_power.sink.take_event() }

    /// Apply Write Attributes to the writable GP server attributes.
    fn gp_sink_write_attributes(&mut self, src_addr: u16, tsn: u8, request: &[u8]) {
        let (command_id, payload) = gp_sink_write_attributes_response(&mut self.green_power.sink, request);
        self.gp_reply(src_addr, tsn, command_id, payload);
    }
}

// Network co-processor seams. Without `green-power-ncp` each one is the
// plain behaviour it replaced; `ncp` provides them for the ZRHP NCP (sink
// mode switch, sink frame reports, local proxy output for a host sink).

#[cfg(not(feature = "green-power-ncp"))]
#[expect(
    clippy::multiple_inherent_impl,
    reason = "the network co-processor seams have one implementation per build (`green-power-ncp`)"
)]
impl<M: MacDriver, R: role::Device> ZigbeeDevice<M, R> {
    /// The proxy's next due frame.
    #[inline]
    fn gp_proxy_poll(&mut self, now_ms: u32) -> Option<GpTx> { self.green_power.proxy.poll(now_ms) }
}

#[cfg(all(feature = "green-power-sink", not(feature = "green-power-ncp")))]
#[expect(
    clippy::multiple_inherent_impl,
    reason = "the network co-processor seams have one implementation per build (`green-power-ncp`)"
)]
impl<M: MacDriver, R: role::Device> ZigbeeDevice<M, R> {
    /// What the sink made of a GP server command.
    #[inline]
    #[expect(
        clippy::unused_self,
        reason = "the seam's signature is the `green-power-ncp` one, which reports to the host"
    )]
    fn gp_sink_command_outcome(&self, src: u16, command: u8, _payload: &[u8], outcome: sink::Outcome) {
        gp_log_sink_command(src, command, outcome);
    }

    /// Whether the combo's sink processes GP traffic (always).
    #[inline]
    const fn gp_sink_enabled() -> bool { true }

    /// What the sink made of a GPDF heard directly (logged only).
    #[inline]
    #[expect(
        clippy::unused_self,
        reason = "the seam's signature is the `green-power-ncp` one, which reports to the host"
    )]
    const fn gp_sink_report_gpdf(&self, _frame: &Gpdf<'_>, _outcome: sink::Outcome, _lqi: u8) {}
}

/// Add the GP endpoint to `group`; a full group table is left as it is.
fn gp_join_group<M>(aps: &mut ApsLayer<M>, group: u16)
where
    M: MacDriver,
{
    let _: AddGroupConfirm = aps.apsme_add_group(&apsme::AddGroupRequest::new(GP_ENDPOINT, group));
}

/// Remove the GP endpoint from `group`.
fn gp_leave_group<M>(aps: &mut ApsLayer<M>, group: u16)
where
    M: MacDriver,
{
    let _: RemoveGroupConfirm = aps.apsme_remove_group(&apsme::RemoveGroupRequest::new(GP_ENDPOINT, group));
}

/// Approximate the received RSSI from the 802.15.4 LQI for the GPP-GPD link
/// byte (the MAC indication carries no RSSI).
///
/// It inverts the stack-wide RSSI-derived LQI policy
/// (`zigbee_mac::lqi::from_rssi_dbm`, linear over −100..−20 dBm), and the
/// Link quality follows the RSSI bands of [`GppGpdLink::from_rssi`].
const fn link_from_lqi(lqi: u8) -> GppGpdLink {
    GppGpdLink::from_rssi((-100_i16).saturating_add_unsigned(u16::from(lqi).saturating_mul(80).div_euclid(255)))
}

/// Split a ZCL frame into (frame control, TSN, command, payload).
const fn parse_zcl(frame: &[u8]) -> Option<(u8, u8, u8, &[u8])> {
    let fc = *frame.first()?;
    let header_len = if fc & ZCL_MANUFACTURER_SPECIFIC != 0 { 5 } else { 3 };
    let (header, payload) = frame.split_at_checked(header_len)?;
    let &[.., tsn, command] = header else {
        return None;
    };
    Some((fc, tsn, command, payload))
}

/// Write a ZCL frame of `header` and `payload` to the start of `buffer`;
/// `None` when it does not fit.
const fn put_zcl_frame<'buf>(buffer: &'buf mut [u8], header: [u8; 3], payload: &[u8]) -> Option<&'buf [u8]> {
    let len = payload.len().checked_add(header.len())?;
    let frame = buffer.get_mut(..len)?;
    let (head, body) = frame.split_first_chunk_mut::<3>()?;
    *head = header;
    body.copy_from_slice(payload);
    Some(frame)
}

/// Log what the sink made of a GPDF heard directly.
#[cfg(feature = "green-power-sink")]
fn gp_log_sink_outcome(gpd: Option<GpdId>, outcome: sink::Outcome) {
    if let sink::Outcome::Dropped(reason) = outcome {
        log::debug!("[GP] sink {gpd:?} dropped: {reason:?}");
    } else {
        log::info!("[GP] sink {gpd:?}: {outcome:?}");
    }
}

/// Log what the sink made of a GP server command.
#[cfg(feature = "green-power-sink")]
fn gp_log_sink_command(src: u16, command: u8, outcome: sink::Outcome) {
    if let sink::Outcome::Dropped(reason) = outcome {
        log::debug!("[GP] sink cmd 0x{command:02X} from 0x{src:04X} dropped: {reason:?}");
    } else {
        log::info!("[GP] sink cmd 0x{command:02X} from 0x{src:04X}: {outcome:?}");
    }
}

/// ZCL Read Attributes Response records for `request`, served by `read`;
/// stops at the last record that fits one frame (ZCL 2.5.2.3).
fn gp_read_attributes_payload(
    request: &[u8],
    mut read: impl FnMut(u16, &mut [u8]) -> GpResult<Option<(u8, usize)>>,
) -> GpCommandPayload {
    let mut payload = Vec::new();
    let mut value = [0_u8; MAX_TX_PAYLOAD];
    for id in request.as_chunks::<2>().0 {
        let id_bytes = [id[0], id[1]];
        let record_start = payload.len();
        let ok = match read(u16::from_le_bytes(id_bytes), &mut value) {
            Ok(Some((data_type, len))) => {
                payload.extend_from_slice(&id_bytes).is_ok()
                    && payload.push(0x00).is_ok()
                    && payload.push(data_type).is_ok()
                    && value.get(..len).is_some_and(|bytes| payload.extend_from_slice(bytes).is_ok())
            },
            Ok(None) => payload.extend_from_slice(&id_bytes).is_ok() && payload.push(ZCL_UNSUPPORTED_ATTRIBUTE).is_ok(),
            Err(_) => payload.extend_from_slice(&id_bytes).is_ok() && payload.push(ZCL_INSUFFICIENT_SPACE).is_ok(),
        };
        if !ok || payload.len() > MAX_TX_PAYLOAD {
            payload.truncate(record_start);
            break;
        }
    }
    payload
}

/// The Default Response to a malformed Write Attributes request.
fn malformed_write_attributes() -> (u8, GpCommandPayload) {
    let payload = Vec::from_slice(&[ZCL_WRITE_ATTRIBUTES, u8::from(ZclStatus::MalformedCommand)]).unwrap_or_default();
    (ZCL_DEFAULT_RESPONSE, payload)
}

/// The Write Attributes Response command and payload for `response`.
fn write_attributes_response(response: &write_attributes::Response) -> (u8, GpCommandPayload) {
    let mut encoded = [0_u8; MAX_GP_COMMAND_LEN];
    let len = response.serialize(&mut encoded);
    let payload = encoded.get(..len).and_then(|bytes| Vec::from_slice(bytes).ok()).unwrap_or_default();
    (ZCL_WRITE_ATTRIBUTES_RESPONSE, payload)
}

/// Write Attributes to the GP server attributes of the sink: the response
/// command and payload.
#[cfg(feature = "green-power-sink")]
fn gp_sink_write_attributes_response(sink: &mut GpSink, request: &[u8]) -> (u8, GpCommandPayload) {
    let Ok(parsed) = write_attributes::Request::parse_checked(request) else {
        return malformed_write_attributes();
    };
    let mut applied = write_attributes::Response::new(Vec::new());
    for record in &parsed.request.records {
        let mut raw = [0_u8; 2];
        let value: &[u8] = if let ZclValue::Bitmap8(byte) | ZclValue::U8(byte) = record.value {
            raw[0] = byte;
            &raw[..1]
        } else if let ZclValue::U16(word) = record.value {
            raw = word.to_le_bytes();
            &raw
        } else {
            &[]
        };
        let status = sink.write_attribute(record.id.0, u8::from(record.data_type), value);
        if applied.records.push(WriteAttributeStatusRecord::new(record.id, ZclStatus::from_u8(status))).is_err() {
            log::warn!("[GP] write status of attribute 0x{:04X} dropped", record.id.0);
        }
    }
    write_attributes_response(&parsed.merge_in_request_order(&applied))
}

/// Build the response to a GP client-attribute Write Attributes request.
/// The proxy's attributes are all read-only here: a known attribute answers
/// `READ_ONLY`, an unknown one `UNSUPPORTED_ATTRIBUTE`, and malformed records
/// are rejected as a whole.
fn gp_write_attributes_response(proxy: &GpProxy, request: &[u8]) -> (u8, GpCommandPayload) {
    let Ok(parsed) = write_attributes::Request::parse_checked(request) else {
        return malformed_write_attributes();
    };

    let mut response = write_attributes::Response::new(Vec::new());
    let mut valid_records = parsed.request.records.iter();
    let mut invalid_records = parsed.invalid_data_types.iter().peekable();
    let record_count = parsed.request.records.len().saturating_add(parsed.invalid_data_types.len());

    for ordinal in 0..record_count {
        let record_status = if invalid_records.peek().is_some_and(|failure| usize::from(failure.ordinal) == ordinal) {
            invalid_records.next().map(|failure| failure.record)
        } else {
            valid_records.next().map(|record| {
                let id = record.id.0;
                let mut value = [0_u8; MAX_GP_COMMAND_LEN];
                let status = match proxy.read_attribute(id, &mut value) {
                    Ok(Some(_)) | Err(GpError::BufferFull) => ZclStatus::ReadOnly,
                    Ok(None) => ZclStatus::UnsupportedAttribute,
                    Err(error) => {
                        log::warn!("[GP] attribute 0x{id:04X} read failed: {error:?}");
                        ZclStatus::Failure
                    },
                };
                WriteAttributeStatusRecord::new(record.id, status)
            })
        };
        if let Some(status) = record_status
            && response.records.push(status).is_err()
        {
            log::warn!("[GP] write status record {ordinal} dropped");
        }
    }

    write_attributes_response(&response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_extends_microsecond_wrap_without_loss() {
        let mut clock = GpClock::new();
        assert_eq!(clock.advance(1_500), 1);
        assert_eq!(clock.advance(2_000), 2);
        // Whole milliseconds up to just below the wrap: no remainder.
        let before = clock.advance(4_294_967_000);
        assert_eq!(before, 4_294_967);
        // 1 001 µs across the u32 wrap.
        assert_eq!(clock.advance(705), before + 1);
        assert_eq!(clock.remainder_us, 1);
    }

    #[test]
    fn zcl_header_split() {
        assert_eq!(parse_zcl(&[0x19, 0x07, 0x02, 0xAA]), Some((0x19, 0x07, 0x02, &[0xAA][..])));
        assert_eq!(parse_zcl(&[0x1D, 0x34, 0x12, 0x07, 0x02]), Some((0x1D, 0x07, 0x02, &[][..])));
        assert_eq!(parse_zcl(&[0x19, 0x07]), None);
    }

    #[test]
    fn lqi_link_estimate_is_monotonic_and_in_range() {
        let low = link_from_lqi(0);
        let high = link_from_lqi(255);
        assert_eq!(low.rssi_dbm(), -100);
        assert_eq!(low.link_quality(), 0);
        assert_eq!(high.rssi_dbm(), -20);
        assert_eq!(high.link_quality(), 3);
        let mut last = low;
        for lqi in 1..=255 {
            let link = link_from_lqi(lqi);
            assert!(link.link_quality() >= last.link_quality(), "link quality falls at LQI {lqi}");
            assert!(link.rssi_dbm() >= last.rssi_dbm(), "RSSI falls at LQI {lqi}");
            last = link;
        }
    }
}
