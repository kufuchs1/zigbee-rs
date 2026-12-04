//! GPD Channel Request on the sink (feature `channel-request`).
//!
//! A GPD that does not know the network's channel sends Channel Request
//! GPDFs (`SrcID` 0, Maintenance frame, one byte: the channels it will listen
//! on next, low nibble first) while toggling channels. A sink in
//! commissioning mode answers with a GP Response carrying a Channel
//! Configuration (the operational channel, Basic subfield set) for the
//! `TempMaster`: the proxy that tunnelled the request, or this combo's own
//! proxy for a request heard directly. The `TempMaster` transmits it on the
//! GPD's next receive channel when the GPD's next Channel Request arrives.
//!
//! Behaviour follows `gecko_sdk` `handleChannelRequest`, with two
//! differences: the sink answers only in commissioning mode (`gecko_sdk`
//! answers tunnelled requests at any time; proxies forward them only in
//! commissioning mode), and the same answer for the same `TempMaster` is not
//! repeated within [`REPEAT_SUPPRESSION_MS`] (a GPD sends several Channel
//! Requests per channel; one queued GP Response serves them all).

use super::{FIRST_CHANNEL, LAST_CHANNEL, Out, Sink, SinkDrop, SinkOutcome};
use crate::{
    cluster::ProxyInfo,
    frame::{FrameType, Gpdf},
    types::{GpdId, SecurityLevel, cmd},
};

/// Repeated Channel Requests for the same `TempMaster` and channel within
/// this window share one GP Response.
pub const REPEAT_SUPPRESSION_MS: u32 = 1_000;

/// Channel Configuration payload: operational channel - 11, Basic bit.
const BASIC: u8 = 0x10;
/// Channel Request payload: the GPD's next receive channel - 11.
const RX_CHANNEL: u8 = 0x0F;

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the GPD Channel Request lives in its own module, behind `channel-request`"
)]
impl<const N: usize, const Q: usize> Sink<N, Q> {
    /// Queue the Channel Configuration for `temp_master` (`gecko_sdk`
    /// `handleChannelRequest`).
    fn channel_request(&mut self, temp_master: Option<u16>, payload: &[u8], now_ms: u32) -> SinkOutcome {
        if self.commissioning.is_none() {
            return SinkOutcome::Dropped(SinkDrop::NotCommissioning);
        }
        let [request] = *payload else {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        };
        let Some(master) = temp_master else {
            return SinkOutcome::Dropped(SinkDrop::NoTempMaster);
        };
        let channel = self.operational_channel;
        let Some(channel_offset) = channel.checked_sub(FIRST_CHANNEL).filter(|_| channel <= LAST_CHANNEL) else {
            return SinkOutcome::Dropped(SinkDrop::NoTempMaster);
        };
        // The GPD listens next on the channel of the low nibble.
        let tx_channel = request & RX_CHANNEL;
        if let Some((last_master, last_channel, at)) = self.last_channel_configuration
            && last_master == master
            && last_channel == tx_channel
            && now_ms.wrapping_sub(at) < REPEAT_SUPPRESSION_MS
        {
            return SinkOutcome::ChannelConfigurationSent;
        }
        let config = channel_offset | BASIC;
        if !self.queue(Out::ChannelConfiguration { config, temp_master: master, tx_channel }) {
            return SinkOutcome::Dropped(SinkDrop::QueueFull);
        }
        self.last_channel_configuration = Some((master, tx_channel, now_ms));
        SinkOutcome::ChannelConfigurationSent
    }

    /// A Maintenance GPDF without a GPD ID heard directly (combo device).
    pub(super) fn on_maintenance_gpdf(&mut self, frame: &Gpdf<'_>, now_ms: u32) -> SinkOutcome {
        let header = &frame.header;
        if header.frame_type != FrameType::Maintenance || header.security_level != SecurityLevel::None {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        }
        let Some((&command_id, payload)) = frame.payload.split_first() else {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        };
        if command_id != cmd::CHANNEL_REQUEST {
            return SinkOutcome::Dropped(SinkDrop::Unsupported);
        }
        if self.dup.check_and_record(&GpdId::SrcId(0), u32::from(frame.mac_seq), now_ms) {
            return SinkOutcome::Dropped(SinkDrop::Duplicate);
        }
        // This combo's own proxy is the `TempMaster`; it needs timed
        // transmission (`set_direct_bidirectional`).
        let temp_master = self.direct_bidirectional.then_some(self.own_nwk);
        self.channel_request(temp_master, payload, now_ms)
    }

    /// A Channel Request tunnelled in a GP Notification or GP
    /// Commissioning Notification.
    pub(super) fn on_tunnelled_channel_request(
        &mut self,
        gpd: &GpdId,
        rx_after_tx: bool,
        proxy_info: ProxyInfo,
        payload: Option<&[u8]>,
        counter: u32,
        now_ms: u32,
    ) -> SinkOutcome {
        // `gecko_sdk`: a Channel Request comes from GPD ID 0 only, and the
        // proxy must have signalled the GPD's receive window.
        if *gpd != GpdId::SrcId(0) {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        }
        let Some(request) = payload else {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        };
        let temp_master = match proxy_info {
            ProxyInfo::Link { gpp_short, link: _ } | ProxyInfo::Distance { gpp_short, distance: _ } if rx_after_tx => {
                Some(gpp_short)
            },
            ProxyInfo::Link { gpp_short: _, link: _ }
            | ProxyInfo::Distance { gpp_short: _, distance: _ }
            | ProxyInfo::None => None,
        };
        if self.dup.check_and_record(gpd, counter, now_ms) {
            return SinkOutcome::Dropped(SinkDrop::Duplicate);
        }
        self.channel_request(temp_master, request, now_ms)
    }
}

#[cfg(test)] mod tests;
