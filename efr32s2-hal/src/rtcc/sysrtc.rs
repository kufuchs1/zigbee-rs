//! SYSRTC0 (xG24) under the RTCC names [`super`] uses (GSDK 4.5.0
//! `efr32mg24_sysrtc.h`).

use super::Channel;
use crate::{chip::base, mmio::Register};

/// `SYSRTC_EN`.
pub(super) const RTCC_EN: Register = Register::new(base::SYSRTC0 + 0x04);
/// `SYSRTC_SWRST`.
pub(super) const SYSRTC_SWRST: Register = Register::new(base::SYSRTC0 + 0x08);
/// `SYSRTC_CFG`.
pub(super) const RTCC_CFG: Register = Register::new(base::SYSRTC0 + 0x0C);
/// `SYSRTC_CMD`.
pub(super) const RTCC_CMD: Register = Register::new(base::SYSRTC0 + 0x10);
/// `SYSRTC_STATUS`.
pub(super) const RTCC_STATUS: Register = Register::new(base::SYSRTC0 + 0x14);
/// `SYSRTC_CNT`: the counter.
pub(super) const RTCC_CNT: Register = Register::new(base::SYSRTC0 + 0x18);
/// `SYSRTC_SYNCBUSY`: writes still crossing into the LF clock domain.
pub(super) const RTCC_SYNCBUSY: Register = Register::new(base::SYSRTC0 + 0x1C);
/// `SYSRTC_LOCK`.
pub(super) const RTCC_LOCK: Register = Register::new(base::SYSRTC0 + 0x20);
/// `SYSRTC_GRP0_IF`: the interrupt flags.
pub(super) const RTCC_IF: Register = Register::new(base::SYSRTC0 + 0x40);
/// `SYSRTC_GRP0_IEN`: the interrupt enables.
pub(super) const RTCC_IEN: Register = Register::new(base::SYSRTC0 + 0x44);
/// `SYSRTC_GRP0_CTRL`: the compare enables.
pub(super) const SYSRTC_GRP0_CTRL: Register = Register::new(base::SYSRTC0 + 0x48);
/// `SYSRTC_GRP0_CMP0VALUE`.
const GRP0_CMP0VALUE: Register = Register::new(base::SYSRTC0 + 0x4C);
/// `SYSRTC_GRP0_CMP1VALUE`.
const GRP0_CMP1VALUE: Register = Register::new(base::SYSRTC0 + 0x50);
/// `EN.DISABLING`: the counter is still being disabled.
pub(super) const SYSRTC_EN_DISABLING: u32 = 1 << 1;
/// `SWRST.RESETTING`: a software reset is in progress.
pub(super) const SYSRTC_SWRST_RESETTING: u32 = 1 << 1;

/// `GRP0_CMP0VALUE` / `GRP0_CMP1VALUE`: the compare value of `channel`.
pub(super) const fn rtcc_cc_ocvalue(channel: Channel) -> Register {
    match channel {
        Channel::Cc0 => GRP0_CMP0VALUE,
        Channel::Cc1 => GRP0_CMP1VALUE,
    }
}

/// `GRP0_CTRL.CMPnEN`: the enable bit of `channel`'s compare.
pub(super) const fn grp0_ctrl_cmpen(channel: Channel) -> u32 {
    match channel {
        Channel::Cc0 => 1 << 0,
        Channel::Cc1 => 1 << 1,
    }
}
