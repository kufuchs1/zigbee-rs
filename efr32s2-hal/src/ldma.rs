//! LDMA (linked DMA) controller of EFR32 Series 2 (xG21, xG22, xG24).
//!
//! Register map and descriptor formats follow GSDK 4.5.0
//! `efr32mg2{1,2,4}_ldma.h`, `efr32mg2{1,2,4}_ldmaxbar.h` and `em_ldma.h`
//! (checked with `offsetof()` dumps of the three headers). They are
//! identical on the three dies, except the LDMAXBAR request-select register,
//! which is at `+0x0` on xG21/xG22 and `+0x4` on xG24 (an `IPVERSION`
//! register precedes it). xG22 and xG24 gate the LDMA and LDMAXBAR bus clocks
//! (`CMU_CLKEN0` bits 0 and 1); xG21 has no gates.
//!
//! Ownership: [`Ldma`] is the whole controller: 8 channels and the 8
//! `SYNCTRIG` bits that SYNC descriptors and software share. Its only user
//! is the host UART (`usart::host`, feature `usart0-host`): the receiver
//! takes channel [`HOST_RX_CHANNEL`] and `SYNCTRIG` bits 0..=3, the
//! transmitter channel [`HOST_TX_CHANNEL`]. Another user would have to split
//! the token first. The register map and the descriptor builders are only
//! compiled for it (and for the tests).

#[cfg(all(feature = "usart0-host", target_arch = "arm", target_os = "none"))]
use core::ptr;

/// The channel of the host UART receiver.
pub const HOST_RX_CHANNEL: u32 = 0;
/// The channel of the host UART transmitter (unused with `uart-tx-irq`).
pub const HOST_TX_CHANNEL: u32 = 1;

/// Secure-alias base of the LDMA (`LDMA_S_BASE`, all three dies).
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
const LDMA: u32 = 0x4004_0000;
/// Secure-alias base of the LDMAXBAR (`LDMAXBAR_S_BASE`, all three dies).
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
const LDMAXBAR: u32 = 0x4004_4000;

/// `LDMA_EN`: enables the controller.
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const EN: Register = Register(0x004);
/// `LDMA_SYNCSWSET`: sets `SYNCTRIG` bits.
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const SYNCSWSET: Register = Register(0x010);
/// `LDMA_SYNCSWCLR`: clears `SYNCTRIG` bits.
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const SYNCSWCLR: Register = Register(0x014);
/// `LDMA_SYNCHWEN`: lets PRS signals set or clear `SYNCTRIG` bits.
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const SYNCHWEN: Register = Register(0x018);
/// `LDMA_CHDIS`: disables channels.
#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const CHDIS: Register = Register(0x028);
/// `LDMA_CHSTATUS`: channels enabled. A channel stays enabled after its last
/// descriptor is done, with its `CHDONE` bit set, until `CHDIS` disables it
/// (GSDK's Gecko bootloader UART driver checks both before it reloads its
/// transmit channel).
#[cfg(any(
    test,
    feature = "link-model",
    all(feature = "usart0-host", not(feature = "uart-tx-irq"), target_arch = "arm", target_os = "none")
))]
pub(crate) const CHSTATUS: Register = Register(0x02C);
/// `LDMA_STATUS`: `CHERROR` (bits 12:8) names the channel of the last error.
#[cfg(any(
    test,
    feature = "link-model",
    all(feature = "usart0-host", not(feature = "uart-tx-irq"), target_arch = "arm", target_os = "none")
))]
pub(crate) const STATUS: Register = Register(0x00C);
/// `LDMA_STATUS.CHERROR`: shift of the channel of the last error.
#[cfg(any(
    test,
    feature = "link-model",
    all(feature = "usart0-host", not(feature = "uart-tx-irq"), target_arch = "arm", target_os = "none")
))]
pub(crate) const STATUS_CHERROR_SHIFT: u32 = 8;
/// `LDMA_STATUS.CHERROR`: its mask once shifted down.
#[cfg(any(
    test,
    feature = "link-model",
    all(feature = "usart0-host", not(feature = "uart-tx-irq"), target_arch = "arm", target_os = "none")
))]
pub(crate) const STATUS_CHERROR_MASK: u32 = 0x1F;
/// `LDMA_IF.ERROR`/`LDMA_IEN.ERROR` (bit 31): a bus or descriptor error
/// stopped a channel.
#[cfg(any(
    test,
    feature = "link-model",
    all(feature = "usart0-host", not(feature = "uart-tx-irq"), target_arch = "arm", target_os = "none")
))]
pub(crate) const IF_ERROR: u32 = 1 << 31;
/// `LDMA_CHBUSY`: channels still transferring.
#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const CHBUSY: Register = Register(0x030);
/// `LDMA_CHDONE`: channels that finished.
#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const CHDONE: Register = Register(0x034);
/// `LDMA_DBGHALT`: channels halted while the core is.
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const DBGHALT: Register = Register(0x038);
/// `LDMA_REQDIS`: channels whose requests are ignored.
#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const REQDIS: Register = Register(0x040);
/// `LDMA_LINKLOAD`: loads each channel's descriptor at its `LINK`.
#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const LINKLOAD: Register = Register(0x048);
/// `LDMA_IF`: the channels' done flags.
#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const IF: Register = Register(0x050);
/// `LDMA_IEN`: the channels' interrupt enables.
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const IEN: Register = Register(0x054);
/// Clear alias of the Series 2 register blocks.
#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
const CLR: u32 = 0x2000;
/// Set alias of the Series 2 register blocks.
#[cfg(any(
    all(test, feature = "usart0-host"),
    feature = "link-model",
    all(feature = "usart0-host", target_arch = "arm", target_os = "none")
))]
const SET: u32 = 0x1000;

/// `CH[n].CFG`, relative to the channel's group ([`channel`]).
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const CH_CFG: u32 = 0x00;
/// `CH[n].LOOP`: the loop counter.
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const CH_LOOP: u32 = 0x04;
/// `CH[n].SRC`: the source of the next transfer (it advances with each
/// unit the channel moves).
#[cfg(any(
    test,
    feature = "link-model",
    all(feature = "usart0-host", not(feature = "uart-tx-irq"), target_arch = "arm", target_os = "none")
))]
pub(crate) const CH_SRC: u32 = 0x0C;
/// `CH[n].DST`: the destination of the next transfer.
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const CH_DST: u32 = 0x10;
/// `CH[n].LINK`: the address of the next descriptor.
#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const CH_LINK: u32 = 0x14;

/// `LDMAXBAR_CH_REQSEL`: USART0 (`SOURCESEL` 4) `RXDATAV` (`SIGSEL` 0),
/// the same on the three dies.
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const REQSEL_USART0_RXDATAV: u32 = 4 << 16;
/// `LDMAXBAR_CH_REQSEL`: USART0 (`SOURCESEL` 4) `TXBL` (`SIGSEL` 2): the
/// transmit buffer has room.
#[cfg(any(test, all(feature = "usart0-host", not(feature = "uart-tx-irq"), target_arch = "arm", target_os = "none")))]
pub(crate) const REQSEL_USART0_TXBL: u32 = (4 << 16) | 2;

/// `CTRL.STRUCTTYPE` SYNC.
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
const CTRL_STRUCTTYPE_SYNC: u32 = 1;
/// `CTRL.STRUCTREQ`: the descriptor runs when loaded.
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
const CTRL_STRUCTREQ: u32 = 1 << 3;
/// `CTRL.XFERCNT`: transfers minus one.
#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
const CTRL_XFERCNT_SHIFT: u32 = 4;
/// `XFERCNT` is 11 bits: at most 2048 transfers per descriptor.
#[cfg(any(test, feature = "usart0-host"))]
pub(crate) const MAX_XFER: usize = 2048;
/// `CTRL.SRCINC` NONE: the source is a register.
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
const CTRL_SRCINC_NONE: u32 = 3 << 24;
/// `CTRL.DSTINC` NONE: the destination is a register.
#[cfg(any(
    test,
    feature = "link-model",
    all(feature = "usart0-host", not(feature = "uart-tx-irq"), target_arch = "arm", target_os = "none")
))]
const CTRL_DSTINC_NONE: u32 = 3 << 28;
/// `CTRL.DONEIEN`: raise the channel's `IF.DONE` when the descriptor is
/// done.
#[cfg(all(feature = "usart0-host", any(test, all(target_arch = "arm", target_os = "none"))))]
const CTRL_DONEIEN: u32 = CTRL_DONEIEN_BIT;
/// The `CTRL.DONEIEN` bit (bit 20).
#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
const CTRL_DONEIEN_BIT: u32 = 1 << 20;
/// `LINK.LINK`: load the descriptor at the link address next.
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
const LINK_LINK: u32 = 1 << 1;

/// One descriptor in RAM: `CTRL`, `SRC` (SYNC: set/clear), `DST` (SYNC:
/// match), `LINK`.
#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) type Descriptor = [u32; 4];

/// Exclusive ownership of the LDMA controller and the LDMAXBAR.
///
/// Created once by [`crate::peripherals::Peripherals::take`].
pub struct Ldma {
    /// Keeps the token from being built outside the crate.
    _private: (),
}

/// A register of the LDMA, as its offset from [`LDMA`].
#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Register(u32);

impl Ldma {
    /// The token, handed out once by
    /// [`crate::peripherals::Peripherals::take`].
    pub(crate) const fn new() -> Self { Self { _private: () } }
}

#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
impl Register {
    /// The register's clear alias: writing ones clears those bits.
    pub(crate) const fn clear(self) -> Self { Self(self.0.strict_add(CLR)) }

    /// The register's set alias: writing ones sets those bits.
    #[cfg(any(
        all(test, feature = "usart0-host"),
        feature = "link-model",
        all(feature = "usart0-host", target_arch = "arm", target_os = "none")
    ))]
    pub(crate) const fn set(self) -> Self { Self(self.0.strict_add(SET)) }
}

/// `CH[n]` register group: `0x05C + 0x30 * n`.
#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const fn ch(n: u32) -> u32 { n.strict_mul(0x30).strict_add(0x05C) }

/// The register at `offset` (`CH_*`) of channel `n`.
#[cfg(any(test, feature = "link-model", all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const fn channel(n: u32, offset: u32) -> Register { Register(ch(n).strict_add(offset)) }

/// `LDMAXBAR CH[n].REQSEL` (after `IPVERSION` on xG24).
#[cfg(all(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")), feature = "efr32mg24"))]
const fn xbar_reqsel(n: u32) -> u32 { n.strict_mul(4).strict_add(0x4) }

/// Peripheral-to-memory byte transfer (GSDK
/// `LDMA_DESCRIPTOR_LINKABS_P2M_BYTE` without the done interrupt).
///
/// `count` bytes from the register `src` to `dst..`, one byte per request
/// (`BLOCKSIZE` UNIT1, `REQMODE` BLOCK), then load the descriptor at `link`
/// (absolute).
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const fn p2m_bytes(src: u32, dst: u32, count: usize, link: u32) -> Descriptor {
    assert!(count >= 1 && count <= MAX_XFER, "XFERCNT holds 1..=2048 transfers");
    let xfercnt: u32 = count.strict_sub(1).saturating_cast();
    [(xfercnt << CTRL_XFERCNT_SHIFT) | CTRL_SRCINC_NONE, src, dst, (link & !3) | LINK_LINK]
}

/// Memory-to-peripheral byte transfer with its done interrupt (GSDK
/// `LDMA_DESCRIPTOR_SINGLE_M2P_BYTE`): `count` bytes from `src..` to the
/// register `dst`, one byte per request (`BLOCKSIZE` UNIT1, `REQMODE`
/// BLOCK), then stop (no link).
#[cfg(any(
    test,
    feature = "link-model",
    all(feature = "usart0-host", not(feature = "uart-tx-irq"), target_arch = "arm", target_os = "none")
))]
pub(crate) const fn m2p_bytes(src: u32, dst: u32, count: usize) -> Descriptor {
    assert!(count >= 1 && count <= MAX_XFER, "XFERCNT holds 1..=2048 transfers");
    let xfercnt: u32 = count.strict_sub(1).saturating_cast();
    [(xfercnt << CTRL_XFERCNT_SHIFT) | CTRL_DSTINC_NONE | CTRL_DONEIEN_BIT, src, dst, 0]
}

/// `descriptor` with its done interrupt enabled (`CTRL.DONEIEN`): the
/// channel's `IF.DONE` rises when it is done.
#[cfg(all(feature = "usart0-host", any(test, all(target_arch = "arm", target_os = "none"))))]
pub(crate) const fn with_done_interrupt(descriptor: Descriptor) -> Descriptor {
    let [ctrl, src, dst, link] = descriptor;
    [ctrl | CTRL_DONEIEN, src, dst, link]
}

/// SYNC descriptor (GSDK `LDMA_DESCRIPTOR_LINKABS_SYNC`).
///
/// Sets `set` and clears `clear` in `SYNCTRIG`, waits until `SYNCTRIG &
/// match_en == match_val`, then loads the descriptor at `link`.
#[cfg(any(test, all(feature = "usart0-host", target_arch = "arm", target_os = "none")))]
pub(crate) const fn sync(set: u8, clear: u8, match_val: u8, match_en: u8, link: u32) -> Descriptor {
    [
        CTRL_STRUCTTYPE_SYNC | CTRL_STRUCTREQ,
        u32::from(set) | (u32::from(clear) << 8_u32),
        u32::from(match_val) | (u32::from(match_en) << 8_u32),
        (link & !3) | LINK_LINK,
    ]
}

/// Volatile read of `register`.
#[cfg(all(feature = "usart0-host", target_arch = "arm", target_os = "none"))]
pub(crate) fn read(register: Register) -> u32 {
    let address = ptr::with_exposed_provenance::<u32>(LDMA.strict_add(register.0).saturating_cast());
    // SAFETY: `address` is a register of the LDMA: an aligned word of
    // always-mapped MMIO without read side effects.
    unsafe { address.read_volatile() }
}

/// Volatile write of `value` to `register`.
///
/// # Safety
///
/// The LDMA writes memory on its own: a write that starts or resumes a
/// channel must leave it with descriptors whose destinations the program
/// has handed over to the DMA.
#[cfg(all(feature = "usart0-host", target_arch = "arm", target_os = "none"))]
pub(crate) unsafe fn write(register: Register, value: u32) {
    let address = ptr::with_exposed_provenance_mut::<u32>(LDMA.strict_add(register.0).saturating_cast());
    // SAFETY: `address` is a register of the LDMA; the caller vouches for
    // what the controller does with the value.
    unsafe { address.write_volatile(value) }
}

/// Volatile writes of each `(register, value)` of `writes`, in order.
///
/// # Safety
///
/// As [`write`], for every write of the sequence.
#[cfg(all(feature = "usart0-host", target_arch = "arm", target_os = "none"))]
pub(crate) unsafe fn write_each(writes: &[(Register, u32)]) {
    for &(register, value) in writes {
        // SAFETY: the caller's contract covers every write.
        unsafe { write(register, value) }
    }
}

/// Select `request` (`LDMAXBAR_CH_REQSEL_*`) for channel `n`.
///
/// # Safety
///
/// As [`write`]: the request paces the channel's transfers.
#[cfg(all(feature = "usart0-host", feature = "efr32mg24", target_arch = "arm", target_os = "none"))]
pub(crate) unsafe fn select_request(n: u32, request: u32) {
    let address = ptr::with_exposed_provenance_mut::<u32>(LDMAXBAR.strict_add(xbar_reqsel(n)).saturating_cast());
    // SAFETY: `address` is the channel's request-select register of the
    // LDMAXBAR; the caller vouches for the channel's descriptors.
    unsafe { address.write_volatile(request) }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "efr32mg24")]
    use super::xbar_reqsel;
    use super::{
        CH_CFG,
        CH_DST,
        CH_LINK,
        CH_LOOP,
        CH_SRC,
        CHBUSY,
        CHDIS,
        CHDONE,
        CHSTATUS,
        DBGHALT,
        EN,
        IEN,
        IF,
        IF_ERROR,
        LDMA,
        LDMAXBAR,
        LINKLOAD,
        REQDIS,
        REQSEL_USART0_RXDATAV,
        REQSEL_USART0_TXBL,
        Register,
        STATUS,
        STATUS_CHERROR_MASK,
        STATUS_CHERROR_SHIFT,
        SYNCHWEN,
        SYNCSWCLR,
        SYNCSWSET,
        ch,
        channel,
        m2p_bytes,
        p2m_bytes,
        sync,
    };

    #[test]
    fn register_offsets_match_gsdk() {
        // LDMA_S_BASE, LDMAXBAR_S_BASE.
        assert_eq!((LDMA, LDMAXBAR), (0x4004_0000, 0x4004_4000));
        // offsetof(LDMA_TypeDef, ...) in efr32mg2{1,2,4}_ldma.h.
        assert_eq!((EN, SYNCSWSET, SYNCSWCLR, SYNCHWEN), (Register(4), Register(0x10), Register(0x14), Register(0x18)));
        assert_eq!((CHDIS, CHBUSY, CHDONE), (Register(0x28), Register(0x30), Register(0x34)));
        assert_eq!(
            (DBGHALT, REQDIS, LINKLOAD, IF, IEN),
            (Register(0x38), Register(0x40), Register(0x48), Register(0x50), Register(0x54))
        );
        assert_eq!((ch(0), ch(1).strict_sub(ch(0))), (0x5C, 0x30));
        assert_eq!(channel(0, CH_DST), Register(0x6C));
        assert_eq!(channel(0, CH_LINK), Register(0x70));
        assert_eq!((CH_CFG, CH_LOOP), (0, 4));
        assert_eq!(IF.clear(), Register(0x2050));
        // STATUS, CHSTATUS; CH[n].SRC; LDMA_IF_ERROR, _LDMA_STATUS_CHERROR_*.
        assert_eq!((STATUS, CHSTATUS), (Register(0x0C), Register(0x2C)));
        assert_eq!(channel(1, CH_SRC), Register(0x98));
        assert_eq!(IF_ERROR, 0x8000_0000);
        assert_eq!(STATUS_CHERROR_MASK << STATUS_CHERROR_SHIFT, 0x1F00);
    }

    #[test]
    fn xbar_request_select_offset_per_die() {
        #[cfg(feature = "efr32mg24")]
        assert_eq!(xbar_reqsel(0), 0x4);
        #[cfg(feature = "efr32mg24")]
        assert_eq!(xbar_reqsel(1).strict_sub(xbar_reqsel(0)), 4);
        // _LDMAXBAR_CH_REQSEL_SOURCESEL_USART0 = 4, SIGSEL_USART0RXDATAV = 0,
        // SIGSEL_USART0TXBL = 2 (efr32mg24_ldmaxbar_defines.h).
        assert_eq!(REQSEL_USART0_RXDATAV, 0x0004_0000);
        assert_eq!(REQSEL_USART0_TXBL, 0x0004_0002);
    }

    #[test]
    fn descriptors_match_the_gsdk_bitfields() {
        // xferCnt 2047 at bit 4, srcInc NONE (3) at bit 24, byte size and
        // dstInc ONE (0), blockSize UNIT1 (0), reqMode BLOCK (0).
        let transfer = p2m_bytes(0x4005_C024, 0x2000_1000, 2048, 0x2000_0010);
        assert_eq!(transfer, [0x0300_7FF0, 0x4005_C024, 0x2000_1000, 0x2000_0012]);
        // structType SYNC (1), structReq; syncSet/syncClr in word 1;
        // matchVal [7:0], matchEn [15:8] in word 2 (no CTRL.EXTEND on these
        // dies).
        let gate = sync(0, 0x08, 0x01, 0x01, 0x2000_0020);
        assert_eq!(gate, [0x9, 0x0800, 0x0101, 0x2000_0022]);
        // LDMA_DESCRIPTOR_SINGLE_M2P_BYTE: xferCnt 99, doneIfs (bit 20),
        // srcInc ONE (0), size BYTE (0), dstInc NONE (3 at bit 28), no link.
        let transmit = m2p_bytes(0x2000_3000, 0x4005_C03C, 100);
        assert_eq!(transmit, [0x3010_0630, 0x2000_3000, 0x4005_C03C, 0]);
    }
}
