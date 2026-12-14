//! The RADIOAES driver against a model of the block: registers, the
//! fetcher walking its descriptor list, the BA411E (the software AES of
//! `zigbee-crypto`) and the pusher. CCM* and AES-MMO through the model must be
//! bit-identical to [`SoftwareAes128`], and the shared known-answer suite
//! must pass.

extern crate alloc;

use super::{
    Area,
    Bus,
    CMD,
    CMD_START,
    CTRL,
    CTRL_SCATTER_GATHER,
    CTRL_SWRESET,
    Descriptor,
    Engine,
    Error,
    FETCHADDR,
    HW_CFG_1,
    HW_CFG_ECB_AES128,
    IF,
    IF_CLR,
    IF_ERRORS,
    MODE_ECB_128_ENCRYPT,
    NEXT_STOP,
    POLLS,
    PUSHADDR,
    RadioAes,
    STATUS,
    STATUS_BUSY,
    STATUS_SOFTRSTBSY,
    TAG_BA411E,
    TAG_CONFIG,
    TAG_LAST,
    TAG_OFFSET_KEY,
    is_retired,
    mark_retired,
};
use alloc::boxed::Box;
use core::mem::offset_of;
use zigbee_crypto::{
    Aes128Forward,
    AesKey,
    CCM_STAR_NONCE_LEN,
    ForwardAesProvider,
    SoftwareAes128,
    SoftwareAesProvider,
    aes_mmo_hash_with,
    ccm_star_decrypt_with,
    ccm_star_encrypt_with,
    kat,
};

/// The model's bus address of the area's first byte.
const AREA_BUS: u32 = 0x2000_4000;
/// `BA411E_HW_CFG_1` at reset (`efr32mg24_aes.h`).
const HW_CFG_1_RESET: u32 = 0x0501_0127;

/// How the model misbehaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// The fetcher reports a bus error.
    BusError,
    /// The core computes a wrong block.
    Corrupt,
    /// The DMA never finishes (until a software reset).
    Hang,
    /// The DMA never finishes and the block never leaves its reset.
    HangForever,
    /// None.
    None,
}

/// The RADIOAES block, its DMA and the BA411E.
struct Model {
    /// Register accesses so far.
    accesses:  u32,
    /// The host address of the area (the DMA's view starts at [`AREA_BUS`]).
    area:      *mut Area,
    /// Status reads the next request stays busy for.
    busy:      u32,
    /// The clocks were opened.
    clocks:    bool,
    /// `CTRL`.
    ctrl:      u32,
    /// The misbehaviour of the next requests.
    fault:     Fault,
    /// `FETCHADDR`.
    fetch:     u32,
    /// `IF`.
    flags:     u32,
    /// A request hangs.
    hung:      bool,
    /// `BA411E_HW_CFG_1`.
    hw_cfg:    u32,
    /// `PUSHADDR`.
    push:      u32,
    /// Requests started.
    requests:  u32,
    /// Status reads the block stays in reset for.
    resetting: u32,
}

/// The engine over the model, as the MAC's provider sees it.
struct Hardware(Engine<Model>);

/// One keyed cipher of [`Hardware`].
struct HardwareCipher<'engine> {
    /// The engine.
    engine: &'engine mut Engine<Model>,
    /// The key of every block.
    key:    AesKey,
}

/// A small xorshift generator for the differential tests.
struct Random(u32);

impl Aes128Forward for HardwareCipher<'_> {
    type Error = Error;

    fn encrypt_block(&mut self, block: &mut [u8; 16]) -> Result<(), Error> { self.engine.encrypt(&self.key, block) }
}

impl Bus for Model {
    fn bus_address(&self, pointer: *const u8) -> u32 {
        let offset = pointer.addr().checked_sub(self.area.addr()).filter(|&offset| offset < size_of::<Area>());
        assert!(offset.is_some(), "a DMA address outside the area");
        AREA_BUS.strict_add(offset.unwrap_or_default().saturating_cast())
    }

    fn enable_clocks(&mut self) { self.clocks = true; }

    fn read(&mut self, offset: u32) -> u32 {
        self.accesses = self.accesses.strict_add(1);
        match offset {
            STATUS if self.resetting > 0 => {
                self.resetting = self.resetting.saturating_sub(1);
                STATUS_SOFTRSTBSY
            },
            STATUS if self.hung => STATUS_BUSY,
            STATUS if self.busy > 0 => {
                self.busy = self.busy.strict_sub(1);
                STATUS_BUSY
            },
            IF => self.flags,
            HW_CFG_1 => self.hw_cfg,
            _ => 0,
        }
    }

    fn write(&mut self, offset: u32, value: u32) {
        self.accesses = self.accesses.strict_add(1);
        match offset {
            CTRL if value & CTRL_SWRESET != 0 => {
                self.hung = false;
                self.resetting = if self.fault == Fault::HangForever { u32::MAX } else { 2 };
            },
            CTRL => self.ctrl = value,
            FETCHADDR => self.fetch = value,
            PUSHADDR => self.push = value,
            IF_CLR => self.flags &= !value,
            CMD if value == CMD_START => self.run(),
            _ => {},
        }
    }
}

impl ForwardAesProvider for Hardware {
    fn forward_cipher(&mut self, key: &AesKey) -> impl Aes128Forward + '_ {
        HardwareCipher { engine: &mut self.0, key: *key }
    }
}

impl Model {
    /// The `T` at bus address `address`, inside the area.
    fn load<T>(&self, address: u32) -> T
    where
        T: Copy,
    {
        let offset: usize = address.strict_sub(AREA_BUS).saturating_cast();
        assert!(offset.strict_add(size_of::<T>()) <= size_of::<Area>(), "a DMA read outside the area");
        // SAFETY: inside the area, which the test keeps alive.
        unsafe { self.area.cast::<u8>().wrapping_add(offset).cast::<T>().read_unaligned() }
    }

    /// The block with the area at `area`, as after reset.
    const fn new(area: *mut Area) -> Self {
        Self {
            accesses: 0,
            area,
            busy: 3,
            clocks: false,
            ctrl: 0,
            fault: Fault::None,
            fetch: 0,
            flags: 0,
            hung: false,
            hw_cfg: HW_CFG_1_RESET,
            push: 0,
            requests: 0,
            resetting: 0,
        }
    }

    /// `CMD.STARTFETCHER | STARTPUSHER`: walk the fetch list, run the core,
    /// push the block.
    fn run(&mut self) {
        self.requests = self.requests.strict_add(1);
        assert_eq!(self.ctrl, CTRL_SCATTER_GATHER, "both DMAs in scatter/gather mode");
        match self.fault {
            Fault::Hang | Fault::HangForever => {
                self.hung = true;
                return;
            },
            Fault::BusError => {
                self.flags |= 1 << 2_u32;
                return;
            },
            Fault::Corrupt | Fault::None => {},
        }
        let (mut config, mut key, mut input, mut unexpected) = (None, None, None, false);
        let mut next = self.fetch;
        while next != NEXT_STOP {
            let [address, link, length, tag] = self.load::<Descriptor>(next);
            assert_eq!(tag & 0xF, TAG_BA411E, "every descriptor feeds the BA411E");
            match (tag & TAG_CONFIG != 0, (tag >> 8_u32) & 0xFF, length) {
                (true, 0, 4) => config = Some(self.load::<u32>(address)),
                (true, 8, 16) => key = Some(self.load::<[u8; 16]>(address)),
                (false, 0, 16) => {
                    assert_ne!(tag & TAG_LAST, 0, "the data block ends the request");
                    assert_eq!(link, NEXT_STOP, "nothing after the last block");
                    input = Some(self.load::<[u8; 16]>(address));
                },
                _ => unexpected = true,
            }
            next = link;
        }
        assert!(!unexpected, "only GSDK's ECB descriptors");
        assert_eq!(config, Some(MODE_ECB_128_ENCRYPT), "ECB, AES-128, encrypt");
        assert!(key.is_some() && input.is_some(), "a key and a block");
        let (key_bytes, mut block) = (key.unwrap_or_default(), input.unwrap_or_default());
        let Ok(()) = SoftwareAes128::new(&key_bytes).encrypt_block(&mut block);
        if self.fault == Fault::Corrupt
            && let Some(first) = block.first_mut()
        {
            *first ^= 1;
        }
        let [address, link, length, tag] = self.load::<Descriptor>(self.push);
        assert_eq!((link, length, tag), (NEXT_STOP, 16, TAG_BA411E | TAG_LAST), "one pushed block");
        let offset: usize = address.strict_sub(AREA_BUS).saturating_cast();
        assert!(offset.strict_add(16) <= size_of::<Area>(), "a DMA write outside the area");
        // SAFETY: inside the area, which the test keeps alive.
        unsafe { self.area.cast::<u8>().wrapping_add(offset).cast::<[u8; 16]>().write_unaligned(block) }
        self.busy = 3;
    }
}

impl Random {
    /// Bytes for `out`.
    fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            *byte = self.next().to_le_bytes()[0];
        }
    }

    /// The next value.
    const fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13_u32;
        self.0 ^= self.0 >> 17_u32;
        self.0 ^= self.0 << 5_u32;
        self.0
    }
}

/// A fresh area for one engine (leaked: the model and the engine point at it
/// for the rest of the test).
fn area() -> *mut Area { Box::into_raw(Box::new(Area::ZERO)) }

/// An engine over a fresh model, taken as on the target (always `Some`:
/// the taking is asserted).
fn engine() -> Option<Engine<Model>> {
    let area = area();
    // SAFETY: the area is fresh and only this engine uses it.
    let taken = unsafe { Engine::new(Model::new(area), area) };
    assert!(taken.is_ok(), "{:?}", taken.err());
    taken.ok()
}

#[test]
fn register_map_matches_gsdk() {
    // offsetof(AES_TypeDef, ...) in efr32mg24_aes.h.
    assert_eq!((FETCHADDR, PUSHADDR, IF, IF_CLR), (0x00, 0x10, 0x28, 0x30));
    assert_eq!((CTRL, CMD, STATUS, HW_CFG_1), (0x34, 0x38, 0x3C, 0x404));
    // AES_CTRL_FETCHERSCATTERGATHER | PUSHERSCATTERGATHER, AES_CTRL_SWRESET,
    // AES_CMD_STARTFETCHER | STARTPUSHER, AES_STATUS_FETCHERBSY | PUSHERBSY,
    // AES_STATUS_SOFTRSTBSY, AES_IF_FETCHERERROR | PUSHERERROR.
    assert_eq!((CTRL_SCATTER_GATHER, CTRL_SWRESET, CMD_START), (0x3, 0x10, 0x3));
    assert_eq!((STATUS_BUSY, STATUS_SOFTRSTBSY, IF_ERRORS), (0x3, 0x40, 0x24));
    // The reset value of BA411E_HW_CFG_1 offers ECB (g_AesModesPoss bit 0)
    // and 128-bit keys (g_Keysize bit 24), without masking (g_UseMasking,
    // bit 17).
    assert_eq!(HW_CFG_1_RESET & HW_CFG_ECB_AES128, HW_CFG_ECB_AES128);
    assert_eq!(HW_CFG_1_RESET & (1 << 17_u32), 0);
}

#[test]
fn the_descriptor_lists_are_gsdk_s_ecb_request() {
    let Some(engine) = engine() else { return };
    // SAFETY: the engine is idle; the test only reads its area.
    let area = unsafe { &*engine.area };
    let at = |offset: usize| AREA_BUS.strict_add(offset.saturating_cast());
    let fetch = offset_of!(Area, fetch);
    // sli_aes_crypt_ecb_radio: key, then the configuration, then the block.
    assert_eq!(area.fetch, [
        [at(offset_of!(Area, key)), at(fetch.strict_add(16)), 16, TAG_BA411E | TAG_CONFIG | TAG_OFFSET_KEY],
        [at(offset_of!(Area, config)), at(fetch.strict_add(32)), 4, TAG_BA411E | TAG_CONFIG],
        [at(offset_of!(Area, input)), NEXT_STOP, 16, TAG_BA411E | TAG_LAST],
    ]);
    assert_eq!(area.push, [at(offset_of!(Area, output)), NEXT_STOP, 16, TAG_BA411E | TAG_LAST]);
    assert_eq!(area.config, 0x100, "AES_MODEID_ECB | NO_CX | AES128 | ENCRYPT");
    // GSDK's tags: 0x811, 0x11, 0x21 and 0x21.
    assert_eq!(area.fetch.map(|descriptor| descriptor[3]), [0x811, 0x11, 0x21]);
    assert!(engine.bus.clocks, "the clocks are open");
    // Every descriptor and block is word-aligned in RAM.
    for offset in
        [fetch, offset_of!(Area, push), offset_of!(Area, key), offset_of!(Area, input), offset_of!(Area, output)]
    {
        assert!(offset.is_multiple_of(4), "{offset}");
    }
}

#[test]
fn the_engine_passes_the_known_answer_suite() {
    let Some(mut hardware) = engine().map(Hardware) else { return };
    assert_eq!(kat::run_all(&mut hardware), Ok(()));
}

#[test]
fn ccm_star_and_aes_mmo_are_bit_identical_to_software_aes() {
    let Some(mut hardware) = engine().map(Hardware) else { return };
    let mut random = Random(0x1234_5678);
    let mut payload = [0_u8; 100];
    let mut aad = [0_u8; 40];
    for round in 0..1_000_u32 {
        let mut key = [0_u8; 16];
        let mut nonce = [0_u8; CCM_STAR_NONCE_LEN];
        random.fill(&mut key);
        random.fill(&mut nonce);
        let aad_len: usize = random.next().rem_euclid(41).saturating_cast();
        let payload_len: usize = random.next().rem_euclid(101).saturating_cast();
        let (aad_bytes, payload_bytes) =
            (aad.get_mut(..aad_len).unwrap_or_default(), payload.get_mut(..payload_len).unwrap_or_default());
        random.fill(aad_bytes);
        random.fill(payload_bytes);
        let Ok(software) = ccm_star_encrypt_with(&mut SoftwareAes128::new(&key), &nonce, aad_bytes, payload_bytes);
        let sealed = ccm_star_encrypt_with(
            &mut HardwareCipher { engine: &mut hardware.0, key },
            &nonce,
            aad_bytes,
            payload_bytes,
        );
        assert!(software.is_some(), "round {round}: a valid frame");
        let frame = software.unwrap_or_default();
        assert_eq!(sealed, Ok(Some(frame.clone())), "round {round}");
        let opened =
            ccm_star_decrypt_with(&mut HardwareCipher { engine: &mut hardware.0, key }, &nonce, aad_bytes, &frame);
        assert_eq!(
            opened.map(|plain| plain.map(|bytes| bytes.to_vec())),
            Ok(Some(payload_bytes.to_vec())),
            "round {round}"
        );
        // A flipped MIC bit: the hardware path refuses it too.
        let mut forged = frame;
        if let Some(last) = forged.last_mut() {
            *last ^= 0x80;
        }
        assert_eq!(
            ccm_star_decrypt_with(&mut HardwareCipher { engine: &mut hardware.0, key }, &nonce, aad_bytes, &forged),
            Ok(None)
        );
        let hash = aes_mmo_hash_with(&mut SoftwareAesProvider::new(), payload_bytes);
        assert!(hash.is_ok(), "round {round}: the payload fits AES-MMO");
        assert_eq!(aes_mmo_hash_with(&mut hardware, payload_bytes), hash, "round {round}");
    }
}

#[test]
fn every_request_wipes_the_key_and_the_blocks() {
    let Some(mut engine) = engine() else { return };
    let mut block = [0x5A; 16];
    assert_eq!(engine.encrypt(&[0xA5; 16], &mut block), Ok(()));
    // SAFETY: the engine is idle; the test only reads its area.
    let area = unsafe { &*engine.area };
    assert_eq!((area.key, area.input, area.output), ([0; 16], [0; 16], [0; 16]));
    let mut expected = [0x5A; 16];
    let Ok(()) = SoftwareAes128::new(&[0xA5; 16]).encrypt_block(&mut expected);
    assert_eq!(block, expected);
}

#[test]
fn a_hung_or_failing_request_is_reported_and_the_block_reset() {
    let Some(mut engine) = engine() else { return };
    let mut block = [7; 16];
    engine.bus.fault = Fault::Hang;
    assert_eq!(engine.encrypt(&[1; 16], &mut block), Err(Error::Timeout));
    assert_eq!(block, [7; 16], "the block is left alone");
    engine.bus.fault = Fault::BusError;
    assert_eq!(engine.encrypt(&[1; 16], &mut block), Err(Error::Bus));
    assert_eq!(block, [7; 16]);
    // After the reset the engine works again.
    engine.bus.fault = Fault::None;
    assert_eq!(engine.encrypt(&[1; 16], &mut block), Ok(()));
    // The wait is bounded: a hang costs POLLS status reads, not more.
    engine.bus.fault = Fault::Hang;
    let before = engine.bus.accesses;
    assert_eq!(engine.encrypt(&[1; 16], &mut block), Err(Error::Timeout));
    assert!(engine.bus.accesses.strict_sub(before) <= POLLS.strict_add(20));
}

#[test]
fn a_block_that_stays_in_reset_is_never_used_again() {
    let Some(mut engine) = engine() else { return };
    engine.bus.fault = Fault::HangForever;
    let mut block = [0; 16];
    assert_eq!(engine.encrypt(&[2; 16], &mut block), Err(Error::Poisoned));
    engine.bus.fault = Fault::None;
    let requests = engine.bus.requests;
    assert_eq!(engine.encrypt(&[2; 16], &mut block), Err(Error::Poisoned));
    assert_eq!(engine.bus.requests, requests, "no request reaches the block");
}

#[test]
fn a_core_without_ecb_or_with_a_wrong_answer_is_refused() {
    let area = area();
    let mut model = Model::new(area);
    model.hw_cfg = HW_CFG_1_RESET & !1;
    // SAFETY: the area is fresh and only this engine uses it.
    assert_eq!(unsafe { Engine::new(model, area) }.err(), Some(Error::Unsupported));
    let corrupt = self::area();
    let mut wrong = Model::new(corrupt);
    wrong.fault = Fault::Corrupt;
    // SAFETY: as above.
    assert_eq!(unsafe { Engine::new(wrong, corrupt) }.err(), Some(Error::Mismatch));
}

#[test]
fn a_block_costs_a_handful_of_register_accesses() {
    // The estimate of the per-frame gain: against about 5 500 cycles for one
    // software block (plus 7 400 for the key schedule of each CCM* call), a
    // hardware block is these register accesses, 48 bytes of copies and the
    // engine's own few hundred nanoseconds.
    let Some(mut engine) = engine() else { return };
    let mut block = [0; 16];
    let before = engine.bus.accesses;
    assert_eq!(engine.encrypt(&[3; 16], &mut block), Ok(()));
    // IF_CLR, CTRL, FETCHADDR, PUSHADDR, CMD; the status reads (the model
    // stays busy for three); IF; IF_CLR.
    assert_eq!(engine.bus.accesses.strict_sub(before), 5 + 4 + 2);
}

#[test]
fn the_host_has_no_engine() {
    assert_eq!(RadioAes::take().err(), Some(Error::Unavailable));
}

#[test]
fn a_retired_engine_stays_retired_until_the_reset() {
    // The host has no engine to retire; `RadioAes::retire` sets the same
    // flag. Nothing clears it: the product resets.
    mark_retired();
    assert!(is_retired());
    mark_retired();
    assert!(is_retired());
}
