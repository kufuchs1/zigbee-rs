//! The region plan against the PMG24's memory maps, bit for bit, its
//! invariants over many layouts, and [`program`] against a model of the
//! `PMSAv8` register interface (region number register, banked base and limit
//! registers, `DREGION`) with the faults the read-back must catch.

extern crate alloc;
extern crate std;

use super::{
    Access,
    CTRL,
    GRANULE,
    Layout,
    LayoutError,
    MAIR0,
    MAX_REGIONS,
    MPU_CTRL,
    MPU_MAIR0,
    MPU_RBAR,
    MPU_RLAR,
    MPU_RNR,
    MPU_TYPE,
    Memory,
    Plan,
    Refused,
    Region,
    Registers,
    Span,
    program,
};
use alloc::{vec, vec::Vec};

/// The EFR32MG24A420F1536's main flash.
const FLASH: Span = Span::new(0x0800_0000, 0x0818_0000);
/// Behind the 24 KiB Gecko bootloader.
const GECKO_CODE: Span = Span::new(0x0800_6000, 0x0815_8000);
/// The RAM code and vector copy of a PMG24 image: `.ram_isr` from the image
/// RAM's origin, the 512-byte aligned vector copy and the granule after it.
const RAM_CODE: Span = Span::new(0x2000_0020, 0x2000_2180);
/// Its SRAM.
const SRAM: Span = Span::new(0x2000_0000, 0x2004_0000);
/// The PMG24 image's application window without a bootloader.
const SWD_CODE: Span = Span::new(0x0800_0000, 0x0815_8000);

/// How the register model departs from the architecture.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quirk {
    /// `MPU_MAIR0` reads 0.
    NoAttributes,
    /// `MPU_CTRL.ENABLE` never sets.
    NoEnable,
    /// As the architecture describes it.
    None,
    /// `MPU_RBAR.XN` of region 3 reads 0 whatever was written.
    StuckExecute,
}

/// The five columns of a region: base, end, memory, access, execute.
type Row = (u32, u32, Memory, Access, bool);

/// The MPU's registers as `PMSAv8` describes them: `RBAR`/`RLAR` banked by
/// `RNR`, `TYPE.DREGION` regions.
struct Model {
    /// `MPU_CTRL`.
    ctrl:       u32,
    /// Every access, in order: (write?, address, value).
    log:        Vec<(bool, u32, u32)>,
    /// `MPU_MAIR0`.
    mair0:      u32,
    /// The departure from the architecture.
    quirk:      Quirk,
    /// `(RBAR, RLAR)` of every region.
    regions:    Vec<(u32, u32)>,
    /// `MPU_RNR`.
    rnr:        usize,
    /// Accesses to registers the MPU does not have, or to a region it does
    /// not have.
    unexpected: usize,
}

impl Model {
    /// An MPU with `dregion` regions as a bootloader could leave it: on,
    /// every region enabled over all memory.
    fn new(dregion: usize, quirk: Quirk) -> Self {
        Self {
            ctrl: CTRL,
            log: Vec::new(),
            mair0: 0x44,
            quirk,
            regions: vec![(0x5, 0xFFFF_FFE1); dregion],
            rnr: 0,
            unexpected: 0,
        }
    }

    /// The registers of region `index` (`(1, 1)`, which no plan writes, for
    /// a region the model does not have).
    fn region(&self, index: usize) -> (u32, u32) { self.regions.get(index).copied().unwrap_or((1, 1)) }
}

impl Registers for Model {
    fn barrier(&mut self) {}

    fn read(&mut self, address: u32) -> u32 {
        let (base, limit) = self.region(self.rnr);
        let value = match address {
            MPU_TYPE => u32::try_from(self.regions.len()).unwrap_or_default() << 8_u32,
            MPU_CTRL => self.ctrl,
            MPU_MAIR0 if self.quirk == Quirk::NoAttributes => 0,
            MPU_MAIR0 => self.mair0,
            MPU_RNR => u32::try_from(self.rnr).unwrap_or_default(),
            MPU_RBAR if self.quirk == Quirk::StuckExecute && self.rnr == 3 => base & !1,
            MPU_RBAR => base,
            MPU_RLAR => limit,
            _ => {
                self.unexpected = self.unexpected.strict_add(1);
                0
            },
        };
        self.log.push((false, address, value));
        value
    }

    fn write(&mut self, address: u32, value: u32) {
        self.log.push((true, address, value));
        let slot = self.regions.get_mut(self.rnr);
        match (address, slot) {
            (MPU_CTRL, _) if self.quirk == Quirk::NoEnable => self.ctrl = value & !1,
            (MPU_CTRL, _) => self.ctrl = value,
            (MPU_MAIR0, _) => self.mair0 = value,
            (MPU_RNR, _) => self.rnr = usize::try_from(value).unwrap_or(usize::MAX),
            (MPU_RBAR, Some(&mut (ref mut base, _))) => *base = value,
            (MPU_RLAR, Some(&mut (_, ref mut limit))) => *limit = value,
            _ => self.unexpected = self.unexpected.strict_add(1),
        }
    }
}

#[test]
fn a_value_that_does_not_hold_leaves_the_mpu_off() {
    for quirk in [Quirk::StuckExecute, Quirk::NoAttributes, Quirk::NoEnable] {
        let mut model = Model::new(8, quirk);
        assert_eq!(program(&mut model, &gecko_plan()), Err(Refused::Mismatch));
        assert_eq!(model.ctrl & 1, 0, "off");
        assert_eq!(model.unexpected, 0);
    }
}

#[test]
fn every_byte_in_exactly_one_region_and_code_only_where_it_runs() {
    let mut state = 0x1234_5678_u32;
    let flash_granules = FLASH.end().strict_sub(FLASH.start()).strict_div(GRANULE);
    let sram_granules = SRAM.end().strict_sub(SRAM.start()).strict_div(GRANULE);
    for _layout in 0..500_u32 {
        let code_start = FLASH.start().strict_add(granules(&mut state, flash_granules.strict_sub(1)));
        let code_room = FLASH.end().strict_sub(code_start).strict_div(GRANULE);
        let code_end = code_start.strict_add(GRANULE).strict_add(granules(&mut state, code_room)).min(FLASH.end());
        let ram_start = SRAM.start().strict_add(granules(&mut state, sram_granules));
        let ram_end = ram_start.strict_add(granules(&mut state, 64)).min(SRAM.end());
        let code = Span::new(code_start, code_end);
        let ram_code = Span::new(ram_start, ram_end);
        let plan = planned(Layout::new(FLASH, code, SRAM, ram_code));
        assert!(plan.len() <= MAX_REGIONS && !plan.is_empty(), "{code:?} {ram_code:?}");
        let boundaries: Vec<u32> =
            plan.regions().iter().flat_map(|region| [region.span.start(), region.span.end()]).collect();
        let mut edges = vec![code.start(), code.end()];
        if !ram_code.is_empty() {
            edges.extend([ram_code.start(), ram_code.end()]);
        }
        for edge in edges {
            assert!(boundaries.contains(&edge), "0x{edge:08X} is a region boundary");
        }
        for (first, second) in plan.regions().iter().zip(plan.regions().iter().skip(1)) {
            assert!(first.span.end() <= second.span.start(), "disjoint and ordered: {code:?} {ram_code:?}");
        }
        // Every byte of flash and SRAM: one region, with the access the
        // design gives it, at its first and last granule (code and RAM code
        // start and end on region boundaries, so these stand for the
        // region).
        for memory in [FLASH, SRAM] {
            let mut address = memory.start();
            while address < memory.end() {
                let holding: Vec<&Region> = plan
                    .regions()
                    .iter()
                    .filter(|region| region.span.start() <= address && address < region.span.end())
                    .collect();
                assert_eq!(holding.len(), 1, "0x{address:08X} in exactly one region");
                let Some(region) = holding.first() else { break };
                assert!(region.span.is_granular(), "{region:?}");
                for granule in [address, region.span.end().strict_sub(GRANULE)] {
                    let inside = |span: Span| span.start() <= granule && granule < span.end();
                    assert_eq!(region.execute, inside(code) || inside(ram_code), "execute at 0x{granule:08X}");
                    let writable = memory == SRAM && !inside(ram_code);
                    assert_eq!(region.access == Access::ReadWrite, writable, "access at 0x{granule:08X}");
                }
                address = region.span.end();
            }
        }
    }
}

/// The PMG24 plan behind the Gecko bootloader (six regions).
fn gecko_plan() -> Plan { planned(Layout::new(FLASH, GECKO_CODE, SRAM, RAM_CODE)) }

/// A granule-aligned offset below `limit` granules.
fn granules(state: &mut u32, limit: u32) -> u32 {
    next(state).checked_rem(limit).unwrap_or_default().strict_mul(GRANULE)
}

/// A pseudo-random sequence (xorshift32) for the layouts above.
fn next(state: &mut u32) -> u32 {
    *state ^= *state << 13_u32;
    *state ^= *state >> 17_u32;
    *state ^= *state << 5_u32;
    *state
}

/// The plan of `layout`; an empty plan, which every assertion on it fails,
/// if it has none.
fn planned(layout: Layout) -> Plan {
    let empty = Plan { count: 0, regions: [Region::new(FLASH, Memory::Flash, Access::ReadOnly, false); MAX_REGIONS] };
    Plan::new(layout).unwrap_or(empty)
}

#[test]
fn programs_every_region_and_turns_the_mpu_on() {
    let plan = gecko_plan();
    let mut model = Model::new(8, Quirk::None);
    assert_eq!(program(&mut model, &plan), Ok(()));
    assert_eq!(model.ctrl, CTRL, "on, with the default map in the background");
    assert_eq!(model.mair0, MAIR0);
    for index in 0..8 {
        assert_eq!(model.region(index), plan.registers(index), "region {index}");
    }
    assert_eq!(model.region(6), (0, 0), "a region the bootloader left is disabled");
    let first_region_write = model.log.iter().position(|&(write, address, _)| write && address == MPU_RBAR);
    let off = model.log.iter().position(|&entry| entry == (true, MPU_CTRL, 0));
    assert!(off.is_some() && off < first_region_write, "the MPU is off while its regions change");
    assert_eq!(model.log.last(), Some(&(false, MPU_CTRL, CTRL)), "MPU_CTRL is read back last");
    assert_eq!(model.unexpected, 0);
}

#[test]
fn ram_code_at_the_edges_and_none() {
    let none = planned(Layout::new(FLASH, SWD_CODE, SRAM, Span::new(0, 0)));
    assert_eq!(
        rows(&none).get(2),
        Some(&(0x2000_0000, 0x2004_0000, Memory::Sram, Access::ReadWrite, false)),
        "without RAM code all SRAM is data"
    );
    assert_eq!(none.len(), 3, "application, NV and SRAM");
    let first = planned(Layout::new(FLASH, SWD_CODE, SRAM, Span::new(0x2000_0000, 0x2000_0400)));
    assert_eq!(first.len(), 4, "no region below RAM code at the start of SRAM");
    let last = planned(Layout::new(FLASH, FLASH, SRAM, Span::new(0x2003_FC00, 0x2004_0000)));
    assert_eq!(last.len(), 3, "no NV region, no region above RAM code at the end of SRAM");
}

#[test]
fn refused_layouts() {
    let layout = |code: Span, ram_code: Span| Plan::new(Layout::new(FLASH, code, SRAM, ram_code));
    assert_eq!(layout(Span::new(0x0800_0000, 0x0800_0000), RAM_CODE), Err(LayoutError::Empty), "no code");
    assert_eq!(
        Plan::new(Layout::new(FLASH, SWD_CODE, Span::new(0, 0), Span::new(0, 0))),
        Err(LayoutError::Empty),
        "no SRAM"
    );
    assert_eq!(layout(Span::new(0x0800_0000, 0x0819_0000), RAM_CODE), Err(LayoutError::Outside), "code past flash");
    assert_eq!(layout(SWD_CODE, Span::new(0x2003_FF00, 0x2004_0100)), Err(LayoutError::Outside), "RAM code past SRAM");
    assert_eq!(layout(SWD_CODE, Span::new(0x2000_0004, 0x2000_2180)), Err(LayoutError::Unaligned), "Gecko RAM at +4");
    assert_eq!(layout(SWD_CODE, Span::new(0x2000_0020, 0x2000_2170)), Err(LayoutError::Unaligned), "vector copy end");
    assert_eq!(layout(Span::new(0x0800_0010, 0x0815_8000), RAM_CODE), Err(LayoutError::Unaligned), "code start");
}

/// The regions of `plan` as rows.
fn rows(plan: &Plan) -> Vec<Row> {
    plan.regions()
        .iter()
        .map(|region| (region.span.start(), region.span.end(), region.memory, region.access, region.execute))
        .collect()
}

#[test]
fn sixteen_regions_are_all_written() {
    let mut model = Model::new(16, Quirk::None);
    assert_eq!(program(&mut model, &gecko_plan()), Ok(()));
    assert!((6..16).all(|index| model.region(index) == (0, 0)), "every unused region is disabled");
}

#[test]
fn the_image_behind_the_gecko_bootloader() {
    let plan = gecko_plan();
    assert_eq!(plan.len(), MAX_REGIONS, "the largest plan");
    assert_eq!(
        words(&plan),
        [
            (0x0800_0005, 0x0800_5FE1),
            (0x0800_6004, 0x0815_7FE1),
            (0x0815_8005, 0x0817_FFE1),
            (0x2000_0001, 0x2000_0003),
            (0x2000_0024, 0x2000_2163),
            (0x2000_2181, 0x2003_FFE3),
        ],
        "the bootloader is read-only and never runs"
    );
}

#[test]
fn the_image_without_a_bootloader() {
    let plan = planned(Layout::new(FLASH, SWD_CODE, SRAM, RAM_CODE));
    assert_eq!(
        rows(&plan),
        [
            (0x0800_0000, 0x0815_8000, Memory::Flash, Access::ReadOnly, true),
            (0x0815_8000, 0x0818_0000, Memory::Flash, Access::ReadOnly, false),
            (0x2000_0000, 0x2000_0020, Memory::Sram, Access::ReadWrite, false),
            (0x2000_0020, 0x2000_2180, Memory::Sram, Access::ReadOnly, true),
            (0x2000_2180, 0x2004_0000, Memory::Sram, Access::ReadWrite, false),
        ],
        "application, NV journals, retained records, RAM code, data RAM"
    );
    assert_eq!(
        words(&plan),
        [
            (0x0800_0004, 0x0815_7FE1),
            (0x0815_8005, 0x0817_FFE1),
            (0x2000_0001, 0x2000_0003),
            (0x2000_0024, 0x2000_2163),
            (0x2000_2181, 0x2003_FFE3),
        ],
        "RBAR: base | AP | XN; RLAR: limit | AttrIndx << 1 | EN"
    );
    assert_eq!(plan.registers(5), (0, 0), "past the plan: disabled");
    assert_eq!(MAIR0, 0xFFAA, "flash write-through, SRAM write-back, as the default map");
    assert_eq!(CTRL, 0b101, "PRIVDEFENA and ENABLE, HFNMIENA clear");
}

#[test]
fn too_few_regions_leave_the_mpu_off() {
    let mut model = Model::new(4, Quirk::None);
    assert_eq!(program(&mut model, &gecko_plan()), Err(Refused::TooFewRegions { available: 4 }));
    assert_eq!(model.ctrl, 0, "off, also when a bootloader had turned it on");
    assert!(!model.log.iter().any(|&(write, address, _)| write && address == MPU_RBAR), "no region written");
    let mut none = Model::new(0, Quirk::None);
    assert_eq!(program(&mut none, &gecko_plan()), Err(Refused::TooFewRegions { available: 0 }), "no MPU");
}

/// The `(MPU_RBAR, MPU_RLAR)` pairs of `plan`.
fn words(plan: &Plan) -> Vec<(u32, u32)> { (0..plan.len()).map(|index| plan.registers(index)).collect() }
