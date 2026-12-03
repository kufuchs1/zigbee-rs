//! `gppFunctionality` / `gpsFunctionality` bits (GP spec Table 41).

/// GP feature.
pub const GP_FEATURE: u32 = 1;
/// Direct communication (reception of GPDF).
pub const DIRECT_COMMUNICATION: u32 = 1 << 1_u32;
/// Derived groupcast communication.
pub const DERIVED_GROUPCAST: u32 = 1 << 2_u32;
/// Pre-commissioned groupcast communication.
pub const PRECOMMISSIONED_GROUPCAST: u32 = 1 << 3_u32;
/// Full unicast communication.
pub const FULL_UNICAST: u32 = 1 << 4_u32;
/// Lightweight unicast communication.
pub const LIGHTWEIGHT_UNICAST: u32 = 1 << 5_u32;
/// Bidirectional operation.
pub const BIDIRECTIONAL: u32 = 1 << 7_u32;
/// Proxy Table maintenance.
pub const PROXY_TABLE_MAINTENANCE: u32 = 1 << 8_u32;
/// GP commissioning.
pub const GP_COMMISSIONING: u32 = 1 << 10_u32;
/// CT-based commissioning.
pub const CT_BASED_COMMISSIONING: u32 = 1 << 11_u32;
/// Maintenance of GPD.
pub const GPD_MAINTENANCE: u32 = 1 << 12_u32;
/// Security level 0b00.
pub const SECURITY_LEVEL_0: u32 = 1 << 13_u32;
/// Security level 0b10.
pub const SECURITY_LEVEL_2: u32 = 1 << 15_u32;
/// Security level 0b11.
pub const SECURITY_LEVEL_3: u32 = 1 << 16_u32;
/// GPD IEEE address (`ApplicationID` 0b010).
pub const IEEE_ADDRESS: u32 = 1 << 19_u32;

/// GP Basic proxy functionality set (GP 1.1 Basic proxy).
pub const BASIC_PROXY: u32 = GP_FEATURE
    | DIRECT_COMMUNICATION
    | DERIVED_GROUPCAST
    | PRECOMMISSIONED_GROUPCAST
    | LIGHTWEIGHT_UNICAST
    | GP_COMMISSIONING
    | CT_BASED_COMMISSIONING
    | SECURITY_LEVEL_0
    | SECURITY_LEVEL_2
    | SECURITY_LEVEL_3;
