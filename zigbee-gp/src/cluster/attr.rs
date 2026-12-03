//! Green Power cluster attribute identifiers.

/// `gpsMaxSinkTableEntries`.
pub const GPS_MAX_SINK_TABLE_ENTRIES: u16 = 0x0000;
/// Sink Table.
pub const SINK_TABLE: u16 = 0x0001;
/// `gpsCommunicationMode`.
pub const GPS_COMMUNICATION_MODE: u16 = 0x0002;
/// `gpsCommissioningExitMode`.
pub const GPS_COMMISSIONING_EXIT_MODE: u16 = 0x0003;
/// `gpsCommissioningWindow`.
pub const GPS_COMMISSIONING_WINDOW: u16 = 0x0004;
/// `gpsSecurityLevel`.
pub const GPS_SECURITY_LEVEL: u16 = 0x0005;
/// `gpsFunctionality`.
pub const GPS_FUNCTIONALITY: u16 = 0x0006;
/// `gpsActiveFunctionality`.
pub const GPS_ACTIVE_FUNCTIONALITY: u16 = 0x0007;
/// `gppMaxProxyTableEntries`.
pub const GPP_MAX_PROXY_TABLE_ENTRIES: u16 = 0x0010;
/// Proxy Table.
pub const PROXY_TABLE: u16 = 0x0011;
/// `gppNotificationRetryNumber`.
pub const GPP_NOTIFICATION_RETRY_NUMBER: u16 = 0x0012;
/// `gppNotificationRetryTimer`.
pub const GPP_NOTIFICATION_RETRY_TIMER: u16 = 0x0013;
/// `gppMaxSearchCounter`.
pub const GPP_MAX_SEARCH_COUNTER: u16 = 0x0014;
/// `gppBlockedGPDID`.
pub const GPP_BLOCKED_GPD_ID: u16 = 0x0015;
/// `gppFunctionality`.
pub const GPP_FUNCTIONALITY: u16 = 0x0016;
/// `gppActiveFunctionality`.
pub const GPP_ACTIVE_FUNCTIONALITY: u16 = 0x0017;
/// `gpSharedSecurityKeyType`.
pub const GP_SHARED_SECURITY_KEY_TYPE: u16 = 0x0020;
/// `gpSharedSecurityKey`.
pub const GP_SHARED_SECURITY_KEY: u16 = 0x0021;
/// `gpLinkKey`.
pub const GP_LINK_KEY: u16 = 0x0022;
/// `ClusterRevision` (global attribute).
pub const CLUSTER_REVISION: u16 = 0xFFFD;
