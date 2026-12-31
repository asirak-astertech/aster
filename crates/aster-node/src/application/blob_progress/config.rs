use super::message::{
    DEFAULT_INTERVAL_MS, DEFAULT_MAXIMUM_ACTIVE_REQUESTS, DEFAULT_MAXIMUM_LEASE_MS,
    MAX_INTERVAL_MS, MAX_LEASE_MS, MAXIMUM_ACTIVE_REQUESTS, MIN_INTERVAL_MS, MIN_LEASE_MS,
};

/// Local limits for Blob progress requests and reports.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobProgressConfig {
    default_request_interval_ms: u32,
    minimum_report_interval_ms: u32,
    maximum_lease_ms: u64,
    maximum_active_requests: usize,
}

impl Default for BlobProgressConfig {
    fn default() -> Self {
        Self {
            default_request_interval_ms: DEFAULT_INTERVAL_MS,
            minimum_report_interval_ms: DEFAULT_INTERVAL_MS,
            maximum_lease_ms: DEFAULT_MAXIMUM_LEASE_MS,
            maximum_active_requests: DEFAULT_MAXIMUM_ACTIVE_REQUESTS,
        }
    }
}

impl BlobProgressConfig {
    /// Returns None if any interval, lease or request limit is out of range.
    pub fn new(
        default_request_interval_ms: u32,
        minimum_report_interval_ms: u32,
        maximum_lease_ms: u64,
        maximum_active_requests: usize,
    ) -> Option<Self> {
        if !(MIN_INTERVAL_MS..=MAX_INTERVAL_MS).contains(&default_request_interval_ms)
            || !(MIN_INTERVAL_MS..=MAX_INTERVAL_MS).contains(&minimum_report_interval_ms)
            || !(MIN_LEASE_MS..=MAX_LEASE_MS).contains(&maximum_lease_ms)
            || !(1..=MAXIMUM_ACTIVE_REQUESTS).contains(&maximum_active_requests)
        {
            return None;
        }
        Some(Self {
            default_request_interval_ms,
            minimum_report_interval_ms,
            maximum_lease_ms,
            maximum_active_requests,
        })
    }

    pub const fn default_request_interval_ms(&self) -> u32 {
        self.default_request_interval_ms
    }

    pub const fn minimum_report_interval_ms(&self) -> u32 {
        self.minimum_report_interval_ms
    }

    pub const fn maximum_lease_ms(&self) -> u64 {
        self.maximum_lease_ms
    }

    pub const fn maximum_active_requests(&self) -> usize {
        self.maximum_active_requests
    }
}
