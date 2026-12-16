//! Bounded durable state for optional Blob progress control.

use aster_mesh::{
    BlobProgressReportAckV1, BlobProgressReportV1, BlobProgressRequestId, BlobProgressRequestV1,
    CustodySample, MAX_BLOB_PROGRESS_CONTROL_RECORD_BYTES, NodeId, VerifiedBlobProgressRenewalV1,
    VerifiedBlobProgressRequestV1,
};

use super::*;

const REQUESTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.blob-progress-requests.v1");
const REPORTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("aster.blob-progress-reports.v1");
const PROGRESS_METADATA: TableDefinition<&str, u64> =
    TableDefinition::new("aster.blob-progress-metadata.v1");
const REQUESTS_PER_PARENT: TableDefinition<&[u8], u64> =
    TableDefinition::new("aster.blob-progress-parent-counts.v1");
const REPORTS_PER_REQUEST: TableDefinition<&[u8], u64> =
    TableDefinition::new("aster.blob-progress-receiver-counts.v1");
const REQUEST_RECORD_VERSION: u8 = 1;
const REPORT_RECORD_VERSION: u8 = 1;
const ROW_COUNT: &str = "row_count";
const BYTE_COUNT: &str = "byte_count";
const MAX_PROGRESS_ROWS: u64 = 1_000_000;
const MAX_PROGRESS_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_PROGRESS_INDEX_COUNT: u64 = 1_024;

/// Store limits used when a node accepts Blob progress control.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlobProgressStoreLimits {
    receiver_min_interval_secs: u32,
    receiver_max_lease_secs: u32,
    terminal_replay_secs: u32,
    active_requests_per_prior_peer: u32,
    receivers_per_request: u32,
    total_rows: u64,
    total_bytes: u64,
}

impl BlobProgressStoreLimits {
    /// Conservative default limits.
    pub const DEFAULT: Self = Self {
        receiver_min_interval_secs: 1,
        receiver_max_lease_secs: 3_600,
        terminal_replay_secs: 900,
        active_requests_per_prior_peer: 32,
        receivers_per_request: 64,
        total_rows: 4_096,
        total_bytes: 4 * 1024 * 1024,
    };

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        receiver_min_interval_secs: u32,
        receiver_max_lease_secs: u32,
        terminal_replay_secs: u32,
        active_requests_per_prior_peer: u32,
        receivers_per_request: u32,
        total_rows: u64,
        total_bytes: u64,
    ) -> Result<Self, BlobProgressStoreLimitsError> {
        if !(1..=3_600).contains(&receiver_min_interval_secs)
            || !(10..=86_400).contains(&receiver_max_lease_secs)
            || !(1..=86_400).contains(&terminal_replay_secs)
            || !(1..=1_024).contains(&active_requests_per_prior_peer)
            || !(1..=1_024).contains(&receivers_per_request)
            || !(1..=1_000_000).contains(&total_rows)
            || !(16 * 1024..=1024 * 1024 * 1024).contains(&total_bytes)
        {
            return Err(BlobProgressStoreLimitsError);
        }
        Ok(Self {
            receiver_min_interval_secs,
            receiver_max_lease_secs,
            terminal_replay_secs,
            active_requests_per_prior_peer,
            receivers_per_request,
            total_rows,
            total_bytes,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlobProgressStoreLimitsError;

impl fmt::Display for BlobProgressStoreLimitsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid Blob progress store limits")
    }
}

impl Error for BlobProgressStoreLimitsError {}

/// Stable terminal reason returned for one progress request path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobProgressTerminalDeclineReason {
    OriginReturn,
    AlternateParent,
    InvalidRequest,
    Unsupported,
    Unauthorized,
    Expired,
    Retired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobProgressTransientDeclineReason {
    Capacity,
    ControlUnavailable,
}

/// One final outbound result for a peer in the current request generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobProgressPeerOutcome {
    Accepted,
    TerminalDecline(BlobProgressTerminalDeclineReason),
}

/// Result of adding one bounded outbound peer outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobProgressPeerOutcomeWrite {
    Saved,
    Unchanged,
    Capacity,
    Inactive,
}

/// One peer and its final outbound result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoredBlobProgressPeerOutcome {
    peer: NodeId,
    outcome: BlobProgressPeerOutcome,
}

impl StoredBlobProgressPeerOutcome {
    pub const fn peer(&self) -> NodeId {
        self.peer
    }

    pub const fn outcome(&self) -> BlobProgressPeerOutcome {
        self.outcome
    }
}

/// Result of a durable request reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobProgressRequestDecision {
    Accepted {
        generation: u64,
        effective_interval_secs: u32,
    },
    TerminalDecline(BlobProgressTerminalDeclineReason),
    TransientDecline(BlobProgressTransientDeclineReason),
}

/// Durable lifecycle state of one progress request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobProgressRequestStatus {
    Pending,
    Active,
    Terminal(BlobProgressTerminalDeclineReason),
    Removed,
}

/// Charged primary progress rows and bytes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BlobProgressStoreStats {
    pub rows: u64,
    pub bytes: u64,
}

/// Result of coalescing one latest receiver report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobProgressReportWrite {
    Inactive,
    Capacity,
    Unchanged,
    Stale,
    TooEarly,
    Saved,
}

/// Restart-safe projection of one active request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredBlobProgressRequest {
    status: BlobProgressRequestStatus,
    prior_peer: NodeId,
    generation: u64,
    effective_interval_secs: u32,
    effective_lease_ms: u64,
    age: custody::LowerBoundAgeCheckpoint,
    request: BlobProgressRequestV1,
    authenticated_control: Vec<u8>,
    outbound_outcomes: Vec<StoredBlobProgressPeerOutcome>,
}

impl StoredBlobProgressRequest {
    pub const fn prior_peer(&self) -> NodeId {
        self.prior_peer
    }

    pub const fn is_active(&self) -> bool {
        matches!(self.status, BlobProgressRequestStatus::Active)
    }

    pub const fn status(&self) -> BlobProgressRequestStatus {
        self.status
    }

    pub const fn effective_lease_ms(&self) -> u64 {
        self.effective_lease_ms
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn effective_interval_secs(&self) -> u32 {
        self.effective_interval_secs
    }

    pub const fn request(&self) -> &BlobProgressRequestV1 {
        &self.request
    }

    pub fn authenticated_control(&self) -> &[u8] {
        &self.authenticated_control
    }

    pub fn outbound_outcomes(&self) -> &[StoredBlobProgressPeerOutcome] {
        &self.outbound_outcomes
    }
}

impl Store {
    /// Fixes the first authenticated prior peer for one progress request.
    pub fn reserve_blob_progress_request(
        &self,
        verified: &VerifiedBlobProgressRequestV1,
        local_node: NodeId,
        prior_peer: NodeId,
        sample: CustodySample,
        limits: BlobProgressStoreLimits,
    ) -> Result<BlobProgressRequestDecision, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let request = verified.request();
        if local_node == request.origin() {
            return Ok(BlobProgressRequestDecision::TerminalDecline(
                BlobProgressTerminalDeclineReason::OriginReturn,
            ));
        }
        let effective_interval_secs = request
            .interval_secs()
            .max(limits.receiver_min_interval_secs);
        let request_id = request.request_id();
        let key = request_id.as_bytes();
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        let existing = write
            .open_table(REQUESTS)?
            .get(key.as_slice())?
            .map(|value| decode_request(value.value()))
            .transpose()?;
        if let Some(existing) = existing {
            if existing.prior_peer != prior_peer {
                return Ok(BlobProgressRequestDecision::TerminalDecline(
                    BlobProgressTerminalDeclineReason::AlternateParent,
                ));
            }
            if existing.request != *request {
                return Ok(BlobProgressRequestDecision::TerminalDecline(
                    BlobProgressTerminalDeclineReason::InvalidRequest,
                ));
            }
            if let BlobProgressRequestStatus::Terminal(reason) = existing.status {
                return Ok(BlobProgressRequestDecision::TerminalDecline(reason));
            }
            return Ok(BlobProgressRequestDecision::Accepted {
                generation: existing.generation,
                effective_interval_secs: existing.effective_interval_secs,
            });
        }
        let effective_lease_ms =
            u64::from(request.lease_secs().min(limits.receiver_max_lease_secs))
                .checked_mul(1_000)
                .ok_or(StoreError::BlobProgress("request lease overflow"))?;
        let mut stored = StoredBlobProgressRequest {
            status: BlobProgressRequestStatus::Pending,
            prior_peer,
            generation: request.generation(),
            effective_interval_secs,
            effective_lease_ms,
            age: custody::LowerBoundAgeCheckpoint {
                cumulative_age_ms: 0,
                checkpoint: Some(sample),
                continuity_generation: 1,
                continuity_lost: false,
            },
            request: request.clone(),
            authenticated_control: verified.authenticated_bytes().to_vec(),
            outbound_outcomes: Vec::new(),
        };
        let encoded = encode_request(&stored)?;
        let stats = progress_stats_write(&write)?;
        let incoming_bytes = u64::try_from(key.len() + encoded.len())
            .map_err(|_| StoreError::BlobProgress("request byte count overflow"))?;
        let next_rows = stats
            .rows
            .checked_add(1)
            .ok_or(StoreError::BlobProgress("request row count overflow"))?;
        let next_bytes = stats
            .bytes
            .checked_add(incoming_bytes)
            .ok_or(StoreError::BlobProgress("request byte count overflow"))?;
        let parent_count = write
            .open_table(REQUESTS_PER_PARENT)?
            .get(prior_peer.as_slice())?
            .map_or(0, |value| value.value());
        if next_rows > limits.total_rows
            || next_bytes > limits.total_bytes
            || parent_count >= u64::from(limits.active_requests_per_prior_peer)
        {
            return Ok(BlobProgressRequestDecision::TransientDecline(
                BlobProgressTransientDeclineReason::Capacity,
            ));
        }
        let continuity = custody::observe_continuity_write(&write, sample)?;
        stored.age = custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 0,
            checkpoint: Some(continuity.sample()),
            continuity_generation: continuity.generation(),
            continuity_lost: false,
        };
        let encoded = encode_request(&stored)?;
        write.open_table(REPORTS)?;
        write.open_table(REPORTS_PER_REQUEST)?;
        write
            .open_table(REQUESTS)?
            .insert(key.as_slice(), encoded.as_slice())?;
        write
            .open_table(REQUESTS_PER_PARENT)?
            .insert(prior_peer.as_slice(), parent_count + 1)?;
        write_progress_stats(
            &write,
            BlobProgressStoreStats {
                rows: next_rows,
                bytes: next_bytes,
            },
        )?;
        write.commit()?;
        Ok(BlobProgressRequestDecision::Accepted {
            generation: stored.generation,
            effective_interval_secs,
        })
    }

    /// Replaces one request control only with a higher, fixed-binding generation.
    pub fn renew_blob_progress_request(
        &self,
        verified: &VerifiedBlobProgressRenewalV1,
        prior_peer: NodeId,
        sample: CustodySample,
        limits: BlobProgressStoreLimits,
    ) -> Result<BlobProgressRequestDecision, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let renewal = verified.renewal();
        let request = renewal.request();
        let request_id = request.request_id();
        let key = request_id.as_bytes();
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        let existing = write
            .open_table(REQUESTS)?
            .get(key.as_slice())?
            .map(|value| {
                let bytes = value.value();
                decode_request(bytes).map(|request| (request, bytes.len()))
            })
            .transpose()?;
        let Some((mut existing, previous_len)) = existing else {
            return Ok(BlobProgressRequestDecision::TerminalDecline(
                BlobProgressTerminalDeclineReason::InvalidRequest,
            ));
        };
        if existing.prior_peer != prior_peer {
            return Ok(BlobProgressRequestDecision::TerminalDecline(
                BlobProgressTerminalDeclineReason::AlternateParent,
            ));
        }
        if existing.request != *request || renewal.generation() < existing.generation {
            return Ok(BlobProgressRequestDecision::TerminalDecline(
                BlobProgressTerminalDeclineReason::InvalidRequest,
            ));
        }
        if let BlobProgressRequestStatus::Terminal(reason) = existing.status {
            return Ok(BlobProgressRequestDecision::TerminalDecline(reason));
        }
        if renewal.generation() == existing.generation {
            return Ok(BlobProgressRequestDecision::Accepted {
                generation: existing.generation,
                effective_interval_secs: existing.effective_interval_secs,
            });
        }
        existing.generation = renewal.generation();
        existing.effective_interval_secs = request
            .interval_secs()
            .max(limits.receiver_min_interval_secs);
        existing.effective_lease_ms =
            u64::from(request.lease_secs().min(limits.receiver_max_lease_secs))
                .checked_mul(1_000)
                .ok_or(StoreError::BlobProgress("request lease overflow"))?;
        existing.authenticated_control = verified.authenticated_bytes().to_vec();
        existing.outbound_outcomes.clear();
        let continuity = custody::observe_continuity_write(&write, sample)?;
        existing.age = custody::LowerBoundAgeCheckpoint {
            cumulative_age_ms: 0,
            checkpoint: Some(continuity.sample()),
            continuity_generation: continuity.generation(),
            continuity_lost: false,
        };
        if existing.status == BlobProgressRequestStatus::Active {
            let terminal = match blob::blob_progress_publication_state_write(
                &write,
                existing.request.source_transfer_id(),
                sample,
            )? {
                blob::BlobProgressPublicationState::Missing => {
                    Some(BlobProgressTerminalDeclineReason::InvalidRequest)
                }
                blob::BlobProgressPublicationState::Unavailable => {
                    Some(BlobProgressTerminalDeclineReason::Expired)
                }
                blob::BlobProgressPublicationState::Retired => {
                    Some(BlobProgressTerminalDeclineReason::Retired)
                }
                blob::BlobProgressPublicationState::Durable => None,
                blob::BlobProgressPublicationState::FiniteLive { remaining_ms } => {
                    existing.effective_lease_ms = existing.effective_lease_ms.min(remaining_ms);
                    None
                }
            };
            if let Some(reason) = terminal {
                terminalize_request(
                    &write,
                    request_id,
                    &mut existing,
                    previous_len,
                    reason,
                    continuity,
                    limits,
                )?;
                write.commit()?;
                return Ok(BlobProgressRequestDecision::TerminalDecline(reason));
            }
        }
        let encoded = encode_request(&existing)?;
        if !adjust_replaced_request_bytes(&write, previous_len, encoded.len(), limits)? {
            return Ok(BlobProgressRequestDecision::TransientDecline(
                BlobProgressTransientDeclineReason::Capacity,
            ));
        }
        write
            .open_table(REQUESTS)?
            .insert(key.as_slice(), encoded.as_slice())?;
        write.commit()?;
        Ok(BlobProgressRequestDecision::Accepted {
            generation: existing.generation,
            effective_interval_secs: existing.effective_interval_secs,
        })
    }

    /// Adds one final outbound result for the current request generation.
    pub fn record_blob_progress_peer_outcome(
        &self,
        request_id: BlobProgressRequestId,
        peer: NodeId,
        outcome: BlobProgressPeerOutcome,
        limits: BlobProgressStoreLimits,
    ) -> Result<BlobProgressPeerOutcomeWrite, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        if peer == [0; 32] {
            return Err(StoreError::BlobProgress("peer is zero"));
        }
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        let key = request_id.as_bytes();
        let existing = write
            .open_table(REQUESTS)?
            .get(key.as_slice())?
            .map(|value| {
                let bytes = value.value();
                decode_request(bytes).map(|request| (request, bytes.len()))
            })
            .transpose()?;
        let Some((mut request, previous_len)) = existing else {
            return Ok(BlobProgressPeerOutcomeWrite::Inactive);
        };
        if matches!(request.status, BlobProgressRequestStatus::Terminal(_)) {
            return Ok(BlobProgressPeerOutcomeWrite::Inactive);
        }
        if let Some(existing) = request
            .outbound_outcomes
            .iter()
            .find(|existing| existing.peer == peer)
        {
            return if existing.outcome == outcome {
                Ok(BlobProgressPeerOutcomeWrite::Unchanged)
            } else {
                Err(StoreError::BlobProgress("peer outcome changed"))
            };
        }
        if request.outbound_outcomes.len() == 32 {
            return Ok(BlobProgressPeerOutcomeWrite::Capacity);
        }
        request
            .outbound_outcomes
            .push(StoredBlobProgressPeerOutcome { peer, outcome });
        let encoded = encode_request(&request)?;
        if !adjust_replaced_request_bytes(&write, previous_len, encoded.len(), limits)? {
            return Ok(BlobProgressPeerOutcomeWrite::Capacity);
        }
        write
            .open_table(REQUESTS)?
            .insert(key.as_slice(), encoded.as_slice())?;
        write.commit()?;
        Ok(BlobProgressPeerOutcomeWrite::Saved)
    }

    /// Activates a reserved request after the caller verifies the matching Blob path.
    #[cfg(test)]
    pub fn activate_blob_progress_request(
        &self,
        request_id: BlobProgressRequestId,
        prior_peer: NodeId,
    ) -> Result<bool, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        let key = request_id.as_bytes();
        let request = write
            .open_table(REQUESTS)?
            .get(key.as_slice())?
            .map(|value| decode_request(value.value()))
            .transpose()?;
        let Some(mut request) = request else {
            return Ok(false);
        };
        if request.prior_peer != prior_peer {
            return Ok(false);
        }
        if request.status == BlobProgressRequestStatus::Active {
            return Ok(true);
        }
        if matches!(request.status, BlobProgressRequestStatus::Terminal(_)) {
            return Ok(false);
        }
        request.status = BlobProgressRequestStatus::Active;
        let encoded = encode_request(&request)?;
        write
            .open_table(REQUESTS)?
            .insert(key.as_slice(), encoded.as_slice())?;
        write.commit()?;
        Ok(true)
    }

    /// Activates a request only from the matching durable Blob state.
    pub fn activate_blob_progress_request_from_blob_state(
        &self,
        request_id: BlobProgressRequestId,
        prior_peer: NodeId,
        sample: CustodySample,
        limits: BlobProgressStoreLimits,
    ) -> Result<BlobProgressRequestStatus, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        let key = request_id.as_bytes();
        let current = write
            .open_table(REQUESTS)?
            .get(key.as_slice())?
            .map(|value| {
                let bytes = value.value();
                decode_request(bytes).map(|request| (request, bytes.len()))
            })
            .transpose()?;
        let Some((mut request, previous_len)) = current else {
            return Ok(BlobProgressRequestStatus::Removed);
        };
        if request.prior_peer != prior_peer {
            return Ok(BlobProgressRequestStatus::Terminal(
                BlobProgressTerminalDeclineReason::AlternateParent,
            ));
        }
        if let BlobProgressRequestStatus::Terminal(reason) = request.status {
            return Ok(BlobProgressRequestStatus::Terminal(reason));
        }
        let continuity = custody::observe_continuity_write(&write, sample)?;
        let publication = blob::blob_progress_publication_state_write(
            &write,
            request.request.source_transfer_id(),
            sample,
        )?;
        let terminal = match publication {
            blob::BlobProgressPublicationState::Missing => {
                Some(BlobProgressTerminalDeclineReason::InvalidRequest)
            }
            blob::BlobProgressPublicationState::Unavailable => {
                Some(BlobProgressTerminalDeclineReason::Expired)
            }
            blob::BlobProgressPublicationState::Retired => {
                Some(BlobProgressTerminalDeclineReason::Retired)
            }
            blob::BlobProgressPublicationState::Durable => None,
            blob::BlobProgressPublicationState::FiniteLive { remaining_ms } => {
                request.effective_lease_ms = request.effective_lease_ms.min(remaining_ms);
                (request.effective_lease_ms == 0)
                    .then_some(BlobProgressTerminalDeclineReason::Expired)
            }
        };
        if let Some(reason) = terminal {
            terminalize_request(
                &write,
                request_id,
                &mut request,
                previous_len,
                reason,
                continuity,
                limits,
            )?;
            write.commit()?;
            return Ok(BlobProgressRequestStatus::Terminal(reason));
        }
        request.status = BlobProgressRequestStatus::Active;
        let encoded = encode_request(&request)?;
        if !adjust_replaced_request_bytes(&write, previous_len, encoded.len(), limits)? {
            return Err(StoreError::BlobProgress(
                "active request exceeds configured bytes",
            ));
        }
        write
            .open_table(REQUESTS)?
            .insert(key.as_slice(), encoded.as_slice())?;
        write.commit()?;
        Ok(BlobProgressRequestStatus::Active)
    }

    /// Saves one latest report after its request becomes active.
    pub fn save_blob_progress_report(
        &self,
        report: &BlobProgressReportV1,
        sample: CustodySample,
        blob_total_bytes: u64,
        limits: BlobProgressStoreLimits,
    ) -> Result<BlobProgressReportWrite, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        if report.durable_bytes() > blob_total_bytes {
            return Err(StoreError::BlobProgress("report exceeds Blob length"));
        }
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        let request = write
            .open_table(REQUESTS)?
            .get(report.request_id().as_bytes().as_slice())?
            .map(|value| decode_request(value.value()))
            .transpose()?;
        let Some(request) = request else {
            return Ok(BlobProgressReportWrite::Inactive);
        };
        if request.status != BlobProgressRequestStatus::Active {
            return Ok(BlobProgressReportWrite::Inactive);
        }
        if report.origin() != request.request.origin()
            || report.stream_id() != request.request.stream_id()
            || report.source_transfer_id() != request.request.source_transfer_id()
        {
            return Err(StoreError::BlobProgress("report binding differs"));
        }
        let key = report_key(report.request_id(), report.receiver());
        let existing = write
            .open_table(REPORTS)?
            .get(key.as_slice())?
            .map(|value| {
                let value = value.value();
                decode_report(value).map(|(report, sample)| (report, sample, value.len()))
            })
            .transpose()?;
        let final_available = report.state() == aster_mesh::BlobProgressStateV1::Available
            && report.durable_bytes() == blob_total_bytes;
        if report.state() == aster_mesh::BlobProgressStateV1::Available && !final_available {
            return Err(StoreError::BlobProgress("available report is not complete"));
        }
        if let Some((existing, previous_sample, _)) = &existing {
            if existing == report {
                return Ok(BlobProgressReportWrite::Unchanged);
            }
            if report.sequence() < existing.sequence()
                || report.durable_bytes() < existing.durable_bytes()
            {
                return Ok(BlobProgressReportWrite::Stale);
            }
            if report.sequence() == existing.sequence() {
                return Err(StoreError::BlobProgress(
                    "same report sequence has different data",
                ));
            }
            let interval_ms = u64::from(request.effective_interval_secs)
                .checked_mul(1_000)
                .ok_or(StoreError::BlobProgress("report interval overflow"))?;
            if !final_available
                && (sample.clock_id != previous_sample.clock_id
                    || sample.tick_ms < previous_sample.tick_ms
                    || sample.tick_ms - previous_sample.tick_ms < interval_ms)
            {
                return Ok(
                    if sample.clock_id == previous_sample.clock_id
                        && sample.tick_ms >= previous_sample.tick_ms
                    {
                        BlobProgressReportWrite::TooEarly
                    } else {
                        BlobProgressReportWrite::Inactive
                    },
                );
            }
        }
        let encoded = encode_report(report, sample)?;
        let stats = progress_stats_write(&write)?;
        let encoded_len = u64::try_from(encoded.len())
            .map_err(|_| StoreError::BlobProgress("report byte count overflow"))?;
        let key_len = u64::try_from(key.len())
            .map_err(|_| StoreError::BlobProgress("report key count overflow"))?;
        let (next_stats, next_receiver_count) = match existing {
            Some((_, _, previous_len)) => {
                let previous_len = u64::try_from(previous_len)
                    .map_err(|_| StoreError::BlobProgress("report byte count overflow"))?;
                let previous_bytes = key_len
                    .checked_add(previous_len)
                    .ok_or(StoreError::BlobProgress("report byte count overflow"))?;
                let incoming_bytes = key_len
                    .checked_add(encoded_len)
                    .ok_or(StoreError::BlobProgress("report byte count overflow"))?;
                let bytes = stats
                    .bytes
                    .checked_sub(previous_bytes)
                    .and_then(|bytes| bytes.checked_add(incoming_bytes))
                    .ok_or(StoreError::BlobProgress("report accounting underflow"))?;
                (BlobProgressStoreStats { bytes, ..stats }, None)
            }
            None => {
                let receiver_count = write
                    .open_table(REPORTS_PER_REQUEST)?
                    .get(report.request_id().as_bytes().as_slice())?
                    .map_or(0, |value| value.value());
                let rows = stats
                    .rows
                    .checked_add(1)
                    .ok_or(StoreError::BlobProgress("report row count overflow"))?;
                let bytes = stats
                    .bytes
                    .checked_add(key_len)
                    .and_then(|bytes| bytes.checked_add(encoded_len))
                    .ok_or(StoreError::BlobProgress("report byte count overflow"))?;
                (
                    BlobProgressStoreStats { rows, bytes },
                    Some(receiver_count + 1),
                )
            }
        };
        if next_stats.rows > limits.total_rows
            || next_stats.bytes > limits.total_bytes
            || next_receiver_count
                .is_some_and(|count| count > u64::from(limits.receivers_per_request))
        {
            return Ok(BlobProgressReportWrite::Capacity);
        }
        write
            .open_table(REPORTS)?
            .insert(key.as_slice(), encoded.as_slice())?;
        if let Some(count) = next_receiver_count {
            write
                .open_table(REPORTS_PER_REQUEST)?
                .insert(report.request_id().as_bytes().as_slice(), count)?;
        }
        write_progress_stats(&write, next_stats)?;
        write.commit()?;
        Ok(BlobProgressReportWrite::Saved)
    }

    /// Reads one latest report that still needs its exact acknowledgement.
    pub fn pending_blob_progress_report(
        &self,
        request_id: BlobProgressRequestId,
        receiver: NodeId,
    ) -> Result<Option<BlobProgressReportV1>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        if !read
            .list_tables()?
            .any(|table| table.name() == REPORTS.name())
        {
            return Ok(None);
        }
        let key = report_key(request_id, receiver);
        let report = read
            .open_table(REPORTS)?
            .get(key.as_slice())?
            .map(|value| decode_report(value.value()).map(|(report, _)| report))
            .transpose()?;
        if report.as_ref().is_some_and(|report| {
            report.request_id() != request_id || report.receiver() != receiver
        }) {
            return Err(StoreError::BlobProgress("report key differs from value"));
        }
        Ok(report)
    }

    /// Removes a report only when the acknowledgement binds its exact bytes.
    pub fn acknowledge_blob_progress_report(
        &self,
        acknowledgement: &BlobProgressReportAckV1,
    ) -> Result<bool, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        let key = report_key(acknowledgement.request_id(), acknowledgement.receiver());
        let report = write
            .open_table(REPORTS)?
            .get(key.as_slice())?
            .map(|value| {
                let value = value.value();
                decode_report(value).map(|(report, _)| (report, value.len()))
            })
            .transpose()?;
        let Some((report, encoded_len)) = report else {
            return Ok(false);
        };
        if acknowledgement.origin() != report.origin()
            || acknowledgement.sequence() != report.sequence()
            || acknowledgement.report_digest() != &report.digest()
        {
            return Ok(false);
        }
        if write.open_table(REPORTS)?.remove(key.as_slice())?.is_none() {
            return Err(StoreError::BlobProgress(
                "report disappeared during acknowledgement",
            ));
        }
        let stats = progress_stats_write(&write)?;
        let removed_bytes = u64::try_from(key.len() + encoded_len)
            .map_err(|_| StoreError::BlobProgress("report byte count overflow"))?;
        let next_stats = BlobProgressStoreStats {
            rows: stats
                .rows
                .checked_sub(1)
                .ok_or(StoreError::BlobProgress("report row accounting underflow"))?,
            bytes: stats
                .bytes
                .checked_sub(removed_bytes)
                .ok_or(StoreError::BlobProgress("report byte accounting underflow"))?,
        };
        let request_key = acknowledgement.request_id();
        let receiver_count = write
            .open_table(REPORTS_PER_REQUEST)?
            .get(request_key.as_bytes().as_slice())?
            .ok_or(StoreError::BlobProgress("missing receiver count"))?
            .value();
        let mut receiver_counts = write.open_table(REPORTS_PER_REQUEST)?;
        if receiver_count == 1 {
            receiver_counts.remove(request_key.as_bytes().as_slice())?;
        } else {
            receiver_counts.insert(request_key.as_bytes().as_slice(), receiver_count - 1)?;
        }
        drop(receiver_counts);
        write_progress_stats(&write, next_stats)?;
        write.commit()?;
        Ok(true)
    }

    /// Advances request age and applies expiry or authority loss.
    pub fn refresh_blob_progress_request(
        &self,
        request_id: BlobProgressRequestId,
        sample: CustodySample,
        authority_available: bool,
        limits: BlobProgressStoreLimits,
    ) -> Result<BlobProgressRequestStatus, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let mut write = self.database.begin_write()?;
        write.set_durability(Durability::Immediate)?;
        enforce_live_write(&write)?;
        let key = request_id.as_bytes();
        let current = write
            .open_table(REQUESTS)?
            .get(key.as_slice())?
            .map(|value| {
                let bytes = value.value();
                decode_request(bytes).map(|request| (request, bytes.len()))
            })
            .transpose()?;
        let Some((mut request, previous_len)) = current else {
            return Ok(BlobProgressRequestStatus::Removed);
        };
        let continuity = custody::observe_continuity_write(&write, sample)?;
        let projected = custody::project_lower_bound_age(
            request.age,
            Some(custody::LowerBoundContinuity {
                generation: continuity.generation(),
                sample: continuity.sample(),
            }),
            Some(sample),
        );
        if let BlobProgressRequestStatus::Terminal(reason) = request.status {
            let replay_ms = u64::from(limits.terminal_replay_secs)
                .checked_mul(1_000)
                .ok_or(StoreError::BlobProgress("terminal replay overflow"))?;
            if projected.continuity_lost || projected.cumulative_age_ms >= replay_ms {
                remove_request_record(&write, key, previous_len)?;
                write.commit()?;
                return Ok(BlobProgressRequestStatus::Removed);
            }
            request.age = projected;
            let encoded = encode_request(&request)?;
            write
                .open_table(REQUESTS)?
                .insert(key.as_slice(), encoded.as_slice())?;
            write.commit()?;
            return Ok(BlobProgressRequestStatus::Terminal(reason));
        }

        let publication_reason = match request.status {
            BlobProgressRequestStatus::Active => match blob::blob_progress_publication_state_write(
                &write,
                request.request.source_transfer_id(),
                sample,
            )? {
                blob::BlobProgressPublicationState::Missing => {
                    Some(BlobProgressTerminalDeclineReason::InvalidRequest)
                }
                blob::BlobProgressPublicationState::Unavailable => {
                    Some(BlobProgressTerminalDeclineReason::Expired)
                }
                blob::BlobProgressPublicationState::Retired => {
                    Some(BlobProgressTerminalDeclineReason::Retired)
                }
                blob::BlobProgressPublicationState::Durable
                | blob::BlobProgressPublicationState::FiniteLive { .. } => None,
            },
            BlobProgressRequestStatus::Pending => None,
            BlobProgressRequestStatus::Terminal(_) | BlobProgressRequestStatus::Removed => {
                unreachable!("terminal and removed requests return before Blob checks")
            }
        };
        let terminal_reason = if !authority_available {
            Some(BlobProgressTerminalDeclineReason::Unauthorized)
        } else if projected.continuity_lost
            || projected.cumulative_age_ms >= request.effective_lease_ms
        {
            Some(BlobProgressTerminalDeclineReason::Expired)
        } else {
            publication_reason
        };
        if let Some(reason) = terminal_reason {
            terminalize_request(
                &write,
                request_id,
                &mut request,
                previous_len,
                reason,
                continuity,
                limits,
            )?;
            write.commit()?;
            return Ok(BlobProgressRequestStatus::Terminal(reason));
        }

        request.age = projected;
        let status = request.status;
        let encoded = encode_request(&request)?;
        write
            .open_table(REQUESTS)?
            .insert(key.as_slice(), encoded.as_slice())?;
        write.commit()?;
        Ok(status)
    }

    /// Reads one durable request without changing its lease.
    pub fn blob_progress_request(
        &self,
        request_id: BlobProgressRequestId,
    ) -> Result<Option<StoredBlobProgressRequest>, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        if !read
            .list_tables()?
            .any(|table| table.name() == REQUESTS.name())
        {
            return Ok(None);
        }
        read.open_table(REQUESTS)?
            .get(request_id.as_bytes().as_slice())?
            .map(|value| decode_request(value.value()))
            .transpose()
    }

    /// Reads charged progress usage without creating progress state.
    pub fn blob_progress_stats(&self) -> Result<BlobProgressStoreStats, StoreError> {
        self.require_live()?;
        self.require_bound_mission()?;
        let read = self.database.begin_read()?;
        if !read
            .list_tables()?
            .any(|table| table.name() == PROGRESS_METADATA.name())
        {
            return Ok(BlobProgressStoreStats::default());
        }
        let metadata = read.open_table(PROGRESS_METADATA)?;
        let rows = metadata
            .get(ROW_COUNT)?
            .ok_or(StoreError::BlobProgress("missing progress row count"))?
            .value();
        let bytes = metadata
            .get(BYTE_COUNT)?
            .ok_or(StoreError::BlobProgress("missing progress byte count"))?
            .value();
        Ok(BlobProgressStoreStats { rows, bytes })
    }
}

fn progress_stats_write(
    write: &redb::WriteTransaction,
) -> Result<BlobProgressStoreStats, StoreError> {
    let metadata = write.open_table(PROGRESS_METADATA)?;
    let rows = metadata.get(ROW_COUNT)?.map_or(0, |value| value.value());
    let bytes = metadata.get(BYTE_COUNT)?.map_or(0, |value| value.value());
    if (rows == 0) != (bytes == 0) {
        return Err(StoreError::BlobProgress("partial progress accounting"));
    }
    Ok(BlobProgressStoreStats { rows, bytes })
}

fn write_progress_stats(
    write: &redb::WriteTransaction,
    stats: BlobProgressStoreStats,
) -> Result<(), StoreError> {
    let mut metadata = write.open_table(PROGRESS_METADATA)?;
    metadata.insert(ROW_COUNT, stats.rows)?;
    metadata.insert(BYTE_COUNT, stats.bytes)?;
    Ok(())
}

fn adjust_replaced_request_bytes(
    write: &redb::WriteTransaction,
    previous_len: usize,
    next_len: usize,
    limits: BlobProgressStoreLimits,
) -> Result<bool, StoreError> {
    let stats = progress_stats_write(write)?;
    let previous_len = u64::try_from(previous_len)
        .map_err(|_| StoreError::BlobProgress("request byte count overflow"))?;
    let next_len = u64::try_from(next_len)
        .map_err(|_| StoreError::BlobProgress("request byte count overflow"))?;
    let bytes = stats
        .bytes
        .checked_sub(previous_len)
        .and_then(|bytes| bytes.checked_add(next_len))
        .ok_or(StoreError::BlobProgress(
            "request byte accounting underflow",
        ))?;
    if bytes > limits.total_bytes {
        return Ok(false);
    }
    write_progress_stats(write, BlobProgressStoreStats { bytes, ..stats })?;
    Ok(true)
}

fn decrement_parent_count(
    write: &redb::WriteTransaction,
    prior_peer: NodeId,
) -> Result<(), StoreError> {
    let count = write
        .open_table(REQUESTS_PER_PARENT)?
        .get(prior_peer.as_slice())?
        .ok_or(StoreError::BlobProgress("missing parent request count"))?
        .value();
    let mut counts = write.open_table(REQUESTS_PER_PARENT)?;
    if count == 1 {
        counts.remove(prior_peer.as_slice())?;
    } else {
        counts.insert(prior_peer.as_slice(), count - 1)?;
    }
    Ok(())
}

fn remove_request_record(
    write: &redb::WriteTransaction,
    key: &[u8; 32],
    encoded_len: usize,
) -> Result<(), StoreError> {
    if write
        .open_table(REQUESTS)?
        .remove(key.as_slice())?
        .is_none()
    {
        return Err(StoreError::BlobProgress(
            "request disappeared during cleanup",
        ));
    }
    let stats = progress_stats_write(write)?;
    let removed_bytes = u64::try_from(key.len() + encoded_len)
        .map_err(|_| StoreError::BlobProgress("request byte count overflow"))?;
    write_progress_stats(
        write,
        BlobProgressStoreStats {
            rows: stats
                .rows
                .checked_sub(1)
                .ok_or(StoreError::BlobProgress("request row accounting underflow"))?,
            bytes: stats
                .bytes
                .checked_sub(removed_bytes)
                .ok_or(StoreError::BlobProgress(
                    "request byte accounting underflow",
                ))?,
        },
    )
}

fn terminalize_request(
    write: &redb::WriteTransaction,
    request_id: BlobProgressRequestId,
    request: &mut StoredBlobProgressRequest,
    previous_len: usize,
    reason: BlobProgressTerminalDeclineReason,
    continuity: custody::ContinuityRecord,
    limits: BlobProgressStoreLimits,
) -> Result<(), StoreError> {
    remove_reports_for_request(write, request_id, limits)?;
    request.status = BlobProgressRequestStatus::Terminal(reason);
    request.age = custody::LowerBoundAgeCheckpoint {
        cumulative_age_ms: 0,
        checkpoint: Some(continuity.sample()),
        continuity_generation: continuity.generation(),
        continuity_lost: false,
    };
    request.authenticated_control.clear();
    request.outbound_outcomes.clear();
    let encoded = encode_request(request)?;
    if !adjust_replaced_request_bytes(write, previous_len, encoded.len(), limits)? {
        return Err(StoreError::BlobProgress(
            "terminal marker exceeds configured bytes",
        ));
    }
    decrement_parent_count(write, request.prior_peer)?;
    write
        .open_table(REQUESTS)?
        .insert(request_id.as_bytes().as_slice(), encoded.as_slice())?;
    Ok(())
}

fn remove_reports_for_request(
    write: &redb::WriteTransaction,
    request_id: BlobProgressRequestId,
    limits: BlobProgressStoreLimits,
) -> Result<(), StoreError> {
    let request_key = request_id.as_bytes();
    let expected = write
        .open_table(REPORTS_PER_REQUEST)?
        .get(request_key.as_slice())?
        .map_or(0, |value| value.value());
    if expected == 0 {
        return Ok(());
    }
    if expected > u64::from(limits.receivers_per_request) {
        return Err(StoreError::BlobProgress(
            "receiver count exceeds configured limit",
        ));
    }
    let start = report_key(request_id, [0; 32]);
    let end = report_key(request_id, [0xff; 32]);
    let maximum = usize::try_from(expected + 1)
        .map_err(|_| StoreError::BlobProgress("receiver count overflow"))?;
    let reports = write.open_table(REPORTS)?;
    let mut rows = Vec::new();
    for row in reports
        .range((
            std::ops::Bound::Included(start.as_slice()),
            std::ops::Bound::Included(end.as_slice()),
        ))?
        .take(maximum)
    {
        let (key, value) = row?;
        let key: [u8; 64] = key
            .value()
            .try_into()
            .map_err(|_| StoreError::BlobProgress("invalid report key"))?;
        let (report, _) = decode_report(value.value())?;
        if report.request_id() != request_id || report_key(request_id, report.receiver()) != key {
            return Err(StoreError::BlobProgress("report key differs from value"));
        }
        rows.push((key, value.value().len()));
    }
    drop(reports);
    if u64::try_from(rows.len()).map_err(|_| StoreError::BlobProgress("receiver count overflow"))?
        != expected
    {
        return Err(StoreError::BlobProgress(
            "receiver count differs from reports",
        ));
    }
    let removed_bytes = rows.iter().try_fold(0_u64, |total, (key, len)| {
        let row_bytes = u64::try_from(key.len() + len)
            .map_err(|_| StoreError::BlobProgress("report byte count overflow"))?;
        total
            .checked_add(row_bytes)
            .ok_or(StoreError::BlobProgress("report byte count overflow"))
    })?;
    let mut reports = write.open_table(REPORTS)?;
    for (key, _) in &rows {
        if reports.remove(key.as_slice())?.is_none() {
            return Err(StoreError::BlobProgress(
                "report disappeared during cleanup",
            ));
        }
    }
    drop(reports);
    write
        .open_table(REPORTS_PER_REQUEST)?
        .remove(request_key.as_slice())?;
    let stats = progress_stats_write(write)?;
    write_progress_stats(
        write,
        BlobProgressStoreStats {
            rows: stats
                .rows
                .checked_sub(expected)
                .ok_or(StoreError::BlobProgress("report row accounting underflow"))?,
            bytes: stats
                .bytes
                .checked_sub(removed_bytes)
                .ok_or(StoreError::BlobProgress("report byte accounting underflow"))?,
        },
    )
}

fn encode_request(request: &StoredBlobProgressRequest) -> Result<Vec<u8>, StoreError> {
    let body = request.request.encode();
    let body_len = u16::try_from(body.len())
        .map_err(|_| StoreError::BlobProgress("request body is too large"))?;
    let control_len = u16::try_from(request.authenticated_control.len())
        .map_err(|_| StoreError::BlobProgress("authenticated control is too large"))?;
    let mut encoded = Vec::new();
    encoded.push(REQUEST_RECORD_VERSION);
    let (status, reason) = encode_request_status(request.status)?;
    encoded.push(status);
    encoded.push(reason);
    encoded.extend_from_slice(&request.prior_peer);
    encoded.extend_from_slice(&request.generation.to_be_bytes());
    encoded.extend_from_slice(&request.effective_interval_secs.to_be_bytes());
    encoded.extend_from_slice(&request.effective_lease_ms.to_be_bytes());
    encode_request_age(&mut encoded, request.age);
    encoded.extend_from_slice(&body_len.to_be_bytes());
    encoded.extend_from_slice(&control_len.to_be_bytes());
    encoded.extend_from_slice(&body);
    encoded.extend_from_slice(&request.authenticated_control);
    encoded.push(
        u8::try_from(request.outbound_outcomes.len())
            .map_err(|_| StoreError::BlobProgress("too many peer outcomes"))?,
    );
    for outcome in &request.outbound_outcomes {
        encoded.extend_from_slice(&outcome.peer);
        let (tag, reason) = encode_peer_outcome(outcome.outcome);
        encoded.push(tag);
        encoded.push(reason);
    }
    if encoded.len() > MAX_BLOB_PROGRESS_CONTROL_RECORD_BYTES {
        return Err(StoreError::BlobProgress("request record is too large"));
    }
    Ok(encoded)
}

fn decode_request(encoded: &[u8]) -> Result<StoredBlobProgressRequest, StoreError> {
    if encoded.len() > MAX_BLOB_PROGRESS_CONTROL_RECORD_BYTES
        || encoded.first() != Some(&REQUEST_RECORD_VERSION)
    {
        return Err(StoreError::BlobProgress("invalid request record"));
    }
    let mut cursor = RequestCursor::new(&encoded[1..]);
    let status = decode_request_status(cursor.u8()?, cursor.u8()?)?;
    let prior_peer = cursor.array()?;
    let generation = cursor.u64()?;
    let effective_interval_secs = cursor.u32()?;
    let effective_lease_ms = cursor.u64()?;
    let age = decode_request_age(&mut cursor)?;
    let body_len = usize::from(cursor.u16()?);
    let control_len = usize::from(cursor.u16()?);
    let body = cursor.take(body_len)?;
    let authenticated_control = cursor.take(control_len)?.to_vec();
    let outcome_count = usize::from(cursor.u8()?);
    if outcome_count > 32 {
        return Err(StoreError::BlobProgress("too many peer outcomes"));
    }
    let mut outbound_outcomes = Vec::with_capacity(outcome_count);
    for _ in 0..outcome_count {
        let peer = cursor.array()?;
        if peer == [0; 32]
            || outbound_outcomes
                .iter()
                .any(|existing: &StoredBlobProgressPeerOutcome| existing.peer == peer)
        {
            return Err(StoreError::BlobProgress("invalid peer outcome"));
        }
        outbound_outcomes.push(StoredBlobProgressPeerOutcome {
            peer,
            outcome: decode_peer_outcome(cursor.u8()?, cursor.u8()?)?,
        });
    }
    cursor.finish()?;
    let request = BlobProgressRequestV1::decode(body)
        .map_err(|_| StoreError::BlobProgress("invalid request body"))?;
    if prior_peer == [0; 32]
        || generation == 0
        || effective_interval_secs == 0
        || effective_lease_ms == 0
    {
        return Err(StoreError::BlobProgress("invalid request fields"));
    }
    Ok(StoredBlobProgressRequest {
        status,
        prior_peer,
        generation,
        effective_interval_secs,
        effective_lease_ms,
        age,
        request,
        authenticated_control,
        outbound_outcomes,
    })
}

fn encode_request_status(status: BlobProgressRequestStatus) -> Result<(u8, u8), StoreError> {
    match status {
        BlobProgressRequestStatus::Pending => Ok((1, 0)),
        BlobProgressRequestStatus::Active => Ok((2, 0)),
        BlobProgressRequestStatus::Terminal(reason) => Ok((3, encode_terminal_reason(reason))),
        BlobProgressRequestStatus::Removed => Err(StoreError::BlobProgress(
            "removed request cannot be encoded",
        )),
    }
}

fn decode_request_status(tag: u8, reason: u8) -> Result<BlobProgressRequestStatus, StoreError> {
    match (tag, reason) {
        (1, 0) => Ok(BlobProgressRequestStatus::Pending),
        (2, 0) => Ok(BlobProgressRequestStatus::Active),
        (3, reason) => Ok(BlobProgressRequestStatus::Terminal(decode_terminal_reason(
            reason,
        )?)),
        _ => Err(StoreError::BlobProgress("invalid request state")),
    }
}

fn encode_request_age(encoded: &mut Vec<u8>, age: custody::LowerBoundAgeCheckpoint) {
    encoded.extend_from_slice(&age.cumulative_age_ms.to_be_bytes());
    match age.checkpoint {
        Some(checkpoint) => {
            encoded.push(1);
            encoded.extend_from_slice(&checkpoint.clock_id);
            encoded.extend_from_slice(&checkpoint.tick_ms.to_be_bytes());
        }
        None => encoded.push(0),
    }
    encoded.extend_from_slice(&age.continuity_generation.to_be_bytes());
    encoded.push(u8::from(age.continuity_lost));
}

fn decode_request_age(
    cursor: &mut RequestCursor<'_>,
) -> Result<custody::LowerBoundAgeCheckpoint, StoreError> {
    let cumulative_age_ms = cursor.u64()?;
    let checkpoint = match cursor.u8()? {
        0 => None,
        1 => Some(CustodySample {
            clock_id: cursor.array()?,
            tick_ms: cursor.u64()?,
        }),
        _ => return Err(StoreError::BlobProgress("invalid request checkpoint")),
    };
    let continuity_generation = cursor.u64()?;
    let continuity_lost = match cursor.u8()? {
        0 => false,
        1 => true,
        _ => return Err(StoreError::BlobProgress("invalid request continuity")),
    };
    if checkpoint.is_some_and(|sample| sample.clock_id == [0; 16])
        || (checkpoint.is_some() && continuity_generation == 0)
        || (checkpoint.is_none() && (continuity_generation != 0 || !continuity_lost))
    {
        return Err(StoreError::BlobProgress("invalid request age"));
    }
    Ok(custody::LowerBoundAgeCheckpoint {
        cumulative_age_ms,
        checkpoint,
        continuity_generation,
        continuity_lost,
    })
}

fn encode_peer_outcome(outcome: BlobProgressPeerOutcome) -> (u8, u8) {
    match outcome {
        BlobProgressPeerOutcome::Accepted => (1, 0),
        BlobProgressPeerOutcome::TerminalDecline(reason) => (2, encode_terminal_reason(reason)),
    }
}

fn decode_peer_outcome(tag: u8, reason: u8) -> Result<BlobProgressPeerOutcome, StoreError> {
    match (tag, reason) {
        (1, 0) => Ok(BlobProgressPeerOutcome::Accepted),
        (2, reason) => Ok(BlobProgressPeerOutcome::TerminalDecline(
            decode_terminal_reason(reason)?,
        )),
        _ => Err(StoreError::BlobProgress("invalid peer outcome value")),
    }
}

const fn encode_terminal_reason(reason: BlobProgressTerminalDeclineReason) -> u8 {
    match reason {
        BlobProgressTerminalDeclineReason::OriginReturn => 1,
        BlobProgressTerminalDeclineReason::AlternateParent => 2,
        BlobProgressTerminalDeclineReason::InvalidRequest => 3,
        BlobProgressTerminalDeclineReason::Unsupported => 4,
        BlobProgressTerminalDeclineReason::Unauthorized => 5,
        BlobProgressTerminalDeclineReason::Expired => 6,
        BlobProgressTerminalDeclineReason::Retired => 7,
    }
}

fn decode_terminal_reason(value: u8) -> Result<BlobProgressTerminalDeclineReason, StoreError> {
    match value {
        1 => Ok(BlobProgressTerminalDeclineReason::OriginReturn),
        2 => Ok(BlobProgressTerminalDeclineReason::AlternateParent),
        3 => Ok(BlobProgressTerminalDeclineReason::InvalidRequest),
        4 => Ok(BlobProgressTerminalDeclineReason::Unsupported),
        5 => Ok(BlobProgressTerminalDeclineReason::Unauthorized),
        6 => Ok(BlobProgressTerminalDeclineReason::Expired),
        7 => Ok(BlobProgressTerminalDeclineReason::Retired),
        _ => Err(StoreError::BlobProgress("invalid terminal reason")),
    }
}

fn report_key(request_id: BlobProgressRequestId, receiver: NodeId) -> [u8; 64] {
    let mut key = [0_u8; 64];
    key[..32].copy_from_slice(request_id.as_bytes());
    key[32..].copy_from_slice(&receiver);
    key
}

fn encode_report(
    report: &BlobProgressReportV1,
    sample: CustodySample,
) -> Result<Vec<u8>, StoreError> {
    let body = report.encode();
    let body_len = u16::try_from(body.len())
        .map_err(|_| StoreError::BlobProgress("report body is too large"))?;
    let mut encoded = Vec::new();
    encoded.push(REPORT_RECORD_VERSION);
    encoded.extend_from_slice(&sample.clock_id);
    encoded.extend_from_slice(&sample.tick_ms.to_be_bytes());
    encoded.extend_from_slice(&body_len.to_be_bytes());
    encoded.extend_from_slice(&body);
    if encoded.len() > MAX_BLOB_PROGRESS_CONTROL_RECORD_BYTES {
        return Err(StoreError::BlobProgress("report record is too large"));
    }
    Ok(encoded)
}

fn decode_report(encoded: &[u8]) -> Result<(BlobProgressReportV1, CustodySample), StoreError> {
    if encoded.len() > MAX_BLOB_PROGRESS_CONTROL_RECORD_BYTES
        || encoded.first() != Some(&REPORT_RECORD_VERSION)
    {
        return Err(StoreError::BlobProgress("invalid report record"));
    }
    let mut cursor = RequestCursor::new(&encoded[1..]);
    let sample = CustodySample {
        clock_id: cursor.array()?,
        tick_ms: cursor.u64()?,
    };
    let body_len = usize::from(cursor.u16()?);
    let report = BlobProgressReportV1::decode(cursor.take(body_len)?)
        .map_err(|_| StoreError::BlobProgress("invalid report body"))?;
    cursor.finish()?;
    Ok((report, sample))
}

pub(crate) fn audit_blob_progress_read(
    read: &redb::ReadTransaction,
) -> Result<BlobProgressStoreStats, StoreError> {
    let table_names = read
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let multimap_names = read
        .list_multimap_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    if !progress_schema_present(&table_names, &multimap_names)? {
        return Ok(BlobProgressStoreStats::default());
    }
    audit_progress_tables(
        &read.open_table(REQUESTS)?,
        &read.open_table(REPORTS)?,
        &read.open_table(PROGRESS_METADATA)?,
        &read.open_table(REQUESTS_PER_PARENT)?,
        &read.open_table(REPORTS_PER_REQUEST)?,
    )
}

pub(crate) fn audit_blob_progress_write(
    write: &redb::WriteTransaction,
) -> Result<BlobProgressStoreStats, StoreError> {
    let table_names = write
        .list_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    let multimap_names = write
        .list_multimap_tables()?
        .map(|table| table.name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    if !progress_schema_present(&table_names, &multimap_names)? {
        return Ok(BlobProgressStoreStats::default());
    }
    audit_progress_tables(
        &write.open_table(REQUESTS)?,
        &write.open_table(REPORTS)?,
        &write.open_table(PROGRESS_METADATA)?,
        &write.open_table(REQUESTS_PER_PARENT)?,
        &write.open_table(REPORTS_PER_REQUEST)?,
    )
}

fn progress_schema_present(
    table_names: &std::collections::BTreeSet<String>,
    multimap_names: &std::collections::BTreeSet<String>,
) -> Result<bool, StoreError> {
    let names = [
        REQUESTS.name(),
        REPORTS.name(),
        PROGRESS_METADATA.name(),
        REQUESTS_PER_PARENT.name(),
        REPORTS_PER_REQUEST.name(),
    ];
    if names.iter().any(|name| multimap_names.contains(*name)) {
        return Err(StoreError::BlobProgress(
            "progress table has the wrong table kind",
        ));
    }
    let present = names
        .iter()
        .filter(|name| table_names.contains(**name))
        .count();
    match present {
        0 => Ok(false),
        count if count == names.len() => Ok(true),
        _ => Err(StoreError::BlobProgress(
            "progress table group is incomplete",
        )),
    }
}

fn audit_progress_tables(
    requests: &impl ReadableTable<&'static [u8], &'static [u8]>,
    reports: &impl ReadableTable<&'static [u8], &'static [u8]>,
    metadata: &impl ReadableTable<&'static str, u64>,
    parent_counts: &impl ReadableTable<&'static [u8], u64>,
    receiver_counts: &impl ReadableTable<&'static [u8], u64>,
) -> Result<BlobProgressStoreStats, StoreError> {
    let mut stats = BlobProgressStoreStats::default();
    let mut expected_parents = std::collections::BTreeMap::<NodeId, u64>::new();
    for row in requests.iter()? {
        let (key, value) = row?;
        let request_id: [u8; 32] = key
            .value()
            .try_into()
            .map_err(|_| StoreError::BlobProgress("invalid request key"))?;
        let request = decode_request(value.value())?;
        if request.request.request_id().as_bytes() != &request_id {
            return Err(StoreError::BlobProgress("request key differs from value"));
        }
        match request.status {
            BlobProgressRequestStatus::Terminal(_) => {
                if !request.authenticated_control.is_empty()
                    || !request.outbound_outcomes.is_empty()
                {
                    return Err(StoreError::BlobProgress(
                        "terminal request retains active control state",
                    ));
                }
            }
            BlobProgressRequestStatus::Pending | BlobProgressRequestStatus::Active => {
                if request.authenticated_control.is_empty() {
                    return Err(StoreError::BlobProgress(
                        "active request lacks authenticated control",
                    ));
                }
                let count = expected_parents.entry(request.prior_peer).or_default();
                *count = count
                    .checked_add(1)
                    .ok_or(StoreError::BlobProgress("parent count overflow"))?;
            }
            BlobProgressRequestStatus::Removed => {
                return Err(StoreError::BlobProgress("removed request is stored"));
            }
        }
        add_audited_row(&mut stats, key.value().len(), value.value().len())?;
    }

    let mut expected_receivers = std::collections::BTreeMap::<[u8; 32], u64>::new();
    for row in reports.iter()? {
        let (key, value) = row?;
        let key: [u8; 64] = key
            .value()
            .try_into()
            .map_err(|_| StoreError::BlobProgress("invalid report key"))?;
        let (report, _) = decode_report(value.value())?;
        if report_key(report.request_id(), report.receiver()) != key {
            return Err(StoreError::BlobProgress("report key differs from value"));
        }
        let request = requests
            .get(report.request_id().as_bytes().as_slice())?
            .ok_or(StoreError::BlobProgress("report lacks its request"))?;
        let request = decode_request(request.value())?;
        if request.status != BlobProgressRequestStatus::Active
            || report.origin() != request.request.origin()
            || report.stream_id() != request.request.stream_id()
            || report.source_transfer_id() != request.request.source_transfer_id()
        {
            return Err(StoreError::BlobProgress(
                "report differs from active request",
            ));
        }
        let count = expected_receivers
            .entry(*report.request_id().as_bytes())
            .or_default();
        *count = count
            .checked_add(1)
            .ok_or(StoreError::BlobProgress("receiver count overflow"))?;
        add_audited_row(&mut stats, key.len(), value.value().len())?;
    }

    audit_progress_counts(
        parent_counts,
        &mut expected_parents,
        "parent count differs from requests",
        "missing parent count",
    )?;
    audit_progress_counts(
        receiver_counts,
        &mut expected_receivers,
        "receiver count differs from reports",
        "missing receiver count",
    )?;
    if metadata.len()? != 2 {
        return Err(StoreError::BlobProgress(
            "progress metadata field count differs",
        ));
    }
    let rows = metadata
        .get(ROW_COUNT)?
        .ok_or(StoreError::BlobProgress("missing progress row count"))?
        .value();
    let bytes = metadata
        .get(BYTE_COUNT)?
        .ok_or(StoreError::BlobProgress("missing progress byte count"))?
        .value();
    if rows != stats.rows || bytes != stats.bytes {
        return Err(StoreError::BlobProgress("progress accounting differs"));
    }
    Ok(stats)
}

fn add_audited_row(
    stats: &mut BlobProgressStoreStats,
    key_len: usize,
    value_len: usize,
) -> Result<(), StoreError> {
    stats.rows = stats
        .rows
        .checked_add(1)
        .ok_or(StoreError::BlobProgress("progress row count overflow"))?;
    let row_bytes = u64::try_from(key_len + value_len)
        .map_err(|_| StoreError::BlobProgress("progress byte count overflow"))?;
    stats.bytes = stats
        .bytes
        .checked_add(row_bytes)
        .ok_or(StoreError::BlobProgress("progress byte count overflow"))?;
    if stats.rows > MAX_PROGRESS_ROWS || stats.bytes > MAX_PROGRESS_BYTES {
        return Err(StoreError::BlobProgress(
            "progress state exceeds structural limits",
        ));
    }
    Ok(())
}

fn audit_progress_counts(
    counts: &impl ReadableTable<&'static [u8], u64>,
    expected: &mut std::collections::BTreeMap<[u8; 32], u64>,
    mismatch: &'static str,
    missing: &'static str,
) -> Result<(), StoreError> {
    for row in counts.iter()? {
        let (key, value) = row?;
        let key: [u8; 32] = key
            .value()
            .try_into()
            .map_err(|_| StoreError::BlobProgress("invalid progress count key"))?;
        let count = value.value();
        if count == 0 || count > MAX_PROGRESS_INDEX_COUNT || expected.remove(&key) != Some(count) {
            return Err(StoreError::BlobProgress(mismatch));
        }
    }
    if !expected.is_empty() {
        return Err(StoreError::BlobProgress(missing));
    }
    Ok(())
}

struct RequestCursor<'a> {
    encoded: &'a [u8],
    offset: usize,
}

impl<'a> RequestCursor<'a> {
    const fn new(encoded: &'a [u8]) -> Self {
        Self { encoded, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], StoreError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(StoreError::BlobProgress("request record length overflow"))?;
        let value = self
            .encoded
            .get(self.offset..end)
            .ok_or(StoreError::BlobProgress("truncated request record"))?;
        self.offset = end;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], StoreError> {
        self.take(N)?
            .try_into()
            .map_err(|_| StoreError::BlobProgress("invalid request record field"))
    }

    fn u16(&mut self) -> Result<u16, StoreError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u8(&mut self) -> Result<u8, StoreError> {
        Ok(self.array::<1>()?[0])
    }

    fn u32(&mut self) -> Result<u32, StoreError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, StoreError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn finish(self) -> Result<(), StoreError> {
        if self.offset == self.encoded.len() {
            Ok(())
        } else {
            Err(StoreError::BlobProgress("request record has trailing data"))
        }
    }
}
