use crate::{
    BlobCustodyTransferId, BlobPublicationStreamId, NodeId, ReferenceEnvelopeSealer, Scope, Topic,
    VerifiedBlobStreamPublicationSource, envelope::EnvelopeError,
};
use core::fmt::{self, Display, Formatter};
use sha2::{Digest, Sha256};

const REQUEST_MAGIC: &[u8; 8] = b"ASTRPR01";
const RENEWAL_MAGIC: &[u8; 8] = b"ASTRRN01";
const REPORT_MAGIC: &[u8; 8] = b"ASTRPG01";
const REPORT_ACK_MAGIC: &[u8; 8] = b"ASTRPA01";
const REPORT_DIGEST_DOMAIN: &[u8] = b"aster/blob-progress/report-digest/v1";
const REPORT_ACK_DIGEST_DOMAIN: &[u8] = b"aster/blob-progress/report-ack-digest/v1";
const REQUEST_SIGNATURE_DOMAIN: &[u8] = b"ASTER/blob-progress/signed-request/v1\0";
const RENEWAL_SIGNATURE_DOMAIN: &[u8] = b"ASTER/blob-progress/signed-renewal/v1\0";
const MIN_INTERVAL_SECS: u32 = 1;
const MAX_INTERVAL_SECS: u32 = 3_600;
const MIN_LEASE_SECS: u32 = 10;
const MAX_LEASE_SECS: u32 = 3_600;

pub const BLOB_PROGRESS_CONTROL_VERSION_V1: u16 = 1;
pub const MAX_BLOB_PROGRESS_CONTROL_RECORD_BYTES: usize = 8 * 1024;
const MAX_CONTROL_BODY_BYTES: usize =
    MAX_BLOB_PROGRESS_CONTROL_RECORD_BYTES - 4 - crate::bridge::HYBRID_SIGNATURE_BYTES;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlobProgressError(&'static str);

impl Display for BlobProgressError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for BlobProgressError {}

fn invalid() -> BlobProgressError {
    BlobProgressError("invalid Blob progress control")
}

#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BlobProgressRequestId([u8; 32]);

impl BlobProgressRequestId {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, BlobProgressError> {
        if bytes == [0; 32] {
            return Err(invalid());
        }
        Ok(Self(bytes))
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for BlobProgressRequestId {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("BlobProgressRequestId([REDACTED])")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct BlobProgressRequestV1 {
    request_id: BlobProgressRequestId,
    origin: NodeId,
    stream_id: BlobPublicationStreamId,
    source_transfer_id: BlobCustodyTransferId,
    topic: Topic,
    scope: Scope,
    epoch: u64,
    interval_secs: u32,
    lease_secs: u32,
}

impl fmt::Debug for BlobProgressRequestV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BlobProgressRequestV1")
            .field("binding", &"[REDACTED]")
            .field("interval_secs", &self.interval_secs)
            .field("lease_secs", &self.lease_secs)
            .finish()
    }
}

impl BlobProgressRequestV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        request_id: BlobProgressRequestId,
        origin: NodeId,
        stream_id: BlobPublicationStreamId,
        source_transfer_id: BlobCustodyTransferId,
        topic: Topic,
        scope: Scope,
        epoch: u64,
        interval_secs: u32,
        lease_secs: u32,
    ) -> Result<Self, BlobProgressError> {
        if origin == [0; 32]
            || source_transfer_id.as_bytes() == &[0; 32]
            || epoch == 0
            || !(MIN_INTERVAL_SECS..=MAX_INTERVAL_SECS).contains(&interval_secs)
            || !(MIN_LEASE_SECS..=MAX_LEASE_SECS).contains(&lease_secs)
        {
            return Err(invalid());
        }
        Ok(Self {
            request_id,
            origin,
            stream_id,
            source_transfer_id,
            topic,
            scope,
            epoch,
            interval_secs,
            lease_secs,
        })
    }

    pub fn for_source(
        request_id: BlobProgressRequestId,
        source: &VerifiedBlobStreamPublicationSource,
        interval_secs: u32,
        lease_secs: u32,
    ) -> Result<Self, BlobProgressError> {
        let open = source.publication().publication().open();
        Self::new(
            request_id,
            open.publisher(),
            open.stream_id(),
            source_transfer_id(source)?,
            open.topic().clone(),
            open.scope().clone(),
            open.content_epoch(),
            interval_secs,
            lease_secs,
        )
    }

    pub fn encode(&self) -> Vec<u8> {
        self.encode_control(REQUEST_MAGIC, 1)
    }

    fn encode_control(&self, magic: &[u8; 8], generation: u64) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(magic);
        output.extend_from_slice(&BLOB_PROGRESS_CONTROL_VERSION_V1.to_be_bytes());
        output.extend_from_slice(self.request_id.as_bytes());
        output.extend_from_slice(&self.origin);
        output.extend_from_slice(self.stream_id.as_bytes());
        output.extend_from_slice(self.source_transfer_id.as_bytes());
        push_name(&mut output, self.topic.as_str());
        push_name(&mut output, self.scope.as_str());
        output.extend_from_slice(&self.epoch.to_be_bytes());
        output.extend_from_slice(&self.interval_secs.to_be_bytes());
        output.extend_from_slice(&self.lease_secs.to_be_bytes());
        output.extend_from_slice(&generation.to_be_bytes());
        output
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, BlobProgressError> {
        let (request, generation) = Self::decode_control(encoded, REQUEST_MAGIC)?;
        if generation != 1 {
            return Err(invalid());
        }
        Ok(request)
    }

    fn decode_control(encoded: &[u8], magic: &[u8; 8]) -> Result<(Self, u64), BlobProgressError> {
        if encoded.len() > MAX_CONTROL_BODY_BYTES {
            return Err(invalid());
        }
        let mut reader = Reader::new(encoded);
        if reader.take(8)? != magic || reader.u16()? != BLOB_PROGRESS_CONTROL_VERSION_V1 {
            return Err(invalid());
        }
        let request_id = BlobProgressRequestId::from_bytes(reader.array()?)?;
        let origin = reader.array()?;
        let stream_id =
            BlobPublicationStreamId::from_bytes(reader.array()?).map_err(|_| invalid())?;
        let source_transfer_id = BlobCustodyTransferId::from_exact_hash(reader.array()?);
        let topic = Topic::new(reader.name()?).map_err(|_| invalid())?;
        let scope = Scope::new(reader.name()?).map_err(|_| invalid())?;
        let epoch = reader.u64()?;
        let interval_secs = reader.u32()?;
        let lease_secs = reader.u32()?;
        let generation = reader.u64()?;
        reader.finish()?;
        let request = Self::new(
            request_id,
            origin,
            stream_id,
            source_transfer_id,
            topic,
            scope,
            epoch,
            interval_secs,
            lease_secs,
        )?;
        Ok((request, generation))
    }

    pub const fn request_id(&self) -> BlobProgressRequestId {
        self.request_id
    }

    pub const fn origin(&self) -> NodeId {
        self.origin
    }

    pub const fn stream_id(&self) -> BlobPublicationStreamId {
        self.stream_id
    }

    pub const fn source_transfer_id(&self) -> BlobCustodyTransferId {
        self.source_transfer_id
    }

    pub const fn topic(&self) -> &Topic {
        &self.topic
    }

    pub const fn scope(&self) -> &Scope {
        &self.scope
    }

    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub const fn interval_secs(&self) -> u32 {
        self.interval_secs
    }

    pub const fn lease_secs(&self) -> u32 {
        self.lease_secs
    }

    pub const fn generation(&self) -> u64 {
        1
    }

    fn matches_source(&self, source: &VerifiedBlobStreamPublicationSource) -> bool {
        let open = source.publication().publication().open();
        self.origin == open.publisher()
            && self.stream_id == open.stream_id()
            && source_transfer_id(source) == Ok(self.source_transfer_id)
            && self.topic == *open.topic()
            && self.scope == *open.scope()
            && self.epoch == open.content_epoch()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct BlobProgressRenewalV1 {
    request: BlobProgressRequestV1,
    generation: u64,
}

impl fmt::Debug for BlobProgressRenewalV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BlobProgressRenewalV1")
            .field("binding", &"[REDACTED]")
            .field("generation", &self.generation)
            .finish()
    }
}

impl BlobProgressRenewalV1 {
    pub fn new(request: BlobProgressRequestV1, generation: u64) -> Result<Self, BlobProgressError> {
        if generation < 2 {
            return Err(invalid());
        }
        Ok(Self {
            request,
            generation,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        self.request.encode_control(RENEWAL_MAGIC, self.generation)
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, BlobProgressError> {
        let (request, generation) = BlobProgressRequestV1::decode_control(encoded, RENEWAL_MAGIC)?;
        Self::new(request, generation)
    }

    pub const fn request(&self) -> &BlobProgressRequestV1 {
        &self.request
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct VerifiedBlobProgressRequestV1 {
    request: BlobProgressRequestV1,
    authenticated_bytes: Vec<u8>,
}

impl fmt::Debug for VerifiedBlobProgressRequestV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedBlobProgressRequestV1")
            .field("request", &self.request)
            .field("authenticated_bytes", &"[REDACTED]")
            .finish()
    }
}

impl VerifiedBlobProgressRequestV1 {
    pub const fn request(&self) -> &BlobProgressRequestV1 {
        &self.request
    }

    pub fn authenticated_bytes(&self) -> &[u8] {
        &self.authenticated_bytes
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct VerifiedBlobProgressRenewalV1 {
    renewal: BlobProgressRenewalV1,
    authenticated_bytes: Vec<u8>,
}

impl fmt::Debug for VerifiedBlobProgressRenewalV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedBlobProgressRenewalV1")
            .field("renewal", &self.renewal)
            .field("authenticated_bytes", &"[REDACTED]")
            .finish()
    }
}

impl VerifiedBlobProgressRenewalV1 {
    pub const fn renewal(&self) -> &BlobProgressRenewalV1 {
        &self.renewal
    }

    pub fn authenticated_bytes(&self) -> &[u8] {
        &self.authenticated_bytes
    }
}

impl ReferenceEnvelopeSealer {
    pub fn seal_blob_progress_request(
        &self,
        source: &VerifiedBlobStreamPublicationSource,
        request: &BlobProgressRequestV1,
    ) -> Result<Vec<u8>, EnvelopeError> {
        if !request.matches_source(source) || request.origin() != self.identity() {
            return Err(progress_envelope_error());
        }
        self.seal_compact_progress_control(source, REQUEST_SIGNATURE_DOMAIN, &request.encode())
    }

    pub fn verify_blob_progress_request(
        &self,
        source: &VerifiedBlobStreamPublicationSource,
        authenticated: &[u8],
    ) -> Result<VerifiedBlobProgressRequestV1, EnvelopeError> {
        let (origin, body) =
            self.verify_compact_progress_control(source, REQUEST_SIGNATURE_DOMAIN, authenticated)?;
        let request =
            BlobProgressRequestV1::decode(&body).map_err(|_| progress_envelope_error())?;
        if request.origin() != origin || !request.matches_source(source) {
            return Err(progress_envelope_error());
        }
        Ok(VerifiedBlobProgressRequestV1 {
            request,
            authenticated_bytes: authenticated.to_vec(),
        })
    }

    pub fn seal_blob_progress_renewal(
        &self,
        source: &VerifiedBlobStreamPublicationSource,
        renewal: &BlobProgressRenewalV1,
    ) -> Result<Vec<u8>, EnvelopeError> {
        if !renewal.request().matches_source(source)
            || renewal.request().origin() != self.identity()
        {
            return Err(progress_envelope_error());
        }
        self.seal_compact_progress_control(source, RENEWAL_SIGNATURE_DOMAIN, &renewal.encode())
    }

    pub fn verify_blob_progress_renewal(
        &self,
        source: &VerifiedBlobStreamPublicationSource,
        authenticated: &[u8],
    ) -> Result<VerifiedBlobProgressRenewalV1, EnvelopeError> {
        let (origin, body) =
            self.verify_compact_progress_control(source, RENEWAL_SIGNATURE_DOMAIN, authenticated)?;
        let renewal =
            BlobProgressRenewalV1::decode(&body).map_err(|_| progress_envelope_error())?;
        if renewal.request().origin() != origin || !renewal.request().matches_source(source) {
            return Err(progress_envelope_error());
        }
        Ok(VerifiedBlobProgressRenewalV1 {
            renewal,
            authenticated_bytes: authenticated.to_vec(),
        })
    }

    fn seal_compact_progress_control(
        &self,
        source: &VerifiedBlobStreamPublicationSource,
        signature_domain: &'static [u8],
        body: &[u8],
    ) -> Result<Vec<u8>, EnvelopeError> {
        let signed =
            self.seal_source_protocol_object(signature_domain, body, MAX_CONTROL_BODY_BYTES)?;
        let signed_prefix = source_credential_prefix(&signed)?;
        let source_authenticated = source.publication().authenticated_bytes();
        let source_prefix = source_credential_prefix(source_authenticated)?;
        if signed.get(..signed_prefix) != source_authenticated.get(..source_prefix) {
            return Err(progress_envelope_error());
        }
        let compact = signed
            .get(signed_prefix..)
            .ok_or_else(progress_envelope_error)?
            .to_vec();
        if compact.len() > MAX_BLOB_PROGRESS_CONTROL_RECORD_BYTES {
            return Err(progress_envelope_error());
        }
        Ok(compact)
    }

    fn verify_compact_progress_control(
        &self,
        source: &VerifiedBlobStreamPublicationSource,
        signature_domain: &'static [u8],
        authenticated: &[u8],
    ) -> Result<(NodeId, Vec<u8>), EnvelopeError> {
        if authenticated.len() > MAX_BLOB_PROGRESS_CONTROL_RECORD_BYTES {
            return Err(progress_envelope_error());
        }
        let source_authenticated = source.publication().authenticated_bytes();
        let prefix_len = source_credential_prefix(source_authenticated)?;
        let prefix = source_authenticated
            .get(..prefix_len)
            .ok_or_else(progress_envelope_error)?;
        let mut expanded = Vec::with_capacity(prefix.len() + authenticated.len());
        expanded.extend_from_slice(prefix);
        expanded.extend_from_slice(authenticated);
        self.verify_source_protocol_object(signature_domain, &expanded, MAX_CONTROL_BODY_BYTES)
    }
}

fn source_transfer_id(
    source: &VerifiedBlobStreamPublicationSource,
) -> Result<BlobCustodyTransferId, BlobProgressError> {
    let encoded = source.source().encode().map_err(|_| invalid())?;
    Ok(BlobCustodyTransferId::from_exact_hash(
        Sha256::digest(encoded).into(),
    ))
}

fn source_credential_prefix(authenticated: &[u8]) -> Result<usize, EnvelopeError> {
    let length_bytes: [u8; 4] = authenticated
        .get(..4)
        .ok_or_else(progress_envelope_error)?
        .try_into()
        .map_err(|_| progress_envelope_error())?;
    let credential_len =
        usize::try_from(u32::from_be_bytes(length_bytes)).map_err(|_| progress_envelope_error())?;
    let prefix_len = 4_usize
        .checked_add(credential_len)
        .and_then(|len| len.checked_add(crate::bridge::HYBRID_SIGNATURE_BYTES))
        .ok_or_else(progress_envelope_error)?;
    if authenticated.get(..prefix_len).is_none() {
        return Err(progress_envelope_error());
    }
    Ok(prefix_len)
}

fn progress_envelope_error() -> EnvelopeError {
    EnvelopeError("invalid Blob progress control".into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobProgressUnavailableReasonV1 {
    TransportInterrupted,
    StorageUnavailable,
    VerificationFailed,
    AuthorityUnavailable,
}

impl BlobProgressUnavailableReasonV1 {
    const fn encode(self) -> u8 {
        match self {
            Self::TransportInterrupted => 1,
            Self::StorageUnavailable => 2,
            Self::VerificationFailed => 3,
            Self::AuthorityUnavailable => 4,
        }
    }

    fn decode(value: u8) -> Result<Self, BlobProgressError> {
        match value {
            1 => Ok(Self::TransportInterrupted),
            2 => Ok(Self::StorageUnavailable),
            3 => Ok(Self::VerificationFailed),
            4 => Ok(Self::AuthorityUnavailable),
            _ => Err(invalid()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobProgressStateV1 {
    Receiving,
    Unavailable(BlobProgressUnavailableReasonV1),
    Available,
}

impl BlobProgressStateV1 {
    const fn encode(self) -> (u8, u8) {
        match self {
            Self::Receiving => (1, 0),
            Self::Unavailable(reason) => (2, reason.encode()),
            Self::Available => (3, 0),
        }
    }

    fn decode(state: u8, reason: u8) -> Result<Self, BlobProgressError> {
        match (state, reason) {
            (1, 0) => Ok(Self::Receiving),
            (2, reason) => Ok(Self::Unavailable(BlobProgressUnavailableReasonV1::decode(
                reason,
            )?)),
            (3, 0) => Ok(Self::Available),
            _ => Err(invalid()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobProgressTrustV1 {
    Direct,
    RelayAttested,
}

impl BlobProgressTrustV1 {
    const fn encode(self) -> u8 {
        match self {
            Self::Direct => 1,
            Self::RelayAttested => 2,
        }
    }

    fn decode(value: u8) -> Result<Self, BlobProgressError> {
        match value {
            1 => Ok(Self::Direct),
            2 => Ok(Self::RelayAttested),
            _ => Err(invalid()),
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct BlobProgressReportV1 {
    request_id: BlobProgressRequestId,
    origin: NodeId,
    stream_id: BlobPublicationStreamId,
    source_transfer_id: BlobCustodyTransferId,
    receiver: NodeId,
    durable_bytes: u64,
    state: BlobProgressStateV1,
    sequence: u64,
    trust: BlobProgressTrustV1,
}

impl fmt::Debug for BlobProgressReportV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BlobProgressReportV1")
            .field("binding", &"[REDACTED]")
            .field("durable_bytes", &self.durable_bytes)
            .field("state", &self.state)
            .field("sequence", &self.sequence)
            .field("trust", &self.trust)
            .finish()
    }
}

impl BlobProgressReportV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        request_id: BlobProgressRequestId,
        origin: NodeId,
        stream_id: BlobPublicationStreamId,
        source_transfer_id: BlobCustodyTransferId,
        receiver: NodeId,
        durable_bytes: u64,
        state: BlobProgressStateV1,
        sequence: u64,
        trust: BlobProgressTrustV1,
    ) -> Result<Self, BlobProgressError> {
        if origin == [0; 32]
            || source_transfer_id.as_bytes() == &[0; 32]
            || receiver == [0; 32]
            || sequence == 0
        {
            return Err(invalid());
        }
        Ok(Self {
            request_id,
            origin,
            stream_id,
            source_transfer_id,
            receiver,
            durable_bytes,
            state,
            sequence,
            trust,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(REPORT_MAGIC);
        output.extend_from_slice(&BLOB_PROGRESS_CONTROL_VERSION_V1.to_be_bytes());
        output.extend_from_slice(self.request_id.as_bytes());
        output.extend_from_slice(&self.origin);
        output.extend_from_slice(self.stream_id.as_bytes());
        output.extend_from_slice(self.source_transfer_id.as_bytes());
        output.extend_from_slice(&self.receiver);
        output.extend_from_slice(&self.durable_bytes.to_be_bytes());
        output.push(self.trust.encode());
        let (state, reason) = self.state.encode();
        output.push(state);
        output.push(reason);
        output.extend_from_slice(&self.sequence.to_be_bytes());
        output
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, BlobProgressError> {
        if encoded.len() > MAX_CONTROL_BODY_BYTES {
            return Err(invalid());
        }
        let mut reader = Reader::new(encoded);
        if reader.take(8)? != REPORT_MAGIC || reader.u16()? != BLOB_PROGRESS_CONTROL_VERSION_V1 {
            return Err(invalid());
        }
        let request_id = BlobProgressRequestId::from_bytes(reader.array()?)?;
        let origin = reader.array()?;
        let stream_id =
            BlobPublicationStreamId::from_bytes(reader.array()?).map_err(|_| invalid())?;
        let source_transfer_id = BlobCustodyTransferId::from_exact_hash(reader.array()?);
        let receiver = reader.array()?;
        let durable_bytes = reader.u64()?;
        let trust = BlobProgressTrustV1::decode(reader.u8()?)?;
        let state = BlobProgressStateV1::decode(reader.u8()?, reader.u8()?)?;
        let sequence = reader.u64()?;
        reader.finish()?;
        Self::new(
            request_id,
            origin,
            stream_id,
            source_transfer_id,
            receiver,
            durable_bytes,
            state,
            sequence,
            trust,
        )
    }

    pub fn digest(&self) -> [u8; 32] {
        digest(REPORT_DIGEST_DOMAIN, &self.encode())
    }

    pub const fn request_id(&self) -> BlobProgressRequestId {
        self.request_id
    }
    pub const fn origin(&self) -> NodeId {
        self.origin
    }
    pub const fn stream_id(&self) -> BlobPublicationStreamId {
        self.stream_id
    }
    pub const fn source_transfer_id(&self) -> BlobCustodyTransferId {
        self.source_transfer_id
    }
    pub const fn receiver(&self) -> NodeId {
        self.receiver
    }
    pub const fn durable_bytes(&self) -> u64 {
        self.durable_bytes
    }
    pub const fn state(&self) -> BlobProgressStateV1 {
        self.state
    }
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }
    pub const fn trust(&self) -> BlobProgressTrustV1 {
        self.trust
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct BlobProgressReportAckV1 {
    request_id: BlobProgressRequestId,
    origin: NodeId,
    receiver: NodeId,
    sequence: u64,
    report_digest: [u8; 32],
}

impl fmt::Debug for BlobProgressReportAckV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BlobProgressReportAckV1")
            .field("binding", &"[REDACTED]")
            .field("sequence", &self.sequence)
            .field("report_digest", &"[REDACTED]")
            .finish()
    }
}

impl BlobProgressReportAckV1 {
    pub fn new(
        request_id: BlobProgressRequestId,
        origin: NodeId,
        receiver: NodeId,
        sequence: u64,
        report_digest: [u8; 32],
    ) -> Result<Self, BlobProgressError> {
        if origin == [0; 32] || receiver == [0; 32] || sequence == 0 || report_digest == [0; 32] {
            return Err(invalid());
        }
        Ok(Self {
            request_id,
            origin,
            receiver,
            sequence,
            report_digest,
        })
    }

    pub fn for_report(report: &BlobProgressReportV1) -> Self {
        Self {
            request_id: report.request_id(),
            origin: report.origin(),
            receiver: report.receiver(),
            sequence: report.sequence(),
            report_digest: report.digest(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(REPORT_ACK_MAGIC);
        output.extend_from_slice(&BLOB_PROGRESS_CONTROL_VERSION_V1.to_be_bytes());
        output.extend_from_slice(self.request_id.as_bytes());
        output.extend_from_slice(&self.origin);
        output.extend_from_slice(&self.receiver);
        output.extend_from_slice(&self.sequence.to_be_bytes());
        output.extend_from_slice(&self.report_digest);
        output
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, BlobProgressError> {
        if encoded.len() > MAX_CONTROL_BODY_BYTES {
            return Err(invalid());
        }
        let mut reader = Reader::new(encoded);
        if reader.take(8)? != REPORT_ACK_MAGIC || reader.u16()? != BLOB_PROGRESS_CONTROL_VERSION_V1
        {
            return Err(invalid());
        }
        let request_id = BlobProgressRequestId::from_bytes(reader.array()?)?;
        let origin = reader.array()?;
        let receiver = reader.array()?;
        let sequence = reader.u64()?;
        let report_digest = reader.array()?;
        reader.finish()?;
        Self::new(request_id, origin, receiver, sequence, report_digest)
    }

    pub fn digest(&self) -> [u8; 32] {
        digest(REPORT_ACK_DIGEST_DOMAIN, &self.encode())
    }

    pub const fn request_id(&self) -> BlobProgressRequestId {
        self.request_id
    }
    pub const fn origin(&self) -> NodeId {
        self.origin
    }
    pub const fn receiver(&self) -> NodeId {
        self.receiver
    }
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }
    pub const fn report_digest(&self) -> &[u8; 32] {
        &self.report_digest
    }
}

fn digest(domain: &[u8], encoded: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update((encoded.len() as u64).to_be_bytes());
    hasher.update(encoded);
    hasher.finalize().into()
}

fn push_name(output: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    output.extend_from_slice(
        &u16::try_from(bytes.len())
            .expect("validated name length")
            .to_be_bytes(),
    );
    output.extend_from_slice(bytes);
}

struct Reader<'a> {
    encoded: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    const fn new(encoded: &'a [u8]) -> Self {
        Self { encoded, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], BlobProgressError> {
        let end = self.offset.checked_add(len).ok_or_else(invalid)?;
        let value = self.encoded.get(self.offset..end).ok_or_else(invalid)?;
        self.offset = end;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], BlobProgressError> {
        self.take(N)?.try_into().map_err(|_| invalid())
    }

    fn u16(&mut self) -> Result<u16, BlobProgressError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u8(&mut self) -> Result<u8, BlobProgressError> {
        Ok(self.array::<1>()?[0])
    }

    fn u32(&mut self) -> Result<u32, BlobProgressError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, BlobProgressError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn name(&mut self) -> Result<String, BlobProgressError> {
        let len = usize::from(self.u16()?);
        let bytes = self.take(len)?;
        let value = std::str::from_utf8(bytes).map_err(|_| invalid())?;
        Ok(value.to_owned())
    }

    fn finish(self) -> Result<(), BlobProgressError> {
        if self.offset == self.encoded.len() {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BlobCustodyTransferId, BlobMetadata, BlobPublicationStreamId, BlobStreamFinalCommitment,
        BlobStreamOpen, BlobStreamPublication, BlobStreamPublicationSource, Priority,
        ProvisioningAccess, ReferenceEnvelopeSealer, ReferenceProvisioner, Scope, Topic,
        VerifiedBlobStreamPublicationSource, VersionVector,
    };

    fn scope() -> Scope {
        Scope::new("test/progress").expect("scope")
    }

    fn topic() -> Topic {
        Topic::new("mesh").expect("topic")
    }

    fn request() -> BlobProgressRequestV1 {
        BlobProgressRequestV1::new(
            BlobProgressRequestId::from_bytes([0x11; 32]).expect("request ID"),
            [0x22; 32],
            BlobPublicationStreamId::from_bytes([0x33; 32]).expect("stream ID"),
            BlobCustodyTransferId::from_exact_hash([0x44; 32]),
            Topic::new("mesh").expect("topic"),
            Scope::new("test/progress").expect("scope"),
            7,
            5,
            120,
        )
        .expect("request")
    }

    #[test]
    fn blob_progress_request_has_one_canonical_encoding() {
        let request = request();
        let encoded = request.encode();
        assert_eq!(BlobProgressRequestV1::decode(&encoded), Ok(request));

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(BlobProgressRequestV1::decode(&trailing).is_err());
        assert!(BlobProgressRequestV1::decode(&encoded[..encoded.len() - 1]).is_err());
    }

    #[test]
    fn blob_progress_request_rejects_zero_and_out_of_range_values() {
        assert!(BlobProgressRequestId::from_bytes([0; 32]).is_err());
        let valid = request();
        let build = |origin, source, epoch, interval, lease| {
            BlobProgressRequestV1::new(
                valid.request_id(),
                origin,
                valid.stream_id(),
                BlobCustodyTransferId::from_exact_hash(source),
                valid.topic().clone(),
                valid.scope().clone(),
                epoch,
                interval,
                lease,
            )
        };
        assert!(build([0; 32], [1; 32], 1, 1, 10).is_err());
        assert!(build([1; 32], [0; 32], 1, 1, 10).is_err());
        assert!(build([1; 32], [1; 32], 0, 1, 10).is_err());
        assert!(build([1; 32], [1; 32], 1, 0, 10).is_err());
        assert!(build([1; 32], [1; 32], 1, 3_601, 10).is_err());
        assert!(build([1; 32], [1; 32], 1, 1, 9).is_err());
        assert!(build([1; 32], [1; 32], 1, 1, 3_601).is_err());

        let mut unknown_version = valid.encode();
        unknown_version[9] = 2;
        assert!(BlobProgressRequestV1::decode(&unknown_version).is_err());
    }

    #[test]
    fn blob_progress_renewal_is_canonical_and_not_a_request() {
        let renewal = BlobProgressRenewalV1::new(request(), 2).expect("renewal");
        let encoded = renewal.encode();
        assert_eq!(BlobProgressRenewalV1::decode(&encoded), Ok(renewal));
        assert!(BlobProgressRequestV1::decode(&encoded).is_err());
        assert!(BlobProgressRenewalV1::new(request(), 1).is_err());
    }

    fn report(state: BlobProgressStateV1) -> BlobProgressReportV1 {
        let request = request();
        BlobProgressReportV1::new(
            request.request_id(),
            request.origin(),
            request.stream_id(),
            request.source_transfer_id(),
            [0x55; 32],
            64,
            state,
            3,
            BlobProgressTrustV1::Direct,
        )
        .expect("report")
    }

    #[test]
    fn blob_progress_report_has_closed_canonical_states() {
        for state in [
            BlobProgressStateV1::Receiving,
            BlobProgressStateV1::Unavailable(BlobProgressUnavailableReasonV1::TransportInterrupted),
            BlobProgressStateV1::Unavailable(BlobProgressUnavailableReasonV1::StorageUnavailable),
            BlobProgressStateV1::Unavailable(BlobProgressUnavailableReasonV1::VerificationFailed),
            BlobProgressStateV1::Unavailable(BlobProgressUnavailableReasonV1::AuthorityUnavailable),
            BlobProgressStateV1::Available,
        ] {
            let report = report(state);
            assert_eq!(BlobProgressReportV1::decode(&report.encode()), Ok(report));
        }

        let mut unknown = report(BlobProgressStateV1::Receiving).encode();
        let state_offset = unknown.len() - 10;
        unknown[state_offset] = 0xff;
        assert!(BlobProgressReportV1::decode(&unknown).is_err());

        let mut unknown_trust = report(BlobProgressStateV1::Receiving).encode();
        let trust_offset = unknown_trust.len() - 11;
        unknown_trust[trust_offset] = 0xff;
        assert!(BlobProgressReportV1::decode(&unknown_trust).is_err());

        let encoded = report(BlobProgressStateV1::Available).encode();
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(BlobProgressReportV1::decode(&trailing).is_err());
        assert!(BlobProgressReportV1::decode(&encoded[..encoded.len() - 1]).is_err());
    }

    #[test]
    fn blob_progress_acknowledges_one_exact_report() {
        let report = report(BlobProgressStateV1::Available);
        let acknowledgement = BlobProgressReportAckV1::for_report(&report);
        assert_eq!(
            BlobProgressReportAckV1::decode(&acknowledgement.encode()),
            Ok(acknowledgement.clone())
        );
        assert_eq!(acknowledgement.report_digest(), &report.digest());
        assert_ne!(acknowledgement.digest(), report.digest());
        assert!(BlobProgressReportV1::decode(&acknowledgement.encode()).is_err());
        assert!(BlobProgressReportAckV1::decode(&report.encode()).is_err());
        let encoded = acknowledgement.encode();
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(BlobProgressReportAckV1::decode(&trailing).is_err());
        assert!(BlobProgressReportAckV1::decode(&encoded[..encoded.len() - 1]).is_err());
        assert_ne!(
            digest(REPORT_DIGEST_DOMAIN, b"same body"),
            digest(REPORT_ACK_DIGEST_DOMAIN, b"same body")
        );
    }

    struct SignedSourceFixture {
        publisher: ReferenceEnvelopeSealer,
        reader: ReferenceEnvelopeSealer,
        source: VerifiedBlobStreamPublicationSource,
    }

    fn signed_source_fixture() -> SignedSourceFixture {
        let access = ProvisioningAccess::member(scope(), vec![1], vec![topic()]).expect("access");
        let mut provisioner = ReferenceProvisioner::from_seed([0x81; 32]).expect("provisioner");
        let publisher = provisioner
            .issue_node(1, std::slice::from_ref(&access))
            .and_then(ReferenceEnvelopeSealer::open)
            .expect("publisher");
        let reader = provisioner
            .issue_node(2, &[access])
            .and_then(ReferenceEnvelopeSealer::open)
            .expect("reader");
        let authorization = publisher
            .blob_stream_authorization_digest(&scope(), 1)
            .expect("authorization");
        let open = BlobStreamOpen::new(
            BlobPublicationStreamId::from_bytes([0x31; 32]).expect("stream ID"),
            publisher.identity(),
            b"progress-test".to_vec(),
            publisher.mission_authority_id(),
            1,
            VersionVector::default(),
            topic(),
            scope(),
            BlobMetadata::new(None, Vec::new()).expect("metadata"),
            Priority::Immediate,
            None,
            None,
            7,
            1,
            1,
            authorization,
            [0x32; 32],
        )
        .expect("open");
        let signed_open = publisher.seal_blob_stream_open(&open).expect("signed open");
        let verified_open = reader
            .verify_blob_stream_open(&signed_open)
            .expect("verified open");
        let commitment =
            BlobStreamFinalCommitment::new(&verified_open, [0x33; 32], [0x34; 32], 1, None)
                .expect("commitment");
        let signed_commitment = publisher
            .seal_blob_stream_commitment(&commitment)
            .expect("signed commitment");
        let lineage = publisher
            .blob_stream_lineage(&verified_open)
            .expect("lineage");
        let publication = BlobStreamPublication::new(
            open,
            commitment.blob_id(),
            None,
            *lineage.physical().binding(),
        )
        .expect("publication");
        let signed_publication = publisher
            .seal_blob_stream_publication(&publication)
            .expect("signed publication");
        let encoded_source =
            BlobStreamPublicationSource::new(signed_publication, signed_open, signed_commitment)
                .and_then(|source| source.encode())
                .expect("source");
        let source = reader
            .verify_blob_stream_publication_source(&encoded_source)
            .expect("verified source");
        SignedSourceFixture {
            publisher,
            reader,
            source,
        }
    }

    #[test]
    fn blob_progress_signatures_bind_the_exact_source_and_control_type() {
        let fixture = signed_source_fixture();
        let request = BlobProgressRequestV1::for_source(
            BlobProgressRequestId::from_bytes([0x35; 32]).expect("request ID"),
            &fixture.source,
            5,
            120,
        )
        .expect("request");
        let signed_request = fixture
            .publisher
            .seal_blob_progress_request(&fixture.source, &request)
            .expect("signed request");
        assert!(signed_request.len() <= MAX_BLOB_PROGRESS_CONTROL_RECORD_BYTES);
        assert_eq!(
            fixture
                .reader
                .verify_blob_progress_request(&fixture.source, &signed_request)
                .expect("verified request")
                .request(),
            &request
        );

        let renewal = BlobProgressRenewalV1::new(request, 2).expect("renewal");
        let signed_renewal = fixture
            .publisher
            .seal_blob_progress_renewal(&fixture.source, &renewal)
            .expect("signed renewal");
        assert!(
            fixture
                .reader
                .verify_blob_progress_request(&fixture.source, &signed_renewal)
                .is_err()
        );
        assert!(
            fixture
                .reader
                .verify_blob_progress_renewal(&fixture.source, &signed_request)
                .is_err()
        );

        let mut tampered_body = signed_request.clone();
        tampered_body[4 + 10] ^= 1;
        assert!(
            fixture
                .reader
                .verify_blob_progress_request(&fixture.source, &tampered_body)
                .is_err()
        );

        let mut tampered_signature = signed_request;
        *tampered_signature.last_mut().expect("signature byte") ^= 1;
        assert!(
            fixture
                .reader
                .verify_blob_progress_request(&fixture.source, &tampered_signature)
                .is_err()
        );

        let source_open = fixture.source.publication().publication().open();
        let wrong_binding = BlobProgressRequestV1::new(
            BlobProgressRequestId::from_bytes([0x36; 32]).expect("request ID"),
            source_open.publisher(),
            source_open.stream_id(),
            BlobCustodyTransferId::from_exact_hash([0x37; 32]),
            source_open.topic().clone(),
            source_open.scope().clone(),
            source_open.content_epoch(),
            5,
            120,
        )
        .expect("wrong binding");
        assert!(
            fixture
                .publisher
                .seal_blob_progress_request(&fixture.source, &wrong_binding)
                .is_err()
        );
    }
}
