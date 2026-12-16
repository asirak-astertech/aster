use aster_mesh::{
    BlobMetadata as CoreBlobMetadata, BlobProgressRenewalV1, BlobProgressReportAckV1,
    BlobProgressReportV1, BlobProgressRequestId, BlobProgressRequestV1, BlobProgressStateV1,
    BlobProgressTrustV1, BlobPublicationStreamId, BlobStreamFinalCommitment, BlobStreamOpen,
    BlobStreamPublication, BlobStreamPublicationSource, CustodySample, Priority,
    ProvisioningAccess, ReferenceEnvelopeSealer, ReferenceProvisioner, Scope, Topic,
    VerifiedBlobProgressRenewalV1, VerifiedBlobStreamPublicationSource, VersionVector,
};

use super::*;

struct SignedRequestFixture {
    authority: NodeId,
    publisher: ReferenceEnvelopeSealer,
    reader: ReferenceEnvelopeSealer,
    source: VerifiedBlobStreamPublicationSource,
    request: aster_mesh::VerifiedBlobProgressRequestV1,
}

impl SignedRequestFixture {
    fn renewal(
        &self,
        request: BlobProgressRequestV1,
        generation: u64,
    ) -> VerifiedBlobProgressRenewalV1 {
        let renewal = BlobProgressRenewalV1::new(request, generation).expect("renewal");
        let authenticated = self
            .publisher
            .seal_blob_progress_renewal(&self.source, &renewal)
            .expect("signed renewal");
        self.reader
            .verify_blob_progress_renewal(&self.source, &authenticated)
            .expect("verified renewal")
    }

    fn report(
        &self,
        receiver: NodeId,
        durable_bytes: u64,
        state: BlobProgressStateV1,
        sequence: u64,
    ) -> BlobProgressReportV1 {
        let request = self.request.request();
        BlobProgressReportV1::new(
            request.request_id(),
            request.origin(),
            request.stream_id(),
            request.source_transfer_id(),
            receiver,
            durable_bytes,
            state,
            sequence,
            BlobProgressTrustV1::Direct,
        )
        .expect("report")
    }
}

fn signed_request_fixture() -> SignedRequestFixture {
    signed_request_fixture_with_id([0x35; 32])
}

fn signed_request_fixture_with_id(request_id: [u8; 32]) -> SignedRequestFixture {
    let topic = Topic::new("mesh").expect("topic");
    let scope = Scope::new("test/progress").expect("scope");
    let access =
        ProvisioningAccess::member(scope.clone(), vec![1], vec![topic.clone()]).expect("access");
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
        .blob_stream_authorization_digest(&scope, 1)
        .expect("authorization");
    let open = BlobStreamOpen::new(
        BlobPublicationStreamId::from_bytes([0x31; 32]).expect("stream ID"),
        publisher.identity(),
        b"progress-test".to_vec(),
        publisher.mission_authority_id(),
        1,
        VersionVector::default(),
        topic,
        scope,
        CoreBlobMetadata::new(None, Vec::new()).expect("metadata"),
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
    let request = BlobProgressRequestV1::for_source(
        BlobProgressRequestId::from_bytes(request_id).expect("request ID"),
        &source,
        5,
        120,
    )
    .expect("request");
    let authenticated = publisher
        .seal_blob_progress_request(&source, &request)
        .expect("signed request");
    let request = reader
        .verify_blob_progress_request(&source, &authenticated)
        .expect("verified request");
    SignedRequestFixture {
        authority: publisher.mission_authority_id(),
        publisher,
        reader,
        source,
        request,
    }
}

#[test]
fn first_parent_is_fixed_across_restart() {
    // Break caught: a restart or duplicate path must not replace the first parent.
    let fixture = signed_request_fixture();
    let file = TestFile::new("blob-progress-parent");
    let local_node = [0x51; 32];
    let first_parent = [0x52; 32];
    let alternate_parent = [0x53; 32];
    let sample = CustodySample {
        clock_id: [0x54; 16],
        tick_ms: 10,
    };
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    assert_eq!(
        store
            .reserve_blob_progress_request(
                &fixture.request,
                local_node,
                first_parent,
                sample,
                BlobProgressStoreLimits::DEFAULT,
            )
            .expect("reserve"),
        BlobProgressRequestDecision::Accepted {
            generation: 1,
            effective_interval_secs: 5,
        }
    );
    drop(store);

    let store = Store::open_for_mission(&file.0, fixture.authority).expect("reopen");
    let saved = store
        .blob_progress_request(fixture.request.request().request_id())
        .expect("read request")
        .expect("saved request");
    assert_eq!(saved.prior_peer(), first_parent);
    assert_eq!(saved.generation(), 1);
    assert_eq!(
        store
            .reserve_blob_progress_request(
                &fixture.request,
                local_node,
                alternate_parent,
                sample,
                BlobProgressStoreLimits::DEFAULT,
            )
            .expect("alternate parent"),
        BlobProgressRequestDecision::TerminalDecline(
            BlobProgressTerminalDeclineReason::AlternateParent,
        )
    );
    assert_eq!(
        store
            .blob_progress_request(fixture.request.request().request_id())
            .expect("read request")
            .expect("saved request")
            .prior_peer(),
        first_parent
    );
}

#[test]
fn returned_origin_request_creates_no_state() {
    // Break caught: a cycle must not make the origin accept its own request.
    let fixture = signed_request_fixture();
    let file = TestFile::new("blob-progress-origin-return");
    let request_id = fixture.request.request().request_id();
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    assert_eq!(
        store
            .reserve_blob_progress_request(
                &fixture.request,
                fixture.request.request().origin(),
                [0x59; 32],
                CustodySample {
                    clock_id: [0x5a; 16],
                    tick_ms: 10,
                },
                BlobProgressStoreLimits::DEFAULT,
            )
            .expect("origin return"),
        BlobProgressRequestDecision::TerminalDecline(
            BlobProgressTerminalDeclineReason::OriginReturn,
        )
    );
    assert!(
        store
            .blob_progress_request(request_id)
            .expect("read request")
            .is_none()
    );
}

#[test]
fn unused_progress_feature_has_no_rows() {
    // Break caught: ordinary Store use must not create Blob progress state.
    let fixture = signed_request_fixture_with_id([0x5b; 32]);
    let file = TestFile::new("blob-progress-unused");
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    drop(store);
    Store::inspect_existing(&file.0).expect("inspect unused store");
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("reopen");
    assert_eq!(
        store.blob_progress_stats().expect("progress stats"),
        BlobProgressStoreStats { rows: 0, bytes: 0 }
    );
}

#[test]
fn progress_accounting_corruption_fails_open_and_inspection() {
    // Break caught: durable progress accounting must fail closed when it differs.
    let fixture = signed_request_fixture_with_id([0x5c; 32]);
    let file = TestFile::new("blob-progress-corrupt-accounting");
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    store
        .reserve_blob_progress_request(
            &fixture.request,
            [0x5d; 32],
            [0x5e; 32],
            CustodySample {
                clock_id: [0x5f; 16],
                tick_ms: 10,
            },
            BlobProgressStoreLimits::DEFAULT,
        )
        .expect("reserve");
    let write = store.database.begin_write().expect("corruption writer");
    write
        .open_table(TableDefinition::<&str, u64>::new(
            "aster.blob-progress-metadata.v1",
        ))
        .expect("progress metadata")
        .insert("byte_count", 0)
        .expect("corrupt byte count");
    write.commit().expect("commit corruption");
    drop(store);

    for result in [
        Store::inspect_existing(&file.0).map(|_| ()),
        Store::open_for_mission(&file.0, fixture.authority).map(|_| ()),
    ] {
        assert!(matches!(result, Err(StoreError::BlobProgress(_))));
    }
}

#[test]
fn renewal_increases_generation_without_changing_binding() {
    // Break caught: a renewal must not change the request or move its generation back.
    let fixture = signed_request_fixture();
    let file = TestFile::new("blob-progress-renewal");
    let local_node = [0x61; 32];
    let parent = [0x62; 32];
    let sample = CustodySample {
        clock_id: [0x63; 16],
        tick_ms: 10,
    };
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    store
        .reserve_blob_progress_request(
            &fixture.request,
            local_node,
            parent,
            sample,
            BlobProgressStoreLimits::DEFAULT,
        )
        .expect("reserve");

    let request = fixture.request.request().clone();
    let second = fixture.renewal(request.clone(), 2);
    let accepted = BlobProgressRequestDecision::Accepted {
        generation: 2,
        effective_interval_secs: 5,
    };
    assert_eq!(
        store
            .renew_blob_progress_request(&second, parent, sample, BlobProgressStoreLimits::DEFAULT,)
            .expect("renew"),
        accepted
    );
    assert_eq!(
        store
            .renew_blob_progress_request(&second, parent, sample, BlobProgressStoreLimits::DEFAULT,)
            .expect("retry renewal"),
        accepted
    );

    let changed = BlobProgressRequestV1::for_source(
        request.request_id(),
        &fixture.source,
        request.interval_secs() + 1,
        request.lease_secs(),
    )
    .expect("changed request");
    assert_eq!(
        store
            .renew_blob_progress_request(
                &fixture.renewal(changed, 3),
                parent,
                sample,
                BlobProgressStoreLimits::DEFAULT,
            )
            .expect("changed binding"),
        BlobProgressRequestDecision::TerminalDecline(
            BlobProgressTerminalDeclineReason::InvalidRequest,
        )
    );

    let third = fixture.renewal(request, 3);
    assert_eq!(
        store
            .renew_blob_progress_request(&third, parent, sample, BlobProgressStoreLimits::DEFAULT,)
            .expect("third generation"),
        BlobProgressRequestDecision::Accepted {
            generation: 3,
            effective_interval_secs: 5,
        }
    );
    assert_eq!(
        store
            .renew_blob_progress_request(&second, parent, sample, BlobProgressStoreLimits::DEFAULT,)
            .expect("stale renewal"),
        BlobProgressRequestDecision::TerminalDecline(
            BlobProgressTerminalDeclineReason::InvalidRequest,
        )
    );
    drop(store);

    let store = Store::open_for_mission(&file.0, fixture.authority).expect("reopen");
    assert_eq!(
        store
            .blob_progress_request(fixture.request.request().request_id())
            .expect("read request")
            .expect("saved request")
            .generation(),
        3
    );
}

#[test]
fn active_report_replays_after_restart() {
    // Break caught: an unacknowledged report must survive a process restart.
    let fixture = signed_request_fixture();
    let file = TestFile::new("blob-progress-report-replay");
    let local_node = [0x71; 32];
    let parent = [0x72; 32];
    let receiver = [0x73; 32];
    let sample = CustodySample {
        clock_id: [0x74; 16],
        tick_ms: 10,
    };
    let request_id = fixture.request.request().request_id();
    let report = fixture.report(receiver, 64, BlobProgressStateV1::Receiving, 1);
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    store
        .reserve_blob_progress_request(
            &fixture.request,
            local_node,
            parent,
            sample,
            BlobProgressStoreLimits::DEFAULT,
        )
        .expect("reserve");
    assert_eq!(
        store
            .save_blob_progress_report(&report, sample, 128, BlobProgressStoreLimits::DEFAULT)
            .expect("inactive report"),
        BlobProgressReportWrite::Inactive
    );
    assert!(
        store
            .activate_blob_progress_request(request_id, parent)
            .expect("activate")
    );
    assert_eq!(
        store
            .save_blob_progress_report(&report, sample, 128, BlobProgressStoreLimits::DEFAULT)
            .expect("save report"),
        BlobProgressReportWrite::Saved
    );
    drop(store);

    let store = Store::open_for_mission(&file.0, fixture.authority).expect("reopen");
    assert_eq!(
        store
            .pending_blob_progress_report(request_id, receiver)
            .expect("read report"),
        Some(report)
    );
}

#[test]
fn terminal_request_removes_pending_reports() {
    // Break caught: an ended request must not retain reports past its terminal marker.
    let fixture = signed_request_fixture_with_id([0x75; 32]);
    let file = TestFile::new("blob-progress-terminal-report-cleanup");
    let local_node = [0x76; 32];
    let parent = [0x77; 32];
    let receiver = [0x78; 32];
    let sample = CustodySample {
        clock_id: [0x79; 16],
        tick_ms: 10,
    };
    let request_id = fixture.request.request().request_id();
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    store
        .reserve_blob_progress_request(
            &fixture.request,
            local_node,
            parent,
            sample,
            BlobProgressStoreLimits::DEFAULT,
        )
        .expect("reserve");
    assert!(
        store
            .activate_blob_progress_request(request_id, parent)
            .expect("activate")
    );
    let report = fixture.report(receiver, 64, BlobProgressStateV1::Receiving, 1);
    store
        .save_blob_progress_report(&report, sample, 128, BlobProgressStoreLimits::DEFAULT)
        .expect("save report");
    assert_eq!(store.blob_progress_stats().expect("active stats").rows, 2);

    assert_eq!(
        store
            .refresh_blob_progress_request(
                request_id,
                sample,
                false,
                BlobProgressStoreLimits::DEFAULT,
            )
            .expect("end request"),
        BlobProgressRequestStatus::Terminal(BlobProgressTerminalDeclineReason::Unauthorized)
    );
    assert!(
        store
            .pending_blob_progress_report(request_id, receiver)
            .expect("report lookup")
            .is_none()
    );
    assert_eq!(store.blob_progress_stats().expect("terminal stats").rows, 1);
}

#[test]
fn report_order_is_monotonic_and_exact_retries_do_not_write() {
    // Break caught: stale or conflicting reports must not replace the latest value.
    let fixture = signed_request_fixture();
    let file = TestFile::new("blob-progress-report-order");
    let local_node = [0x76; 32];
    let parent = [0x77; 32];
    let receiver = [0x78; 32];
    let sample = CustodySample {
        clock_id: [0x79; 16],
        tick_ms: 10,
    };
    let request_id = fixture.request.request().request_id();
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    store
        .reserve_blob_progress_request(
            &fixture.request,
            local_node,
            parent,
            sample,
            BlobProgressStoreLimits::DEFAULT,
        )
        .expect("reserve");
    assert!(
        store
            .activate_blob_progress_request(request_id, parent)
            .expect("activate")
    );
    let current = fixture.report(receiver, 64, BlobProgressStateV1::Receiving, 2);
    assert_eq!(
        store
            .save_blob_progress_report(&current, sample, 128, BlobProgressStoreLimits::DEFAULT)
            .expect("save current"),
        BlobProgressReportWrite::Saved
    );
    assert_eq!(
        store
            .save_blob_progress_report(&current, sample, 128, BlobProgressStoreLimits::DEFAULT)
            .expect("retry current"),
        BlobProgressReportWrite::Unchanged
    );

    let lower_sequence = fixture.report(receiver, 96, BlobProgressStateV1::Receiving, 1);
    assert_eq!(
        store
            .save_blob_progress_report(
                &lower_sequence,
                sample,
                128,
                BlobProgressStoreLimits::DEFAULT,
            )
            .expect("lower sequence"),
        BlobProgressReportWrite::Stale
    );
    let lower_bytes = fixture.report(receiver, 63, BlobProgressStateV1::Receiving, 3);
    assert_eq!(
        store
            .save_blob_progress_report(&lower_bytes, sample, 128, BlobProgressStoreLimits::DEFAULT,)
            .expect("lower bytes"),
        BlobProgressReportWrite::Stale
    );
    let same_sequence_changed = fixture.report(receiver, 65, BlobProgressStateV1::Receiving, 2);
    assert!(matches!(
        store.save_blob_progress_report(
            &same_sequence_changed,
            sample,
            128,
            BlobProgressStoreLimits::DEFAULT,
        ),
        Err(StoreError::BlobProgress(_))
    ));
    assert_eq!(
        store
            .pending_blob_progress_report(request_id, receiver)
            .expect("read current"),
        Some(current)
    );
}

#[test]
fn exact_acknowledgement_clears_only_its_report() {
    // Break caught: a delayed acknowledgement must not clear a newer report.
    let fixture = signed_request_fixture();
    let file = TestFile::new("blob-progress-report-ack");
    let local_node = [0x7a; 32];
    let parent = [0x7b; 32];
    let receiver = [0x7c; 32];
    let sample = CustodySample {
        clock_id: [0x7d; 16],
        tick_ms: 10,
    };
    let request_id = fixture.request.request().request_id();
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    store
        .reserve_blob_progress_request(
            &fixture.request,
            local_node,
            parent,
            sample,
            BlobProgressStoreLimits::DEFAULT,
        )
        .expect("reserve");
    assert!(
        store
            .activate_blob_progress_request(request_id, parent)
            .expect("activate")
    );
    let first = fixture.report(receiver, 64, BlobProgressStateV1::Receiving, 1);
    let latest = fixture.report(receiver, 96, BlobProgressStateV1::Receiving, 2);
    store
        .save_blob_progress_report(&first, sample, 128, BlobProgressStoreLimits::DEFAULT)
        .expect("save first");
    assert_eq!(
        store
            .save_blob_progress_report(
                &latest,
                CustodySample {
                    tick_ms: 5_010,
                    ..sample
                },
                128,
                BlobProgressStoreLimits::DEFAULT,
            )
            .expect("save latest"),
        BlobProgressReportWrite::Saved
    );

    assert!(
        !store
            .acknowledge_blob_progress_report(&BlobProgressReportAckV1::for_report(&first))
            .expect("old acknowledgement")
    );
    assert_eq!(
        store
            .pending_blob_progress_report(request_id, receiver)
            .expect("latest remains"),
        Some(latest.clone())
    );
    assert!(
        store
            .acknowledge_blob_progress_report(&BlobProgressReportAckV1::for_report(&latest))
            .expect("latest acknowledgement")
    );
    assert!(
        store
            .pending_blob_progress_report(request_id, receiver)
            .expect("report removed")
            .is_none()
    );
}

#[test]
fn changed_report_waits_for_interval_but_final_does_not() {
    // Break caught: frequent checkpoints must coalesce, while final availability is immediate.
    let fixture = signed_request_fixture();
    let file = TestFile::new("blob-progress-report-interval");
    let local_node = [0x82; 32];
    let parent = [0x83; 32];
    let receiver = [0x84; 32];
    let final_receiver = [0x85; 32];
    let first_sample = CustodySample {
        clock_id: [0x86; 16],
        tick_ms: 10,
    };
    let early_sample = CustodySample {
        tick_ms: 4_000,
        ..first_sample
    };
    let eligible_sample = CustodySample {
        tick_ms: 5_010,
        ..first_sample
    };
    let request_id = fixture.request.request().request_id();
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    store
        .reserve_blob_progress_request(
            &fixture.request,
            local_node,
            parent,
            first_sample,
            BlobProgressStoreLimits::DEFAULT,
        )
        .expect("reserve");
    assert!(
        store
            .activate_blob_progress_request(request_id, parent)
            .expect("activate")
    );
    let first = fixture.report(receiver, 32, BlobProgressStateV1::Receiving, 1);
    store
        .save_blob_progress_report(&first, first_sample, 128, BlobProgressStoreLimits::DEFAULT)
        .expect("save first");
    let changed = fixture.report(receiver, 64, BlobProgressStateV1::Receiving, 2);
    assert_eq!(
        store
            .save_blob_progress_report(
                &changed,
                early_sample,
                128,
                BlobProgressStoreLimits::DEFAULT,
            )
            .expect("early change"),
        BlobProgressReportWrite::TooEarly
    );
    assert_eq!(
        store
            .pending_blob_progress_report(request_id, receiver)
            .expect("first remains"),
        Some(first)
    );
    assert_eq!(
        store
            .save_blob_progress_report(
                &changed,
                eligible_sample,
                128,
                BlobProgressStoreLimits::DEFAULT,
            )
            .expect("eligible change"),
        BlobProgressReportWrite::Saved
    );

    let partial = fixture.report(final_receiver, 96, BlobProgressStateV1::Receiving, 1);
    store
        .save_blob_progress_report(
            &partial,
            first_sample,
            128,
            BlobProgressStoreLimits::DEFAULT,
        )
        .expect("save partial");
    let final_report = fixture.report(final_receiver, 128, BlobProgressStateV1::Available, 2);
    assert_eq!(
        store
            .save_blob_progress_report(
                &final_report,
                early_sample,
                128,
                BlobProgressStoreLimits::DEFAULT,
            )
            .expect("save final"),
        BlobProgressReportWrite::Saved
    );
}

#[test]
fn first_available_report_requires_full_blob() {
    // Break caught: the first available report must cover the complete Blob.
    let fixture = signed_request_fixture_with_id([0x87; 32]);
    let file = TestFile::new("blob-progress-incomplete-available");
    let local_node = [0x88; 32];
    let parent = [0x89; 32];
    let receiver = [0x8a; 32];
    let sample = CustodySample {
        clock_id: [0x8b; 16],
        tick_ms: 10,
    };
    let request_id = fixture.request.request().request_id();
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    store
        .reserve_blob_progress_request(
            &fixture.request,
            local_node,
            parent,
            sample,
            BlobProgressStoreLimits::DEFAULT,
        )
        .expect("reserve");
    assert!(
        store
            .activate_blob_progress_request(request_id, parent)
            .expect("activate")
    );
    let incomplete = fixture.report(receiver, 64, BlobProgressStateV1::Available, 1);
    assert!(matches!(
        store
            .save_blob_progress_report(&incomplete, sample, 128, BlobProgressStoreLimits::DEFAULT,),
        Err(StoreError::BlobProgress(_))
    ));
    assert!(
        store
            .pending_blob_progress_report(request_id, receiver)
            .expect("report lookup")
            .is_none()
    );
}

#[test]
fn full_progress_store_rejects_without_eviction() {
    // Break caught: capacity pressure must not evict or replace an active request.
    let first = signed_request_fixture_with_id([0x91; 32]);
    let second = signed_request_fixture_with_id([0x92; 32]);
    let file = TestFile::new("blob-progress-capacity");
    let local_node = [0x93; 32];
    let parent = [0x94; 32];
    let sample = CustodySample {
        clock_id: [0x95; 16],
        tick_ms: 10,
    };
    let limits = BlobProgressStoreLimits::new(1, 3_600, 900, 32, 64, 1, 16 * 1024).expect("limits");
    let store = Store::open_for_mission(&file.0, first.authority).expect("store");
    assert_eq!(
        store.blob_progress_stats().expect("empty stats"),
        BlobProgressStoreStats { rows: 0, bytes: 0 }
    );
    assert!(matches!(
        store
            .reserve_blob_progress_request(&first.request, local_node, parent, sample, limits)
            .expect("first request"),
        BlobProgressRequestDecision::Accepted { .. }
    ));
    assert_eq!(
        store
            .reserve_blob_progress_request(&second.request, local_node, parent, sample, limits)
            .expect("second request"),
        BlobProgressRequestDecision::TransientDecline(BlobProgressTransientDeclineReason::Capacity,)
    );
    assert!(
        store
            .blob_progress_request(second.request.request().request_id())
            .expect("second lookup")
            .is_none()
    );
    let stats = store.blob_progress_stats().expect("stats");
    assert_eq!(stats.rows, 1);
    assert!(stats.bytes > 0);
}

#[test]
fn parent_limit_rejects_without_replacing_request() {
    // Break caught: one prior peer must not exceed its active request cap.
    let first = signed_request_fixture_with_id([0x96; 32]);
    let second = signed_request_fixture_with_id([0x97; 32]);
    let file = TestFile::new("blob-progress-parent-capacity");
    let local_node = [0x98; 32];
    let parent = [0x99; 32];
    let sample = CustodySample {
        clock_id: [0x9a; 16],
        tick_ms: 10,
    };
    let limits = BlobProgressStoreLimits::new(1, 3_600, 900, 1, 64, 8, 16 * 1024).expect("limits");
    let store = Store::open_for_mission(&file.0, first.authority).expect("store");
    assert!(matches!(
        store
            .reserve_blob_progress_request(&first.request, local_node, parent, sample, limits)
            .expect("first request"),
        BlobProgressRequestDecision::Accepted { .. }
    ));
    let before = store.blob_progress_stats().expect("before stats");
    assert_eq!(
        store
            .reserve_blob_progress_request(&second.request, local_node, parent, sample, limits)
            .expect("second request"),
        BlobProgressRequestDecision::TransientDecline(BlobProgressTransientDeclineReason::Capacity,)
    );
    assert_eq!(store.blob_progress_stats().expect("after stats"), before);
    assert!(
        store
            .blob_progress_request(second.request.request().request_id())
            .expect("second lookup")
            .is_none()
    );
}

#[test]
fn receiver_limit_rejects_before_report_write() {
    // Break caught: one request must not evict a receiver when its receiver cap is full.
    let fixture = signed_request_fixture_with_id([0xa1; 32]);
    let file = TestFile::new("blob-progress-receiver-capacity");
    let local_node = [0xa2; 32];
    let parent = [0xa3; 32];
    let first_receiver = [0xa4; 32];
    let second_receiver = [0xa5; 32];
    let sample = CustodySample {
        clock_id: [0xa6; 16],
        tick_ms: 10,
    };
    let limits = BlobProgressStoreLimits::new(1, 3_600, 900, 32, 1, 3, 16 * 1024).expect("limits");
    let request_id = fixture.request.request().request_id();
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    store
        .reserve_blob_progress_request(&fixture.request, local_node, parent, sample, limits)
        .expect("reserve");
    assert!(
        store
            .activate_blob_progress_request(request_id, parent)
            .expect("activate")
    );
    let first = fixture.report(first_receiver, 64, BlobProgressStateV1::Receiving, 1);
    assert_eq!(
        store
            .save_blob_progress_report(&first, sample, 128, limits)
            .expect("first report"),
        BlobProgressReportWrite::Saved
    );
    let before = store.blob_progress_stats().expect("before stats");
    let second = fixture.report(second_receiver, 64, BlobProgressStateV1::Receiving, 1);
    assert_eq!(
        store
            .save_blob_progress_report(&second, sample, 128, limits)
            .expect("second report"),
        BlobProgressReportWrite::Capacity
    );
    assert_eq!(store.blob_progress_stats().expect("after stats"), before);
    assert!(
        store
            .pending_blob_progress_report(request_id, second_receiver)
            .expect("second lookup")
            .is_none()
    );
    assert_eq!(
        store
            .pending_blob_progress_report(request_id, first_receiver)
            .expect("first lookup"),
        Some(first)
    );
}

#[test]
fn byte_limit_rejects_report_without_eviction() {
    // Break caught: byte pressure must reject a report without evicting another report.
    let fixture = signed_request_fixture_with_id([0xa7; 32]);
    let file = TestFile::new("blob-progress-byte-capacity");
    let local_node = [0xa8; 32];
    let parent = [0xa9; 32];
    let sample = CustodySample {
        clock_id: [0xaa; 16],
        tick_ms: 10,
    };
    let limits =
        BlobProgressStoreLimits::new(1, 3_600, 900, 32, 64, 100, 16 * 1024).expect("limits");
    let request_id = fixture.request.request().request_id();
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    store
        .reserve_blob_progress_request(&fixture.request, local_node, parent, sample, limits)
        .expect("reserve");
    assert!(
        store
            .activate_blob_progress_request(request_id, parent)
            .expect("activate")
    );
    let mut first = None;
    let mut rejected = false;
    for suffix in 1_u8..=64 {
        let mut receiver = [0xab; 32];
        receiver[31] = suffix;
        let report = fixture.report(receiver, 64, BlobProgressStateV1::Receiving, 1);
        let before = store.blob_progress_stats().expect("before stats");
        match store
            .save_blob_progress_report(&report, sample, 128, limits)
            .expect("save report")
        {
            BlobProgressReportWrite::Saved => {
                first.get_or_insert((receiver, report));
            }
            BlobProgressReportWrite::Capacity => {
                assert_eq!(store.blob_progress_stats().expect("after stats"), before);
                assert!(
                    store
                        .pending_blob_progress_report(request_id, receiver)
                        .expect("rejected lookup")
                        .is_none()
                );
                rejected = true;
                break;
            }
            outcome => panic!("unexpected report result: {outcome:?}"),
        }
    }
    assert!(
        rejected,
        "the minimum byte limit must bind before 64 reports"
    );
    let (receiver, report) = first.expect("at least one saved report");
    assert_eq!(
        store
            .pending_blob_progress_report(request_id, receiver)
            .expect("first lookup"),
        Some(report)
    );
}

#[test]
fn request_holds_at_most_thirty_two_peer_outcomes() {
    // Break caught: outbound fan-out must stay inside one bounded request record.
    let fixture = signed_request_fixture_with_id([0xb1; 32]);
    let file = TestFile::new("blob-progress-peer-outcomes");
    let local_node = [0xb2; 32];
    let parent = [0xb3; 32];
    let sample = CustodySample {
        clock_id: [0xb4; 16],
        tick_ms: 10,
    };
    let limits = BlobProgressStoreLimits::new(1, 3_600, 900, 32, 64, 8, 16 * 1024).expect("limits");
    let request_id = fixture.request.request().request_id();
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    store
        .reserve_blob_progress_request(&fixture.request, local_node, parent, sample, limits)
        .expect("reserve");
    for suffix in 1_u8..=32 {
        let mut peer = [0xc0; 32];
        peer[31] = suffix;
        assert_eq!(
            store
                .record_blob_progress_peer_outcome(
                    request_id,
                    peer,
                    BlobProgressPeerOutcome::TerminalDecline(
                        BlobProgressTerminalDeclineReason::Retired,
                    ),
                    limits,
                )
                .expect("save outcome"),
            BlobProgressPeerOutcomeWrite::Saved
        );
    }
    let before = store.blob_progress_stats().expect("before stats");
    assert_eq!(
        store
            .record_blob_progress_peer_outcome(
                request_id,
                [0xd0; 32],
                BlobProgressPeerOutcome::Accepted,
                limits,
            )
            .expect("overflow outcome"),
        BlobProgressPeerOutcomeWrite::Capacity
    );
    assert_eq!(store.blob_progress_stats().expect("after stats"), before);
    let request = store
        .blob_progress_request(request_id)
        .expect("read request")
        .expect("request");
    assert_eq!(request.outbound_outcomes().len(), 32);
    let stats = store.blob_progress_stats().expect("record stats");
    assert_eq!(stats.rows, 1);
    assert!(
        stats.bytes
            <= 32
                + u64::try_from(aster_mesh::MAX_BLOB_PROGRESS_CONTROL_RECORD_BYTES)
                    .expect("record limit")
    );
}

#[test]
fn expired_request_becomes_one_bounded_terminal_marker() {
    // Break caught: restart-safe lease age must expire and later remove one marker.
    let fixture = signed_request_fixture_with_id([0xe1; 32]);
    let file = TestFile::new("blob-progress-expiry");
    let local_node = [0xe2; 32];
    let parent = [0xe3; 32];
    let first_sample = CustodySample {
        clock_id: [0xe4; 16],
        tick_ms: 10,
    };
    let limits = BlobProgressStoreLimits::new(1, 10, 2, 32, 64, 8, 16 * 1024).expect("limits");
    let request_id = fixture.request.request().request_id();
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    store
        .reserve_blob_progress_request(&fixture.request, local_node, parent, first_sample, limits)
        .expect("reserve");
    assert_eq!(
        store
            .refresh_blob_progress_request(
                request_id,
                CustodySample {
                    tick_ms: 10_009,
                    ..first_sample
                },
                true,
                limits,
            )
            .expect("live request"),
        BlobProgressRequestStatus::Pending
    );
    assert_eq!(
        store
            .refresh_blob_progress_request(
                request_id,
                CustodySample {
                    tick_ms: 10_010,
                    ..first_sample
                },
                true,
                limits,
            )
            .expect("expire request"),
        BlobProgressRequestStatus::Terminal(BlobProgressTerminalDeclineReason::Expired)
    );
    drop(store);

    let store = Store::open_for_mission(&file.0, fixture.authority).expect("reopen");
    assert_eq!(
        store
            .refresh_blob_progress_request(
                request_id,
                CustodySample {
                    tick_ms: 12_009,
                    ..first_sample
                },
                true,
                limits,
            )
            .expect("terminal replay"),
        BlobProgressRequestStatus::Terminal(BlobProgressTerminalDeclineReason::Expired)
    );
    assert_eq!(
        store
            .refresh_blob_progress_request(
                request_id,
                CustodySample {
                    tick_ms: 12_010,
                    ..first_sample
                },
                true,
                limits,
            )
            .expect("terminal cleanup"),
        BlobProgressRequestStatus::Removed
    );
    assert!(
        store
            .blob_progress_request(request_id)
            .expect("removed lookup")
            .is_none()
    );
    assert_eq!(store.blob_progress_stats().expect("stats").rows, 0);
    assert!(matches!(
        store
            .reserve_blob_progress_request(
                &fixture.request,
                local_node,
                parent,
                CustodySample {
                    tick_ms: 12_011,
                    ..first_sample
                },
                limits,
            )
            .expect("reserve after cleanup"),
        BlobProgressRequestDecision::Accepted { .. }
    ));
    assert_eq!(store.blob_progress_stats().expect("replay stats").rows, 1);
}

#[test]
fn clock_or_authority_loss_ends_progress() {
    // Break caught: progress must fail closed when age or authority cannot be proved.
    let clock_fixture = signed_request_fixture_with_id([0xe5; 32]);
    let authority_fixture = signed_request_fixture_with_id([0xe6; 32]);
    let file = TestFile::new("blob-progress-authority-loss");
    let local_node = [0xe7; 32];
    let parent = [0xe8; 32];
    let first_sample = CustodySample {
        clock_id: [0xe9; 16],
        tick_ms: 10,
    };
    let changed_clock = CustodySample {
        clock_id: [0xea; 16],
        tick_ms: 1,
    };
    let limits = BlobProgressStoreLimits::DEFAULT;
    let store = Store::open_for_mission(&file.0, clock_fixture.authority).expect("store");
    store
        .reserve_blob_progress_request(
            &clock_fixture.request,
            local_node,
            parent,
            first_sample,
            limits,
        )
        .expect("clock request");
    assert_eq!(
        store
            .refresh_blob_progress_request(
                clock_fixture.request.request().request_id(),
                changed_clock,
                true,
                limits,
            )
            .expect("clock loss"),
        BlobProgressRequestStatus::Terminal(BlobProgressTerminalDeclineReason::Expired)
    );

    store
        .reserve_blob_progress_request(
            &authority_fixture.request,
            local_node,
            parent,
            changed_clock,
            limits,
        )
        .expect("authority request");
    assert_eq!(
        store
            .refresh_blob_progress_request(
                authority_fixture.request.request().request_id(),
                changed_clock,
                false,
                limits,
            )
            .expect("authority loss"),
        BlobProgressRequestStatus::Terminal(BlobProgressTerminalDeclineReason::Unauthorized)
    );
}

#[test]
fn higher_generation_renews_the_same_lease() {
    // Break caught: a valid renewal must extend, not replace, the request lifetime.
    let fixture = signed_request_fixture_with_id([0xeb; 32]);
    let file = TestFile::new("blob-progress-renewed-lease");
    let local_node = [0xec; 32];
    let parent = [0xed; 32];
    let first_sample = CustodySample {
        clock_id: [0xee; 16],
        tick_ms: 10,
    };
    let renewal_sample = CustodySample {
        tick_ms: 9_010,
        ..first_sample
    };
    let limits = BlobProgressStoreLimits::new(1, 10, 900, 32, 64, 8, 16 * 1024).expect("limits");
    let request_id = fixture.request.request().request_id();
    let store = Store::open_for_mission(&file.0, fixture.authority).expect("store");
    store
        .reserve_blob_progress_request(&fixture.request, local_node, parent, first_sample, limits)
        .expect("reserve");
    assert_eq!(
        store
            .refresh_blob_progress_request(request_id, renewal_sample, true, limits)
            .expect("age request"),
        BlobProgressRequestStatus::Pending
    );
    let renewal = fixture.renewal(fixture.request.request().clone(), 2);
    store
        .renew_blob_progress_request(&renewal, parent, renewal_sample, limits)
        .expect("renew");
    assert_eq!(
        store
            .refresh_blob_progress_request(
                request_id,
                CustodySample {
                    tick_ms: 10_010,
                    ..first_sample
                },
                true,
                limits,
            )
            .expect("renewed request"),
        BlobProgressRequestStatus::Pending
    );
    assert_eq!(
        store
            .refresh_blob_progress_request(
                request_id,
                CustodySample {
                    tick_ms: 19_010,
                    ..first_sample
                },
                true,
                limits,
            )
            .expect("renewed expiry"),
        BlobProgressRequestStatus::Terminal(BlobProgressTerminalDeclineReason::Expired)
    );
}
