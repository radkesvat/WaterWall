/*
 * Covers: muxclient tlsserver close backpressure; the explicit inputs, callbacks and expected results
 * below define this suite.
 * Setup: The included implementation/API and the deterministic inputs shown below; no integration
 * topology is implied.
 * Cases: runMuxClientTlsServerCase
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.muxclient_tlsserver_close_backpressure_unit
 */
#include "MuxCommon/mux_settings.h"
#include "mux_tls_close_backpressure_fixture.h"

static void runMuxClientTlsServerCase(mxb_terminal_cause_t cause, uint8_t flow_control)
{
    const bool credit = flow_control == kMuxCredit;
    testCaseSet(credit ? (cause == kMxbTerminalParentLoss ? "Credit Mux parent loss" : "Credit Mux peer close")
                       : (cause == kMxbTerminalParentLoss ? "Reactive Mux parent loss" : "Reactive Mux peer close"));
    mxb_fixture_t fixture;
    memoryZero(&fixture, sizeof(fixture));
    fixture.credit = credit;

    mxbTlsServerCreate(&fixture);
    mxbMuxClientCreate(&fixture);
    tunnelBind(fixture.tls, fixture.mux);

    fixture.tls->lstate_offset          = 0;
    fixture.mux->lstate_offset          = fixture.tls->lstate_size;
    const uint32_t combined_lstate_size = fixture.tls->lstate_size + fixture.mux->lstate_size;
    mxbSetupEnvironment(&fixture, combined_lstate_size);

    if (credit)
        mxbStartCredit(&fixture, true, mxbTlsServerInitializeLine);
    else
    {
        fixture.parent = mxbCreateLine(&fixture);
        fixture.child  = mxbCreateLine(&fixture);
        lineRef(fixture.child);
        mxbMuxClientInitializeLines(&fixture);
        mxbTlsServerInitializeLine(&fixture);
    }

    mxbTlsServerPauseWire(&fixture);
    mxbRequire(mxbMuxClientChildIsPaused(&fixture),
               "real TlsServer wire Pause did not synchronously pause the MuxClient child");

    mxbMuxClientFeedParent(&fixture, cause == kMxbTerminalPeerClose);
    mxbRunCreditContinuations(&fixture);
    if (cause == kMxbTerminalParentLoss)
    {
        if (! credit)
            lineRef(fixture.parent);
        mxbMuxClientFinishParent(&fixture);
        mxbRequire(! lineIsAlive(fixture.parent), "MuxClient parent loss left its owned parent alive");
        mxbRequire(mxbLineStateIsZero(fixture.parent, fixture.mux), "MuxClient parent loss retained parent line state");
        lineUnref(fixture.parent);
        fixture.parent = NULL;
    }

    mxbRequire(lineIsAlive(fixture.child), "MuxClient completed the child while the TLS wire was paused");
    mxbRequire(mxbMuxClientChildQueuedBytes(&fixture) == kMxbPlaintextLength,
               "MuxClient did not retain every paused child byte");
    const size_t retained_charge = mxbMuxClientChildQueueCharge(&fixture);
    mxbRequire(retained_charge > kMxbPlaintextLength,
               "MuxClient retained payload without charging its backing allocations");
    mxbRequire(fixture.tls_plaintext_calls == 0 && fixture.tls_plaintext_bytes == 0,
               "MuxClient sent retained plaintext into TlsServer before wire Resume");
    mxbRequire(mxbTlsServerShapedBytes(&fixture) == 0 && fixture.wire_payload_calls == 0,
               "retained MuxClient bytes grew TlsServer shaped output before Resume");
    mxbRequire(fixture.child_owner_finish_calls == 0 && lineIsAlive(fixture.child),
               "MuxClient/TlsServer sent Finish before the empty-and-unpaused barrier");

    if (cause == kMxbTerminalPeerClose)
    {
        mxbRequire(mxbMuxClientChildIsPeerDraining(&fixture),
                   "MuxClient did not hold the producer while draining a peer Close");
        mxbRequire(mxbMuxClientParentQueueCharge(&fixture) == retained_charge,
                   "MuxClient peer Close lost exact parent queue-charge accounting");
    }
    else
    {
        mxbRequire(mxbMuxClientChildIsParentGoneDraining(&fixture) && mxbMuxClientChildHasNoParent(&fixture),
                   "MuxClient parent loss did not publish a pointer-free detached drain");
        mxbRequire(mxbMuxClientDetachedChildren(&fixture) == 1 &&
                       mxbMuxClientDetachedCharge(&fixture) == retained_charge,
                   "MuxClient parent loss published incorrect detached accounting");
    }

    mxbTlsServerResumeWire(&fixture);
    mxbRunCreditContinuations(&fixture);

    mxbRequire(lineIsAlive(fixture.child), "MuxClient/TlsServer drained all pressure in the first Resume unexpectedly");
    mxbRequire(fixture.tls_plaintext_calls > 0 &&
                   (credit ? fixture.tls_plaintext_bytes < kMxbPlaintextLength
                           : fixture.tls_plaintext_calls < fixture.expected_mux_data_frames),
               "nested TLS shaping Pause did not stop MuxClient during queued DATA");
    mxbRequire(mxbTlsServerProducerPaused(&fixture) && mxbMuxClientChildIsPaused(&fixture),
               "TlsServer high-water Pause was not retained by MuxClient");
    mxbRequire(mxbMuxClientChildQueuedBytes(&fixture) > 0, "MuxClient popped a second tranche after nested TLS Pause");
    if (cause == kMxbTerminalPeerClose)
    {
        mxbRequire(mxbMuxClientParentQueueCharge(&fixture) == mxbMuxClientChildQueueCharge(&fixture),
                   "MuxClient attached partial drain unbalanced child and parent charge");
    }
    else
    {
        mxbRequire(mxbMuxClientDetachedCharge(&fixture) == mxbMuxClientChildQueueCharge(&fixture),
                   "MuxClient detached partial drain unbalanced child and worker charge");
    }
    mxbRequire(fixture.wire_payload_calls == 0,
               "delayed TlsServer shaping output reached the peer before explicit ready-output driving");

    for (uint32_t attempt = 0; attempt < kMxbMaximumDriveAttempts && lineIsAlive(fixture.child); ++attempt)
    {
        discard mxbTlsServerForceReadyOutput(&fixture);
        mxbRunCreditContinuations(&fixture);
    }

    mxbRequire(! lineIsAlive(fixture.child), "MuxClient/TlsServer did not complete after deterministic output drains");
    mxbRequire((credit || fixture.tls_plaintext_calls == fixture.expected_mux_data_frames) &&
                   fixture.tls_plaintext_bytes == kMxbPlaintextLength,
               "MuxClient/TlsServer did not accept every MUX Data frame exactly once");
    mxbRequire(fixture.child_owner_finish_calls == 1 && fixture.child_owner_destroyed && fixture.wire_finish_calls == 1,
               "the true MuxClient child owner did not finish and destroy exactly once");
    mxbRequire(fixture.decrypted_at_finish == kMxbPlaintextLength,
               "TlsServer Finish reached the child owner before all plaintext was decrypted");
    mxbRequire(mxbLineStateIsZero(fixture.child, fixture.mux) && mxbLineStateIsZero(fixture.child, fixture.tls),
               "MuxClient/TlsServer child state survived terminal completion");
    mxbRequire((uint32_t) atomicLoadU32Relaxed(&fixture.child->refc) == 1,
               "MuxClient borrowed-child completion changed the outer reference count incorrectly");
    if (cause == kMxbTerminalPeerClose)
    {
        mxbRequire(mxbMuxClientParentQueueCharge(&fixture) == 0,
                   "MuxClient peer-close completion retained parent queue charge");
    }
    else
    {
        mxbRequire(mxbMuxClientDetachedChildren(&fixture) == 0 && mxbMuxClientDetachedCharge(&fixture) == 0,
                   "MuxClient detached accounting survived terminal completion");
    }
    mxbRequirePlaintext(&fixture);
    if (credit)
        mxbFinishCredit(&fixture);

    lineUnref(fixture.child);
    fixture.child = NULL;
    mxbMuxClientDestroy(&fixture);
    mxbTlsServerDestroy(&fixture);
    mxbTeardownEnvironment(&fixture);
}

int main(void)
{
    mxbRequire(globalstateInitializeSecureRandom(), "secure random provider initialization failed");
    mxbRequire(frandGlobalInit(), "fast random global initialization failed");
    frandInit();
    mxbRequire(wCryptoGlobalInit() == kWCryptoOk, "OpenSSL global initialization failed");
    runMuxClientTlsServerCase(kMxbTerminalPeerClose, kMuxReactive);
    runMuxClientTlsServerCase(kMxbTerminalParentLoss, kMuxReactive);
    runMuxClientTlsServerCase(kMxbTerminalPeerClose, kMuxCredit);
    runMuxClientTlsServerCase(kMxbTerminalParentLoss, kMuxCredit);
    wCryptoGlobalCleanup();
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    printf("muxclient_tlsserver_close_backpressure_test: all cases passed\n");
    return 0;
}
