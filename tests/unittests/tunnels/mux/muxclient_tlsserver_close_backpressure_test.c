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
#include "net/tunnel_flow_advanced.h"

static void runMuxClientTlsServerCase(mxb_terminal_cause_t cause, uint8_t flow_control)
{
    const bool credit = flow_control == kMuxCredit;
    testCaseSet(credit ? (cause == kMxbTerminalParentLoss ? "Credit Mux parent loss" : "Credit Mux peer close")
                       : (cause == kMxbTerminalParentLoss ? "Reactive Mux parent loss" : "Reactive Mux peer close"));
    mxb_fixture_t fixture;
    memoryZero(&fixture, sizeof(fixture));
    fixture.credit = credit;

    mxbSetupEnvironment(&fixture);
    mxbTlsServerCreate(&fixture);
    mxbMuxClientCreate(&fixture);
    mxbStart(&fixture);

    const unsigned startup_releases = fixture.wire_resumes;
    mxbTlsServerPauseWire(&fixture);
    mxbRunContinuations();
    mxbRequire(fixture.wire_pauses == startup_releases + 1 && fixture.wire_resumes == startup_releases,
               "TLS wire Pause did not emit exactly one FlowPause");
    mxbRequire(mxbMuxClientChildIsPaused(&fixture) && tunnelConsumerPaused(fixture.tls, fixture.child, false),
               "real TlsServer wire Pause did not synchronously pause the MuxClient child");

    mxbMuxClientFeedParent(&fixture, cause == kMxbTerminalPeerClose);
    mxbRunContinuations();
    if (cause == kMxbTerminalParentLoss)
    {
        mxbMuxClientFinishParent(&fixture);
        mxbRequire(! lineIsAlive(fixture.parent), "MuxClient parent loss left its owned parent alive");
        mxbRequire(mxbLineStateIsZero(fixture.parent, fixture.mux), "MuxClient parent loss retained parent line state");
        twfReleaseObservedLine(fixture.parent);
        fixture.parent = NULL;
    }

    mxbRequire(lineIsAlive(fixture.child), "MuxClient completed the child while the TLS wire was paused");
    // Reactive Mux forwards one frame before TLS holds its input.
    // Credit Mux sees the wire Pause before offering any plaintext.
    const size_t entered = credit ? 0 : kMxbMuxDataLength;
    const size_t queued  = kMxbPlaintextLength - entered;
    mxbRequire(mxbMuxClientChildQueuedBytes(&fixture) == queued,
               "MuxClient lost paused input or passed another frame to TLS");
    const size_t retained_charge = mxbMuxClientChildQueueCharge(&fixture);
    mxbRequire(retained_charge > queued, "MuxClient retained payload without charging its backing allocations");
    mxbRequire(fixture.tls_plaintext_calls == (unsigned) ! credit && fixture.tls_plaintext_bytes == entered &&
                   (credit || tunnelInputHeld(fixture.tls, fixture.child, false)),
               "TlsServer failed to hold the remaining frames during the wire Pause");
    const size_t shaped = mxbTlsServerShapedBytes(&fixture);
    mxbRequire((credit ? ! shaped : shaped > entered) && ! fixture.wire_payload_calls,
               "TlsServer lost the first record batch or wrote through wire pressure");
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
    mxbRunContinuations();

    mxbRequire(lineIsAlive(fixture.child), "MuxClient/TlsServer drained all pressure in the first Resume unexpectedly");
    mxbRequire(fixture.tls_plaintext_calls > 0 &&
                   (credit ? fixture.tls_plaintext_bytes < kMxbPlaintextLength
                           : fixture.tls_plaintext_calls < fixture.expected_mux_data_frames),
               "nested TLS shaping Pause did not stop MuxClient during queued DATA");
    mxbRequire(mxbTlsServerProducerPaused(&fixture) && tunnelInputHeld(fixture.tls, fixture.child, false) &&
                   (credit ? mxbMuxClientChildIsPaused(&fixture) : ! lineTunnelIsAttached(fixture.child, fixture.mux)),
               "TlsServer shaping pressure did not stop the child");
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
        mxbReleaseTlsRecords(&fixture);
    }

    mxbRequire(! lineIsAlive(fixture.child), "MuxClient/TlsServer did not complete after deterministic output drains");
    mxbRequire((credit || fixture.tls_plaintext_calls == fixture.expected_mux_data_frames) &&
                   fixture.tls_plaintext_bytes == kMxbPlaintextLength,
               "MuxClient/TlsServer did not accept every MUX Data frame exactly once");
    mxbRequire(fixture.child_owner_finish_calls == 1 && fixture.wire_finish_calls == 1,
               "the true MuxClient child owner did not finish and destroy exactly once");
    mxbRequire(fixture.decrypted_at_finish == kMxbPlaintextLength,
               "TlsServer Finish reached the child owner before all plaintext was decrypted");
    mxbRequire(mxbLineStateIsZero(fixture.child, fixture.mux) && mxbLineStateIsZero(fixture.child, fixture.tls),
               "MuxClient/TlsServer child state survived terminal completion");
    mxbRequire((uint32_t) atomicLoadU32Relaxed(&fixture.child->allocation_refs) == 1,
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
    mxbRequire(credit || (fixture.wire_resumes == startup_releases && ! fixture.saw_close),
               "retired Reactive CID sent wire feedback");
    if (credit)
        mxbFinishCredit(&fixture);

    twfReleaseObservedLine(fixture.child);
    fixture.child = NULL;
    mxbMuxClientDestroy(&fixture);
    mxbTlsDestroy(&fixture);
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
