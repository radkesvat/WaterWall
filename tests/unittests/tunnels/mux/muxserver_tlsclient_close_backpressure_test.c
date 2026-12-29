/*
 * Covers: muxserver tlsclient close backpressure; the explicit inputs, callbacks and expected results
 * below define this suite.
 * Setup: The included implementation/API and the deterministic inputs shown below; no integration
 * topology is implied.
 * Cases: runMuxServerTlsClientCase
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.muxserver_tlsclient_close_backpressure_unit
 */
#include "MuxCommon/mux_settings.h"
#include "mux_tls_close_backpressure_fixture.h"
#include "net/tunnel_flow_advanced.h"

static void runMuxServerTlsClientCase(mxb_terminal_cause_t cause, uint8_t flow_control)
{
    const bool credit = flow_control == kMuxCredit;
    testCaseSet(credit ? (cause == kMxbTerminalParentLoss ? "Credit Mux parent loss" : "Credit Mux peer close")
                       : (cause == kMxbTerminalParentLoss ? "Reactive Mux parent loss" : "Reactive Mux peer close"));
    mxb_fixture_t fixture;
    memoryZero(&fixture, sizeof(fixture));
    fixture.credit = credit;

    mxbSetupEnvironment(&fixture);
    mxbTlsClientCreate(&fixture);
    mxbMuxServerCreate(&fixture);
    mxbStart(&fixture);

    const unsigned startup_releases = fixture.wire_resumes;
    mxbTlsClientPauseWire(&fixture);
    mxbRunContinuations();
    mxbRequire(fixture.wire_pauses == startup_releases + 1 && fixture.wire_resumes == startup_releases,
               "TLS wire Pause did not emit exactly one FlowPause");
    mxbRequire(mxbMuxServerChildIsPaused(&fixture) && tunnelConsumerPaused(fixture.tls, fixture.child, true),
               "real TlsClient wire Pause did not synchronously pause the MuxServer child");

    mxbMuxServerFeedParent(&fixture, cause == kMxbTerminalPeerClose);
    mxbRunContinuations();
    if (cause == kMxbTerminalParentLoss)
    {
        mxbMuxServerFinishParent(&fixture);
        mxbRequire(! lineIsAlive(fixture.parent), "carrier survived both owner and server retirement");
        mxbRequire(mxbLineStateIsZero(fixture.parent, fixture.mux),
                   "MuxServer parent loss retained borrowed parent state");
        twfReleaseObservedLine(fixture.parent);
        fixture.parent = NULL;
    }

    mxbRequire(lineIsAlive(fixture.child), "MuxServer completed its owned child while the TLS wire was paused");
    // Reactive Mux forwards one frame before TLS holds its input.
    // Credit Mux sees the wire Pause before offering any plaintext.
    const size_t entered = credit ? 0 : kMxbMuxDataLength;
    const size_t queued  = kMxbPlaintextLength - entered;
    mxbRequire(mxbMuxServerChildQueuedBytes(&fixture) == queued,
               "MuxServer lost paused input or passed another frame to TLS");
    const size_t retained_charge = mxbMuxServerChildQueueCharge(&fixture);
    mxbRequire(retained_charge > queued, "MuxServer retained payload without charging its backing allocations");
    mxbRequire(fixture.tls_plaintext_calls == (unsigned) ! credit && fixture.tls_plaintext_bytes == entered &&
                   (credit || tunnelInputHeld(fixture.tls, fixture.child, true)),
               "TlsClient failed to hold the remaining frames during the wire Pause");
    const size_t shaped = mxbTlsClientShapedBytes(&fixture);
    mxbRequire((credit ? ! shaped : shaped > entered) && ! fixture.wire_payload_calls,
               "TlsClient lost the first record batch or wrote through wire pressure");
    mxbRequire(fixture.wire_finish_calls == 0 && lineIsAlive(fixture.child),
               "MuxServer/TlsClient sent Finish before the empty-and-unpaused barrier");

    if (cause == kMxbTerminalPeerClose)
    {
        mxbRequire(mxbMuxServerChildIsPeerDraining(&fixture),
                   "MuxServer did not hold the producer while draining a peer Close");
        mxbRequire(mxbMuxServerParentQueueCharge(&fixture) == retained_charge,
                   "MuxServer peer Close lost exact parent queue-charge accounting");
    }
    else
    {
        mxbRequire(mxbMuxServerChildIsParentGoneDraining(&fixture) && mxbMuxServerChildHasNoParent(&fixture),
                   "MuxServer parent loss did not publish a pointer-free detached drain");
        mxbRequire(mxbMuxServerDetachedChildren(&fixture) == 1 &&
                       mxbMuxServerDetachedCharge(&fixture) == retained_charge &&
                       mxbMuxServerDetachedHeadIsChild(&fixture),
                   "MuxServer parent loss published incorrect owner-registry accounting");
    }

    mxbTlsClientResumeWire(&fixture);
    mxbRunContinuations();

    mxbRequire(lineIsAlive(fixture.child), "MuxServer/TlsClient drained all pressure in the first Resume unexpectedly");
    mxbRequire(fixture.tls_plaintext_calls > 0 &&
                   (credit ? fixture.tls_plaintext_bytes < kMxbPlaintextLength
                           : fixture.tls_plaintext_calls < fixture.expected_mux_data_frames),
               "nested TLS shaping Pause did not stop MuxServer during queued DATA");
    mxbRequire(mxbTlsClientProducerPaused(&fixture) && tunnelInputHeld(fixture.tls, fixture.child, true) &&
                   (credit ? mxbMuxServerChildIsPaused(&fixture) : ! lineTunnelIsAttached(fixture.child, fixture.mux)),
               "TlsClient shaping pressure did not stop the child");
    mxbRequire(mxbMuxServerChildQueuedBytes(&fixture) > 0, "MuxServer popped a second tranche after nested TLS Pause");
    if (cause == kMxbTerminalPeerClose)
    {
        mxbRequire(mxbMuxServerParentQueueCharge(&fixture) == mxbMuxServerChildQueueCharge(&fixture),
                   "MuxServer attached partial drain unbalanced child and parent charge");
    }
    else
    {
        mxbRequire(mxbMuxServerDetachedCharge(&fixture) == mxbMuxServerChildQueueCharge(&fixture),
                   "MuxServer detached partial drain unbalanced child and registry charge");
    }
    mxbRequire(fixture.wire_payload_calls == 0,
               "delayed TlsClient shaping output reached the peer before explicit ready-output driving");

    for (uint32_t attempt = 0; attempt < kMxbMaximumDriveAttempts && lineIsAlive(fixture.child); ++attempt)
    {
        mxbReleaseTlsRecords(&fixture);
    }

    mxbRequire(! lineIsAlive(fixture.child), "MuxServer/TlsClient did not complete after deterministic output drains");
    mxbRequire((credit || fixture.tls_plaintext_calls == fixture.expected_mux_data_frames) &&
                   fixture.tls_plaintext_bytes == kMxbPlaintextLength,
               "MuxServer/TlsClient did not accept every MUX Data frame exactly once");
    mxbRequire(fixture.wire_finish_calls == 1,
               "TlsClient did not finish its wire side exactly once before owned-child destruction");
    mxbRequire(fixture.decrypted_at_finish == kMxbPlaintextLength,
               "TlsClient Finish reached the wire before all plaintext was decrypted");
    mxbRequire(mxbLineStateIsZero(fixture.child, fixture.mux) && mxbLineStateIsZero(fixture.child, fixture.tls),
               "MuxServer/TlsClient child state survived terminal completion");
    mxbRequire((uint32_t) atomicLoadU32Relaxed(&fixture.child->allocation_refs) == 1,
               "MuxServer did not destroy its owned child exactly once");
    if (cause == kMxbTerminalPeerClose)
    {
        mxbRequire(mxbMuxServerParentQueueCharge(&fixture) == 0,
                   "MuxServer peer-close completion retained parent queue charge");
    }
    else
    {
        mxbRequire(mxbMuxServerDetachedChildren(&fixture) == 0 && mxbMuxServerDetachedCharge(&fixture) == 0,
                   "MuxServer detached registry survived terminal completion");
    }
    mxbRequirePlaintext(&fixture);
    mxbRequire(credit || (fixture.wire_resumes == startup_releases && ! fixture.saw_close),
               "retired Reactive CID sent wire feedback");
    if (credit)
        mxbFinishCredit(&fixture);

    twfReleaseObservedLine(fixture.child);
    fixture.child = NULL;
    mxbMuxServerDestroy(&fixture);
    mxbTlsDestroy(&fixture);
    mxbTeardownEnvironment(&fixture);
}

int main(void)
{
    mxbRequire(globalstateInitializeSecureRandom(), "secure random provider initialization failed");
    mxbRequire(frandGlobalInit(), "fast random global initialization failed");
    frandInit();
    runMuxServerTlsClientCase(kMxbTerminalPeerClose, kMuxReactive);
    runMuxServerTlsClientCase(kMxbTerminalParentLoss, kMuxReactive);
    runMuxServerTlsClientCase(kMxbTerminalPeerClose, kMuxCredit);
    runMuxServerTlsClientCase(kMxbTerminalParentLoss, kMuxCredit);
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    printf("muxserver_tlsclient_close_backpressure_test: all cases passed\n");
    return 0;
}
