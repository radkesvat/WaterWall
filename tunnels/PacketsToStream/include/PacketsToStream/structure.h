#pragma once

#include "Ipv4StreamCodec/input.h"
#include "wwapi.h"

typedef enum packetstostream_packet_validation_level_e
{
    kPacketsToStreamPacketValidationNone = 0,
    kPacketsToStreamPacketValidationLoose,
    kPacketsToStreamPacketValidationHard
} packetstostream_packet_validation_level_t;

typedef struct packetstostream_tstate_s
{
    wtimer_t                                **worker_timers;
    wtimer_t                                **worker_timeout_timers;
    uint32_t                                  interval_ms;
    uint32_t                                  tolerance_ms;
    packetstostream_packet_validation_level_t packet_validation_level;
    uint8_t                                   transport_offer;
    bool                                      sensitive_mode;
} packetstostream_tstate_t;

typedef struct packetstostream_lstate_s
{
    line_t                *line;             // Pointer to the line associated with this state
    buffer_stream_t        read_stream;      // Stream for reading data packets
    ipv4stream_input_t     read_input;       // Serializes and bounds nested deliveries
    uint64_t               ping_sent_at_us;  // On packet lines: monotonic timestamp of the last ping in flight
    uint64_t               pong_deadline_us; // On packet lines: monotonic pong deadline
    bool                   paused;           // Indicates if the line is paused, dropping packets
    bool                   awaiting_pong;    // On packet lines: whether a ping is in flight
    bool                   recreation_queued;
    wloop_deferred_t       recreate_retry;
    tunnel_feedback_wait_t resume_feedback;

} packetstostream_lstate_t;

enum
{
    kTunnelStateSize             = sizeof(packetstostream_tstate_t),
    kLineStateSize               = sizeof(packetstostream_lstate_t),
    kSensitivePayloadSize        = 5,
    kHeartbeatPacketSize         = IP_HLEN + kSensitivePayloadSize, // synthetic IPv4 heartbeat packet length
    kHeartbeatProtocol           = 0xFD, // RFC 3692 experimentation protocol used to tag heartbeat packets
    kResyncScanWindow            = 256,  // bytes inspected while re-synchronizing after garbage
    kSensitivePingByte           = 0xFF,
    kSensitivePongByte           = 0xDD,
    kSensitiveDefaultIntervalMs  = 50,
    kSensitiveDefaultToleranceMs = 150
};

WW_EXPORT void         packetstostreamTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context);
WW_EXPORT tunnel_t    *packetstostreamTunnelCreate(node_t *node);
WW_EXPORT api_result_t packetstostreamTunnelApi(tunnel_t *instance, sbuf_t *message);

void packetstostreamTunnelOnStart(tunnel_t *t);
void packetstostreamTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);
void packetstostreamTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context);

void packetstostreamTunnelUpstreamInit(tunnel_t *t, line_t *l);
void packetstostreamTunnelUpstreamEst(tunnel_t *t, line_t *l);
void packetstostreamTunnelUpstreamFinish(tunnel_t *t, line_t *l);
void packetstostreamTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void packetstostreamTunnelUpstreamPause(tunnel_t *t, line_t *l);
void packetstostreamTunnelUpstreamResume(tunnel_t *t, line_t *l);

void packetstostreamTunnelDownstreamInit(tunnel_t *t, line_t *l);
void packetstostreamTunnelDownstreamEst(tunnel_t *t, line_t *l);
void packetstostreamTunnelDownstreamFinish(tunnel_t *t, line_t *l);
void packetstostreamTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void packetstostreamTunnelDownstreamPause(tunnel_t *t, line_t *l);
void packetstostreamTunnelDownstreamResume(tunnel_t *t, line_t *l);

void packetstostreamLinestateInitialize(packetstostream_lstate_t *ls, buffer_pool_t *pool);
void packetstostreamLinestateDestroy(packetstostream_lstate_t *ls);

bool packetstostreamTryReadIPv4Packet(buffer_stream_t *stream, sbuf_t **packet_out);
bool packetstostreamIsForwardableIpv4Packet(const sbuf_t *packet);
bool packetstostreamFrameMatchesFillByte(const sbuf_t *packet, uint8_t fill_byte);
bool packetstostreamValidatePacket(packetstostream_packet_validation_level_t level, sbuf_t *packet,
                                   const char *direction);
void packetstostreamHeartbeatTimerCallback(wtimer_t *timer);
void packetstostreamTimeoutTimerCallback(wtimer_t *timer);
void packetstostreamOpenOutputLine(tunnel_t *t, line_t *packet_line);
void packetstostreamScheduleRecreateOutputLine(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls);
void packetstostreamResetOutputLineState(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls);
void packetstostreamRetireOutputLine(tunnel_t *t, line_t *stream_line, line_cleanup_reason_t reason);
void packetstostreamCloseOutputLineAndScheduleRecreate(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls);
// created means the new stream is attached. Its Init can still be queued.
// The caller must settle any current packet/ping before resuming the packet source.
line_t *packetstostreamEnsureOutputLine(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls, bool *created);
void    packetstostreamResumePacketSource(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls);
