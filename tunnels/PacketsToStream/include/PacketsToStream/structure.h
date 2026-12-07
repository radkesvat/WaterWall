#pragma once

#include "Ipv4StreamCodec/input.h"
#include "wwapi.h"

typedef enum packetstostream_packet_validation_level_e
{
    kPacketsToStreamPacketValidationNone = 0,
    kPacketsToStreamPacketValidationLoose,
    kPacketsToStreamPacketValidationHard
} packetstostream_packet_validation_level_t;

typedef enum packetstostream_recreation_e
{
    kPacketsToStreamRecreationIdle,
    kPacketsToStreamRecreationQueued,
    kPacketsToStreamRecreationRetryArmed
} packetstostream_recreation_t;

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
    line_t         *line;             // Pointer to the line associated with this state
    buffer_stream_t read_stream;      // Stream for reading data packets
    ipv4stream_input_t read_input;       // Serializes and bounds nested deliveries
    uint64_t           ping_sent_at_us;  // On packet lines: monotonic timestamp of the last ping in flight
    uint64_t           pong_deadline_us; // On packet lines: monotonic pong deadline
    bool            paused;           // Indicates if the line is paused, dropping packets
    bool            awaiting_pong;    // On packet lines: whether a ping is in flight
    packetstostream_recreation_t recreation;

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

void packetstostreamTunnelUpStreamInit(tunnel_t *t, line_t *l);
void packetstostreamTunnelUpStreamEst(tunnel_t *t, line_t *l);
void packetstostreamTunnelUpStreamFinish(tunnel_t *t, line_t *l);
void packetstostreamTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void packetstostreamTunnelUpStreamPause(tunnel_t *t, line_t *l);
void packetstostreamTunnelUpStreamResume(tunnel_t *t, line_t *l);

void packetstostreamTunnelDownStreamInit(tunnel_t *t, line_t *l);
void packetstostreamTunnelDownStreamEst(tunnel_t *t, line_t *l);
void packetstostreamTunnelDownStreamFinish(tunnel_t *t, line_t *l);
void packetstostreamTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
void packetstostreamTunnelDownStreamPause(tunnel_t *t, line_t *l);
void packetstostreamTunnelDownStreamResume(tunnel_t *t, line_t *l);

void packetstostreamLinestateInitialize(packetstostream_lstate_t *ls, buffer_pool_t *pool);
void packetstostreamLinestateDestroy(packetstostream_lstate_t *ls);

bool packetstostreamTryReadIPv4Packet(buffer_stream_t *stream, sbuf_t **packet_out);
bool packetstostreamIsForwardableIpv4Packet(const sbuf_t *packet);
bool packetstostreamFrameMatchesFillByte(const sbuf_t *packet, uint8_t fill_byte);
bool packetstostreamValidatePacket(packetstostream_packet_validation_level_t level, sbuf_t *packet,
                                   const char *direction);
void packetstostreamForwardDecodedPacket(tunnel_t *t, line_t *stream_line, sbuf_t *packet);
void packetstostreamRecreateOutputLineTask(tunnel_t *t, line_t *packet_line);
void packetstostreamHeartbeatTimerCallback(wtimer_t *timer);
void packetstostreamTimeoutTimerCallback(wtimer_t *timer);
void packetstostreamScheduleRecreateOutputLine(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls);
void packetstostreamResetOutputLineState(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls);
void packetstostreamCloseOutputLineAndScheduleRecreate(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls);
// created is true only when this call's newly initialized stream remains attached.
// The caller must settle any current packet/ping before resuming the packet source.
line_t *packetstostreamEnsureOutputLine(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls, bool *created);
void    packetstostreamResumePacketSource(tunnel_t *t, line_t *packet_line, packetstostream_lstate_t *ls,
                                          line_t *stream_line);
