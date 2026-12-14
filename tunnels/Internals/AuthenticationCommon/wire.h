#pragma once

/* Shared producer/client wire geometry and operation numbers. One request starts
 * a complete image or resumes a previously installed policy revision. */
enum
{
    kAuthenticationMessageHeaderSize          = 4,
    kAuthenticationSessionTokenSize           = 64,
    kAuthenticationRevisionHeaderSize         = 16,
    kAuthenticationRequestEnvelopeHeaderSize  = kAuthenticationMessageHeaderSize + kAuthenticationSessionTokenSize,
    kAuthenticationResponseEnvelopeHeaderSize = kAuthenticationMessageHeaderSize + kAuthenticationRevisionHeaderSize,
    kAuthenticationCorrelationIdSize          = 4,
    kAuthenticationRequestHeaderSize          = 1 + kAuthenticationCorrelationIdSize + 4,
    kAuthenticationResponseHeaderSize         = 1 + kAuthenticationCorrelationIdSize + 4,
    kAuthenticationMaxMessagePayload          = 16U * 1024U * 1024U,
    kAuthenticationMaxRequestData             = 16U * 1024U * 1024U,
    kAuthenticationMaxResponsePayload         = 16U * 1024U * 1024U,
    kAuthenticationMaxFramesPerEnvelope       = 64,
    kAuthenticationMaxBatchEntries            = 4096,

    kAuthenticationRequestTypePing                  = 1,
    kAuthenticationRequestTypeGetUserBySHA256Hex    = 2,
    kAuthenticationRequestTypeGetUserBySHA256Base64 = 3,
    kAuthenticationRequestTypeGetUserBySHA256       = 4,
    kAuthenticationRequestTypeGetUserByPassword     = 5,
    kAuthenticationRequestTypeAddNewUser            = 6,
    kAuthenticationRequestTypeUpdateUser            = 7,
    kAuthenticationRequestTypeGetUsersPage          = 9,
    kAuthenticationRequestTypeGetAllUsers           = kAuthenticationRequestTypeGetUsersPage,
    kAuthenticationRequestTypeAuthenticate          = 10,
    kAuthenticationRequestTypePushUserStats         = 11,
    kAuthenticationRequestTypeGetUserBySHA224Hex    = 12,
    kAuthenticationRequestTypeGetUserBySHA224Base64 = 13,
    kAuthenticationRequestTypeGetUserBySHA224       = 14,
    kAuthenticationRequestTypeLive                  = 15,
    kAuthenticationRequestTypeInstalled             = 16,

    kAuthenticationResponseTypeOk      = 0,
    kAuthenticationResponseTypeError   = 0xFF,
    kAuthenticationResponseTypePong    = 1,
    kAuthenticationResponseTypeUser    = 2,
    kAuthenticationResponseTypeUsers   = 3,
    kAuthenticationResponseTypeSession = 4,
    kAuthenticationResponseTypePolicy  = 5,
    kAuthenticationResponseTypeResumed = 6,

    /* Token, epoch and lineage in hex, opaque run id, version, flags,
     * accounting ms (BE64), grid interval ms (BE32). */
    kAuthenticationSyncVersion      = 2,
    kAuthenticationSyncSessionBytes = 190,

    kAuthenticationUsersPageTargetBytes = 256U * 1024U,
    kAuthenticationUsersPageMaxUsers    = 128U,
    kAuthenticationDefaultSyncMaxUsers  = 100000U,
    kAuthenticationLiveMaxPartBytes      = 1024U * 1024U,
    kAuthenticationLiveMaxRows           = 100000U,
    kAuthenticationLiveMinIntervalMs     = 50U,
    kAuthenticationLiveMaxIntervalMs     = 60000U,
    kAuthenticationLiveDefaultIntervalMs = 500U,
    kAuthenticationDefaultSyncMaxBytes  = 268435456U
};
