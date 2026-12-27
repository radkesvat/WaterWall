#pragma once
#include "wwapi.h"

tunnel_t   *authTestPeerCreate(void);
void        authTestPeerEnableSync(tunnel_t *t);
void        authTestPeerLimitPolicy(tunnel_t *t, size_t records);
void        authTestPeerExpectPolicy(tunnel_t *t, uint64_t gaps, uint64_t resumes, bool staging);
void        authTestPeerEnableCompression(tunnel_t *server);
bool        authTestPeerBulkAllowed(tunnel_t *server, line_t *line, const sbuf_t *message);
void        authTestPeerDestroy(tunnel_t *server);
bool        authTestPeerOutputPending(tunnel_t *server, line_t *line);
user_stat_t authTestPeerStats(tunnel_t *server, uint64_t id);
uint64_t    authTestPeerFirstUse(tunnel_t *server);
void        authTestPeerTickPolicy(tunnel_t *server);
void        authTestPeerExpireSessions(tunnel_t *server);
void        authTestPeerInputRetention(tunnel_t *server, line_t *line, size_t *bytes, size_t *charge, size_t *entries);
void        authTestPeerLoseEpoch(tunnel_t *server, unsigned client);
void        authTestPeerPassword(tunnel_t *server);
void        authTestPeerPopulate(tunnel_t *server, unsigned count);
void        authTestPeerRemoveUser(tunnel_t *server);
uint64_t    authTestPeerSequence(tunnel_t *server, unsigned client);
void        authTestPeerCredentials(tunnel_t *server, unsigned client, uint8_t token[64], char epoch[65]);
size_t      authTestPeerPadUsersResponse(tunnel_t *server, line_t *line, size_t json_length);
void        authTestPeerPermissions(tunnel_t *server, unsigned client, bool user_write, bool stats_push);
void        authTestPeerSetUser(tunnel_t *server, uint64_t id, const user_update_t *update);
cJSON      *authTestPeerUserJson(tunnel_t *server, uint64_t id);
char       *authTestPeerSnapshot(tunnel_t *server);
void        authTestPeerInsertUser(tunnel_t *server, uint64_t id, const char *password);
cJSON      *authTestPeerApi(tunnel_t *server, const char *operation, const char *body, enum api_result_e expected);
void        authTestPeerSetConfigRevision(tunnel_t *server, uint64_t revision);
tunnel_t   *authTestControllerCreate(tunnel_t *auth);
line_t     *authTestControllerOpen(tunnel_t *controller);
void        authTestControllerPayload(tunnel_t *controller, line_t *line);
void        authTestControllerSweep(tunnel_t *controller);
void        authTestControllerWatchPolicy(tunnel_t *controller);
void        authTestControllerDestroy(tunnel_t *controller);

void authTestControllerBandwidthCases(tunnel_t *auth, void (*advance)(unsigned));
void authTestControllerUploadCases(tunnel_t *auth, void (*advance)(unsigned));
void authTestControllerHoldUpload(tunnel_t *auth, bool watch_policy);
void authTestControllerCheckUploadCutoff(bool sweep);
void authTestControllerEndUpload(void);
void authTestControllerMultiplierCases(tunnel_t *auth, void (*advance)(unsigned), uint32_t scale);

void authTestControllerUpdateUser(tunnel_t *auth, const user_update_t *update);
void authTestControllerCheckReleased(tunnel_t *auth);
