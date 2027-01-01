#include "FakeTcpHeaderCommon/faketcpheader_encryption.h"

#include "loggers/network_logger.h"

bool faketcpheaderEncryptionCreate(node_t *child, const node_t *owner, faketcpheader_wire_side_t side)
{
    assert(child && owner && ! child->instance && ! child->type && ! child->node_settings_json);
    assert(side == kFakeTcpHeaderWireClient || side == kFakeTcpHeaderWireServer);
    const char *type       = side == kFakeTcpHeaderWireClient ? "EncryptionClient" : "EncryptionServer";
    node_t      descriptor = nodelibraryLoadByTypeName(type);
    if (descriptor.createHandle == NULL || descriptor.hash_type != calcHashBytes(type, stringLength(type)))
    {
        LOGF("%s: password requires the %s module, which is unavailable", owner->type, type);
        return false;
    }

    /* Registry templates retain their strings. The private child owns its copy. */
    descriptor.type       = stringDuplicate(type);
    const char *password =
        cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(owner->node_settings_json, "password"));
    assert(password && password[0] != '\0');
    cJSON *settings = cJSON_CreateObject();
    cJSON_AddBoolToObject(settings, "packet-mode", true);
    cJSON_AddStringToObject(settings, "algorithm", "xchacha20-poly1305");
    cJSON_AddStringToObject(settings, "password", password);
    nodeConfigureChild(child, descriptor, owner, ".encryption", settings);
    if (! nodemanagerCreateTunnelInstance(child))
    {
        LOGF("%s: failed to construct the packet encryption helper", owner->type);
        return false;
    }
    return true;
}

void faketcpheaderEncryptionDestroy(node_t *child)
{
    cJSON *settings = child->node_settings_json;
    nodeDestroyChild(child);
    char *password = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(settings, "password"));
    if (password)
        memorySecureZero(password, stringLength(password));
    cJSON_Delete(settings);
}
