#include <steam/steamnetworkingsockets.h>

namespace SteamNetworkingSocketsLib
{
// Native diagnostic emitter in the pinned GNS static library.
void ReallySpewTypeFmt(int type, const char *format, ...);
} // namespace SteamNetworkingSocketsLib

static void emitNativeDiagnostics()
{
    SteamNetworkingSocketsLib::ReallySpewTypeFmt(k_ESteamNetworkingSocketsDebugOutputType_Warning,
                                                 "native GNS fixture warning");
    SteamNetworkingSocketsLib::ReallySpewTypeFmt(k_ESteamNetworkingSocketsDebugOutputType_Error,
                                                 "native GNS fixture error");
}

extern "C" void gnsTestEnableStartupDiagnostics(bool enabled)
{
    SteamNetworkingSockets_SetServiceThreadInitCallback(enabled ? emitNativeDiagnostics : nullptr);
}
