#include "imported_tunnels.h"
#include "loggers/core_logger.h"
#include "node_builder/input_hints.h"
#include "wwapi.h"

#if defined(__MINGW32__) && defined(__GNUC__) && ! defined(__clang__)
#define IMPORTED_TUNNEL_REGISTRATION_BOUNDARY __attribute__((noinline))
#else
#define IMPORTED_TUNNEL_REGISTRATION_BOUNDARY
#endif

/*
 * Keep MinGW GCC's LTO from folding every node getter into one enormous
 * loadImportedTunnelsIntoCore() stack frame. GCC 15+ otherwise emits a Windows
 * x64 SEH prologue whose offsets no longer fit the unwind encoding.
 */
static IMPORTED_TUNNEL_REGISTRATION_BOUNDARY void registerImportedTunnel(node_t (*getter)(void))
{
    nodelibraryRegister(getter());
}

#define USING(x) registerImportedTunnel(node##x##Get);

#ifdef INCLUDE_TEMPLATE
#include "Template/interface.h"
#endif

#ifdef INCLUDE_TESTER_CLIENT
#include "TesterClient/interface.h"
#endif

#ifdef INCLUDE_TESTER_SERVER
#include "TesterServer/interface.h"
#endif

#ifdef INCLUDE_SPEEDTEST_CLIENT
#include "SpeedTestClient/interface.h"
#endif

#ifdef INCLUDE_SPEEDTEST_SERVER
#include "SpeedTestServer/interface.h"
#endif

#ifdef INCLUDE_AUTHENTICATION_CLIENT
#include "AuthenticationClient/interface.h"
#endif

#ifdef INCLUDE_API_SERVER
#include "APIServer/interface.h"
#endif

#ifdef INCLUDE_AUTHENTICATION_SERVER
#include "AuthenticationServer/interface.h"
#endif

#ifdef INCLUDE_TUN_DEVICE
#include "TunDevice/interface.h"
#endif

#ifdef INCLUDE_PACKET_GENERATOR
#include "PacketGenerator/interface.h"
#endif

#ifdef INCLUDE_PACKET_COUNTER
#include "PacketCounter/interface.h"
#endif

#ifdef INCLUDE_SYN_REPLY
#include "SynReply/interface.h"
#endif

#ifdef INCLUDE_PACKET_TO_CONNECTION
#include "PacketsToConnection/interface.h"
#endif

#ifdef INCLUDE_CONNECTION_TO_PACKETS
#include "ConnectionToPackets/interface.h"
#endif

#ifdef INCLUDE_PACKETS_TO_STREAM
#include "PacketsToStream/interface.h"
#endif

#ifdef INCLUDE_PACKET_SPLIT_STREAM
#include "PacketSplitStream/interface.h"
#endif

#ifdef INCLUDE_STREAM_TO_PACKETS
#include "StreamToPackets/interface.h"
#endif

#ifdef INCLUDE_WIREGUARD_CLIENT
#include "WireGuardClient/interface.h"
#endif
#ifdef INCLUDE_WIREGUARD_SERVER
#include "WireGuardServer/interface.h"
#endif

#ifdef INCLUDE_LAYER3_IP_ROUTING_TABLE
#include "tunnels/layer3/ip/routing_table/ip_routing_table.h"
#endif

#ifdef INCLUDE_IP_OVERRIDER
#include "IpOverrider/interface.h"
#endif

#ifdef INCLUDE_IP_MANIPULATOR
#include "IpManipulator/interface.h"
#endif

#ifdef INCLUDE_FAKE_TCP_HEADER_CLIENT
#include "FakeTcpHeaderClient/interface.h"
#endif

#ifdef INCLUDE_FAKE_TCP_HEADER_SERVER
#include "FakeTcpHeaderServer/interface.h"
#endif

#ifdef INCLUDE_PING_CLIENT
#include "PingClient/interface.h"
#endif

#ifdef INCLUDE_PING_SERVER
#include "PingServer/interface.h"
#endif

#ifdef INCLUDE_PING6_CLIENT
#include "Ping6Client/interface.h"
#endif

#ifdef INCLUDE_PING6_SERVER
#include "Ping6Server/interface.h"
#endif

#ifdef INCLUDE_KEEPALIVE_CLIENT
#include "KeepAliveClient/interface.h"
#endif

#ifdef INCLUDE_KEEPALIVE_SERVER
#include "KeepAliveServer/interface.h"
#endif

#ifdef INCLUDE_CONNECTION_FISHER_CLIENT
#include "ConnectionFisherClient/interface.h"
#endif

#ifdef INCLUDE_CONNECTION_FISHER_SERVER
#include "ConnectionFisherServer/interface.h"
#endif

#ifdef INCLUDE_LAYER3_TCP_MANIPULATOR
#include "tunnels/layer3/tcp/manipulator/tcp_manipulator.h"
#endif

#ifdef INCLUDE_TCP_LISTENER
#include "TcpListener/interface.h"
#endif

#ifdef INCLUDE_UDP_LISTENER
#include "UdpListener/interface.h"
#endif

#ifdef INCLUDE_TCP_UDP_LISTENER
#include "TcpUdpListener/interface.h"
#endif

#ifdef INCLUDE_OPENSSL_SERVER
#include "tunnels/server/openssl/openssl_server.h"
#endif

#ifdef INCLUDE_TLS_CLIENT
#include "TlsClient/interface.h"
#endif

#ifdef INCLUDE_QUIC_CLIENT
#include "QuicClient/interface.h"
#endif

#ifdef INCLUDE_QUIC_SERVER
#include "QuicServer/interface.h"
#endif

#ifdef INCLUDE_TLS_SERVER
#include "TlsServer/interface.h"
#endif

#ifdef INCLUDE_RDP_CLIENT
#include "RdpClient/interface.h"
#endif

#ifdef INCLUDE_RDP_SERVER
#include "RdpServer/interface.h"
#endif

#ifdef INCLUDE_TROJAN_CLIENT
#include "TrojanClient/interface.h"
#endif

#ifdef INCLUDE_VLESS_CLIENT
#include "VlessClient/interface.h"
#endif

#ifdef INCLUDE_TROJAN_SERVER
#include "TrojanServer/interface.h"
#endif

#ifdef INCLUDE_VMESS_SERVER
#include "VmessServer/interface.h"
#endif

#ifdef INCLUDE_VMESS_CLIENT
#include "VmessClient/interface.h"
#endif

#ifdef INCLUDE_VLESS_SERVER
#include "VlessServer/interface.h"
#endif

#ifdef INCLUDE_LOGGER_TUNNEL
#include "LoggerTunnel/interface.h"
#endif

#ifdef INCLUDE_TROJAN_AUTH_SERVER
#include "tunnels/server/trojan/auth/trojan_auth_server.h"
#endif

#ifdef INCLUDE_TROJAN_SOCKS_SERVER
#include "tunnels/server/trojan/socks/trojan_socks_server.h"
#endif

#ifdef INCLUDE_TCPCONNECTOR
#include "TcpConnector/interface.h"
#endif

#ifdef INCLUDE_UDP_CONNECTOR
#include "UdpConnector/interface.h"
#endif

#ifdef INCLUDE_TCP_UDP_CONNECTOR
#include "TcpUdpConnector/interface.h"
#endif

#ifdef INCLUDE_UDP_OVER_TCP_CLIENT
#include "UdpOverTcpClient/interface.h"
#endif

#ifdef INCLUDE_UDP_OVER_TCP_SERVER
#include "UdpOverTcpServer/interface.h"
#endif

#ifdef INCLUDE_FEC_CLIENT
#include "FecClient/interface.h"
#endif

#ifdef INCLUDE_FEC_SERVER
#include "FecServer/interface.h"
#endif

#ifdef INCLUDE_KCP_CLIENT
#include "KcpClient/interface.h"
#endif

#ifdef INCLUDE_KCP_SERVER
#include "KcpServer/interface.h"
#endif

#ifdef INCLUDE_ENET_CLIENT
#include "EnetClient/interface.h"
#endif

#ifdef INCLUDE_ENET_SERVER
#include "EnetServer/interface.h"
#endif

#ifdef INCLUDE_GNS_CLIENT
#include "GnsClient/interface.h"
#endif

#ifdef INCLUDE_GNS_SERVER
#include "GnsServer/interface.h"
#endif

#ifdef INCLUDE_RAWSOCKET
#include "RawSocket/interface.h"
#endif

#ifdef INCLUDE_BRIDGE
#include "Bridge/interface.h"
#endif

#ifdef INCLUDE_SNIFF_ROUTER
#include "SniffRouter/interface.h"
#endif

#ifdef INCLUDE_ROUTER
#include "Router/interface.h"
#endif

#ifdef INCLUDE_WOLFSSL_SERVER
#include "tunnels/server/wolfssl/wolfssl_server.h"
#endif

#ifdef INCLUDE_WOLFSSL_CLIENT
#include "tunnels/client/wolfssl/wolfssl_client.h"
#endif

#ifdef INCLUDE_HTTP_PROXY_CLIENT
#include "HttpProxyClient/interface.h"
#endif

#ifdef INCLUDE_HTTP_PROXY_SERVER
#include "HttpProxyServer/interface.h"
#endif

#ifdef INCLUDE_HTTP_SERVER
#include "HttpServer/interface.h"
#endif

#ifdef INCLUDE_HTTP_CLIENT
#include "HttpClient/interface.h"
#endif

#ifdef INCLUDE_RTMP_CLIENT
#include "RtmpClient/interface.h"
#endif

#ifdef INCLUDE_RTMP_SERVER
#include "RtmpServer/interface.h"
#endif

#ifdef INCLUDE_SOCKS5_CLIENT
#include "Socks5Client/interface.h"
#endif

#ifdef INCLUDE_PROTOBUF_SERVER
#include "tunnels/server/protobuf/protobuf_server.h"
#endif

#ifdef INCLUDE_PROTOBUF_CLIENT
#include "tunnels/client/protobuf/protobuf_client.h"
#endif

#ifdef INCLUDE_REVERSE_SERVER
#include "ReverseServer/interface.h"
#endif

#ifdef INCLUDE_REVERSE_CLIENT
#include "ReverseClient/interface.h"
#endif

#ifdef INCLUDE_HEADER_SERVER
#include "HeaderServer/interface.h"
#endif

#ifdef INCLUDE_HEADER_CLIENT
#include "HeaderClient/interface.h"
#endif

#ifdef INCLUDE_OBFUSCATOR_CLIENT
#include "ObfuscatorClient/interface.h"
#endif

#ifdef INCLUDE_OBFUSCATOR_SERVER
#include "ObfuscatorServer/interface.h"
#endif

#ifdef INCLUDE_ENCRYPTION_CLIENT
#include "EncryptionClient/interface.h"
#endif

#ifdef INCLUDE_ENCRYPTION_SERVER
#include "EncryptionServer/interface.h"
#endif

#ifdef INCLUDE_PRECONNECT_SERVER
#include "PreConnectServer/interface.h"
#endif

#ifdef INCLUDE_PRECONNECT_CLIENT
#include "PreConnectClient/interface.h"
#endif

#ifdef INCLUDE_SOCKS_5_SERVER
#include "Socks5Server/interface.h"
#endif

#ifdef INCLUDE_REALITY_SERVER
#include "RealityServer/interface.h"
#endif

#ifdef INCLUDE_REALITY_CLIENT
#include "RealityClient/interface.h"
#endif

#ifdef INCLUDE_HALFDUPLEX_SERVER
#include "HalfDuplexServer/interface.h"
#endif

#ifdef INCLUDE_HALFDUPLEX_CLIENT
#include "HalfDuplexClient/interface.h"
#endif

#ifdef INCLUDE_CONNECTIONSTRIPE_CLIENT
#include "ConnectionStripeClient/interface.h"
#endif

#ifdef INCLUDE_CONNECTIONSTRIPE_SERVER
#include "ConnectionStripeServer/interface.h"
#endif

#ifdef INCLUDE_BGP4_SERVER
#include "Bgp4Server/interface.h"
#endif

#ifdef INCLUDE_BGP4_CLIENT
#include "Bgp4Client/interface.h"
#endif

#ifdef INCLUDE_MUX_SERVER
#include "MuxServer/interface.h"
#endif

#ifdef INCLUDE_MUX_CLIENT
#include "MuxClient/interface.h"
#endif

#ifdef INCLUDE_DISTURBER
#include "Disturber/interface.h"
#endif

#ifdef INCLUDE_JUNK_DATAGRAM_SENDER
#include "JunkDatagramSender/interface.h"
#endif

#ifdef INCLUDE_BLACKHOLE
#include "BlackHole/interface.h"
#endif

#ifdef INCLUDE_SPEEDLIMIT
#include "SpeedLimit/interface.h"
#endif

#ifdef INCLUDE_SOFT_IP_LIMITER
#include "SoftIpLimiter/interface.h"
#endif

#ifdef INCLUDE_DOMAIN_RESOLVER
#include "DomainResolver/interface.h"
#endif

#ifdef INCLUDE_STREAM_FRAGMENTER
#include "StreamFragmenter/interface.h"
#endif

#ifdef INCLUDE_USER_CONTROLLER
#include "UserController/interface.h"
#endif

ww_startup_result_t loadImportedTunnelsIntoCore(void)
{
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);

    USING(HintConnectionIN);
    USING(HintPacketIN);

#if INCLUDE_TEMPLATE
    USING(Template);
#endif

#ifdef INCLUDE_TESTER_CLIENT
    USING(TesterClient);
#endif

#ifdef INCLUDE_TESTER_SERVER
    USING(TesterServer);
#endif

#ifdef INCLUDE_SPEEDTEST_CLIENT
    USING(SpeedTestClient);
#endif

#ifdef INCLUDE_SPEEDTEST_SERVER
    USING(SpeedTestServer);
#endif

#ifdef INCLUDE_AUTHENTICATION_CLIENT
    USING(AuthenticationClient);
#endif

#ifdef INCLUDE_API_SERVER
    USING(APIServer);
#endif

#ifdef INCLUDE_AUTHENTICATION_SERVER
    USING(AuthenticationServer);
#endif

#ifdef INCLUDE_TUN_DEVICE
    USING(TunDevice);
#endif

#ifdef INCLUDE_PACKET_GENERATOR
    USING(PacketGenerator);
#endif

#ifdef INCLUDE_PACKET_COUNTER
    USING(PacketCounter);
#endif

#ifdef INCLUDE_SYN_REPLY
    USING(SynReply);
#endif

#ifdef INCLUDE_PACKET_TO_CONNECTION
    USING(PacketsToConnection);
#endif

#ifdef INCLUDE_CONNECTION_TO_PACKETS
    USING(ConnectionToPackets);
#endif

#ifdef INCLUDE_PACKETS_TO_STREAM
    USING(PacketsToStream);
#endif

#ifdef INCLUDE_PACKET_SPLIT_STREAM
    USING(PacketSplitStream);
#endif

#ifdef INCLUDE_STREAM_TO_PACKETS
    USING(StreamToPackets);
#endif

#ifdef INCLUDE_WIREGUARD_CLIENT
    USING(WireGuardClient);
#endif
#ifdef INCLUDE_WIREGUARD_SERVER
    USING(WireGuardServer);
#endif

#ifdef INCLUDE_LAYER3_IP_ROUTING_TABLE
    USING(Layer3IpRoutingTable);
#endif

#ifdef INCLUDE_IP_OVERRIDER
    USING(IpOverrider);
#endif

#ifdef INCLUDE_IP_MANIPULATOR
    USING(IpManipulator);
#endif

#ifdef INCLUDE_FAKE_TCP_HEADER_CLIENT
    USING(FakeTcpHeaderClient);
#endif

#ifdef INCLUDE_FAKE_TCP_HEADER_SERVER
    USING(FakeTcpHeaderServer);
#endif

#ifdef INCLUDE_PING_CLIENT
    USING(PingClient);
#endif

#ifdef INCLUDE_PING_SERVER
    USING(PingServer);
#endif

#ifdef INCLUDE_PING6_CLIENT
    USING(Ping6Client);
#endif

#ifdef INCLUDE_PING6_SERVER
    USING(Ping6Server);
#endif

#ifdef INCLUDE_KEEPALIVE_CLIENT
    USING(KeepAliveClient);
#endif

#ifdef INCLUDE_KEEPALIVE_SERVER
    USING(KeepAliveServer);
#endif

#ifdef INCLUDE_CONNECTION_FISHER_CLIENT
    USING(ConnectionFisherClient);
#endif

#ifdef INCLUDE_CONNECTION_FISHER_SERVER
    USING(ConnectionFisherServer);
#endif

#ifdef INCLUDE_LAYER3_TCP_MANIPULATOR
    USING(Layer3TcpManipulator);
#endif

#ifdef INCLUDE_TCP_LISTENER
    USING(TcpListener);
#endif

#ifdef INCLUDE_UDP_LISTENER
    USING(UdpListener);
#endif

#ifdef INCLUDE_TCP_UDP_LISTENER
    USING(TcpUdpListener);
#endif

#ifdef INCLUDE_OPENSSL_SERVER
    USING(OpenSSLServer);
#endif

#ifdef INCLUDE_TLS_CLIENT
    USING(TlsClient);
#endif

#ifdef INCLUDE_QUIC_CLIENT
    USING(QuicClient);
#endif

#ifdef INCLUDE_QUIC_SERVER
    USING(QuicServer);
#endif

#ifdef INCLUDE_TLS_SERVER
    USING(TlsServer);
#endif

#ifdef INCLUDE_RDP_CLIENT
    USING(RdpClient);
#endif

#ifdef INCLUDE_RDP_SERVER
    USING(RdpServer);
#endif

#ifdef INCLUDE_TROJAN_CLIENT
    USING(TrojanClient);
#endif

#ifdef INCLUDE_VLESS_CLIENT
    USING(VlessClient);
#endif

#ifdef INCLUDE_TROJAN_SERVER
    USING(TrojanServer);
#endif

#ifdef INCLUDE_VMESS_SERVER
    USING(VmessServer);
#endif

#ifdef INCLUDE_VMESS_CLIENT
    USING(VmessClient);
#endif

#ifdef INCLUDE_VLESS_SERVER
    USING(VlessServer);
#endif

#ifdef INCLUDE_LOGGER_TUNNEL
    USING(LoggerTunnel);
#endif

#ifdef INCLUDE_TROJAN_AUTH_SERVER
    USING(TrojanAuthServer);
#endif

#ifdef INCLUDE_TROJAN_SOCKS_SERVER
    USING(TrojanSocksServer);
#endif

#ifdef INCLUDE_TCPCONNECTOR
    USING(TcpConnector);
#endif

#ifdef INCLUDE_UDP_CONNECTOR
    USING(UdpConnector);
#endif

#ifdef INCLUDE_TCP_UDP_CONNECTOR
    USING(TcpUdpConnector);
#endif

#ifdef INCLUDE_UDP_OVER_TCP_CLIENT
    USING(UdpOverTcpClient);
#endif

#ifdef INCLUDE_UDP_OVER_TCP_SERVER
    USING(UdpOverTcpServer);
#endif

#ifdef INCLUDE_FEC_CLIENT
    USING(FecClient);
#endif

#ifdef INCLUDE_FEC_SERVER
    USING(FecServer);
#endif

#ifdef INCLUDE_KCP_CLIENT
    USING(KcpClient);
#endif

#ifdef INCLUDE_KCP_SERVER
    USING(KcpServer);
#endif

#ifdef INCLUDE_ENET_CLIENT
    USING(EnetClient);
#endif

#ifdef INCLUDE_ENET_SERVER
    USING(EnetServer);
#endif

#ifdef INCLUDE_GNS_CLIENT
    USING(GnsClient);
#endif

#ifdef INCLUDE_GNS_SERVER
    USING(GnsServer);
#endif

#ifdef INCLUDE_RAWSOCKET
    USING(RawSocket);
#endif

#ifdef INCLUDE_BRIDGE
    USING(Bridge);
#endif

#ifdef INCLUDE_SNIFF_ROUTER
    USING(SniffRouter);
#endif

#ifdef INCLUDE_ROUTER
    USING(Router);
#endif

#ifdef INCLUDE_WOLFSSL_SERVER
    USING(WolfSSLServer);
#endif

#ifdef INCLUDE_WOLFSSL_CLIENT
    USING(WolfSSLClient);
#endif

#ifdef INCLUDE_HTTP_SERVER
    USING(HttpServer);
#endif

#ifdef INCLUDE_HTTP_PROXY_CLIENT
    USING(HttpProxyClient);
#endif

#ifdef INCLUDE_HTTP_PROXY_SERVER
    USING(HttpProxyServer);
#endif

#ifdef INCLUDE_HTTP_CLIENT
    USING(HttpClient);
#endif

#ifdef INCLUDE_RTMP_CLIENT
    USING(RtmpClient);
#endif

#ifdef INCLUDE_RTMP_SERVER
    USING(RtmpServer);
#endif

#ifdef INCLUDE_SOCKS5_CLIENT
    USING(Socks5Client);
#endif

#ifdef INCLUDE_PROTOBUF_SERVER
    USING(ProtoBufServer);
#endif

#ifdef INCLUDE_PROTOBUF_CLIENT
    USING(ProtoBufClient);
#endif

#ifdef INCLUDE_REVERSE_SERVER
    USING(ReverseServer);
#endif

#ifdef INCLUDE_REVERSE_CLIENT
    USING(ReverseClient);
#endif

#ifdef INCLUDE_HEADER_SERVER
    USING(HeaderServer);
#endif

#ifdef INCLUDE_HEADER_CLIENT
    USING(HeaderClient);
#endif

#ifdef INCLUDE_OBFUSCATOR_CLIENT
    USING(ObfuscatorClient);
#endif

#ifdef INCLUDE_OBFUSCATOR_SERVER
    USING(ObfuscatorServer);
#endif

#ifdef INCLUDE_ENCRYPTION_CLIENT
    USING(EncryptionClient);
#endif

#ifdef INCLUDE_ENCRYPTION_SERVER
    USING(EncryptionServer);
#endif

#ifdef INCLUDE_PRECONNECT_SERVER
    USING(PreConnectServer);
#endif

#ifdef INCLUDE_PRECONNECT_CLIENT
    USING(PreConnectClient);
#endif

#ifdef INCLUDE_SOCKS_5_SERVER
    USING(Socks5Server);
#endif

#ifdef INCLUDE_REALITY_SERVER
    USING(RealityServer);
#endif

#ifdef INCLUDE_REALITY_CLIENT
    USING(RealityClient);
#endif

#ifdef INCLUDE_HALFDUPLEX_CLIENT
    USING(HalfDuplexClient);
#endif

#ifdef INCLUDE_HALFDUPLEX_SERVER
    USING(HalfDuplexServer);
#endif

#ifdef INCLUDE_CONNECTIONSTRIPE_CLIENT
    USING(ConnectionStripeClient);
#endif

#ifdef INCLUDE_CONNECTIONSTRIPE_SERVER
    USING(ConnectionStripeServer);
#endif

#ifdef INCLUDE_BGP4_SERVER
    USING(Bgp4Server);
#endif

#ifdef INCLUDE_BGP4_CLIENT
    USING(Bgp4Client);
#endif

#ifdef INCLUDE_MUX_SERVER
    USING(MuxServer);
#endif

#ifdef INCLUDE_MUX_CLIENT
    USING(MuxClient);
#endif

#ifdef INCLUDE_DISTURBER
    USING(Disturber);
#endif

#ifdef INCLUDE_JUNK_DATAGRAM_SENDER
    USING(JunkDatagramSender);
#endif

#ifdef INCLUDE_BLACKHOLE
    USING(BlackHole);
#endif

#ifdef INCLUDE_SPEEDLIMIT
    USING(SpeedLimit);
#endif

#ifdef INCLUDE_SOFT_IP_LIMITER
    USING(SoftIpLimiter);
#endif

#ifdef INCLUDE_DOMAIN_RESOLVER
    USING(DomainResolver);
#endif

#ifdef INCLUDE_STREAM_FRAGMENTER
    USING(StreamFragmenter);
#endif

#ifdef INCLUDE_USER_CONTROLLER
    USING(UserController);
#endif

    return wwStartupContextEnd(&startup);
}
