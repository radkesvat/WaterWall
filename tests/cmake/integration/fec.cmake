if(TARGET FecClient AND TARGET FecServer AND TARGET UdpListener AND TARGET UdpConnector)
  add_waterwall_probe_integration_test(waterwall.fec_roundtrip fec_roundtrip 20)
  add_waterwall_test_labels(waterwall.fec_roundtrip "fec")
endif()

if(TARGET FecClient AND TARGET FecServer AND TARGET KcpClient AND TARGET KcpServer AND
   TARGET TesterClient AND TARGET TesterServer)
  add_waterwall_integration_test(waterwall.fec_kcp_roundtrip fec_kcp_roundtrip)
  add_waterwall_test_labels(waterwall.fec_kcp_roundtrip "fec;kcp")
endif()
