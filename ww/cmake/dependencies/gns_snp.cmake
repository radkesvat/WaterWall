# Changes to the pinned GameNetworkingSockets reliable stream implementation.
# Keep the connection declaration identical for every translation unit, including
# the socket-based interoperability fixture. Local quoted includes search beside
# the including file before searching the target include directories.
set(clientlib "${source}/steamnetworkingsockets/clientlib")
foreach(file IN ITEMS csteamnetworkingsockets.h steamnetworkingsockets_p2p.h steamnetworkingsockets_udp.h
    steamnetworkingsockets_connections.cpp steamnetworkingsockets_p2p.cpp steamnetworkingsockets_udp.cpp)
  configure_file("${clientlib}/${file}" "${overlay}/${file}" COPYONLY)
endforeach()

file(READ "${clientlib}/steamnetworkingsockets_connections.h" text)
set(receive_api "int APIReceiveMessages( SteamNetworkingMessage_t **ppOutMessages, int nMaxMessages );")
waterwall_gns_replace(text "${receive_api}" "${receive_api}
	bool m_bReliableDeliveryPending = false;
	bool SNP_DeliverBufferedMessages( int idxLane, int64 nPktNum, SteamNetworkingMicroseconds usecNow, int nNumReliableBytes );
	void SNP_ResumeReliableDelivery();
	bool SNP_NewDataWindowFull() const;")
waterwall_gns_write("${overlay}/steamnetworkingsockets_connections.h" "${text}")

# A short read normally ends the worker's receive loop. If the last packet
# filled the queue, first refill it from already contiguous stream bytes. The
# decoder can change connection state, so retake locks in global -> connection
# order on this uncommon path. Never acquire the global lock for ordinary reads.
file(READ "${clientlib}/csteamnetworkingsockets.cpp" text)
waterwall_gns_replace(text "return pConn->APIReceiveMessages( ppOutMessages, nMaxMessages );" [=[
int count = pConn->APIReceiveMessages( ppOutMessages, nMaxMessages );
	if ( count < 0 || count == nMaxMessages || !pConn->m_bReliableDeliveryPending )
		return count;

	connectionLock.Unlock();
	SteamNetworkingGlobalLock globalLock( "ResumeReliableDelivery" );
	ConnectionScopeLock resumeLock;
	pConn = GetConnectionByHandleForAPI( hConn, resumeLock, nullptr );
	if ( pConn && pConn->m_bReliableDeliveryPending )
	{
		pConn->SNP_ResumeReliableDelivery();
		count += pConn->APIReceiveMessages( ppOutMessages + count, nMaxMessages - count );
	}
	return count;]=])
waterwall_gns_write("${overlay}/csteamnetworkingsockets.cpp" "${text}")

file(READ "${clientlib}/steamnetworkingsockets_snp.cpp" text)
string(PREPEND text "#include \"gns_external_transport.h\"\n")

# A gap-fill can advance the reliable cursor past that packet before the
# completed message queue fills. Its retry then gets a duplicate ACK even
# though later, already acknowledged bytes still need decoding. Keep the
# bounded receiver alongside the readable queue until the local API closes.
waterwall_gns_replace(text "m_receiverState.Shutdown();" [=[
if ( GetState() != k_ESteamNetworkingConnectionState_ClosedByPeer || !m_bReliableDeliveryPending )
		m_receiverState.Shutdown();]=])

# Reuse the native decoder, including its length checks and stream cursor.
# Neither a subsequent payload nor retransmission of the original gap is
# guaranteed to run this decoder again.
waterwall_gns_replace(text "\tconst int32 nMaxMessageSize = m_connectionConfig.RecvMaxMessageSize.Get();" "")
waterwall_gns_replace(text "// OK, now dispatch as many reliable messages as are now available" [=[
return SNP_DeliverBufferedMessages( idxLane, nPktNum, usecNow, nNumReliableBytes );
}

void CSteamNetworkConnectionBase::SNP_ResumeReliableDelivery()
{
	AssertLocksHeldByCurrentThread();
	m_bReliableDeliveryPending = false;
	const auto now = SteamNetworkingSockets_GetLocalTimestamp();
	for ( int i = 0; i < len( m_receiverState.m_vecLanes ); ++i )
	{
		const auto &lane = m_receiverState.m_vecLanes[i];
		const int ready = lane.m_mapReliableStreamGaps.empty() ? len( lane.m_bufReliableStream )
			: int( lane.m_mapReliableStreamGaps.begin()->first - lane.m_nReliableStreamPos );
		if ( ready > 0 && !SNP_DeliverBufferedMessages( i, 0, now, ready ) )
			return;
	}
}

bool CSteamNetworkConnectionBase::SNP_DeliverBufferedMessages( int idxLane, int64 nPktNum, SteamNetworkingMicroseconds usecNow, int nNumReliableBytes )
{
	auto &lane = m_receiverState.m_vecLanes[idxLane];
	const int nLogLevelPacketDecode = m_connectionConfig.LogLevel_PacketDecode.Get();
	const int32 nMaxRecvBufferSize = m_connectionConfig.RecvBufferSize.Get();
	const int32 nMaxMessageSize = m_connectionConfig.RecvMaxMessageSize.Get();]=])

# Leave complete messages in the bounded stream buffer until there is room.
# Keep upstream's no-ACK behavior on refusal. A genuine decode error still
# takes the original failure path.
waterwall_gns_replace(text "// We have a full message!  Queue it" [=[
if ( m_queueRecvMessages.m_nMessageCount >= m_connectionConfig.RecvBufferMessages.Get()
			|| m_queueRecvMessages.m_nMessageSize + cbMsgSize > nMaxRecvBufferSize )
		{
			m_bReliableDeliveryPending = true;
			return false;
		}]=])

# A burst of timeouts normally arrives in stream order. In that case the
# insertion point is the tail. Scanning the entire retry list for every
# segment otherwise takes quadratic time under the global service lock.
waterwall_gns_replace(text "uint16 hLinkBefore = m_senderState.m_listReadyRetryReliableRange.Head();" [=[
const auto &retries = m_senderState.m_listReadyRetryReliableRange;
		uint16 hLinkBefore = retries.Head();
		if ( !retries.IsEmpty() )
		{
			const auto &last = m_senderState.m_listSentReliableSegments[ retries[retries.Tail()] ];
			if ( last.m_pMsg->m_idxLane == relSeg.m_pMsg->m_idxLane && last.begin() < relSeg.begin() )
				hLinkBefore = retries.InvalidIndex();
		}]=])

# A refused packet never enters the in-flight map. Give back its references
# after scheduling retries, just as expiration of an in-flight packet does.
set(retry "SNP_QueueReliableSegmentsForRetry( helper.m_insertInflightPkt.second, 0, \"Send fail\" );")
waterwall_gns_replace(text "${retry}" "${retry}
		for ( uint16 hSeg : helper.InFlightPkt().m_vecReliableSegments )
			m_senderState.RemoveRefCountReliableSegment( hSeg );")

# Limit actual sequence distance and retained segment handles, independent of
# MTU, message sizes and packet rate. Leave space for ACKs and retransmissions.
waterwall_gns_replace(text "bool CSteamNetworkConnectionBase::SNP_SendPacket(" [=[
bool CSteamNetworkConnectionBase::SNP_NewDataWindowFull() const
{
	return m_statsEndToEnd.m_nNextSendSequenceNumber - m_senderState.m_nMinPktWaitingOnAck >= 12000
		|| m_senderState.m_listSentReliableSegments.Count() >= 32000;
}

bool CSteamNetworkConnectionBase::SNP_SendPacket(]=])
# The peer rejects a forward jump above 0x4000. Even control traffic and
# repeated send refusals consume sequence numbers. Stop before serialization
# if the reserve has also run out with no acknowledgement in the meantime.
waterwall_gns_replace(text "SNPPacketSerializeHelper helper;" [=[
if ( m_statsEndToEnd.m_nNextSendSequenceNumber - m_senderState.m_nMinPktWaitingOnAck >= 16000 )
	{
		ConnectionState_ProblemDetectedLocally( k_ESteamNetConnectionEnd_Misc_Generic,
			"Packet sequence window exhausted while waiting for acknowledgements" );
		return false;
	}

	SNPPacketSerializeHelper helper;]=])
waterwall_gns_replace(text "// OK, check the outgoing messages, and send as much stuff as we can cram in there" [=[
if ( SNP_NewDataWindowFull() )
		goto done_with_all_segments;]=])
waterwall_gns_replace(text "// Anything queued?\n\tSteamNetworkingMicroseconds usecNextSend;" [=[
if ( !m_senderState.m_messagesQueued.empty() && SNP_NewDataWindowFull() )
		return std::min( m_receiverState.m_itPendingNack->second.m_usecWhenOKToNack,
			SteamNetworkingSockets_GetLocalTimestamp() + 2000 );

	SteamNetworkingMicroseconds usecNextSend;]=])

# Snapshot the native message queues with the byte counters under the same
# connection lock. Aggregate ACKed bytes cannot identify ACKed messages.
set(snp_status "\t\tpStatus->m_cbSentUnackedReliable = m_senderState.m_cbSentUnackedReliable;")
waterwall_gns_replace(text "${snp_status}"
  "${snp_status}\n\t\tpStatus->reserved[GNS_REALTIME_OUTSTANDING_MESSAGES_SLOT] = m_senderState.m_messagesQueued.m_nMessageCount + m_senderState.m_unackedReliableMessages.m_nMessageCount;")
waterwall_gns_write("${overlay}/steamnetworkingsockets_snp.cpp" "${text}")
