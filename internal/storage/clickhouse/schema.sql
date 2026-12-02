CREATE TABLE IF NOT EXISTS packets (
    eventTime DateTime64(9, 'UTC'),
    eventDate Date MATERIALIZED toDate(eventTime),
    sessionID UUID,
    generation UInt64,
    sequence UInt64,
    namespace LowCardinality(String),
    workloadKind LowCardinality(String),
    workloadName LowCardinality(String),
    podName String,
    podUID String,
    nodeName LowCardinality(String),
    linkType UInt16,
    direction LowCardinality(String),
    originalLength UInt32,
    capturedLength UInt32,
    ipVersion UInt8,
    srcIP String,
    dstIP String,
    srcPort Nullable(UInt16),
    dstPort Nullable(UInt16),
    transportProtocol LowCardinality(String),
    tcpFlags Nullable(UInt16),
    layers Array(String),
    summary String,
    detailsJSON String,
    parseError String
) ENGINE = ReplacingMergeTree
PARTITION BY eventDate
ORDER BY (sessionID, generation, sequence)
TTL eventTime + INTERVAL 168 HOUR DELETE;

CREATE TABLE IF NOT EXISTS packet_payloads (
    eventTime DateTime64(9, 'UTC'),
    eventDate Date MATERIALIZED toDate(eventTime),
    sessionID UUID,
    generation UInt64,
    sequence UInt64,
    linkType UInt16,
    rawPacket String
) ENGINE = ReplacingMergeTree
PARTITION BY eventDate
ORDER BY (sessionID, generation, sequence)
TTL eventTime + INTERVAL 24 HOUR DELETE;

CREATE TABLE IF NOT EXISTS protocol_messages (
    messageTimestamp DateTime64(9, 'UTC'),
    eventDate Date MATERIALIZED toDate(messageTimestamp),
    sessionID UUID,
    generation UInt64,
    sequence UInt64,
    flowID UInt64,
    messageSequence UInt64,
    protocol LowCardinality(String),
    direction LowCardinality(String),
    requestMessageSequence Nullable(UInt64),
    method LowCardinality(String),
    target String,
    httpStatus Nullable(UInt16),
    dnsQuery String,
    dnsType LowCardinality(String),
    dnsResponseCode LowCardinality(String),
    latencyNs UInt64,
    detailsJSON String,
    packetSequences Array(UInt64)
) ENGINE = ReplacingMergeTree
PARTITION BY eventDate
ORDER BY (sessionID, generation, flowID, messageSequence)
TTL messageTimestamp + INTERVAL 168 HOUR DELETE;
