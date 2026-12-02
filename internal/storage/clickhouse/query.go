package clickhouse

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	ch "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/kubenetworks/kubecap/internal/traffic"
)

type PacketCursor struct {
	EventTime            time.Time
	SessionID            string
	Generation, Sequence uint64
}

type PacketFilter struct {
	Namespace                  string
	SessionID                  string
	Generation                 *uint64
	Sequence                   *uint64
	WorkloadKind, WorkloadName string
	PodName                    string
	Protocol                   string
	Summary                    string
	IP, SrcIP, DstIP           string
	Port, SrcPort, DstPort     *uint16
	From, To                   time.Time
	Cursor                     *PacketCursor
	Limit                      int
}

const packetColumns = `eventTime, sessionID, generation, sequence, namespace,
	workloadKind, workloadName, podName, podUID, nodeName, linkType, direction,
	originalLength, capturedLength, ipVersion, srcIP, dstIP, srcPort, dstPort,
	transportProtocol, tcpFlags, layers, summary, detailsJSON, parseError`

const packetCanonicalOrder = `eventTime DESC, namespace DESC, workloadKind DESC,
	workloadName DESC, podName DESC, podUID DESC, nodeName DESC, linkType DESC,
	direction DESC, originalLength DESC, capturedLength DESC, ipVersion DESC,
	srcIP DESC, dstIP DESC, srcPort DESC, dstPort DESC, transportProtocol DESC,
	tcpFlags DESC, layers DESC, summary DESC, detailsJSON DESC, parseError DESC`

func normalizeLimit(limit int) int {
	if limit == 0 {
		return 100
	}
	if limit < 1 {
		return 1
	}
	if limit > 1000 {
		return 1000
	}
	return limit
}

func (s *Store) QueryPackets(ctx context.Context, filter PacketFilter) ([]traffic.PacketRecord, error) {
	canonical, args := canonicalPacketRows(filter)
	query := `SELECT ` + packetColumns + ` FROM (` + canonical + `)`
	if filter.Cursor != nil {
		query += ` WHERE (eventTime, sessionID, generation, sequence) >
			({cursorTime:DateTime64(9, 'UTC')}, {cursorSessionID:UUID},
			 {cursorGeneration:UInt64}, {cursorSequence:UInt64})`
		args = append(args,
			ch.DateNamed("cursorTime", filter.Cursor.EventTime.UTC(), ch.NanoSeconds),
			ch.Named("cursorSessionID", filter.Cursor.SessionID),
			ch.Named("cursorGeneration", strconv.FormatUint(filter.Cursor.Generation, 10)),
			ch.Named("cursorSequence", strconv.FormatUint(filter.Cursor.Sequence, 10)),
		)
	}
	limit := normalizeLimit(filter.Limit)
	query += ` ORDER BY eventTime, sessionID, generation, sequence LIMIT ` + strconv.Itoa(limit)

	rows, err := s.conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query packets: %w", err)
	}
	defer rows.Close()

	packets := make([]traffic.PacketRecord, 0, limit)
	for rows.Next() {
		var record traffic.PacketRecord
		if err := rows.Scan(
			&record.Timestamp, &record.Key.SessionID, &record.Key.Generation, &record.Key.Sequence,
			&record.Metadata.Namespace, &record.Metadata.WorkloadKind, &record.Metadata.WorkloadName,
			&record.Metadata.PodName, &record.Metadata.PodUID, &record.Metadata.NodeName,
			&record.LinkType, &record.Direction, &record.OriginalLength, &record.CapturedLength,
			&record.IPVersion, &record.SrcIP, &record.DstIP, &record.SrcPort, &record.DstPort,
			&record.TransportProtocol, &record.TCPFlags, &record.Layers, &record.Summary,
			&record.DetailsJSON, &record.ParseError,
		); err != nil {
			return nil, fmt.Errorf("scan packet: %w", err)
		}
		record.Timestamp = record.Timestamp.UTC()
		record.Metadata.SessionID = record.Key.SessionID
		packets = append(packets, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate packets: %w", err)
	}
	return packets, nil
}

func canonicalPacketRows(filter PacketFilter) (string, []any) {
	conditions, args := packetConditions(filter)
	query := `SELECT ` + packetColumns + ` FROM (
		SELECT ` + packetColumns + `, row_number() OVER (
			PARTITION BY sessionID, generation, sequence ORDER BY ` + packetCanonicalOrder + `
		) AS canonicalRank FROM packets`
	if len(conditions) != 0 {
		query += ` WHERE ` + strings.Join(conditions, ` AND `)
	}
	query += `) WHERE canonicalRank = 1`
	return query, args
}

func packetConditions(filter PacketFilter) ([]string, []any) {
	conditions := make([]string, 0, 14)
	args := make([]any, 0, 14)
	addString := func(column, parameter, value string) {
		if value == "" {
			return
		}
		conditions = append(conditions, column+" = {"+parameter+":String}")
		args = append(args, ch.Named(parameter, value))
	}
	addString("namespace", "namespace", filter.Namespace)
	addString("sessionID", "sessionID", filter.SessionID)
	if filter.SessionID != "" {
		conditions[len(conditions)-1] = "sessionID = {sessionID:UUID}"
	}
	if filter.Generation != nil {
		conditions = append(conditions, "generation = {generation:UInt64}")
		args = append(args, ch.Named("generation", strconv.FormatUint(*filter.Generation, 10)))
	}
	if filter.Sequence != nil {
		conditions = append(conditions, "sequence = {sequence:UInt64}")
		args = append(args, ch.Named("sequence", strconv.FormatUint(*filter.Sequence, 10)))
	}
	addString("workloadKind", "workloadKind", filter.WorkloadKind)
	addString("workloadName", "workloadName", filter.WorkloadName)
	addString("podName", "podName", filter.PodName)
	addString("transportProtocol", "protocol", filter.Protocol)
	if filter.Summary != "" {
		conditions = append(conditions, "positionCaseInsensitive(summary, {summary:String}) > 0")
		args = append(args, ch.Named("summary", filter.Summary))
	}
	if filter.IP != "" {
		conditions = append(conditions, "(srcIP = {ip:String} OR dstIP = {ip:String})")
		args = append(args, ch.Named("ip", filter.IP))
	}
	addString("srcIP", "srcIP", filter.SrcIP)
	addString("dstIP", "dstIP", filter.DstIP)
	if filter.Port != nil {
		conditions = append(conditions, "(srcPort = {port:UInt16} OR dstPort = {port:UInt16})")
		args = append(args, ch.Named("port", strconv.FormatUint(uint64(*filter.Port), 10)))
	}
	if filter.SrcPort != nil {
		conditions = append(conditions, "srcPort = {srcPort:UInt16}")
		args = append(args, ch.Named("srcPort", strconv.FormatUint(uint64(*filter.SrcPort), 10)))
	}
	if filter.DstPort != nil {
		conditions = append(conditions, "dstPort = {dstPort:UInt16}")
		args = append(args, ch.Named("dstPort", strconv.FormatUint(uint64(*filter.DstPort), 10)))
	}
	if !filter.From.IsZero() {
		conditions = append(conditions, "eventTime >= {from:DateTime64(9, 'UTC')}")
		args = append(args, ch.DateNamed("from", filter.From.UTC(), ch.NanoSeconds))
	}
	if !filter.To.IsZero() {
		conditions = append(conditions, "eventTime < {to:DateTime64(9, 'UTC')}")
		args = append(args, ch.DateNamed("to", filter.To.UTC(), ch.NanoSeconds))
	}
	return conditions, args
}

type ExportCoverage struct {
	Total     uint64
	Missing   uint64
	Truncated bool
	LinkTypes []uint16
	MinTime   time.Time
	MaxTime   time.Time
}

func (s *Store) ExportCoverage(ctx context.Context, filter PacketFilter) (ExportCoverage, error) {
	if err := validateRawFilter(filter); err != nil {
		return ExportCoverage{}, err
	}
	selected, args := canonicalPacketRows(filter)
	payloads, payloadArgs := canonicalPayloadRows(filter)
	args = append(args, payloadArgs...)
	query := `WITH selected_packets AS (` + selected + `), canonical_payloads AS (` + payloads + `)
		SELECT count(), countIf(capturedLength < originalLength), min(eventTime), max(eventTime),
		(SELECT count() FROM selected_packets AS packet WHERE
			(packet.sessionID, packet.generation, packet.sequence) NOT IN
			(SELECT sessionID, generation, sequence FROM canonical_payloads)),
		(SELECT arraySort(groupUniqArray(raw.linkType)) FROM canonical_payloads AS raw WHERE
			(raw.sessionID, raw.generation, raw.sequence) IN
			(SELECT sessionID, generation, sequence FROM selected_packets))
		FROM selected_packets`
	var coverage ExportCoverage
	var truncated uint64
	if err := s.conn.QueryRow(ctx, query, args...).Scan(&coverage.Total, &truncated,
		&coverage.MinTime, &coverage.MaxTime, &coverage.Missing, &coverage.LinkTypes); err != nil {
		return ExportCoverage{}, fmt.Errorf("export coverage: %w", err)
	}
	coverage.Truncated = truncated != 0
	coverage.MinTime = coverage.MinTime.UTC()
	coverage.MaxTime = coverage.MaxTime.UTC()
	return coverage, nil
}

func validateRawFilter(filter PacketFilter) error {
	if filter.Namespace == "" {
		return fmt.Errorf("namespace is required")
	}
	if filter.SessionID == "" {
		return fmt.Errorf("session ID is required")
	}
	if filter.From.IsZero() || filter.To.IsZero() {
		return fmt.Errorf("from and to are required")
	}
	if !filter.From.Before(filter.To) {
		return fmt.Errorf("from must be before to")
	}
	if filter.Cursor != nil {
		return fmt.Errorf("cursor is not supported for export")
	}
	if filter.Limit != 0 {
		return fmt.Errorf("limit is not supported for export")
	}
	return nil
}

func canonicalPayloadRows(filter PacketFilter) (string, []any) {
	conditions := make([]string, 0, 2)
	args := make([]any, 0, 2)
	if filter.SessionID != "" {
		conditions = append(conditions, "sessionID = {sessionID:UUID}")
		args = append(args, ch.Named("sessionID", filter.SessionID))
	}
	if filter.Generation != nil {
		conditions = append(conditions, "generation = {generation:UInt64}")
		args = append(args, ch.Named("generation", strconv.FormatUint(*filter.Generation, 10)))
	}
	query := `SELECT eventTime, sessionID, generation, sequence, linkType, rawPacket FROM (
		SELECT eventTime, sessionID, generation, sequence, linkType, rawPacket, row_number() OVER (
			PARTITION BY sessionID, generation, sequence
			ORDER BY eventTime DESC, linkType DESC, rawPacket DESC
		) AS canonicalRank FROM packet_payloads`
	if len(conditions) != 0 {
		query += ` WHERE ` + strings.Join(conditions, ` AND `)
	}
	query += `) WHERE canonicalRank = 1`
	return query, args
}

const rawPacketSelect = `SELECT raw.eventTime, raw.sessionID, raw.generation, raw.sequence, raw.linkType, raw.rawPacket,
	packet.originalLength
	FROM canonical_payloads AS raw INNER JOIN selected_packets AS packet ON
	(raw.sessionID, raw.generation, raw.sequence) = (packet.sessionID, packet.generation, packet.sequence)`

type rawScanner interface {
	Scan(dest ...any) error
}

func scanRawPacket(scanner rawScanner) (traffic.RawPacket, error) {
	var raw traffic.RawPacket
	var payload string
	if err := scanner.Scan(&raw.Timestamp, &raw.Key.SessionID, &raw.Key.Generation,
		&raw.Key.Sequence, &raw.LinkType, &payload, &raw.OriginalLength); err != nil {
		return traffic.RawPacket{}, err
	}
	raw.Timestamp = raw.Timestamp.UTC()
	raw.Data = []byte(payload)
	return raw, nil
}

type ExportRecord struct {
	Packet traffic.PacketRecord
	Raw    *traffic.RawPacket
}

// StreamExport reads canonical metadata and optional raw payloads in one query
// and one database snapshot. Missing raw rows remain present as metadata.
func (s *Store) StreamExport(ctx context.Context, filter PacketFilter, emit func(ExportRecord) error) error {
	if err := validateRawFilter(filter); err != nil {
		return err
	}
	selected, args := canonicalPacketRows(filter)
	payloads, payloadArgs := canonicalPayloadRows(filter)
	args = append(args, payloadArgs...)
	query := `WITH selected_packets AS (` + selected + `), canonical_payloads AS (` + payloads + `)
		SELECT packet.eventTime, packet.sessionID, packet.generation, packet.sequence,
		packet.linkType, packet.originalLength, packet.capturedLength,
		raw.eventTime, raw.linkType, raw.rawPacket
		FROM selected_packets AS packet LEFT JOIN canonical_payloads AS raw ON
		(raw.sessionID, raw.generation, raw.sequence) = (packet.sessionID, packet.generation, packet.sequence)
		ORDER BY packet.generation, packet.sequence, packet.eventTime, packet.sessionID
		SETTINGS join_use_nulls = 1`
	rows, err := s.conn.Query(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("stream export snapshot: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var record ExportRecord
		var rawTime *time.Time
		var rawLink *uint16
		var payload *string
		if err := rows.Scan(
			&record.Packet.Timestamp, &record.Packet.Key.SessionID, &record.Packet.Key.Generation,
			&record.Packet.Key.Sequence, &record.Packet.LinkType, &record.Packet.OriginalLength,
			&record.Packet.CapturedLength, &rawTime, &rawLink, &payload,
		); err != nil {
			return fmt.Errorf("scan export snapshot: %w", err)
		}
		record.Packet.Timestamp = record.Packet.Timestamp.UTC()
		record.Packet.Metadata.SessionID = record.Packet.Key.SessionID
		if rawTime != nil && rawLink != nil && payload != nil {
			record.Raw = &traffic.RawPacket{
				Key: record.Packet.Key, Timestamp: rawTime.UTC(), LinkType: *rawLink,
				OriginalLength: record.Packet.OriginalLength, Data: []byte(*payload),
			}
		}
		if err := emit(record); err != nil {
			return fmt.Errorf("emit export snapshot: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate export snapshot: %w", err)
	}
	return nil
}

func (s *Store) StreamRaw(ctx context.Context, filter PacketFilter, emit func(traffic.RawPacket) error) error {
	if err := validateRawFilter(filter); err != nil {
		return err
	}
	selected, args := canonicalPacketRows(filter)
	payloads, payloadArgs := canonicalPayloadRows(filter)
	args = append(args, payloadArgs...)
	query := `WITH selected_packets AS (` + selected + `), canonical_payloads AS (` + payloads + `) ` +
		rawPacketSelect + ` ORDER BY raw.generation, raw.sequence, raw.eventTime, raw.sessionID`
	rows, err := s.conn.Query(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("stream raw packets: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		raw, err := scanRawPacket(rows)
		if err != nil {
			return fmt.Errorf("scan raw packet: %w", err)
		}
		if err := emit(raw); err != nil {
			return fmt.Errorf("emit raw packet: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate raw packets: %w", err)
	}
	return nil
}

type MessageFilter struct {
	Namespace  string
	SessionID  string
	Generation *uint64
	FlowID     *uint64
	Protocol   string
	From, To   time.Time
	Limit      int
}

const messageColumns = `messageTimestamp, sessionID, generation, sequence, flowID,
	messageSequence, protocol, direction, requestMessageSequence, method, target,
	httpStatus, dnsQuery, dnsType, dnsResponseCode, latencyNs, detailsJSON, packetSequences`

const messageCanonicalOrder = `messageTimestamp DESC, sequence DESC, protocol DESC, direction DESC,
	requestMessageSequence DESC, method DESC, target DESC, httpStatus DESC, dnsQuery DESC,
	dnsType DESC, dnsResponseCode DESC, latencyNs DESC, detailsJSON DESC, packetSequences DESC`

var ErrRawPacketNotFound = errors.New("raw packet not found")

// QueryMessages selects canonical message versions only when their packet keys
// belong to the authorized namespace. All values remain native parameters.
func (s *Store) QueryMessages(ctx context.Context, filter MessageFilter) ([]traffic.ProtocolMessage, error) {
	if filter.Namespace == "" {
		return nil, fmt.Errorf("namespace is required")
	}
	selected, args := canonicalPacketRows(PacketFilter{
		Namespace: filter.Namespace, SessionID: filter.SessionID,
		Generation: filter.Generation, From: filter.From, To: filter.To,
	})
	query := `WITH selected_packets AS (` + selected + `) SELECT ` + messageColumns + ` FROM (
		SELECT ` + messageColumns + `, row_number() OVER (
			PARTITION BY sessionID, generation, flowID, messageSequence
			ORDER BY ` + messageCanonicalOrder + `
		) AS canonicalRank FROM protocol_messages
		WHERE (sessionID, generation, sequence) IN
			(SELECT sessionID, generation, sequence FROM selected_packets)`
	if filter.FlowID != nil {
		query += ` AND flowID = {messageFlowID:UInt64}`
		args = append(args, ch.Named("messageFlowID", strconv.FormatUint(*filter.FlowID, 10)))
	}
	if filter.Protocol != "" {
		query += ` AND protocol = {messageProtocol:String}`
		args = append(args, ch.Named("messageProtocol", filter.Protocol))
	}
	if !filter.From.IsZero() {
		query += ` AND messageTimestamp >= {messageFrom:DateTime64(9, 'UTC')}`
		args = append(args, ch.DateNamed("messageFrom", filter.From.UTC(), ch.NanoSeconds))
	}
	if !filter.To.IsZero() {
		query += ` AND messageTimestamp < {messageTo:DateTime64(9, 'UTC')}`
		args = append(args, ch.DateNamed("messageTo", filter.To.UTC(), ch.NanoSeconds))
	}
	query += `) WHERE canonicalRank = 1
		ORDER BY messageTimestamp, sessionID, generation, flowID, messageSequence LIMIT ` + strconv.Itoa(normalizeLimit(filter.Limit))
	rows, err := s.conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query protocol messages: %w", err)
	}
	defer rows.Close()
	messages := make([]traffic.ProtocolMessage, 0, normalizeLimit(filter.Limit))
	for rows.Next() {
		var message traffic.ProtocolMessage
		var latencyNs uint64
		if err := rows.Scan(&message.Timestamp, &message.Key.SessionID, &message.Key.Generation,
			&message.Key.Sequence, &message.FlowID, &message.MessageSequence, &message.Protocol,
			&message.Direction, &message.RequestMessageSequence, &message.Method, &message.Target,
			&message.HTTPStatus, &message.DNSQuery, &message.DNSType, &message.DNSResponseCode,
			&latencyNs, &message.DetailsJSON, &message.PacketSequences); err != nil {
			return nil, fmt.Errorf("scan protocol message: %w", err)
		}
		message.Timestamp = message.Timestamp.UTC()
		message.Latency = time.Duration(latencyNs)
		messages = append(messages, message)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate protocol messages: %w", err)
	}
	return messages, nil
}

func (s *Store) ReadRawPacket(ctx context.Context, key traffic.PacketKey) (traffic.RawPacket, error) {
	filter := PacketFilter{SessionID: key.SessionID, Generation: &key.Generation}
	payloads, args := canonicalPayloadRows(filter)
	selected, packetArgs := canonicalPacketRows(filter)
	args = append(args, packetArgs...)
	query := `WITH canonical_payloads AS (` + payloads + `), selected_packets AS (` + selected + `) ` +
		rawPacketSelect + ` WHERE raw.sessionID = {sessionID:UUID} AND raw.generation = {generation:UInt64}
		AND raw.sequence = {sequence:UInt64}`
	args = append(args, ch.Named("sequence", strconv.FormatUint(key.Sequence, 10)))
	raw, err := scanRawPacket(s.conn.QueryRow(ctx, query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return traffic.RawPacket{}, fmt.Errorf("%w: %v", ErrRawPacketNotFound, err)
	}
	if err != nil {
		return traffic.RawPacket{}, fmt.Errorf("read raw packet: %w", err)
	}
	return raw, nil
}
