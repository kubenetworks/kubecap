package clickhouse

import (
	"context"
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
	WorkloadKind, WorkloadName string
	PodName                    string
	Protocol                   string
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
	limit := normalizeLimit(filter.Limit)
	query := `SELECT ` + packetColumns + ` FROM packets FINAL`
	conditions, args := packetConditions(filter)
	if len(conditions) != 0 {
		query += ` WHERE ` + strings.Join(conditions, ` AND `)
	}
	query += ` ORDER BY eventTime, sessionID, generation, sequence LIMIT ` + strconv.Itoa(limit)

	rows, err := s.conn.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query packets: %w", err)
	}
	defer rows.Close()

	packets := make([]traffic.PacketRecord, 0, limit)
	seen := make(map[traffic.PacketKey]struct{}, limit)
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
		if _, duplicate := seen[record.Key]; duplicate {
			continue
		}
		seen[record.Key] = struct{}{}
		packets = append(packets, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate packets: %w", err)
	}
	return packets, nil
}

func packetConditions(filter PacketFilter) ([]string, []any) {
	conditions := make([]string, 0, 15)
	args := make([]any, 0, 15)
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
	addString("workloadKind", "workloadKind", filter.WorkloadKind)
	addString("workloadName", "workloadName", filter.WorkloadName)
	addString("podName", "podName", filter.PodName)
	addString("transportProtocol", "protocol", filter.Protocol)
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
	if filter.Cursor != nil {
		conditions = append(conditions, `(eventTime, sessionID, generation, sequence) >
			({cursorTime:DateTime64(9, 'UTC')}, {cursorSessionID:UUID},
			 {cursorGeneration:UInt64}, {cursorSequence:UInt64})`)
		args = append(args,
			ch.DateNamed("cursorTime", filter.Cursor.EventTime.UTC(), ch.NanoSeconds),
			ch.Named("cursorSessionID", filter.Cursor.SessionID),
			ch.Named("cursorGeneration", strconv.FormatUint(filter.Cursor.Generation, 10)),
			ch.Named("cursorSequence", strconv.FormatUint(filter.Cursor.Sequence, 10)),
		)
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
	var coverage ExportCoverage
	conditions, args := packetConditions(filter)
	query := `SELECT count(), countIf(capturedLength < originalLength), min(eventTime), max(eventTime)
		FROM packets FINAL`
	if len(conditions) != 0 {
		query += ` WHERE ` + strings.Join(conditions, ` AND `)
	}
	var truncated uint64
	if err := s.conn.QueryRow(ctx, query, args...).Scan(&coverage.Total, &truncated,
		&coverage.MinTime, &coverage.MaxTime); err != nil {
		return ExportCoverage{}, fmt.Errorf("export packet coverage: %w", err)
	}
	coverage.Truncated = truncated != 0
	coverage.MinTime = coverage.MinTime.UTC()
	coverage.MaxTime = coverage.MaxTime.UTC()

	conditions, args = rawConditions(filter)
	query = `SELECT count(), arraySort(groupUniqArray(linkType)) FROM packet_payloads FINAL`
	if len(conditions) != 0 {
		query += ` WHERE ` + strings.Join(conditions, ` AND `)
	}
	var rawTotal uint64
	if err := s.conn.QueryRow(ctx, query, args...).Scan(&rawTotal, &coverage.LinkTypes); err != nil {
		return ExportCoverage{}, fmt.Errorf("export raw coverage: %w", err)
	}
	if rawTotal < coverage.Total {
		coverage.Missing = coverage.Total - rawTotal
	}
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
	return nil
}

func rawConditions(filter PacketFilter) ([]string, []any) {
	conditions := make([]string, 0, 5)
	args := make([]any, 0, 5)
	if filter.Namespace != "" {
		conditions = append(conditions, `(sessionID, generation, sequence) IN (
			SELECT sessionID, generation, sequence FROM packets FINAL WHERE namespace = {namespace:String}
		)`)
		args = append(args, ch.Named("namespace", filter.Namespace))
	}
	if filter.SessionID != "" {
		conditions = append(conditions, "sessionID = {sessionID:UUID}")
		args = append(args, ch.Named("sessionID", filter.SessionID))
	}
	if filter.Generation != nil {
		conditions = append(conditions, "generation = {generation:UInt64}")
		args = append(args, ch.Named("generation", strconv.FormatUint(*filter.Generation, 10)))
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

func (s *Store) StreamRaw(ctx context.Context, filter PacketFilter, emit func(traffic.RawPacket) error) error {
	if err := validateRawFilter(filter); err != nil {
		return err
	}
	conditions, args := rawConditions(filter)
	query := `SELECT eventTime, sessionID, generation, sequence, linkType, rawPacket
		FROM packet_payloads FINAL`
	if len(conditions) != 0 {
		query += ` WHERE ` + strings.Join(conditions, ` AND `)
	}
	query += ` ORDER BY generation, sequence, eventTime, sessionID`
	rows, err := s.conn.Query(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("stream raw packets: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var raw traffic.RawPacket
		var payload string
		if err := rows.Scan(&raw.Timestamp, &raw.Key.SessionID, &raw.Key.Generation,
			&raw.Key.Sequence, &raw.LinkType, &payload); err != nil {
			return fmt.Errorf("scan raw packet: %w", err)
		}
		raw.Timestamp = raw.Timestamp.UTC()
		raw.Data = []byte(payload)
		if err := emit(raw); err != nil {
			return fmt.Errorf("emit raw packet: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate raw packets: %w", err)
	}
	return nil
}

func (s *Store) ReadRawPacket(ctx context.Context, key traffic.PacketKey) (traffic.RawPacket, error) {
	var raw traffic.RawPacket
	var payload string
	err := s.conn.QueryRow(ctx, `SELECT eventTime, sessionID, generation, sequence, linkType, rawPacket
		FROM packet_payloads FINAL
		WHERE sessionID = {sessionID:UUID} AND generation = {generation:UInt64} AND sequence = {sequence:UInt64}
		LIMIT 1`,
		ch.Named("sessionID", key.SessionID),
		ch.Named("generation", strconv.FormatUint(key.Generation, 10)),
		ch.Named("sequence", strconv.FormatUint(key.Sequence, 10)),
	).Scan(&raw.Timestamp, &raw.Key.SessionID, &raw.Key.Generation, &raw.Key.Sequence, &raw.LinkType, &payload)
	if err != nil {
		return traffic.RawPacket{}, fmt.Errorf("read raw packet: %w", err)
	}
	raw.Timestamp = raw.Timestamp.UTC()
	raw.Data = []byte(payload)
	return raw, nil
}
