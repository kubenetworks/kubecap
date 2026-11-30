package serverapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kubenetworks/kubecap/internal/auth"
	"github.com/kubenetworks/kubecap/internal/storage/clickhouse"
	"github.com/kubenetworks/kubecap/internal/traffic"
)

type packetDTO struct {
	ID             string    `json:"id"`
	SessionID      string    `json:"sessionID"`
	Generation     uint64    `json:"generation"`
	Sequence       uint64    `json:"sequence"`
	Namespace      string    `json:"namespace"`
	WorkloadKind   string    `json:"workloadKind,omitempty"`
	WorkloadName   string    `json:"workloadName,omitempty"`
	PodName        string    `json:"podName,omitempty"`
	Timestamp      time.Time `json:"timestamp"`
	Source         string    `json:"source"`
	Destination    string    `json:"destination"`
	Protocol       string    `json:"protocol"`
	Length         uint32    `json:"length"`
	CapturedLength uint32    `json:"capturedLength"`
	OriginalLength uint32    `json:"originalLength"`
	Direction      string    `json:"direction,omitempty"`
	Layers         []string  `json:"layers,omitempty"`
	Summary        string    `json:"summary"`
	ParseError     string    `json:"parseError,omitempty"`
	Details        any       `json:"details"`
	RawBase64      string    `json:"rawBase64,omitempty"`
}

type messageDTO struct {
	SessionID              string    `json:"sessionID"`
	Generation             uint64    `json:"generation"`
	Sequence               uint64    `json:"sequence"`
	FlowID                 uint64    `json:"flowID"`
	MessageSequence        uint64    `json:"messageSequence"`
	Timestamp              time.Time `json:"timestamp"`
	Protocol               string    `json:"protocol"`
	Direction              string    `json:"direction"`
	RequestMessageSequence *uint64   `json:"requestMessageSequence,omitempty"`
	Method                 string    `json:"method,omitempty"`
	Target                 string    `json:"target,omitempty"`
	HTTPStatus             *uint16   `json:"httpStatus,omitempty"`
	DNSQuery               string    `json:"dnsQuery,omitempty"`
	DNSType                string    `json:"dnsType,omitempty"`
	DNSResponseCode        string    `json:"dnsResponseCode,omitempty"`
	LatencyNanos           int64     `json:"latencyNanos,omitempty"`
	Details                any       `json:"details"`
	PacketSequences        []uint64  `json:"packetSequences,omitempty"`
}

func (r *Router) listPackets(w http.ResponseWriter, req *http.Request) {
	namespace := req.URL.Query().Get("namespace")
	if !r.authorize(w, req, namespace, auth.VerbViewTraffic) || !r.storeAvailable(w) {
		return
	}
	filter, err := packetFilter(req, namespace)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	fullDetails, ok := r.viewPayload(w, req, namespace)
	if !ok {
		return
	}
	packets, err := r.deps.Store.QueryPackets(req.Context(), filter)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "packet query unavailable")
		return
	}
	result := make([]packetDTO, 0, len(packets))
	for _, packet := range packets {
		if packet.Metadata.Namespace != "" && packet.Metadata.Namespace != namespace {
			continue
		}
		result = append(result, makePacketDTO(packet, fullDetails))
	}
	response := map[string]any{"packets": result}
	if len(packets) == filter.Limit && len(packets) != 0 {
		last := packets[len(packets)-1]
		response["nextCursor"] = encodeCursor(clickhouse.PacketCursor{
			EventTime: last.Timestamp, SessionID: last.Key.SessionID,
			Generation: last.Key.Generation, Sequence: last.Key.Sequence,
		})
	}
	writeJSON(w, http.StatusOK, response)
}

func (r *Router) packetDetail(w http.ResponseWriter, req *http.Request) {
	namespace := req.URL.Query().Get("namespace")
	if !r.authorize(w, req, namespace, auth.VerbViewTraffic) || !r.storeAvailable(w) {
		return
	}
	key, err := decodePacketID(req.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid packet ID")
		return
	}
	fullDetails, ok := r.viewPayload(w, req, namespace)
	if !ok {
		return
	}
	generation := key.Generation
	packets, err := r.deps.Store.QueryPackets(req.Context(), clickhouse.PacketFilter{
		Namespace: namespace, SessionID: key.SessionID, Generation: &generation, Sequence: &key.Sequence, Limit: 1,
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "packet query unavailable")
		return
	}
	var found *traffic.PacketRecord
	for index := range packets {
		if packets[index].Key == key && (packets[index].Metadata.Namespace == "" || packets[index].Metadata.Namespace == namespace) {
			found = &packets[index]
			break
		}
	}
	if found == nil {
		writeError(w, http.StatusNotFound, "packet not found")
		return
	}
	dto := makePacketDTO(*found, fullDetails)
	if fullDetails {
		raw, err := r.deps.Store.ReadRawPacket(req.Context(), key)
		switch {
		case err == nil:
			dto.RawBase64 = base64.StdEncoding.EncodeToString(raw.Data)
		case errors.Is(err, clickhouse.ErrRawPacketNotFound):
			// Raw retention can expire before packet metadata; metadata remains viewable.
		default:
			writeError(w, http.StatusInternalServerError, "raw packet unavailable")
			return
		}
	}
	writeJSON(w, http.StatusOK, dto)
}

func (r *Router) listMessages(w http.ResponseWriter, req *http.Request) {
	namespace := req.URL.Query().Get("namespace")
	if !r.authorize(w, req, namespace, auth.VerbViewTraffic) || !r.storeAvailable(w) {
		return
	}
	filter, err := messageFilter(req, namespace)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	fullDetails, ok := r.viewPayload(w, req, namespace)
	if !ok {
		return
	}
	messages, err := r.deps.Store.QueryMessages(req.Context(), filter)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "protocol-message query unavailable")
		return
	}
	result := make([]messageDTO, 0, len(messages))
	for _, message := range messages {
		if !fullDetails {
			message = auth.RedactMessage(message)
		}
		result = append(result, makeMessageDTO(message))
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": result})
}

func (r *Router) viewPayload(w http.ResponseWriter, req *http.Request, namespace string) (bool, bool) {
	if r.deps.Authorizer == nil {
		writeError(w, http.StatusServiceUnavailable, "authorization unavailable")
		return false, false
	}
	allowed, err := r.deps.Authorizer.Allowed(req.Context(), requestPrincipal(req).identity, namespace, auth.VerbViewPayload)
	if err != nil {
		r.deps.Metrics.SARDenied()
		writeError(w, http.StatusServiceUnavailable, "authorization check unavailable")
		return false, false
	}
	if !allowed {
		r.deps.Metrics.SARDenied()
	}
	return allowed, true
}

func makePacketDTO(packet traffic.PacketRecord, fullDetails bool) packetDTO {
	packet.ApplicationPayload = nil
	if !fullDetails {
		packet.DetailsJSON = auth.RedactMessage(traffic.ProtocolMessage{DetailsJSON: packet.DetailsJSON}).DetailsJSON
	}
	length := packet.OriginalLength
	if length == 0 {
		length = packet.CapturedLength
	}
	return packetDTO{
		ID: encodePacketID(packet.Key), SessionID: packet.Key.SessionID,
		Generation: packet.Key.Generation, Sequence: packet.Key.Sequence,
		Namespace: packet.Metadata.Namespace, WorkloadKind: packet.Metadata.WorkloadKind,
		WorkloadName: packet.Metadata.WorkloadName, PodName: packet.Metadata.PodName,
		Timestamp: packet.Timestamp, Source: endpoint(packet.SrcIP, packet.SrcPort),
		Destination: endpoint(packet.DstIP, packet.DstPort), Protocol: packet.TransportProtocol,
		Length: length, CapturedLength: packet.CapturedLength, OriginalLength: packet.OriginalLength,
		Direction: packet.Direction, Layers: append([]string(nil), packet.Layers...),
		Summary: packet.Summary, ParseError: packet.ParseError, Details: detailsObject(packet.DetailsJSON),
	}
}

func makeMessageDTO(message traffic.ProtocolMessage) messageDTO {
	return messageDTO{
		SessionID: message.Key.SessionID, Generation: message.Key.Generation, Sequence: message.Key.Sequence,
		FlowID: message.FlowID, MessageSequence: message.MessageSequence, Timestamp: message.Timestamp,
		Protocol: message.Protocol, Direction: message.Direction,
		RequestMessageSequence: message.RequestMessageSequence, Method: message.Method, Target: message.Target,
		HTTPStatus: message.HTTPStatus, DNSQuery: message.DNSQuery, DNSType: message.DNSType,
		DNSResponseCode: message.DNSResponseCode, LatencyNanos: message.Latency.Nanoseconds(),
		Details: detailsObject(message.DetailsJSON), PacketSequences: append([]uint64(nil), message.PacketSequences...),
	}
}

func detailsObject(encoded string) any {
	if encoded == "" {
		return map[string]any{}
	}
	decoder := json.NewDecoder(bytes.NewBufferString(encoded))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return map[string]any{}
	}
	return value
}

func endpoint(ip string, port *uint16) string {
	if ip == "" {
		return ""
	}
	if port == nil {
		return ip
	}
	return net.JoinHostPort(ip, strconv.FormatUint(uint64(*port), 10))
}

func packetFilter(req *http.Request, namespace string) (clickhouse.PacketFilter, error) {
	query := req.URL.Query()
	filter := clickhouse.PacketFilter{
		Namespace: namespace, SessionID: query.Get("session"), WorkloadKind: query.Get("workloadKind"),
		WorkloadName: query.Get("workloadName"), PodName: query.Get("pod"), Protocol: query.Get("protocol"),
		Summary: query.Get("q"), IP: query.Get("ip"), SrcIP: query.Get("srcIP"), DstIP: query.Get("dstIP"),
	}
	if filter.PodName == "" {
		filter.PodName = query.Get("podName")
	}
	var err error
	if filter.Generation, err = optionalUint64(query.Get("generation")); err != nil {
		return filter, fmt.Errorf("invalid generation")
	}
	if filter.Port, err = optionalPort(query.Get("port")); err != nil {
		return filter, err
	}
	if filter.SrcPort, err = optionalPort(query.Get("srcPort")); err != nil {
		return filter, err
	}
	if filter.DstPort, err = optionalPort(query.Get("dstPort")); err != nil {
		return filter, err
	}
	if err := setTimeRange(query, &filter.From, &filter.To, true); err != nil {
		return filter, err
	}
	if filter.Limit, err = queryLimit(query.Get("limit")); err != nil {
		return filter, err
	}
	if encoded := query.Get("cursor"); encoded != "" {
		cursor, err := decodeCursor(encoded)
		if err != nil {
			return filter, fmt.Errorf("invalid cursor")
		}
		filter.Cursor = &cursor
	}
	return filter, nil
}

func messageFilter(req *http.Request, namespace string) (MessageFilter, error) {
	query := req.URL.Query()
	filter := MessageFilter{Namespace: namespace, SessionID: query.Get("session"), Protocol: query.Get("protocol")}
	var err error
	if filter.Generation, err = optionalUint64(query.Get("generation")); err != nil {
		return filter, fmt.Errorf("invalid generation")
	}
	if filter.FlowID, err = optionalUint64(query.Get("flowID")); err != nil {
		return filter, fmt.Errorf("invalid flowID")
	}
	if err := setTimeRangeValues(query.Get("from"), query.Get("to"), &filter.From, &filter.To, true); err != nil {
		return filter, err
	}
	if filter.Limit, err = queryLimit(query.Get("limit")); err != nil {
		return filter, err
	}
	return filter, nil
}

func setTimeRange(query map[string][]string, from, to *time.Time, defaults bool) error {
	values := make(map[string]string, len(query))
	for key, entries := range query {
		if len(entries) != 0 {
			values[key] = entries[0]
		}
	}
	return setTimeRangeValues(values["from"], values["to"], from, to, defaults)
}

func setTimeRangeValues(fromValue, toValue string, from, to *time.Time, defaults bool) error {
	var err error
	if fromValue != "" {
		if *from, err = parseTime(fromValue); err != nil {
			return fmt.Errorf("invalid from time")
		}
	}
	if toValue != "" {
		if *to, err = parseTime(toValue); err != nil {
			return fmt.Errorf("invalid to time")
		}
	}
	if defaults {
		if to.IsZero() {
			*to = time.Now()
		}
		if from.IsZero() {
			*from = to.Add(-15 * time.Minute)
		}
	}
	if !from.IsZero() && !to.IsZero() && !from.Before(*to) {
		return fmt.Errorf("from must be before to")
	}
	return nil
}

func parseTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, fmt.Errorf("time is required")
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		return time.Unix(seconds, 0).UTC(), nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}

func queryLimit(value string) (int, error) {
	if value == "" {
		return 200, nil
	}
	limit, err := strconv.Atoi(value)
	if err != nil || limit <= 0 {
		return 0, fmt.Errorf("limit must be a positive integer")
	}
	if limit > 1000 {
		limit = 1000
	}
	return limit, nil
}

func optionalUint64(value string) (*uint64, error) {
	if value == "" {
		return nil, nil
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return nil, err
	}
	return &parsed, nil
}

func optionalPort(value string) (*uint16, error) {
	if value == "" {
		return nil, nil
	}
	parsed, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid port")
	}
	port := uint16(parsed)
	return &port, nil
}

func encodeCursor(cursor clickhouse.PacketCursor) string {
	encoded, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(encoded)
}

func decodeCursor(value string) (clickhouse.PacketCursor, error) {
	var cursor clickhouse.PacketCursor
	encoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return cursor, err
	}
	if err := json.Unmarshal(encoded, &cursor); err != nil || cursor.SessionID == "" || cursor.EventTime.IsZero() {
		return clickhouse.PacketCursor{}, fmt.Errorf("invalid cursor")
	}
	return cursor, nil
}

func encodePacketID(key traffic.PacketKey) string {
	return base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%s:%d:%d", key.SessionID, key.Generation, key.Sequence)))
}

func decodePacketID(value string) (traffic.PacketKey, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		decoded = []byte(value)
	}
	parts := strings.Split(string(decoded), ":")
	if len(parts) != 3 || parts[0] == "" {
		return traffic.PacketKey{}, fmt.Errorf("invalid packet ID")
	}
	generation, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return traffic.PacketKey{}, err
	}
	sequence, err := strconv.ParseUint(parts[2], 10, 64)
	if err != nil {
		return traffic.PacketKey{}, err
	}
	return traffic.PacketKey{SessionID: parts[0], Generation: generation, Sequence: sequence}, nil
}

func (r *Router) storeAvailable(w http.ResponseWriter) bool {
	if r.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "ClickHouse store unavailable")
		return false
	}
	return true
}
