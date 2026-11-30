package serverapi

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/kubenetworks/kubecap/internal/auth"
	"github.com/kubenetworks/kubecap/internal/storage/clickhouse"
	"github.com/kubenetworks/kubecap/internal/traffic"
)

const exportSnapLen = 1 << 20

func (r *Router) exportPCAP(w http.ResponseWriter, req *http.Request) {
	if !r.requireMutation(w, req) {
		return
	}
	namespace := req.URL.Query().Get("namespace")
	if !r.authorize(w, req, namespace, auth.VerbViewPayload) || !r.storeAvailable(w) {
		return
	}
	query := req.URL.Query()
	filter := clickhouse.PacketFilter{Namespace: namespace, SessionID: query.Get("session")}
	if filter.SessionID == "" {
		writeError(w, http.StatusBadRequest, "session is required")
		return
	}
	var err error
	if filter.Generation, err = optionalUint64(query.Get("generation")); err != nil {
		writeError(w, http.StatusBadRequest, "invalid generation")
		return
	}
	if query.Get("from") == "" || query.Get("to") == "" {
		writeError(w, http.StatusBadRequest, "from and to are required")
		return
	}
	if err := setTimeRangeValues(query.Get("from"), query.Get("to"), &filter.From, &filter.To, false); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	coverage, err := r.deps.Store.ExportCoverage(req.Context(), filter)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "export coverage unavailable")
		return
	}
	if coverage.Total == 0 {
		writeError(w, http.StatusNotFound, "no packets match this export range")
		return
	}
	if coverage.Missing > coverage.Total {
		writeError(w, http.StatusInternalServerError, "invalid export coverage")
		return
	}
	if coverage.Missing == coverage.Total {
		writeError(w, http.StatusConflict, "no raw packets are available in this range")
		return
	}
	if len(coverage.LinkTypes) > 1 {
		writeError(w, http.StatusConflict, "mixed link types require a narrower range or one generation")
		return
	}
	if len(coverage.LinkTypes) == 0 {
		writeError(w, http.StatusInternalServerError, "export coverage has no link type")
		return
	}

	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", "attachment; filename="+strconv.Quote("kubecap-"+safeFilename(filter.SessionID)+".pcap"))
	w.Header().Set("Kubecap-Missing-Packets", strconv.FormatUint(coverage.Missing, 10))
	w.Header().Set("Kubecap-Truncated", strconv.FormatBool(coverage.Truncated))
	w.WriteHeader(http.StatusOK)
	writer := pcapgo.NewWriter(w)
	if err := writer.WriteFileHeader(exportSnapLen, layers.LinkType(coverage.LinkTypes[0])); err != nil {
		return
	}
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	var previous traffic.PacketKey
	first := true
	err = r.deps.Store.StreamRaw(req.Context(), filter, func(packet traffic.RawPacket) error {
		if !first && (packet.Key.Generation < previous.Generation || packet.Key.Generation == previous.Generation && packet.Key.Sequence <= previous.Sequence) {
			return errPacketOrder
		}
		if packet.LinkType != coverage.LinkTypes[0] {
			return errPacketLinkType
		}
		first = false
		previous = packet.Key
		originalLength := len(packet.Data)
		if packet.OriginalLength > uint32(originalLength) {
			originalLength = int(packet.OriginalLength)
		}
		return writer.WritePacket(gopacket.CaptureInfo{
			Timestamp: packet.Timestamp, CaptureLength: len(packet.Data), Length: originalLength,
		}, packet.Data)
	})
	if err != nil {
		return
	}
	p := requestPrincipal(req)
	r.deps.Audit.Export(p.identity.Username, namespace, filter.SessionID, coverage.Missing, coverage.Truncated)
}

var (
	errPacketOrder    = &exportError{"raw packet stream is not ordered"}
	errPacketLinkType = &exportError{"raw packet link type differs from coverage"}
)

type exportError struct{ message string }

func (e *exportError) Error() string { return e.message }

func safeFilename(value string) string {
	var result strings.Builder
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' || char == '_' {
			result.WriteRune(char)
		} else {
			result.WriteByte('_')
		}
	}
	if result.Len() == 0 {
		return time.Now().UTC().Format("20060102T150405Z")
	}
	return result.String()
}
