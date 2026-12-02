package serverapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/kubenetworks/kubecap/internal/auth"
	"github.com/kubenetworks/kubecap/internal/storage/clickhouse"
	"github.com/kubenetworks/kubecap/internal/traffic"
)

const (
	exportSnapLen                  = 1 << 20
	defaultExportSpoolLimit  int64 = 1 << 30
	defaultExportTotalLimit  int64 = 2 << 30
	defaultExportConcurrency       = 2
	pcapHeaderBytes          int64 = 24
	pcapRecordPadding        int64 = 16
)

func (r *Router) exportPCAP(w http.ResponseWriter, req *http.Request) {
	if !r.requireExport(w, req) {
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

	reservation, err := r.exports.acquire()
	if err != nil {
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	}

	// No success bytes are committed until one consistent snapshot has been
	// completely iterated and encoded. A file bounds RAM, not response validity.
	spool, err := os.CreateTemp(r.exportTempDir, "kubecap-export-*.pcap")
	if err != nil {
		reservation.release()
		writeError(w, http.StatusInternalServerError, "could not prepare export")
		return
	}
	defer func() {
		_ = spool.Close()
		_ = os.Remove(spool.Name())
		reservation.release()
	}()
	coverage, err := r.writeExportSnapshot(req.Context(), filter, spool, reservation)
	if err != nil {
		var exportErr *exportError
		if errors.As(err, &exportErr) {
			if exportErr.status == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", "1")
			}
			writeError(w, exportErr.status, exportErr.message)
		} else {
			writeError(w, http.StatusServiceUnavailable, "export snapshot failed")
		}
		return
	}
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		writeError(w, http.StatusInternalServerError, "could not replay export")
		return
	}
	info, err := spool.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not finalize export")
		return
	}

	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", "attachment; filename="+strconv.Quote("kubecap-"+safeFilename(filter.SessionID)+".pcap"))
	w.Header().Set("Kubecap-Missing-Packets", strconv.FormatUint(coverage.Missing, 10))
	w.Header().Set("Kubecap-Truncated", strconv.FormatBool(coverage.Truncated))
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, spool); err != nil {
		// Content-Length lets clients detect truncation; ErrAbortHandler also
		// prevents net/http from cleanly terminating a partial chunked response.
		panic(http.ErrAbortHandler)
	}
	p := requestPrincipal(req)
	r.deps.Audit.Export(p.identity.Username, namespace, filter.SessionID, coverage.Missing, coverage.Truncated)
}

func (r *Router) writeExportSnapshot(ctx context.Context, filter clickhouse.PacketFilter, spool *os.File, reservation *exportReservation) (ExportCoverage, error) {
	var coverage ExportCoverage
	var writer *pcapgo.Writer
	var previous traffic.PacketKey
	spooled := int64(0)
	spoolLimit := r.exportSpoolLimit
	if spoolLimit <= 0 {
		spoolLimit = defaultExportSpoolLimit
	}
	err := r.deps.Store.StreamExport(ctx, filter, func(record clickhouse.ExportRecord) error {
		packet := record.Packet
		coverage.Total++
		if packet.CapturedLength < packet.OriginalLength {
			coverage.Truncated = true
		}
		if !firstPacket(previous) && (packet.Key.Generation < previous.Generation || packet.Key.Generation == previous.Generation && packet.Key.Sequence <= previous.Sequence) {
			return errPacketOrder
		}
		if writer == nil {
			if pcapHeaderBytes > spoolLimit {
				return exportTooLarge(spoolLimit)
			}
			if err := reservation.reserve(pcapHeaderBytes); err != nil {
				return err
			}
			writer = pcapgo.NewWriter(spool)
			if err := writer.WriteFileHeader(exportSnapLen, layers.LinkType(packet.LinkType)); err != nil {
				return err
			}
			coverage.LinkTypes = []uint16{packet.LinkType}
			spooled = pcapHeaderBytes
		} else if packet.LinkType != coverage.LinkTypes[0] {
			return errPacketLinkType
		}
		previous = packet.Key
		if record.Raw == nil {
			coverage.Missing++
			return nil
		}
		raw := *record.Raw
		if raw.Key != packet.Key {
			return errPacketIdentity
		}
		if raw.LinkType != packet.LinkType {
			return errPacketLinkType
		}
		originalLength := len(raw.Data)
		if raw.OriginalLength > uint32(originalLength) {
			originalLength = int(raw.OriginalLength)
		}
		if packet.OriginalLength > uint32(originalLength) {
			originalLength = int(packet.OriginalLength)
		}
		if originalLength > len(raw.Data) {
			coverage.Truncated = true
		}
		recordBytes := pcapRecordPadding + int64(len(raw.Data))
		if spooled+recordBytes > spoolLimit {
			return exportTooLarge(spoolLimit)
		}
		if err := reservation.reserve(recordBytes); err != nil {
			return err
		}
		if err := writer.WritePacket(gopacket.CaptureInfo{
			Timestamp: raw.Timestamp, CaptureLength: len(raw.Data), Length: originalLength,
		}, raw.Data); err != nil {
			return err
		}
		spooled += pcapRecordPadding + int64(len(raw.Data))
		return nil
	})
	if err != nil {
		return coverage, err
	}
	switch {
	case coverage.Total == 0:
		return coverage, &exportError{status: http.StatusNotFound, message: "no packets match this export range"}
	case coverage.Missing > coverage.Total:
		return coverage, &exportError{status: http.StatusInternalServerError, message: "invalid export coverage"}
	case coverage.Missing == coverage.Total:
		return coverage, &exportError{status: http.StatusConflict, message: "no raw packets are available in this range"}
	case writer == nil:
		return coverage, &exportError{status: http.StatusInternalServerError, message: "export coverage has no link type"}
	}
	return coverage, nil
}

func firstPacket(previous traffic.PacketKey) bool {
	return previous.SessionID == "" && previous.Generation == 0 && previous.Sequence == 0
}

var (
	errPacketOrder    = &exportError{status: http.StatusInternalServerError, message: "raw packet stream is not ordered"}
	errPacketLinkType = &exportError{status: http.StatusConflict, message: "mixed link types require a narrower range or one generation"}
	errPacketIdentity = &exportError{status: http.StatusInternalServerError, message: "export metadata and raw packet identity differ"}
	errExportBusy     = errors.New("another export is already using the available concurrency; retry shortly")
	errExportCapacity = &exportError{status: http.StatusTooManyRequests, message: "aggregate temporary export capacity is exhausted; retry shortly"}
)

type exportError struct {
	status  int
	message string
}

func (e *exportError) Error() string { return e.message }

func exportTooLarge(limit int64) error {
	return &exportError{status: http.StatusRequestEntityTooLarge, message: fmt.Sprintf("PCAP export exceeds the configured %d-byte spool limit", limit)}
}

type exportBudget struct {
	mu            sync.Mutex
	active        int
	reserved      int64
	maxConcurrent int
	totalLimit    int64
}

type exportReservation struct {
	budget   *exportBudget
	reserved int64
	once     sync.Once
}

func (b *exportBudget) acquire() (*exportReservation, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	maximum := b.maxConcurrent
	if maximum <= 0 {
		maximum = defaultExportConcurrency
	}
	if b.active >= maximum {
		return nil, errExportBusy
	}
	b.active++
	return &exportReservation{budget: b}, nil
}

func (r *exportReservation) reserve(amount int64) error {
	if amount < 0 {
		return errors.New("negative export reservation")
	}
	r.budget.mu.Lock()
	defer r.budget.mu.Unlock()
	totalLimit := r.budget.totalLimit
	if totalLimit <= 0 {
		totalLimit = defaultExportTotalLimit
	}
	// Subtraction avoids integer overflow for attacker-influenced row sizes.
	if amount > totalLimit-r.budget.reserved {
		return errExportCapacity
	}
	r.budget.reserved += amount
	r.reserved += amount
	return nil
}

func (r *exportReservation) release() {
	r.once.Do(func() {
		r.budget.mu.Lock()
		r.budget.reserved -= r.reserved
		r.budget.active--
		r.budget.mu.Unlock()
	})
}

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
