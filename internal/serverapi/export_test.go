package serverapi

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/kubenetworks/kubecap/internal/storage/clickhouse"
	"github.com/kubenetworks/kubecap/internal/traffic"
)

func TestClickHouseStoreSatisfiesAPIStore(t *testing.T) {
	var _ Store = (*clickhouse.Store)(nil)
}

func TestExportRejectsMixedLinkTypes(t *testing.T) {
	at := newAPITest(t)
	at.store.coverage = ExportCoverage{Total: 2, LinkTypes: []uint16{1, 113}}
	req := authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2")
	rr := at.serve(req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if at.store.coverageCalls != 1 || at.store.streamCalls != 0 {
		t.Fatalf("coverage/stream calls=%d/%d, want coverage before no stream", at.store.coverageCalls, at.store.streamCalls)
	}
}

func exportSnapshotRecord(session string, generation, sequence uint64, linkType uint16, withRaw bool) clickhouse.ExportRecord {
	packet := traffic.PacketRecord{
		Key:       traffic.PacketKey{SessionID: session, Generation: generation, Sequence: sequence},
		Timestamp: time.Unix(int64(sequence), 0), LinkType: linkType, OriginalLength: 4, CapturedLength: 4,
	}
	record := clickhouse.ExportRecord{Packet: packet}
	if withRaw {
		raw := traffic.RawPacket{Key: packet.Key, Timestamp: packet.Timestamp, LinkType: linkType, OriginalLength: 4, Data: []byte{1, 2, 3, 4}}
		record.Raw = &raw
	}
	return record
}

func TestExportStorageFailuresNeverCommitSuccessfulPartialPCAP(t *testing.T) {
	for _, test := range []struct {
		name   string
		failAt int
	}{
		{name: "before rows", failAt: 0},
		{name: "after first row", failAt: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			at := newAPITest(t)
			at.store.exportRows = []clickhouse.ExportRecord{
				exportSnapshotRecord("s", 1, 1, 1, true),
				exportSnapshotRecord("s", 1, 2, 1, true),
			}
			at.store.exportFailure = errors.New("ClickHouse iteration failed")
			at.store.exportFailureAt = test.failAt
			rr := at.serve(authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2"))
			if rr.Code != http.StatusServiceUnavailable {
				t.Fatalf("status=%d body=%q, want aborted export", rr.Code, rr.Body.String())
			}
			if strings.HasPrefix(rr.Header().Get("Content-Type"), "application/vnd.tcpdump.pcap") || len(rr.Body.Bytes()) != 0 && !strings.Contains(rr.Body.String(), "error") {
				t.Fatalf("partial successful PCAP was committed: headers=%v body=%q", rr.Header(), rr.Body.Bytes())
			}
			if strings.Contains(at.audit.String(), `"event":"export"`) {
				t.Fatal("aborted export was audited as complete")
			}
		})
	}
}

func TestExportDetectsMixedMetadataLinksWhenRawPayloadsAreMissing(t *testing.T) {
	at := newAPITest(t)
	at.store.exportRows = []clickhouse.ExportRecord{
		exportSnapshotRecord("s", 1, 1, 1, true),
		exportSnapshotRecord("s", 2, 1, 113, false),
	}
	rr := at.serve(authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2"))
	if rr.Code != http.StatusConflict || strings.HasPrefix(rr.Header().Get("Content-Type"), "application/vnd.tcpdump.pcap") {
		t.Fatalf("mixed metadata/raw links status=%d headers=%v", rr.Code, rr.Header())
	}
}

func TestExportRejectsLateRawLinkMismatchBeforeCommit(t *testing.T) {
	at := newAPITest(t)
	first := exportSnapshotRecord("s", 1, 1, 1, true)
	second := exportSnapshotRecord("s", 1, 2, 1, true)
	second.Raw.LinkType = 113
	at.store.exportRows = []clickhouse.ExportRecord{first, second}
	rr := at.serve(authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2"))
	if rr.Code != http.StatusConflict || strings.HasPrefix(rr.Header().Get("Content-Type"), "application/vnd.tcpdump.pcap") {
		t.Fatalf("late raw link mismatch status=%d headers=%v", rr.Code, rr.Header())
	}
}

func TestExportRequiresViewPayloadNamespaceAndRange(t *testing.T) {
	at := newAPITest(t)
	delete(at.allowed, "shop/viewpayload")
	req := authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2")
	if rr := at.serve(req); rr.Code != http.StatusForbidden {
		t.Fatalf("viewpayload denial status=%d", rr.Code)
	}
	validation := newAPITest(t)
	for _, target := range []string{
		"/api/v1/export.pcap?session=s&from=1&to=2",
		"/api/v1/export.pcap?namespace=shop&from=1&to=2",
		"/api/v1/export.pcap?namespace=shop&session=s&to=2",
		"/api/v1/export.pcap?namespace=shop&session=s&from=1",
		"/api/v1/export.pcap?namespace=shop&session=s&from=2&to=1",
		"/api/v1/export.pcap?namespace=shop&session=s&from=bad&to=2",
	} {
		req = authorizedExportRequest(t, validation, target)
		if rr := validation.serve(req); rr.Code != http.StatusBadRequest {
			t.Errorf("%s status=%d body=%s", target, rr.Code, rr.Body.String())
		}
	}
}

func TestExportStreamsValidOrderedPCAPWithCoverageHeaders(t *testing.T) {
	at := newAPITest(t)
	at.store.coverage = ExportCoverage{Total: 3, Missing: 1, Truncated: true, LinkTypes: []uint16{1}}
	at.store.raw = []traffic.RawPacket{
		{Key: traffic.PacketKey{SessionID: "s", Generation: 1, Sequence: 2}, Timestamp: time.Unix(1, 300), LinkType: 1, OriginalLength: 100, Data: []byte{0, 1, 2, 0xff}},
		{Key: traffic.PacketKey{SessionID: "s", Generation: 2, Sequence: 1}, Timestamp: time.Unix(1, 900), LinkType: 1, Data: []byte{4, 5, 6}},
	}
	req := authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2")
	rr := at.serve(req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("Content-Type"); got != "application/vnd.tcpdump.pcap" {
		t.Fatalf("Content-Type=%q", got)
	}
	if !strings.Contains(rr.Header().Get("Content-Disposition"), "attachment") || !strings.Contains(rr.Header().Get("Content-Disposition"), ".pcap") {
		t.Fatalf("Content-Disposition=%q", rr.Header().Get("Content-Disposition"))
	}
	if rr.Header().Get("Kubecap-Missing-Packets") != "1" || rr.Header().Get("Kubecap-Truncated") != "true" {
		t.Fatalf("coverage headers=%v", rr.Header())
	}
	if at.store.exportFilter.Namespace != "shop" || at.store.exportFilter.SessionID != "s" || !at.store.exportFilter.From.Equal(time.Unix(1, 0)) || !at.store.exportFilter.To.Equal(time.Unix(2, 0)) {
		t.Fatalf("unsafe export filter: %#v", at.store.exportFilter)
	}

	reader, err := pcapgo.NewReader(bytes.NewReader(rr.Body.Bytes()))
	if err != nil {
		t.Fatalf("invalid PCAP: %v; body=%q", err, rr.Body.Bytes())
	}
	if reader.LinkType() != layers.LinkTypeEthernet {
		t.Fatalf("link type=%v", reader.LinkType())
	}
	for index, want := range []struct {
		data     []byte
		original int
	}{{data: []byte{0, 1, 2, 0xff}, original: 100}, {data: []byte{4, 5, 6}, original: 3}} {
		data, capture, err := reader.ReadPacketData()
		if err != nil {
			t.Fatalf("packet %d: %v", index, err)
		}
		if !bytes.Equal(data, want.data) || capture.CaptureLength != len(want.data) || capture.Length != want.original {
			t.Fatalf("packet %d data=%v capture=%#v, want original=%d", index, data, capture, want.original)
		}
	}
	if _, _, err := reader.ReadPacketData(); err != io.EOF {
		t.Fatalf("PCAP contains trailing summary or packets: %v", err)
	}
	audit := at.audit.String()
	if !strings.Contains(audit, `"event":"export"`) || !strings.Contains(audit, `"namespace":"shop"`) || !strings.Contains(audit, `"identity":"alice"`) || strings.Contains(audit, "valid-token") || strings.Contains(audit, "\\u0000\\u0001") {
		t.Fatalf("unsafe export audit: %s", audit)
	}
}

func TestExportRefusesRangeWithoutRawPackets(t *testing.T) {
	at := newAPITest(t)
	at.store.coverage = ExportCoverage{Total: 2, Missing: 2, LinkTypes: nil}
	req := authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2")
	if rr := at.serve(req); rr.Code != http.StatusConflict || at.store.streamCalls != 0 {
		t.Fatalf("empty raw export status/calls=%d/%d", rr.Code, at.store.streamCalls)
	}
}

func TestExportRequiresOriginAndValidCSRFToken(t *testing.T) {
	for _, test := range []struct {
		name       string
		origin     bool
		token      string
		omitHeader bool
		wantStatus int
	}{
		{name: "missing token", origin: true, omitHeader: true, wantStatus: http.StatusForbidden},
		{name: "invalid token", origin: true, token: "invalid-token", wantStatus: http.StatusForbidden},
		{name: "missing origin", token: "valid", wantStatus: http.StatusForbidden},
		{name: "valid token", origin: true, token: "valid", wantStatus: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			at := newAPITest(t)
			login, rr := at.login(t, "valid-token", false)
			if rr.Code != http.StatusOK {
				t.Fatalf("login status=%d body=%s", rr.Code, rr.Body.String())
			}
			req := httptest.NewRequest(http.MethodGet, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2", nil)
			req.AddCookie(login.session)
			req.AddCookie(login.csrf)
			if test.origin {
				req.Header.Set("Origin", testOrigin)
			}
			if !test.omitHeader {
				token := login.csrf.Value
				if test.token != "valid" {
					token = test.token
				}
				req.Header.Set(csrfHeaderName, token)
			}
			rr = at.serve(req)
			if rr.Code != test.wantStatus {
				t.Fatalf("status=%d body=%s, want %d", rr.Code, rr.Body.String(), test.wantStatus)
			}
			wantCoverageCalls := 0
			if test.wantStatus == http.StatusOK {
				wantCoverageCalls = 1
			}
			if at.store.coverageCalls != wantCoverageCalls {
				t.Fatalf("coverage calls=%d, want %d", at.store.coverageCalls, wantCoverageCalls)
			}
		})
	}
}

func TestExportWithoutOriginRequiresSameOriginFetchMetadataAndCSRF(t *testing.T) {
	for _, test := range []struct {
		name      string
		origin    string
		referer   string
		fetchSite string
		token     string
		want      int
	}{
		{name: "valid browser metadata", referer: testOrigin + "/analyzer?session=s", fetchSite: "same-origin", token: "valid", want: http.StatusOK},
		{name: "missing referer", fetchSite: "same-origin", token: "valid", want: http.StatusForbidden},
		{name: "missing fetch site", referer: testOrigin + "/analyzer", token: "valid", want: http.StatusForbidden},
		{name: "cross-site referer", referer: "https://attacker.test/export", fetchSite: "same-origin", token: "valid", want: http.StatusForbidden},
		{name: "cross-site fetch metadata", referer: testOrigin + "/analyzer", fetchSite: "cross-site", token: "valid", want: http.StatusForbidden},
		{name: "malformed referer", referer: "://bad", fetchSite: "same-origin", token: "valid", want: http.StatusForbidden},
		{name: "missing CSRF", referer: testOrigin + "/analyzer", fetchSite: "same-origin", want: http.StatusForbidden},
		{name: "invalid CSRF", referer: testOrigin + "/analyzer", fetchSite: "same-origin", token: "invalid", want: http.StatusForbidden},
		{name: "cross-site origin cannot use fallback", origin: "https://attacker.test", referer: testOrigin + "/analyzer", fetchSite: "same-origin", token: "valid", want: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			at := newAPITest(t)
			login, rr := at.login(t, "valid-token", false)
			if rr.Code != http.StatusOK {
				t.Fatalf("login status=%d body=%s", rr.Code, rr.Body.String())
			}
			req := httptest.NewRequest(http.MethodGet, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2", nil)
			req.AddCookie(login.session)
			req.AddCookie(login.csrf)
			if test.origin != "" {
				req.Header.Set("Origin", test.origin)
			}
			if test.referer != "" {
				req.Header.Set("Referer", test.referer)
			}
			if test.fetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", test.fetchSite)
			}
			if test.token != "" {
				token := test.token
				if token == "valid" {
					token = login.csrf.Value
				}
				req.Header.Set(csrfHeaderName, token)
			}
			rr = at.serve(req)
			if rr.Code != test.want {
				t.Fatalf("status=%d body=%s, want %d", rr.Code, rr.Body.String(), test.want)
			}
			wantCoverage := 0
			if test.want == http.StatusOK {
				wantCoverage = 1
			}
			if at.store.coverageCalls != wantCoverage {
				t.Fatalf("coverage calls=%d, want %d", at.store.coverageCalls, wantCoverage)
			}
		})
	}
}

func authorizedExportRequest(t *testing.T, at *apiTest, target string) *http.Request {
	t.Helper()
	return at.request(t, http.MethodGet, target, nil)
}

func TestExportGenerationIsPropagated(t *testing.T) {
	at := newAPITest(t)
	at.store.raw = nil
	at.store.coverage = ExportCoverage{Total: 1, LinkTypes: []uint16{1}}
	at.store.exportRows = []clickhouse.ExportRecord{exportSnapshotRecord("s", 9, 1, 1, true)}
	req := authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&generation=9&from=1&to=2")
	rr := at.serve(req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if at.store.exportFilter.Generation == nil || *at.store.exportFilter.Generation != 9 {
		t.Fatalf("generation missing: %#v", at.store.exportFilter)
	}
	if rr.Header().Get("Kubecap-Missing-Packets") != strconv.FormatUint(0, 10) {
		t.Fatal("missing zero coverage header")
	}
	reader, err := pcapgo.NewReader(bytes.NewReader(rr.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = reader.ReadPacketData(); err != nil {
		t.Fatalf("snapshot packet err=%v", err)
	}
	_, _, err = reader.ReadPacketData()
	if err != io.EOF {
		t.Fatalf("trailing packet stream err=%v", err)
	}
}

func TestExportConcurrencyFailsFastAfterAuthorizationAndCleansUp(t *testing.T) {
	at := newAPITest(t)
	directory := t.TempDir()
	at.router.exportTempDir = directory
	at.router.exportSpoolLimit = 1024
	at.router.exports.maxConcurrent = 1
	at.router.exports.totalLimit = 2048
	at.store.exportRows = []clickhouse.ExportRecord{exportSnapshotRecord("s", 1, 1, 1, true)}
	at.store.exportHoldAfter = 1
	at.store.exportStarted = make(chan struct{}, 1)
	at.store.exportRelease = make(chan struct{})
	firstRequest := authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2")
	firstResult := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstResult <- at.serve(firstRequest) }()
	select {
	case <-at.store.exportStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("first export did not reach its gated snapshot")
	}

	denied := at.serve(authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=denied&session=s&from=1&to=2"))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("unauthorized export during saturation status=%d, want 403 before capacity", denied.Code)
	}
	second := at.serve(authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2"))
	if second.Code != http.StatusTooManyRequests || second.Header().Get("Retry-After") == "" {
		t.Fatalf("concurrent export status=%d headers=%v, want fail-fast 429", second.Code, second.Header())
	}
	if active, reserved := exportBudgetUsage(at.router); active != 1 || reserved != 44 {
		t.Fatalf("budget active/reserved=%d/%d, want one export and exact 44-byte PCAP", active, reserved)
	}
	assertExportDirectoryCount(t, directory, 1)

	close(at.store.exportRelease)
	if first := <-firstResult; first.Code != http.StatusOK {
		t.Fatalf("first export status=%d body=%s", first.Code, first.Body.String())
	}
	if active, reserved := exportBudgetUsage(at.router); active != 0 || reserved != 0 {
		t.Fatalf("completed export retained budget active/reserved=%d/%d", active, reserved)
	}
	assertExportDirectoryCount(t, directory, 0)
	if third := at.serve(authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2")); third.Code != http.StatusOK {
		t.Fatalf("released concurrency was not reusable: %d %s", third.Code, third.Body.String())
	}
}

func TestExportAggregateTemporaryBytesFailFastAndReleaseOnErrors(t *testing.T) {
	at := newAPITest(t)
	directory := t.TempDir()
	at.router.exportTempDir = directory
	at.router.exportSpoolLimit = 44
	at.router.exports.maxConcurrent = 2
	at.router.exports.totalLimit = 60
	at.store.exportRows = []clickhouse.ExportRecord{exportSnapshotRecord("s", 1, 1, 1, true)}
	at.store.exportHoldAfter = 1
	at.store.exportStarted = make(chan struct{}, 1)
	at.store.exportRelease = make(chan struct{})
	firstResult := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		firstResult <- at.serve(authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2"))
	}()
	<-at.store.exportStarted
	second := at.serve(authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2"))
	if second.Code != http.StatusTooManyRequests || second.Header().Get("Retry-After") == "" || strings.HasPrefix(second.Header().Get("Content-Type"), "application/vnd.tcpdump.pcap") {
		t.Fatalf("aggregate exhaustion status=%d headers=%v body=%s", second.Code, second.Header(), second.Body.String())
	}
	if active, reserved := exportBudgetUsage(at.router); active != 1 || reserved != 44 {
		t.Fatalf("failed reservation was not rolled back: active/reserved=%d/%d", active, reserved)
	}
	assertExportDirectoryCount(t, directory, 1)
	close(at.store.exportRelease)
	if first := <-firstResult; first.Code != http.StatusOK {
		t.Fatalf("first export status=%d body=%s", first.Code, first.Body.String())
	}
	if active, reserved := exportBudgetUsage(at.router); active != 0 || reserved != 0 {
		t.Fatalf("aggregate reservations leaked: active/reserved=%d/%d", active, reserved)
	}
	assertExportDirectoryCount(t, directory, 0)
}

func TestExportPerFileAndPartialFailuresReleaseAllResources(t *testing.T) {
	t.Run("per-file limit", func(t *testing.T) {
		at := newAPITest(t)
		directory := t.TempDir()
		at.router.exportTempDir = directory
		at.router.exportSpoolLimit = 43
		at.store.exportRows = []clickhouse.ExportRecord{exportSnapshotRecord("s", 1, 1, 1, true)}
		response := at.serve(authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2"))
		if response.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("per-file overflow status=%d body=%s", response.Code, response.Body.String())
		}
		if active, reserved := exportBudgetUsage(at.router); active != 0 || reserved != 0 {
			t.Fatalf("per-file failure leaked active/reserved=%d/%d", active, reserved)
		}
		assertExportDirectoryCount(t, directory, 0)
	})
	t.Run("storage iteration", func(t *testing.T) {
		at := newAPITest(t)
		directory := t.TempDir()
		at.router.exportTempDir = directory
		at.store.exportRows = []clickhouse.ExportRecord{exportSnapshotRecord("s", 1, 1, 1, true)}
		at.store.exportFailure = errors.New("iteration failed")
		at.store.exportFailureAt = 1
		response := at.serve(authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2"))
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("iteration failure status=%d", response.Code)
		}
		if active, reserved := exportBudgetUsage(at.router); active != 0 || reserved != 0 {
			t.Fatalf("iteration failure leaked active/reserved=%d/%d", active, reserved)
		}
		assertExportDirectoryCount(t, directory, 0)
	})
	t.Run("spool creation", func(t *testing.T) {
		at := newAPITest(t)
		at.router.exportTempDir = filepath.Join(t.TempDir(), "missing")
		response := at.serve(authorizedExportRequest(t, at, "/api/v1/export.pcap?namespace=shop&session=s&from=1&to=2"))
		if response.Code != http.StatusInternalServerError {
			t.Fatalf("creation failure status=%d", response.Code)
		}
		if active, reserved := exportBudgetUsage(at.router); active != 0 || reserved != 0 {
			t.Fatalf("creation failure leaked active/reserved=%d/%d", active, reserved)
		}
	})
}

func exportBudgetUsage(router *Router) (int, int64) {
	router.exports.mu.Lock()
	defer router.exports.mu.Unlock()
	return router.exports.active, router.exports.reserved
}

func assertExportDirectoryCount(t *testing.T, directory string, want int) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != want {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("temporary export files=%v, want %d", names, want)
	}
}
