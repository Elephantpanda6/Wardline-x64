package wardline

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func TestIPCFrameAndCheckedResponse(t *testing.T) {
	frame, err := EncodeIPCFrame(buildHealthRequest())
	if err != nil {
		t.Fatalf("encode failed: %v", err)
	}
	if len(frame) <= 4 {
		t.Fatalf("frame unexpectedly short: %d", len(frame))
	}

	okBytes, err := EncodeIPCFrame(&GuardResponse{Status: "ok"})
	if err != nil {
		t.Fatalf("encode ok response failed: %v", err)
	}
	decoded, err := DecodeIPCFrame(bytes.NewReader(okBytes))
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if _, err := CheckResponse(decoded); err != nil {
		t.Fatalf("unexpected error checking ok response: %v", err)
	}

	var appErr *ApprovalRequiredError
	_, err = CheckResponse(&GuardResponse{
		Status:   "approval_required",
		TicketID: "t-1",
		ScopeKey: "exec:cargo",
		Reason:   "human confirm",
	})
	if !errors.As(err, &appErr) {
		t.Fatalf("expected ApprovalRequiredError, got %v", err)
	}
}

func TestWireProtocolPayloadsAndBusyDetection(t *testing.T) {
	maxBytes := 256
	ttl := uint64(60)

	cases := []struct {
		name string
		got  map[string]any
		want map[string]any
	}{
		{"health", buildHealthRequest(), map[string]any{"op": "health"}},
		{"learn", buildLearnRequest(), map[string]any{"op": "capability_learn"}},
		{
			"fs_read",
			buildFsReadRequest("notes.txt", &maxBytes),
			map[string]any{"op": "broker_file_read", "path": "notes.txt", "max_bytes": 256},
		},
		{
			"fs_read_opaque",
			buildFsReadOpaqueRequest("secret.txt", nil, true),
			map[string]any{
				"op":               "broker_file_read",
				"path":             "secret.txt",
				"as_opaque_handle": true,
				"allowed_hosts":    []string{},
				"allow_fs_write":   true,
			},
		},
		{
			"fs_write",
			buildFsWriteRequest("out.txt", []byte("foobar"), true, "t-1"),
			map[string]any{
				"op":                 "broker_file_write",
				"path":               "out.txt",
				"content_b64":        "Zm9vYmFy",
				"append":             true,
				"approval_ticket_id": "t-1",
			},
		},
		{"provenance_status", buildProvenanceStatusRequest(), map[string]any{"op": "provenance_status"}},
		{
			"session_advance_phase",
			buildSessionAdvancePhaseRequest("run"),
			map[string]any{"op": "session_advance_phase", "target_phase": "run"},
		},
		{
			"opaque_mint",
			buildOpaqueMintRequest([]byte("secret"), []string{"api.github.com"}, false, &ttl),
			map[string]any{
				"op":             "opaque_mint",
				"content_b64":    "c2VjcmV0",
				"allowed_hosts":  []string{"api.github.com"},
				"allow_fs_write": false,
				"ttl_secs":       uint64(60),
			},
		},
		{
			"opaque_inspect",
			buildOpaqueInspectRequest("wl://cap/0123456789abcdef0123456789abcdef"),
			map[string]any{
				"op":     "opaque_inspect",
				"handle": "wl://cap/0123456789abcdef0123456789abcdef",
			},
		},
		{"escrow_begin", buildEscrowBeginRequest("tx-go"), map[string]any{"op": "escrow_begin", "label": "tx-go"}},
		{"escrow_status", buildEscrowStatusRequest(), map[string]any{"op": "escrow_status"}},
		{
			"escrow_commit",
			buildEscrowCommitRequest("t-2"),
			map[string]any{"op": "escrow_commit", "approval_ticket_id": "t-2"},
		},
		{"escrow_rollback", buildEscrowRollbackRequest(), map[string]any{"op": "escrow_rollback"}},
	}

	for _, tc := range cases {
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Fatalf("%s: got %#v, want %#v", tc.name, tc.got, tc.want)
		}
		encoded, err := json.Marshal(tc.got)
		if err != nil {
			t.Fatalf("%s: marshal failed: %v", tc.name, err)
		}
		if !strings.Contains(string(encoded), `"op":`) {
			t.Fatalf("%s: missing op field in %s", tc.name, string(encoded))
		}
	}

	if !isPipeBusyError(syscall.Errno(231)) {
		t.Fatal("expected ERROR_PIPE_BUSY (231) to be detected as busy")
	}
	if isPipeBusyError(errors.New("permission denied")) {
		t.Fatal("did not expect permission denied to be detected as busy")
	}
}

func TestLiveContractPipe(t *testing.T) {
	pipe := os.Getenv("WARDLINE_LIVE_TEST_PIPE")
	if pipe == "" {
		t.Skip("WARDLINE_LIVE_TEST_PIPE not set")
	}

	client := NewClient("wardline", pipe)

	healthResp, err := client.Health()
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	if healthResp.Status != "ok" {
		t.Fatalf("unexpected health status: %s", healthResp.Status)
	}

	if _, err := client.Learn(); err != nil {
		t.Fatalf("Learn failed: %v", err)
	}

	if _, err := client.ProvenanceStatus(); err != nil {
		t.Fatalf("ProvenanceStatus failed: %v", err)
	}

	mintResp, err := client.OpaqueMint([]byte("GO_LIVE_SECRET_77"), nil, true, nil)
	if err != nil {
		t.Fatalf("OpaqueMint failed: %v", err)
	}
	payloadMap, ok := mintResp.Payload.(map[string]any)
	if !ok {
		t.Fatalf("unexpected mint payload: %#v", mintResp.Payload)
	}
	handle, _ := payloadMap["handle"].(string)
	if handle == "" {
		handle, _ = payloadMap["opaque_handle"].(string)
	}
	if !strings.HasPrefix(handle, "wl://cap/") {
		t.Fatalf("expected wl://cap/ handle, got %q (payload=%#v)", handle, payloadMap)
	}

	inspectResp, err := client.OpaqueInspect(handle)
	if err != nil {
		t.Fatalf("OpaqueInspect failed: %v", err)
	}
	rawInspect, _ := json.Marshal(inspectResp.Payload)
	if strings.Contains(string(rawInspect), "GO_LIVE_SECRET_77") {
		t.Fatalf("raw secret leaked in OpaqueInspect: %s", string(rawInspect))
	}

	if _, err := client.EscrowBegin("go-live"); err != nil {
		t.Fatalf("EscrowBegin failed: %v", err)
	}
	if _, err := client.EscrowStatus(); err != nil {
		t.Fatalf("EscrowStatus failed: %v", err)
	}
	if _, err := client.EscrowRollback(); err != nil {
		t.Fatalf("EscrowRollback failed: %v", err)
	}
}
