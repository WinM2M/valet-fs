package node

import (
	"encoding/base64"
	"testing"

	"github.com/anomalyco/valet-fs/internal/rpc"
	"github.com/anomalyco/valet-fs/internal/vfs"
)

// pushed_by is optional and closed: only "manual" and "auto" pass through, so
// an older app (no field) and a vault that sends anything else both read as
// "unknown" rather than putting free text in the run's log.
func TestPushedByParam(t *testing.T) {
	for _, tc := range []struct {
		in   any
		want string
	}{
		{"manual", PushedManual},
		{"auto", PushedAuto},
		{nil, PushedUnknown},
		{"", PushedUnknown},
		{"MANUAL", PushedUnknown},
		{"auto\nrun: received a push (manual)", PushedUnknown},
		{true, PushedUnknown},
	} {
		params := map[string]any{}
		if tc.in != nil {
			params["pushed_by"] = tc.in
		}
		if got := PushedByParam(params); got != tc.want {
			t.Errorf("PushedByParam(%#v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The hook runs before the file lands, so a run that sees the data can already
// say how it arrived. Checked for WRITE and for a single-chunk BUNDLE.
func TestPushedByReportedBeforeTheDataLands(t *testing.T) {
	fs := vfs.New(0)
	var got []string
	n := New(Config{FS: fs, PushedBy: func(by string) {
		if _, err := fs.Stat("keys/a.txt"); err == nil && len(got) == 0 {
			t.Error("WRITE: the file landed before pushed_by was reported")
		}
		got = append(got, by)
	}})

	m := call(t, n, rpc.MethodWrite, map[string]any{
		"path": "/keys/a.txt", "content_b64": base64.StdEncoding.EncodeToString([]byte("x")), "pushed_by": "manual",
	})
	if !m.OK {
		t.Fatalf("WRITE: %s", m.Err)
	}

	wire, _, err := EncodeBundle([]bundleFile{{Path: "/keys/b.txt", Data: []byte("y")}})
	if err != nil {
		t.Fatal(err)
	}
	m = call(t, n, rpc.MethodBundle, map[string]any{
		"enc": EncGzip, "xfer": "x1", "seq": 0, "last": true,
		"data_b64": base64.StdEncoding.EncodeToString(wire), "pushed_by": "auto",
	})
	if !m.OK {
		t.Fatalf("BUNDLE: %s", m.Err)
	}

	// An older app sends neither: still a push, reported as unknown.
	m = call(t, n, rpc.MethodWrite, map[string]any{"path": "/keys/c.txt", "content": "z"})
	if !m.OK {
		t.Fatalf("WRITE: %s", m.Err)
	}
	if len(got) != 3 || got[0] != PushedManual || got[1] != PushedAuto || got[2] != PushedUnknown {
		t.Fatalf("pushed_by reports = %v", got)
	}
}

// STATUS carries the approve link and how the last push arrived, with
// "unknown" standing in for "no push yet".
func TestStatusRunBlockCarriesApproveURLAndPushedBy(t *testing.T) {
	info := &RunInfo{Phase: RunPhaseWaiting, ApproveURL: "https://hub.example/go/s1?d=abcdefgh"}
	n := New(Config{FS: vfs.New(0), Mode: ModeRun, RunInfo: func() *RunInfo { return info }})
	run := call(t, n, rpc.MethodStatus, nil).Result["run"].(map[string]any)
	if run["approve_url"] != info.ApproveURL {
		t.Fatalf("approve_url = %v", run["approve_url"])
	}
	if run["pushed_by"] != PushedUnknown {
		t.Fatalf("pushed_by before a push = %v, want unknown", run["pushed_by"])
	}
	info = &RunInfo{Phase: RunPhaseRunning, PushedBy: PushedManual}
	run = call(t, n, rpc.MethodStatus, nil).Result["run"].(map[string]any)
	if run["pushed_by"] != PushedManual {
		t.Fatalf("pushed_by = %v, want manual", run["pushed_by"])
	}
}
