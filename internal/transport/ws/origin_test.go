package ws

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The daemon asks the hub which origin to put in links, and falls back to the
// hub URL it joined whenever the answer is missing or not a bare origin.
func TestHubPublicOrigin(t *testing.T) {
	answer := ""
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/valetfs-hub" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"canonical https origin", 200, `{"public_origin":"https://hub.example"}`, "https://hub.example"},
		{"trailing slash dropped", 200, `{"public_origin":"https://hub.example/"}`, "https://hub.example"},
		{"plain http allowed for a plain http hub", 200, `{"public_origin":"http://127.0.0.1:9"}`, "http://127.0.0.1:9"},
		{"path refused", 200, `{"public_origin":"https://hub.example/x"}`, srv.URL},
		{"other scheme refused", 200, `{"public_origin":"javascript:alert(1)"}`, srv.URL},
		{"userinfo refused", 200, `{"public_origin":"https://a@hub.example"}`, srv.URL},
		{"older hub without the endpoint", 404, ``, srv.URL},
		{"garbage", 200, `not json`, srv.URL},
		{"empty", 200, `{}`, srv.URL},
	} {
		status, answer = tc.status, tc.body
		if got := HubPublicOrigin(srv.URL); got != tc.want {
			t.Errorf("%s: HubPublicOrigin = %q, want %q", tc.name, got, tc.want)
		}
	}

	// A wss:// hub URL falls back to its https origin.
	if got := HubPublicOrigin("wss://127.0.0.1:1/some/path"); got != "https://127.0.0.1:1" {
		t.Errorf("unreachable wss hub: got %q", got)
	}
}

// A hub served over https cannot downgrade the link to plain http.
func TestCleanOriginRefusesDowngrade(t *testing.T) {
	if got := cleanOrigin("http://hub.example", "https://hub.example"); got != "" {
		t.Fatalf("downgrade accepted: %q", got)
	}
}
