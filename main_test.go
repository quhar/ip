package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

type fakeResolver struct {
	records map[string][]string
	calls   atomic.Int32
}

func (f *fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	f.calls.Add(1)
	if names, ok := f.records[addr]; ok {
		return names, nil
	}
	return nil, nil
}

func newTestServer(t *testing.T, resolver *fakeResolver, rdap *RDAPClient) *Server {
	t.Helper()
	if rdap == nil {
		rdap = NewRDAPClient("", "")
	}
	s := NewServer(&GeoIP{}, rdap)
	if resolver != nil {
		s.resolver = resolver
	}
	return s
}

func TestRootEndpoint(t *testing.T) {
	s := newTestServer(t, &fakeResolver{}, nil)
	h := s.Routes()

	t.Run("plain text from X-Forwarded-For", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Forwarded-For", "203.0.113.42, 10.0.0.1")
		req.Header.Set("Accept", "*/*")
		rec := httptest.NewRecorder()

		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		if got := rec.Body.String(); got != "203.0.113.42\n" {
			t.Fatalf("expected %q, got %q", "203.0.113.42\n", got)
		}
	})

	t.Run("JSON via Accept header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Forwarded-For", "::ffff:198.51.100.7")
		req.Header.Set("Accept", "application/json")
		rec := httptest.NewRecorder()

		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid json: %v", err)
		}
		if body["ip"] != "198.51.100.7" {
			t.Fatalf("expected unmapped IPv4 198.51.100.7, got %q", body["ip"])
		}
	})

	t.Run("RemoteAddr fallback with IPv6", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "[2001:db8::1]:51234"
		rec := httptest.NewRecorder()

		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if got := rec.Body.String(); got != "2001:db8::1\n" {
			t.Fatalf("expected 2001:db8::1\\n, got %q", got)
		}
	})

	t.Run("unknown path returns 404", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/nonexistent", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", rec.Code)
		}
	})
}

func TestDetailsEndpoint(t *testing.T) {
	res := &fakeResolver{
		records: map[string][]string{
			"8.8.8.8": {"dns.google."},
		},
	}
	s := newTestServer(t, res, nil)
	h := s.Routes()

	t.Run("caller details with Caddy headers and PTR caching", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/details", nil)
		req.Header.Set("X-Forwarded-For", "8.8.8.8")
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Client-Proto", "HTTP/2.0")
		req.Header.Set("X-Client-TLS", "tls1.3")
		req.Header.Set("User-Agent", "curl/8.7.1")
		rec := httptest.NewRecorder()

		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		out := rec.Body.String()
		for _, want := range []string{"8.8.8.8", "IPv4", "https", "HTTP/2.0", "tls1.3", "dns.google", "curl/8.7.1"} {
			if !strings.Contains(out, want) {
				t.Errorf("expected output to contain %q, got:\n%s", want, out)
			}
		}

		// Second request should hit PTR cache.
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req)
		if got := res.calls.Load(); got != 1 {
			t.Fatalf("expected PTR resolver to be called once (cached), got %d", got)
		}
	})

	t.Run("arbitrary IP lookup omits caller headers and supports format=json", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/details/8.8.8.8?format=json", nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.1")
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Client-TLS", "tls1.3")
		req.Header.Set("User-Agent", "curl/8.7.1")
		rec := httptest.NewRecorder()

		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		var d DetailsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
			t.Fatalf("invalid json: %v", err)
		}
		if d.IP != "8.8.8.8" || d.PTR != "dns.google" {
			t.Fatalf("unexpected details: %+v", d)
		}
		if d.Proto != "" || d.TLSVersion != "" || d.UserAgent != "" {
			t.Fatalf("expected caller-only fields to be omitted for arbitrary IP, got %+v", d)
		}
	})

	t.Run("invalid IP returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/details/not-an-ip", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	})

	t.Run("private IP shows scope", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/details/10.0.0.5?format=json", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		var d DetailsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
			t.Fatalf("invalid json: %v", err)
		}
		if d.Scope != "private" {
			t.Fatalf("expected scope=private, got %q", d.Scope)
		}
	})
}

func TestSingleFieldShortcuts(t *testing.T) {
	res := &fakeResolver{
		records: map[string][]string{
			"8.8.8.8": {"dns.google."},
		},
	}
	s := newTestServer(t, res, nil)
	h := s.Routes()

	req := httptest.NewRequest(http.MethodGet, "/ptr/8.8.8.8", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "dns.google\n" {
		t.Fatalf("unexpected /ptr response: %d %q", rec.Code, rec.Body.String())
	}

	reqMiss := httptest.NewRequest(http.MethodGet, "/ptr/198.51.100.99", nil)
	recMiss := httptest.NewRecorder()
	h.ServeHTTP(recMiss, reqMiss)
	if recMiss.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing PTR, got %d", recMiss.Code)
	}

	reqHealth := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, reqHealth)
	if recHealth.Code != http.StatusOK || recHealth.Body.String() != "ok\n" {
		t.Fatalf("unexpected /healthz response: %d %q", recHealth.Code, recHealth.Body.String())
	}
}

func TestWHOISAndRDAPCaching(t *testing.T) {
	var hits atomic.Int32
	mockRIR := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/ip/8.8.8.8" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write([]byte(`{
			"handle": "NET-8-8-8-0-2",
			"name": "GOGL",
			"type": "DIRECT ALLOCATION",
			"country": "US",
			"status": ["active"],
			"startAddress": "8.8.8.0",
			"endAddress": "8.8.8.255",
			"port43": "whois.arin.net",
			"cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
			"events": [
				{"eventAction": "registration", "eventDate": "2023-12-28T17:24:33-05:00"},
				{"eventAction": "last changed", "eventDate": "2024-01-10T09:00:00Z"}
			],
			"entities": [
				{
					"roles": ["registrant"],
					"vcardArray": ["vcard", [
						["fn", {}, "text", "Google LLC"]
					]],
					"entities": [
						{
							"roles": ["abuse"],
							"vcardArray": ["vcard", [
								["fn", {}, "text", "Abuse"],
								["email", {}, "text", "network-abuse@google.com"],
								["tel", {}, "uri", "tel:+1-650-253-0000"]
							]]
						}
					]
				}
			]
		}`))
	}))
	defer mockRIR.Close()

	rdap := NewRDAPClient("", "")
	rdap.v4Entries = []bootstrapEntry{
		{prefix: netip.MustParsePrefix("8.0.0.0/8"), url: mockRIR.URL + "/"},
	}
	rdap.v4Loaded = true

	s := newTestServer(t, &fakeResolver{}, rdap)
	h := s.Routes()

	// First request hits mock RIR.
	req := httptest.NewRequest(http.MethodGet, "/whois/8.8.8.8?format=json", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var info WHOISInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if info.RIR != "ARIN" || info.Org != "Google LLC" || info.AbuseEmail != "network-abuse@google.com" || info.AbusePhone != "+1-650-253-0000" {
		t.Fatalf("unexpected WHOIS info: %+v", info)
	}
	if info.Registered != "2023-12-28" || info.Changed != "2024-01-10" {
		t.Fatalf("unexpected dates: %+v", info)
	}
	if info.Cached {
		t.Fatalf("expected first response not to be cached")
	}

	// Second request for another IP in the same /24 should hit CIDR cache!
	req2 := httptest.NewRequest(http.MethodGet, "/rdap/8.8.8.4?format=json", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec2.Code)
	}
	var info2 WHOISInfo
	if err := json.Unmarshal(rec2.Body.Bytes(), &info2); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if info2.IP != "8.8.8.4" || !info2.Cached {
		t.Fatalf("expected cached response for 8.8.8.4, got %+v", info2)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected exactly 1 upstream RIR request, got %d", got)
	}

	// Plain text formatting works too.
	req3 := httptest.NewRequest(http.MethodGet, "/whois/8.8.8.4", nil)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec3.Code)
	}
	for _, want := range []string{"8.8.8.4", "ARIN", "8.8.8.0/24", "Google LLC", "network-abuse@google.com"} {
		if !strings.Contains(rec3.Body.String(), want) {
			t.Errorf("expected plain text WHOIS to contain %q, got:\n%s", want, rec3.Body.String())
		}
	}

	// Private IP does not query RIR.
	reqPriv := httptest.NewRequest(http.MethodGet, "/whois/192.168.1.1?format=json", nil)
	recPriv := httptest.NewRecorder()
	h.ServeHTTP(recPriv, reqPriv)
	if recPriv.Code != http.StatusOK {
		t.Fatalf("expected 200 for private IP, got %d", recPriv.Code)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected no upstream RIR call for private IP, got %d hits", got)
	}
}
