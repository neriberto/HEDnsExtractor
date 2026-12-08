package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HuntDownProject/hednsextractor/utils"
)

func TestCleanTargetsValidationAndNormalization(t *testing.T) {
	tests := []struct {
		name      string
		targets   []string
		allowNet  bool
		limit     int
		want      []string
		wantError bool
	}{
		{name: "normalized hostname", targets: []string{" Example.COM "}, limit: 1, want: []string{"example.com"}},
		{name: "IP and CIDR", targets: []string{"192.0.2.1", "192.0.2.0/24"}, allowNet: true, limit: 2, want: []string{"192.0.2.1", "192.0.2.0/24"}},
		{name: "IP rejected when disabled", targets: []string{"192.0.2.1"}, limit: 1, wantError: true},
		{name: "empty", limit: 1, wantError: true},
		{name: "over limit", targets: []string{"a.example", "b.example"}, limit: 1, wantError: true},
		{name: "invalid hostname", targets: []string{"not a hostname"}, limit: 1, wantError: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := cleanTargets(tt.targets, tt.allowNet, tt.limit)
			if (err != nil) != tt.wantError {
				t.Fatalf("cleanTargets error = %v, wantError %v", err, tt.wantError)
			}
			if err == nil && strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("cleanTargets = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCompileRegexValidation(t *testing.T) {
	if re, ok := compileRegex(httptest.NewRecorder(), ""); !ok || re != nil {
		t.Fatalf("empty regex = %v, %v", re, ok)
	}
	if re, ok := compileRegex(httptest.NewRecorder(), `^mail\.`); !ok || !re.MatchString("mail.example") {
		t.Fatalf("valid regex = %v, %v", re, ok)
	}
	for _, pattern := range []string{"[", strings.Repeat("a", maxRegexLength+1)} {
		w := httptest.NewRecorder()
		if re, ok := compileRegex(w, pattern); ok || re != nil || w.Code != http.StatusBadRequest {
			t.Errorf("compileRegex(%q) = %v, %v; status %d", pattern, re, ok, w.Code)
		}
	}
}

func TestDecodeBodyRejectsMalformedAndOversizedJSON(t *testing.T) {
	for _, body := range []string{"{", `{"targets":`, `{"padding":"` + strings.Repeat("x", maxBodyBytes) + `"}`} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		var target TargetRequest
		if decodeBody(w, r, &target) || w.Code != http.StatusBadRequest {
			t.Errorf("decodeBody accepted invalid body of length %d (status %d)", len(body), w.Code)
		}
	}
	var decoded TargetRequest
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"targets":["example.com"]}`))
	if !decodeBody(w, r, &decoded) || len(decoded.Targets) != 1 || decoded.Targets[0] != "example.com" {
		t.Fatalf("decodeBody valid request = %#v, status %d", decoded, w.Code)
	}
}

func TestAuthMiddlewareRequiresBearerToken(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := authMiddleware("expected-token")(next)
	for _, tc := range []struct {
		name   string
		header string
		status int
	}{{"missing", "", http.StatusUnauthorized}, {"wrong", "Bearer wrong", http.StatusUnauthorized}, {"valid", "Bearer expected-token", http.StatusNoContent}} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/domains/history", nil)
			if tc.header != "" {
				r.Header.Set("Authorization", tc.header)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d", w.Code, tc.status)
			}
			if tc.status == http.StatusUnauthorized {
				var response ApiResponse
				if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Status != "error" {
					t.Errorf("error response = %#v, err %v", response, err)
				}
			}
		})
	}
}

func TestHealthCheckAndLoopback(t *testing.T) {
	w := httptest.NewRecorder()
	healthCheckHandler(w, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	var response ApiResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Status != "success" {
		t.Fatalf("health response = %#v, err %v", response, err)
	}
	for _, tc := range []struct {
		addr string
		want bool
	}{{"127.0.0.1:8080", true}, {"[::1]:8080", true}, {"localhost:8080", true}, {"0.0.0.0:8080", false}, {"invalid", false}} {
		if got := isLoopback(tc.addr); got != tc.want {
			t.Errorf("isLoopback(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestSendErrorResponseIsJSON(t *testing.T) {
	w := httptest.NewRecorder()
	sendErrorResponse(w, "bad request", http.StatusBadRequest)
	var response ApiResponse
	if w.Code != http.StatusBadRequest || json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Status != "error" || response.Message != "bad request" {
		t.Fatalf("response status=%d body=%q parsed=%#v", w.Code, w.Body.String(), response)
	}
}

func TestDomainHistoryHandlers(t *testing.T) {
	utils.GlobalDomainHistory.ClearHistory()
	t.Cleanup(utils.GlobalDomainHistory.ClearHistory)
	utils.GlobalDomainHistory.AddDomain("a.example", "192.0.2.1", "ptr.example", 2)
	utils.GlobalDomainHistory.AddDomain("b.example", "192.0.2.2", "", 0)

	w := httptest.NewRecorder()
	getDomainHistoryHandler(w, httptest.NewRequest(http.MethodGet, "/", nil))
	var all ApiResponse
	if err := json.Unmarshal(w.Body.Bytes(), &all); err != nil || all.Status != "success" || all.DomainCount != 2 {
		t.Fatalf("getDomainHistoryHandler = %#v, err %v", all, err)
	}

	w = httptest.NewRecorder()
	searchDomainHistoryHandler(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"regex":"^b\\."}`)))
	var filtered ApiResponse
	if err := json.Unmarshal(w.Body.Bytes(), &filtered); err != nil || filtered.Status != "success" {
		t.Fatalf("searchDomainHistoryHandler = %#v, err %v", filtered, err)
	}
	data, err := json.Marshal(filtered.Data)
	if err != nil || !strings.Contains(string(data), "b.example") || strings.Contains(string(data), "a.example") {
		t.Fatalf("filtered history = %s, err %v", data, err)
	}

	w = httptest.NewRecorder()
	searchDomainHistoryHandler(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"regex":"["}`)))
	if w.Code != http.StatusBadRequest {
		t.Errorf("invalid regex status = %d, want 400", w.Code)
	}
	w = httptest.NewRecorder()
	clearDomainHistoryHandler(w, httptest.NewRequest(http.MethodPost, "/", nil))
	if utils.GlobalDomainHistory.GetDomainCount() != 0 {
		t.Error("clearDomainHistoryHandler left history entries")
	}
}

func TestExtractAndResolveRejectInvalidRequests(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		body    string
	}{
		{"extract missing targets", extractHandler, `{"targets":[]}`},
		{"extract malformed regex", extractHandler, `{"targets":["example.com"],"regex":"["}`},
		{"resolve missing targets", resolveDomainsHandler, `{"targets":[]}`},
		{"resolve IP target", resolveDomainsHandler, `{"targets":["192.0.2.1"]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
			tc.handler(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; response %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestResolvedDomainHandlers(t *testing.T) {
	utils.GlobalResolvedDomains.ClearHistory()
	t.Cleanup(utils.GlobalResolvedDomains.ClearHistory)
	utils.GlobalResolvedDomains.AddDomain("a.example", "192.0.2.1", "A", "BR")
	utils.GlobalResolvedDomains.AddDomain("b.example", "192.0.2.2", "B", "US")

	w := httptest.NewRecorder()
	getResolvedDomainsHandler(w, httptest.NewRequest(http.MethodGet, "/", nil))
	var all ApiResponse
	if err := json.Unmarshal(w.Body.Bytes(), &all); err != nil || all.Status != "success" || all.ResolvedDomainCount != 2 {
		t.Fatalf("getResolvedDomainsHandler = %#v, err %v", all, err)
	}

	w = httptest.NewRecorder()
	searchResolvedDomainsHandler(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"regex":"^a\\."}`)))
	var filtered ApiResponse
	if err := json.Unmarshal(w.Body.Bytes(), &filtered); err != nil || filtered.Status != "success" {
		t.Fatalf("searchResolvedDomainsHandler = %#v, err %v", filtered, err)
	}
	data, err := json.Marshal(filtered.Data)
	if err != nil || !strings.Contains(string(data), "a.example") || strings.Contains(string(data), "b.example") {
		t.Fatalf("filtered resolved domains = %s, err %v", data, err)
	}

	w = httptest.NewRecorder()
	clearResolvedDomainsHandler(w, httptest.NewRequest(http.MethodPost, "/", nil))
	if utils.GlobalResolvedDomains.GetDomainCount() != 0 {
		t.Error("clearResolvedDomainsHandler left entries")
	}
}
