package utils

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVirusTotalRequestRejectsHTTPFailures(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests, http.StatusInternalServerError} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("x-apikey"); got != "test-secret" {
					t.Errorf("x-apikey = %q, want test-secret", got)
				}
				w.WriteHeader(status)
				_, _ = w.Write([]byte("provider error"))
			}))
			defer server.Close()

			oldKey := OptionCmd.VtApiKey
			OptionCmd.VtApiKey = "test-secret"
			defer func() { OptionCmd.VtApiKey = oldKey }()

			_, err := (&Virustotal{}).request(server.URL)
			if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", status)) {
				t.Fatalf("request error = %v, want HTTP %d", err, status)
			}
			if strings.Contains(err.Error(), "test-secret") {
				t.Fatalf("request error exposed API key: %v", err)
			}
		})
	}
}

func TestParseVtReport(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		want    uint64
		wantErr bool
	}{
		{name: "valid", body: `{"data":{"attributes":{"last_analysis_stats":{"malicious":2,"suspicious":3}}}}`, want: 5},
		{name: "zero score", body: `{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0}}}}`, want: 0},
		{name: "missing stats", body: `{"data":{"attributes":{}}}`, wantErr: true},
		{name: "string score", body: `{"data":{"attributes":{"last_analysis_stats":{"malicious":"0","suspicious":0}}}}`, wantErr: true},
		{name: "fractional score", body: `{"data":{"attributes":{"last_analysis_stats":{"malicious":0.5,"suspicious":0}}}}`, wantErr: true},
		{name: "negative score", body: `{"data":{"attributes":{"last_analysis_stats":{"malicious":-1,"suspicious":0}}}}`, wantErr: true},
		{name: "overflowing sum", body: `{"data":{"attributes":{"last_analysis_stats":{"malicious":18446744073709551615,"suspicious":1}}}}`, wantErr: true},
		{name: "provider error", body: `{"error":{"code":"QuotaExceededError"}}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseVtReport("example.com", tt.body)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseVtReport error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Errorf("score = %d, want %d", got, tt.want)
			}
		})
	}
}
