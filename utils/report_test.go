package utils

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestRenderJSONWritesOneFindingPerLine(t *testing.T) {
	score := uint64(4)
	findings := []Finding{{Host: "a.example.com", VtScore: &score}, {Host: "b.example.com"}}
	var out strings.Builder
	if err := RenderJSON(&out, findings); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d JSON lines: %s", len(lines), out.String())
	}
	var got Finding
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil || got.Host != findings[0].Host || got.VtScore == nil || *got.VtScore != score {
		t.Errorf("first JSON finding = %#v, err %v", got, err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &got); err != nil || got.Host != findings[1].Host {
		t.Errorf("second JSON finding = %#v, err %v", got, err)
	}
	if err := RenderJSON(failingWriter{}, findings); err == nil {
		t.Error("RenderJSON discarded writer error")
	}
}

func TestRenderCSVIncludesHeaderAndScores(t *testing.T) {
	score := uint64(4)
	findings := []Finding{{Host: "a.example.com", Apex: "example.com", Source: SourceA, IP: "192.0.2.1", VtScore: &score}}
	var out strings.Builder
	if err := RenderCSV(&out, findings); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(out.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0][0] != "host" || rows[1][0] != "a.example.com" || rows[1][7] != "4" {
		t.Fatalf("CSV rows = %#v", rows)
	}
	if err := RenderCSV(failingWriter{}, findings); err == nil {
		t.Error("RenderCSV discarded writer error")
	}
}

func TestRenderListAndDefangWriter(t *testing.T) {
	findings := []Finding{{Host: "a.example.com", Apex: "example.com", GenericPTR: true}}
	var list strings.Builder
	RenderList(&list, findings, false)
	if got := list.String(); got != "example.com\n" {
		t.Errorf("RenderList = %q", got)
	}
	var defanged strings.Builder
	n, err := (DefangWriter{W: &defanged}).Write([]byte("https://a.example.com"))
	if err != nil || n != len("https://a.example.com") || defanged.String() != "hxxps://a[.]example[.]com" {
		t.Errorf("DefangWriter = %d, %v, %q", n, err, defanged.String())
	}
	if _, err := (DefangWriter{W: failingWriter{}}).Write([]byte("domain")); err == nil {
		t.Error("DefangWriter discarded writer error")
	}
}
