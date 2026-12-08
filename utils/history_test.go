package utils

import (
	"os"
	"testing"
	"time"
)

func TestDomainHistoryAddUpdateSearchAndClear(t *testing.T) {
	h := &DomainHistory{}
	h.AddDomain("one.example", "192.0.2.1", "ptr.example", 1)
	first := h.GetDomains()[0].Timestamp
	time.Sleep(time.Millisecond)
	h.AddDomain("one.example", "192.0.2.2", "newptr.example", 3)
	h.AddDomain("two.example", "192.0.2.3", "", 0)

	entries := h.GetDomains()
	if len(entries) != 2 || entries[0].IPAddr != "192.0.2.2" || entries[0].PTR != "newptr.example" || entries[0].VtScore != 3 || !entries[0].Timestamp.After(first) {
		t.Errorf("update was not reflected: %#v", entries)
	}
	if got := h.SearchDomains("^two\\."); len(got) != 1 || got[0].Domain != "two.example" {
		t.Errorf("filtered search = %#v", got)
	}
	if got := h.SearchDomains("["); len(got) != 0 {
		t.Errorf("invalid regex should return no entries, got %#v", got)
	}
	if h.GetDomainCount() != 2 {
		t.Errorf("count = %d, want 2", h.GetDomainCount())
	}
	entries[0].Domain = "mutated"
	if h.GetDomains()[0].Domain == "mutated" {
		t.Error("GetDomains returned the backing slice")
	}
	h.ClearHistory()
	if h.GetDomainCount() != 0 {
		t.Errorf("count after clear = %d", h.GetDomainCount())
	}
}

func TestResolvedDomainsAddUpdateSearchAndClear(t *testing.T) {
	rd := &ResolvedDomains{}
	rd.AddDomain("a.example", "192.0.2.1", "old", "US")
	first := rd.GetDomains()[0].Timestamp
	time.Sleep(time.Millisecond)
	rd.AddDomain("a.example", "192.0.2.2", "new", "BR")
	rd.AddDomain("b.example", "192.0.2.3", "title", "CA")

	entries := rd.GetDomains()
	if len(entries) != 2 || entries[0].IP != "192.0.2.2" || entries[0].Title != "new" || entries[0].Location != "BR" || !entries[0].Timestamp.After(first) {
		t.Errorf("update was not reflected: %#v", entries)
	}
	if got := rd.SearchDomains("^b\\."); len(got) != 1 || got[0].Domain != "b.example" {
		t.Errorf("filtered search = %#v", got)
	}
	if got := rd.SearchDomains("["); len(got) != 0 {
		t.Errorf("invalid regex should return no entries, got %#v", got)
	}
	if rd.GetDomainCount() != 2 {
		t.Errorf("count = %d, want 2", rd.GetDomainCount())
	}
	entries[0].Domain = "mutated"
	if rd.GetDomains()[0].Domain == "mutated" {
		t.Error("GetDomains returned the backing slice")
	}
	rd.ClearHistory()
	if rd.GetDomainCount() != 0 {
		t.Errorf("count after clear = %d", rd.GetDomainCount())
	}
}

func TestResolveDomainsUsesPlaceholdersWithoutHttpx(t *testing.T) {
	oldPath := os.Getenv("PATH")
	isolatedPath := t.TempDir()
	if err := os.Setenv("PATH", isolatedPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Setenv("PATH", oldPath) })

	rd := &ResolvedDomains{}
	if err := rd.ResolveDomains([]string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	entries := rd.GetDomains()
	if len(entries) != 1 || entries[0].Domain != "example.com" || entries[0].Title != "httpx not installed" {
		t.Fatalf("placeholder results = %#v", entries)
	}
	if err := rd.ResolveDomains(nil); err != nil || rd.GetDomainCount() != 1 {
		t.Errorf("empty resolve changed stored domains or returned error: err=%v count=%d", err, rd.GetDomainCount())
	}
}
