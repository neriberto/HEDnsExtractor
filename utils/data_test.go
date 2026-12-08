package utils

import (
	"reflect"
	"testing"
)

func TestAddRecordMergesRecordsAndKeepsMostSpecificNetwork(t *testing.T) {
	ClearResults()
	t.Cleanup(ClearResults)

	AddRecord("10.0.0.0/16", "10.0.1.2", []string{"ns.example.net"}, []string{"a.example.com"})
	AddRecord("10.0.1.0/24", "10.0.1.2", []string{"ns.example.net", "mail.example.com"}, []string{"a.example.com", "b.example.com"})

	records := GetRecords()
	if len(records) != 1 {
		t.Fatalf("GetRecords returned %d rows, want one", len(records))
	}
	want := Record{IP: "10.0.1.2", Network: "10.0.1.0/24", PTRs: []string{"ns.example.net", "mail.example.com"}, Domains: []string{"a.example.com", "b.example.com"}}
	if !reflect.DeepEqual(records[0], want) {
		t.Errorf("record = %#v, want %#v", records[0], want)
	}
	if got := GetAllResults(); len(got) != 4 {
		t.Errorf("legacy Results has %d entries, want 4: %#v", len(got), got)
	}
	if got, ok := GetResult("b.example.com"); !ok || got.IPAddr != "10.0.1.2" || got.PTR != "ns.example.net" {
		t.Errorf("GetResult = %#v, %v", got, ok)
	}
}

func TestGetRecordsAndGetAllResultsReturnCopies(t *testing.T) {
	ClearResults()
	t.Cleanup(ClearResults)
	AddRecord("10.0.0.0/24", "10.0.0.1", []string{"ns.example.com"}, []string{"www.example.com"})

	records := GetRecords()
	records[0].Domains[0] = "mutated.example.com"
	records[0].PTRs[0] = "mutated.example.net"
	results := GetAllResults()
	delete(results, "www.example.com")

	if got := GetRecords()[0]; got.Domains[0] != "www.example.com" || got.PTRs[0] != "ns.example.com" {
		t.Errorf("stored record changed through returned copy: %#v", got)
	}
	if _, ok := GetResult("www.example.com"); !ok {
		t.Error("stored Results map changed through returned copy")
	}
}

func TestAddRecordDoesNotReplaceNetworkWithLessSpecificOrInvalid(t *testing.T) {
	ClearResults()
	t.Cleanup(ClearResults)
	AddRecord("10.1.2.0/24", "10.1.2.3", nil, []string{"a.example.com"})
	AddRecord("10.1.0.0/16", "10.1.2.3", nil, nil)
	AddRecord("invalid", "10.1.2.3", nil, nil)
	if got := GetRecords()[0].Network; got != "10.1.2.0/24" {
		t.Errorf("network = %q, want most specific prefix", got)
	}
}
