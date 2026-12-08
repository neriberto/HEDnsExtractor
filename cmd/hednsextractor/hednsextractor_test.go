package main

import (
	"errors"
	"reflect"
	"testing"

	"github.com/HuntDownProject/hednsextractor/utils"
)

func TestFilterFindingsByVirustotalAppliesMinimumAndCachesHosts(t *testing.T) {
	calls := map[string]int{}
	findings := []utils.Finding{
		{Host: "bad.example", Source: utils.SourceA},
		{Host: "clean.example", Source: utils.SourceA},
		{Host: "bad.example", Source: utils.SourcePTR},
		{Host: "generated.example", GenericPTR: true, Source: utils.SourcePTR},
	}
	got, err := filterFindingsByVirustotal(findings, 2, func(host string) (uint64, error) {
		calls[host]++
		if host == "bad.example" {
			return 3, nil
		}
		return 0, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Host != "bad.example" || got[1].Host != "bad.example" {
		t.Errorf("filtered findings = %#v", got)
	}
	if calls["bad.example"] != 1 || calls["clean.example"] != 1 || calls["generated.example"] != 0 {
		t.Errorf("lookup calls = %#v", calls)
	}
	if got[0].VtScore == nil || *got[0].VtScore != 3 {
		t.Errorf("score not attached: %#v", got[0])
	}
}

func TestFilterFindingsByVirustotalReturnsFailureWithoutPartialResults(t *testing.T) {
	wantErr := errors.New("HTTP 429")
	findings := []utils.Finding{{Host: "first.example"}, {Host: "limited.example"}, {Host: "last.example"}}
	var called []string
	got, err := filterFindingsByVirustotal(findings, 0, func(host string) (uint64, error) {
		called = append(called, host)
		if host == "limited.example" {
			return 0, wantErr
		}
		return 1, nil
	})
	if !errors.Is(err, wantErr) || got != nil {
		t.Fatalf("results=%#v error=%v, want nil results and wrapped HTTP 429", got, err)
	}
	if !reflect.DeepEqual(called, []string{"first.example", "limited.example"}) {
		t.Errorf("lookups continued after failure: %v", called)
	}
}
