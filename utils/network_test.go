package utils

import (
	"reflect"
	"testing"
)

func TestTargetClassification(t *testing.T) {
	if !IsIpAddr("2001:db8::1") || IsIpAddr("2001:db8::/64") || IsIpAddr("invalid") {
		t.Error("IsIpAddr did not distinguish address, prefix and invalid input")
	}
	if !IsIpNet("2001:db8::/64") || IsIpNet("2001:db8::1") || IsIpNet("invalid") {
		t.Error("IsIpNet did not distinguish prefix, address and invalid input")
	}
	for _, tc := range []struct {
		input string
		want  bool
	}{{"AS123", true}, {"as0", true}, {"AS", false}, {"AS12x", false}, {"xAS123", false}} {
		if got := IsASN(tc.input); got != tc.want {
			t.Errorf("IsASN(%q) = %v, want %v", tc.input, got, tc.want)
		}
	}
}

func TestIdentifyTargetDeduplicatesAndRoutesTargets(t *testing.T) {
	oldHosts, oldNetworks, oldDomains := Hosts, Networks, Domains
	Hosts, Networks, Domains = nil, nil, nil
	t.Cleanup(func() { Hosts, Networks, Domains = oldHosts, oldNetworks, oldDomains })

	for _, target := range []string{"  EXAMPLE.com ", "EXAMPLE.com", "192.0.2.7", "192.0.2.0/24", "AS64500", ""} {
		IdentifyTarget(target)
	}
	if !reflect.DeepEqual(Domains, []string{"EXAMPLE.com"}) || !reflect.DeepEqual(Hosts, []string{"192.0.2.7"}) || !reflect.DeepEqual(Networks, []string{"192.0.2.0/24"}) {
		t.Errorf("classified targets domains=%v hosts=%v networks=%v", Domains, Hosts, Networks)
	}
}
