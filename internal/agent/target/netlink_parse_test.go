package target

import "testing"

func TestParseHostInterface(t *testing.T) {
	got, err := ParseHostInterface("2: eth0@if17: <BROADCAST,MULTICAST,UP> mtu 1500\n")
	if err != nil || got.Name != "eth0" || got.PeerIfIndex != 17 {
		t.Fatalf("got %#v, %v", got, err)
	}
}

func TestParseHostInterfaceRejectsMissingOrMalformedPeer(t *testing.T) {
	for _, line := range []string{
		"1: lo: <LOOPBACK,UP> mtu 65536\n",
		"2: eth0: <BROADCAST,UP> mtu 1500\n",
		"2: eth0@if: <BROADCAST,UP> mtu 1500\n",
		"2: eth0@ifx17: <BROADCAST,UP> mtu 1500\n",
		"not ip link output\n",
	} {
		t.Run(line, func(t *testing.T) {
			if _, err := ParseHostInterface(line); err == nil {
				t.Fatalf("ParseHostInterface(%q) accepted missing or malformed peer", line)
			}
		})
	}
}
