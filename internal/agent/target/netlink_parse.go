package target

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// HostInterface identifies the host-side peer of a container interface.
type HostInterface struct {
	Name        string
	PeerIfIndex int
}

var peerPattern = regexp.MustCompile(`^\d+:\s+([^:@]+)@if(\d+):`)

func ParseHostInterface(line string) (HostInterface, error) {
	m := peerPattern.FindStringSubmatch(strings.TrimSpace(line))
	if len(m) != 3 {
		return HostInterface{}, fmt.Errorf("no host peer in %q", line)
	}
	n, err := strconv.Atoi(m[2])
	if err != nil {
		return HostInterface{}, err
	}
	return HostInterface{Name: m[1], PeerIfIndex: n}, nil
}
