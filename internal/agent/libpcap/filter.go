package libpcap

import (
	"fmt"
	"strings"

	"github.com/kubenetworks/kubecap/internal/capture"
)

func CombineFilters(raw, structured string) string {
	switch {
	case raw != "" && structured != "":
		return "(" + raw + ") and (" + structured + ")"
	case raw != "":
		return raw
	default:
		return structured
	}
}

func FilterToBPF(f capture.Filter) string {
	groups := make([]string, 0, 5)
	if len(f.Protocols) > 0 {
		protocols := make([]string, len(f.Protocols))
		for i, protocol := range f.Protocols {
			protocols[i] = strings.ToLower(protocol)
		}
		groups = append(groups, "("+strings.Join(protocols, " or ")+")")
	}
	groups = appendCIDR(groups, "src", f.SourceCIDRs)
	groups = appendCIDR(groups, "dst", f.DestinationCIDRs)
	groups = appendPorts(groups, "src", f.SourcePorts)
	groups = appendPorts(groups, "dst", f.DestinationPorts)
	return strings.Join(groups, " and ")
}

func appendCIDR(groups []string, direction string, values []string) []string {
	if len(values) == 0 {
		return groups
	}
	terms := make([]string, len(values))
	for i, value := range values {
		terms[i] = "(" + direction + " net " + value + ")"
	}
	return append(groups, "("+strings.Join(terms, " or ")+")")
}

func appendPorts(groups []string, direction string, values []capture.PortRange) []string {
	if len(values) == 0 {
		return groups
	}
	terms := make([]string, len(values))
	for i, port := range values {
		if port.First == port.Last {
			terms[i] = fmt.Sprintf("(%s port %d)", direction, port.First)
		} else {
			terms[i] = fmt.Sprintf("(%s portrange %d-%d)", direction, port.First, port.Last)
		}
	}
	return append(groups, "("+strings.Join(terms, " or ")+")")
}
