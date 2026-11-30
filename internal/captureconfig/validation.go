package captureconfig

import (
	"fmt"

	kubecapv1 "github.com/kubenetworks/kubecap/api/kubecap/v1alpha1"
	"github.com/kubenetworks/kubecap/internal/capture"
)

var allCaptureCapabilities = capture.Capabilities{EBPF: true, Libpcap: true}

// RequestFromPolicySpec maps a defaulted policy into the common capture request
// representation. Runtime identity fields are deliberately left to the caller.
func RequestFromPolicySpec(spec kubecapv1.CapturePolicySpec) (capture.Request, error) {
	if spec.SnapLen == nil || spec.StoreRaw == nil {
		return capture.Request{}, fmt.Errorf("policy defaults were not applied")
	}
	return capture.Request{
		Mode:      capture.Mode(spec.CaptureMode),
		Interface: spec.Interface,
		Filter: capture.Filter{
			Protocols:        append([]string(nil), spec.Filter.Protocols...),
			SourceCIDRs:      append([]string(nil), spec.Filter.SourceCIDRs...),
			DestinationCIDRs: append([]string(nil), spec.Filter.DestinationCIDRs...),
			SourcePorts:      convertPortRanges(spec.Filter.SourcePorts),
			DestinationPorts: convertPortRanges(spec.Filter.DestinationPorts),
		},
		BPFFilter:           spec.BPFFilter,
		SnapLen:             *spec.SnapLen,
		MaxPacketsPerSecond: spec.MaxPacketsPerSecond,
		MaxBytesPerSecond:   spec.MaxBytesPerSecond,
	}, nil
}

// ValidatePolicySpec validates a defaulted policy without requiring a live
// session, generation, or container. Both engines are considered available so
// validation checks configuration compatibility rather than host capabilities.
func ValidatePolicySpec(spec kubecapv1.CapturePolicySpec) error {
	request, err := RequestFromPolicySpec(spec)
	if err != nil {
		return err
	}
	request.SessionID = "policy-validation"
	request.Generation = 1
	request.ContainerID = "policy-validation"
	return ValidateRequest(request)
}

// ValidateRequest applies the same request and mode-selection rules used by
// capture engines, independently of the engines available on a particular host.
func ValidateRequest(request capture.Request) error {
	if err := capture.ValidateRequest(request); err != nil {
		return err
	}
	_, err := capture.SelectMode(request, allCaptureCapabilities)
	return err
}

func convertPortRanges(ranges []kubecapv1.PortRange) []capture.PortRange {
	converted := make([]capture.PortRange, len(ranges))
	for i, value := range ranges {
		converted[i] = capture.PortRange{First: value.First, Last: value.Last}
	}
	return converted
}
