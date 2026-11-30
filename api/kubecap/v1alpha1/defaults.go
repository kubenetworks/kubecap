package v1alpha1

func (s *CapturePolicySpec) ApplyDefaults() {
	if s.CaptureMode == "" {
		s.CaptureMode = "auto"
	}
	if s.Interface == "" {
		s.Interface = "any"
	}
	if s.SnapLen == nil {
		value := 2048
		s.SnapLen = &value
	}
	if s.StoreRaw == nil {
		value := true
		s.StoreRaw = &value
	}
	if s.MaxPacketsPerSecond == 0 {
		s.MaxPacketsPerSecond = 1000
	}
	if s.MaxBytesPerSecond == 0 {
		s.MaxBytesPerSecond = 1048576
	}
}
