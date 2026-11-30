package target

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const containerID = "containerd://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

var _ TargetLocator = Locator{}

func TestFindPIDRequiresFullContainerID(t *testing.T) {
	root := t.TempDir()
	writeCgroup(t, root, 42, "0::/kubepods/pod123/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n")
	l := Locator{ProcRoot: root}
	pid, err := l.FindPID(containerID)
	if err != nil || pid != 42 {
		t.Fatalf("FindPID() = %d, %v; want 42, nil", pid, err)
	}
	if _, err := l.FindPID("containerd://0123456789abcdef"); err == nil {
		t.Fatal("accepted short ID")
	}
}

func TestFindPIDMatchesSystemdScopePrefixes(t *testing.T) {
	id := strings.TrimPrefix(containerID, "containerd://")
	for _, prefix := range []string{"containerd-", "cri-containerd-", "crio-", "docker-"} {
		t.Run(prefix, func(t *testing.T) {
			root := t.TempDir()
			writeCgroup(t, root, 73, "0::/kubepods.slice/kubepods-pod123.slice/"+prefix+id+".scope\n")
			pid, err := (Locator{ProcRoot: root}).FindPID(containerID)
			if err != nil || pid != 73 {
				t.Fatalf("FindPID() = %d, %v; want 73, nil", pid, err)
			}
		})
	}
}

func TestFindPIDDoesNotMatchPartialCgroupComponent(t *testing.T) {
	root := t.TempDir()
	id := strings.TrimPrefix(containerID, "containerd://")
	writeCgroup(t, root, 41, "0::/kubepods/pod123/"+id+"ffff\n")
	writeCgroup(t, root, 42, "0::/kubepods/pod123/not-"+id+"\n")
	if pid, err := (Locator{ProcRoot: root}).FindPID(containerID); err == nil {
		t.Fatalf("FindPID() matched partial cgroup component at PID %d", pid)
	}
}

func TestFindPIDRejectsMalformedQualifiedIDs(t *testing.T) {
	validID := strings.TrimPrefix(containerID, "containerd://")
	for _, qualified := range []string{
		validID,
		"containerd://" + validID[:63],
		"containerd://" + validID + "0",
		"containerd://" + strings.ToUpper(validID),
		"containerd://" + validID[:63] + "g",
		"containerd:/" + validID,
		"containerd:///" + validID,
	} {
		t.Run(qualified, func(t *testing.T) {
			if _, err := (Locator{ProcRoot: t.TempDir()}).FindPID(qualified); err == nil {
				t.Fatalf("FindPID(%q) accepted malformed ID", qualified)
			}
		})
	}
}

func TestNetworkNamespace(t *testing.T) {
	root := t.TempDir()
	got := (Locator{ProcRoot: root}).NetworkNamespace(42)
	want := filepath.Join(root, "42", "ns", "net")
	if got != want {
		t.Fatalf("NetworkNamespace() = %q; want %q", got, want)
	}
}

func TestHostInterfaceUsesNsenterAndSelectsFirstNonLoopbackPeer(t *testing.T) {
	type contextKey struct{}
	ctx := context.WithValue(context.Background(), contextKey{}, "test")
	var gotName string
	var gotArgs []string
	l := Locator{RunCommand: func(gotContext context.Context, name string, args ...string) ([]byte, error) {
		if gotContext.Value(contextKey{}) != "test" {
			t.Errorf("command context was not propagated")
		}
		gotName = name
		gotArgs = append([]string(nil), args...)
		return []byte("1: lo@if2: <LOOPBACK,UP> mtu 65536\n" +
			"2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n" +
			"3: eth1@if17: <BROADCAST,MULTICAST,UP> mtu 1500\n" +
			"4: eth2@if19: <BROADCAST,MULTICAST,UP> mtu 1500\n"), nil
	}}

	got, err := l.HostInterface(ctx, 42)
	if err != nil {
		t.Fatalf("HostInterface() error = %v", err)
	}
	if want := (HostInterface{Name: "eth1", PeerIfIndex: 17}); got != want {
		t.Fatalf("HostInterface() = %#v; want %#v", got, want)
	}
	if gotName != "nsenter" {
		t.Fatalf("command = %q; want nsenter", gotName)
	}
	wantArgs := []string{"-t", strconv.Itoa(42), "-n", "ip", "-o", "link", "show"}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("arguments = %#v; want %#v", gotArgs, wantArgs)
	}
}

func TestHostInterfaceReturnsCommandError(t *testing.T) {
	wantErr := errors.New("nsenter failed")
	l := Locator{RunCommand: func(context.Context, string, ...string) ([]byte, error) {
		return nil, wantErr
	}}
	if _, err := l.HostInterface(context.Background(), 42); !errors.Is(err, wantErr) {
		t.Fatalf("HostInterface() error = %v; want %v", err, wantErr)
	}
}

func TestHostInterfaceRequiresPeer(t *testing.T) {
	l := Locator{RunCommand: func(context.Context, string, ...string) ([]byte, error) {
		return []byte("1: lo: <LOOPBACK,UP> mtu 65536\n2: eth0: <BROADCAST,UP> mtu 1500\n"), nil
	}}
	if _, err := l.HostInterface(context.Background(), 42); err == nil {
		t.Fatal("HostInterface() accepted output without a host peer")
	}
}

func TestDefaultCommandRunnerIncludesTrimmedStderr(t *testing.T) {
	t.Setenv("GO_WANT_TARGET_COMMAND_HELPER", "1")
	_, err := runCommand(context.Background(), os.Args[0], "-test.run=^TestTargetCommandHelperProcess$", "--", "diagnostic")
	if err == nil {
		t.Fatal("runCommand() succeeded; want helper-process failure")
	}
	if !strings.Contains(err.Error(), ": nsenter: target PID 42 vanished") ||
		!strings.HasSuffix(err.Error(), "nsenter: target PID 42 vanished") ||
		strings.Contains(err.Error(), "\n") {
		t.Fatalf("runCommand() error does not contain trimmed stderr: %q", err)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("runCommand() error does not preserve *exec.ExitError: %v", err)
	}
}

func TestDefaultCommandRunnerBoundsStderr(t *testing.T) {
	t.Setenv("GO_WANT_TARGET_COMMAND_HELPER", "1")
	_, err := runCommand(context.Background(), os.Args[0], "-test.run=^TestTargetCommandHelperProcess$", "--", "oversized")
	if err == nil {
		t.Fatal("runCommand() succeeded; want helper-process failure")
	}
	_, diagnostic, ok := strings.Cut(err.Error(), ": ")
	if !ok {
		t.Fatalf("runCommand() error has no diagnostic: %q", err)
	}
	if got, want := len(diagnostic), 64<<10; got != want {
		t.Fatalf("runCommand() retained %d stderr bytes; want exactly %d", got, want)
	}
	if strings.Trim(diagnostic, "x") != "" {
		t.Fatal("runCommand() diagnostic contains data other than the bounded stderr")
	}
}

func TestTargetCommandHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_TARGET_COMMAND_HELPER") != "1" {
		return
	}
	separator := -1
	for i, arg := range os.Args {
		if arg == "--" {
			separator = i
			break
		}
	}
	if separator < 0 || separator+1 >= len(os.Args) {
		os.Exit(2)
	}
	switch os.Args[separator+1] {
	case "diagnostic":
		_, _ = os.Stderr.WriteString("\n  nsenter: target PID 42 vanished  \n")
	case "oversized":
		_, _ = os.Stderr.WriteString(strings.Repeat("x", 70<<10))
	}
	os.Exit(7)
}

func writeCgroup(t *testing.T, root string, pid int, text string) {
	t.Helper()
	proc := filepath.Join(root, strconv.Itoa(pid))
	if err := os.Mkdir(proc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "cgroup"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}
