package session

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderLaunchdPlist(t *testing.T) {
	t.Parallel()

	plist := string(renderLaunchdPlist(
		"com.example.vless-tun",
		"/opt/homebrew/bin/sing-box",
		"/tmp/test.json",
		"/tmp/test.log",
	))

	for _, want := range []string{
		"<string>com.example.vless-tun</string>",
		"<string>/opt/homebrew/bin/sing-box</string>",
		"<string>/tmp/test.json</string>",
		"<string>/tmp/test.log</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Fatalf("plist missing %q", want)
		}
	}
}

func TestParseLaunchdPID(t *testing.T) {
	t.Parallel()

	output := `
system/com.example.vless-tun = {
	pid = 4242
	state = running
}`

	if got := parseLaunchdPID(output); got != 4242 {
		t.Fatalf("parseLaunchdPID() = %d, want 4242", got)
	}
}

func TestStartWithLaunchdUsesCanonicalTempPlistPrefix(t *testing.T) {
	oldSudo := ensureSudoLaunchd
	oldExec := execCombinedOutput
	t.Cleanup(func() {
		ensureSudoLaunchd = oldSudo
		execCombinedOutput = oldExec
	})

	ensureSudoLaunchd = func() error { return nil }
	var capturedTmpPath string
	sentinel := errors.New("stop-after-install")
	execCombinedOutput = func(name string, args ...string) ([]byte, error) {
		// runPrivilegedCommand invokes "install" directly as root or "sudo install ..." as non-root.
		cmdName := name
		cmdArgs := args
		if name == "sudo" && len(args) > 0 {
			cmdName = args[0]
			cmdArgs = args[1:]
		}
		if cmdName == "install" && len(cmdArgs) >= 2 {
			capturedTmpPath = cmdArgs[len(cmdArgs)-2]
			if _, err := os.Stat(capturedTmpPath); err != nil {
				t.Errorf("temp plist missing during install: %v", err)
			}
			return nil, sentinel
		}
		return nil, errors.New("unexpected command: " + cmdName)
	}

	dir := t.TempDir()
	_, err := startWithLaunchd(CurrentSession{
		LaunchLabel:     "com.example.wave-tun",
		LaunchPlistPath: filepath.Join(dir, "com.example.wave-tun.plist"),
		ConfigPath:      filepath.Join(dir, "sing-box.json"),
		LogPath:         filepath.Join(dir, "session.log"),
	}, "/opt/homebrew/bin/sing-box")
	if !errors.Is(err, sentinel) {
		t.Fatalf("startWithLaunchd() err = %v, want %v", err, sentinel)
	}
	base := filepath.Base(capturedTmpPath)
	if !strings.HasPrefix(base, "wave-tun-") || !strings.HasSuffix(base, ".plist") {
		t.Fatalf("temp plist filename = %q, want wave-tun-*.plist", base)
	}
	if _, err := os.Lstat(capturedTmpPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temp plist was not removed after startWithLaunchd: %v", err)
	}
}
