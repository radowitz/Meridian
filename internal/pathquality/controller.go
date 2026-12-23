package pathquality

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ServeSteps is a private child of one failover shell. There is no listener.
// The shell owns the transaction lock, supplies one fresh staging directory
// per pass and waits for a complete NUL-terminated reply before publishing.
// Re-read applied state, configuration and QoS every time: a failed candidate
// must never become the next pass's input. EOF follows shell exit.
func ServeSteps(config, state, status string, requests io.Reader, replies, stderr io.Writer) int {
	in := bufio.NewScanner(requests)
	root := filepath.Join(filepath.Dir(state), "switch")
	for in.Scan() {
		name := in.Text()
		var out strings.Builder
		switch {
		case name == "speed":
			out.WriteString(speedAction(config, state))
		case strings.HasPrefix(name, "snapshot-") && filepath.Base(name) == name:
			dest := filepath.Join(root, name)
			info, err := os.Lstat(dest)
			if err != nil || !info.IsDir() || RunStep([]string{"--config", config, "--state", state, "--status", status, "--candidate", dest}, &out, stderr) != 0 {
				out.Reset()
				out.WriteString("failed")
			}
		default:
			return 2
		}
		if _, err := fmt.Fprint(replies, strings.TrimSuffix(out.String(), "\n"), "\x00"); err != nil {
			return 1
		}
	}
	if in.Err() != nil {
		return 1
	}
	return 0
}

// The occasional speed test remains independently timeout- and lock-bounded.
// Avoid starting the program for a check that has no due relay.
func speedAction(config, state string) string {
	c, err := LoadConfig(config)
	if err != nil {
		return "check"
	}
	l := LoadSpeedLog(SpeedLogPath)
	if l.Started == 0 || DueSpeedTest(c, l, LoadState(state), time.Now().Unix()) != "" {
		return "check"
	}
	return "idle"
}
