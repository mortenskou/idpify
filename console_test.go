package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

// recordingReader records whether anything was read from it.
type recordingReader struct {
	r    io.Reader
	read bool
}

func (rr *recordingReader) Read(p []byte) (int, error) {
	rr.read = true
	return rr.r.Read(p)
}

// Spec: operation / Error in a window of its own
func TestExitPauseOwnWindowError(t *testing.T) {
	t.Parallel()
	in := &recordingReader{r: strings.NewReader("\n")}
	var out bytes.Buffer
	exitPause(1, true, in, &out)
	if !in.read {
		t.Error("did not wait for Enter")
	}
	if !strings.Contains(out.String(), "Press Enter to close this window") {
		t.Errorf("output %q lacks the prompt", out.String())
	}
	// The end of input also ends the wait.
	exitPause(1, true, strings.NewReader(""), io.Discard)
}

// Spec: operation / Error in a terminal
func TestExitPauseTerminal(t *testing.T) {
	t.Parallel()
	in := &recordingReader{r: strings.NewReader("\n")}
	var out bytes.Buffer
	exitPause(1, false, in, &out)
	if in.read || out.Len() > 0 {
		t.Errorf("paused in a shared terminal: read=%v output=%q", in.read, out.String())
	}
}

// Spec: operation / Stopping without an error in a window of its own
func TestExitPauseNoError(t *testing.T) {
	t.Parallel()
	in := &recordingReader{r: strings.NewReader("\n")}
	var out bytes.Buffer
	exitPause(0, true, in, &out)
	if in.read || out.Len() > 0 {
		t.Errorf("paused after a normal stop: read=%v output=%q", in.read, out.String())
	}
}
