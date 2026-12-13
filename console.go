package main

import (
	"bufio"
	"fmt"
	"io"
)

// exitPause keeps a console window of IdPify's own open after an error, so
// its message can be read: Windows closes such a window (the one Explorer
// opens for a double-clicked idpify.exe) when the program ends. It waits for
// a line or the end of input. In a shared terminal, or after a normal stop,
// it does nothing.
func exitPause(code int, ownConsole bool, in io.Reader, out io.Writer) {
	if code == 0 || !ownConsole {
		return
	}
	fmt.Fprintln(out, "\nIdPify stopped with the error above. Press Enter to close this window.")
	_, _ = bufio.NewReader(in).ReadString('\n')
}
