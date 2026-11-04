package osutil

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/tebeka/atexit"
)

func listenEndSignalAndRunHandler() {
	end := make(chan os.Signal, 1)
	// https://pkg.go.dev/os/signal#hdr-Windows
	// These are the only signals Go delivers on Windows: Ctrl+C and Ctrl+Break
	// arrive as os.Interrupt, and console close, logoff and shutdown events as
	// syscall.SIGTERM.
	signal.Notify(end, os.Interrupt, syscall.SIGTERM)

	<-end
	signal.Stop(end)
	// https://pkg.go.dev/os#Process.Signal
	// Sending Interrupt on Windows is not implemented.
	atexit.Exit(1)
}
