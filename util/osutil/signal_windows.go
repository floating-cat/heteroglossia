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
	// On Windows, Go delivers only these signals. Ctrl+C and Ctrl+Break arrive
	// as os.Interrupt. Console close, logoff, and shutdown events arrive as
	// syscall.SIGTERM.
	signal.Notify(end, os.Interrupt, syscall.SIGTERM)

	<-end
	signal.Stop(end)
	// https://pkg.go.dev/os#Process.Signal
	// Sending Interrupt on Windows is not implemented.
	atexit.Exit(1)
}
