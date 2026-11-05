//go:build unix

package osutil

import (
	"os"
	"os/signal"
	"slices"
	"syscall"
	_ "unsafe"
)

func listenEndSignalAndRunHandler() {
	// Skip the signals that are ignored at startup (for example, SIGHUP under
	// nohup).
	sigs := slices.DeleteFunc([]os.Signal{
		// https://sourceware.org/glibc/manual/latest/html_node/Termination-Signals.html
		syscall.SIGTERM,
		syscall.SIGINT,
		syscall.SIGQUIT,
		syscall.SIGHUP,
	}, signal.Ignored)
	if len(sigs) == 0 {
		return
	}
	end := make(chan os.Signal, 1)
	signal.Notify(end, sigs...)

	sig := <-end
	signal.Stop(end)
	runHandlers()
	err := syscall.Kill(syscall.Getpid(), sig.(syscall.Signal))
	if err != nil {
		panic(err)
	}
}

//go:linkname runHandlers github.com/tebeka/atexit.runHandlers
func runHandlers()
