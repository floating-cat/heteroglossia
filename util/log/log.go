package log

import (
	"log/slog"
	"os"

	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/osutil"
)

var (
	defaultWriter = os.Stderr
	logLevel      = new(slog.LevelVar)
)

func init() {
	slog.SetDefault(slog.New(slog.NewTextHandler(defaultWriter, &slog.HandlerOptions{Level: logLevel})))
}

func SetVerbose(verbose bool) {
	if verbose {
		logLevel.Set(slog.LevelDebug)
	} else {
		logLevel.Set(slog.LevelInfo)
	}
}

var Info = slog.Info

func InfoWithError(msg string, err error, args ...any) {
	// Verbose logging prints the error's stack trace.
	if logLevel.Level() <= slog.LevelDebug {
		slog.Info(msg, args...)
		errors.Print(defaultWriter, err)
	} else {
		slog.Info(msg, append(args, "err", err)...)
	}
}

var Warn = slog.Warn

func WarnWithError(msg string, err error, args ...any) {
	slog.Warn(msg, args...)
	errors.Print(defaultWriter, err)
}

func Error(msg string, err error, args ...any) {
	slog.Error(msg, args...)
	errors.Print(defaultWriter, err)
}

func Fatal(msg string, err error, args ...any) {
	slog.Error(msg, args...)
	errors.Print(defaultWriter, err)
	osutil.Exit(1)
}
