package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/floating-cat/heteroglossia/util/testutil/testconst"
	"github.com/shoenig/test/must"
)

// mainArgsEnv tells the test binary to run main instead of the tests. Its value
// is the arguments for main, separated by newlines.
const mainArgsEnv = "HG_TEST_MAIN_ARGS"

// TestDisplayCommands makes sure that each display command succeeds or fails
// as expected. A display command prints information and exits, for example
// with -h, -i, -p, or -v. The test does not run the client or the server,
// because then main starts the proxy servers and does not exit.
//
// main reads os.Args and calls os.Exit, so the test cannot call main directly.
// Thus, the test has two steps:
//  1. For each test case, the test runs the test binary again in a subprocess,
//     with mainArgsEnv set to the arguments of the test case.
//  2. The subprocess finds mainArgsEnv, runs main with these arguments, and
//     exits with code 0 if main returns.
//
// Then the test examines only the exit code of the subprocess.
func TestDisplayCommands(t *testing.T) {
	// Step 2: this code runs only in the subprocess.
	argsLine, ok := os.LookupEnv(mainArgsEnv)
	if ok {
		os.Args = []string{"hg"}
		// strings.Split returns [""] for "". Without this check, the "no
		// arguments" test case gives main an empty CONFIG_FILE argument.
		if argsLine != "" {
			os.Args = append(os.Args, strings.Split(argsLine, "\n")...)
		}
		main()
		os.Exit(0)
	}

	client := testconst.ClientExampleConfFile
	server := testconst.ServerExampleConfFile
	missingFile := filepath.Join(t.TempDir(), "missing.json")
	tests := []struct {
		name      string
		arguments []string
		exitCode  int
	}{
		{"info client", []string{"-i", client}, 0},
		{"info server", []string{"--info", server}, 0},
		{"peer templates client", []string{"-p", client}, 0},
		{"peer templates server", []string{"--peer-templates", server}, 0},
		{"info and peer templates", []string{"-i", "-p", server}, 0},
		// -i and -p do not use the rules data, so the DB file does not have
		// to exist.
		{"info with missing DB", []string{"-i", "-p", "-db", missingFile, client}, 0},
		{"short help", []string{"-h"}, 0},
		{"long help", []string{"--help"}, 0},
		{"short version", []string{"-v"}, 0},
		{"long version", []string{"--version"}, 0},
		{"no arguments", nil, 0},
		// A usage error gives exit code 2, and a config error gives exit
		// code 1.
		{"info without config", []string{"-i"}, 2},
		{"peer templates without config", []string{"-p"}, 2},
		{"info with missing config", []string{"-i", missingFile}, 1},
		{"unknown flag", []string{"-x", client}, 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDisplayCommands$")
			cmd.Env = append(os.Environ(), mainArgsEnv+"="+strings.Join(test.arguments, "\n"))
			err := cmd.Run()

			exitCode := cmd.ProcessState.ExitCode()
			// -1 means that the subprocess did not start, or that a signal stopped it.
			must.NotEq(t, -1, exitCode, must.Sprint(err))
			must.EqOp(t, test.exitCode, exitCode)
		})
	}
}
