package proxy

import (
	"os/exec"
	"strings"

	"github.com/floating-cat/heteroglossia/util/errors"
)

func run(name string, arg ...string) error {
	_, err := runWithInput(name, "", arg...)
	return err
}

// runAll runs the commands in order and stops at the first one that fails.
func runAll(cmds ...[]string) error {
	for _, cmd := range cmds {
		err := run(cmd[0], cmd[1:]...)
		if err != nil {
			return err
		}
	}
	return nil
}

// runEach runs all the commands, even if some of them fail. It returns all
// errors.
func runEach(cmds ...[]string) error {
	var err error
	for _, cmd := range cmds {
		err = errors.Append(err, run(cmd[0], cmd[1:]...))
	}
	return err
}

func runWithInput(name string, input string, arg ...string) (string, error) {
	var stdout, stderr strings.Builder
	cmd := exec.Command(name, arg...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	if err := cmd.Run(); err != nil {
		return stdout.String(), errors.Newf("fail to run a command: %w%v%v", err,
			outputSection("Standard Output", stdout.String()),
			outputSection("Standard Error", stderr.String()))
	}
	return stdout.String(), nil
}

func outputSection(header string, output string) string {
	output = strings.TrimSpace(output)
	if output == "" {
		return ""
	}
	return "\n" + header + ":\n" + output
}
