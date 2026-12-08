// Package testconst keeps test constants that have no project dependencies.
// Low-level packages such as ioutil and netutil cannot import testutil because
// testutil imports them. Thus, their tests use this package.
package testconst

import (
	"path/filepath"
	"runtime"
	"time"
)

const OperationTimeout = 3 * time.Second

// rootDir is the root folder of the repository. Each test runs in the folder
// of its package, so a relative path changes with the package depth. Thus,
// the paths below are absolute.
var rootDir = func() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "../../..")
}()

var (
	ClientExampleConfFile = filepath.Join(rootDir, "client_example.conf.json")
	ServerExampleConfFile = filepath.Join(rootDir, "server_example.conf.json")
	RuleSampleDBFile      = filepath.Join(rootDir, "domain-ip-set-rules-sample.db")
	TLSTestCertFile       = filepath.Join(rootDir, "misc", "tls_test_cert.pem")
	SiteDir               = filepath.Join(rootDir, "misc", "site")
)
