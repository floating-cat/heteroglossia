package cli

import (
	"bytes"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/util/testutil/testconst"
	"github.com/shoenig/test/must"
)

// TestClientTemplateParses makes sure that conf.Parse accepts the client
// template of the server example config after the placeholder is replaced with
// each transport that the instructions list. conf.Parse does not make sure that
// the files in a config exist. Thus, this test does not find an incorrect
// certificate filename.
func TestClientTemplateParses(t *testing.T) {
	hg := newServerExampleConfig(t).Inbounds.Hg
	template := newClientTemplate(hg)
	for _, transport := range conf.TCPTransports {
		// The instructions list Shadowsocks only if the server has a TCP port.
		if transport.Name == conf.ShadowsocksTransport && hg.TCPPort == nil {
			continue
		}
		t.Run(string(transport.Name), func(t *testing.T) {
			mustParseTemplate(t, template, string(protocolPlaceholder), string(transport.Name))
		})
	}
}

// TestServerTemplateParses makes sure that conf.Parse accepts the server
// template of each outbound in the client example config. conf.Parse does not
// make sure that the files and directories in a config exist. Thus, this test
// does not find an incorrect filename for the certificate, the key, or the
// fallback site directory.
func TestServerTemplateParses(t *testing.T) {
	outbounds := newClientExampleConfig(t).Outbounds
	must.MapNotEmpty(t, outbounds)
	for name, node := range outbounds {
		t.Run(name, func(t *testing.T) {
			// Only a template with a custom certificate has the placeholder.
			placeholder := ""
			if node.TLSCustomCertFile != "" {
				placeholder = tlsKeyFilePlaceholder
			}
			mustParseTemplate(t, newServerTemplate(node), placeholder, "tls_key.pem")
		})
	}
}

func newClientExampleConfig(t *testing.T) *conf.Config {
	t.Helper()
	return mustParseConfig(t, testconst.ClientExampleConfFile)
}

func newServerExampleConfig(t *testing.T) *conf.Config {
	t.Helper()
	return mustParseConfig(t, testconst.ServerExampleConfFile)
}

// mustParseConfig parses the config file at path without the rules DB, as
// main does for -i and -p. Thus, the test does not need a rules DB file.
func mustParseConfig(t *testing.T, path string) *conf.Config {
	t.Helper()
	config, err := conf.Parse(path, "")
	must.NoError(t, err)
	return config
}

// mustParseTemplate marshals template, replaces placeholder with value as the
// instructions tell the user to do, and makes sure that conf.Parse accepts the
// result.
func mustParseTemplate(t *testing.T, template *conf.Config, placeholder, value string) {
	t.Helper()
	bs, err := json.Marshal(template)
	must.NoError(t, err)
	if placeholder != "" {
		must.StrContains(t, string(bs), placeholder)
		bs = bytes.ReplaceAll(bs, []byte(placeholder), []byte(value))
	}

	path := filepath.Join(t.TempDir(), "config.json")
	must.NoError(t, os.WriteFile(path, bs, 0600))
	mustParseConfig(t, path)
}
