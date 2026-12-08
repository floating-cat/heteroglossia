package conf

import (
	"encoding/json/v2"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/floating-cat/heteroglossia/util/testutil/testconst"
	"github.com/shoenig/test/must"
)

func TestValidateClientConfig(t *testing.T) {
	_, err := Parse(testconst.ClientExampleConfFile, testconst.RuleSampleDBFile)
	must.NoError(t, err)
}

func TestValidateServerConfig(t *testing.T) {
	_, err := Parse(testconst.ServerExampleConfFile, testconst.RuleSampleDBFile)
	must.NoError(t, err)
}

func TestRejectBuiltInPolicyOutboundNames(t *testing.T) {
	must.NoError(t, validate(newTestConfig("node1")))
	for _, name := range []string{DirectPolicy, RejectPolicy, FinalPolicy} {
		err := validate(newTestConfig(name))
		must.ErrorContains(t, err, fmt.Sprintf("'outbounds.%v' with key '%v'", name, name))
	}
}

func TestRoutingRejectUnknownFinalPolicy(t *testing.T) {
	config := newTestConfig("node1", "node2", "node3")
	config.Routing.Final = "node4"
	err := validate(config)
	must.Error(t, err)
}

func TestRulesWithoutTagsDontNeedRulesDB(t *testing.T) {
	missingDBFilePath := filepath.Join(t.TempDir(), "missing.db")
	var rules Rules
	err := json.Unmarshal([]byte(`[{"match": ["domain-full/example.com"], "policy": "direct"}]`), &rules)
	must.NoError(t, err)
	must.NoError(t, rules.setupRulesData(missingDBFilePath))

	err = json.Unmarshal([]byte(`[{"match": ["domain-tag/private"], "policy": "direct"}]`), &rules)
	must.NoError(t, err)
	must.Error(t, rules.setupRulesData(missingDBFilePath))
}

func newTestConfig(outboundNames ...string) *Config {
	outbounds := make(map[string]*ProxyNode, len(outboundNames))
	for _, name := range outboundNames {
		outbounds[name] = &ProxyNode{Host: "example.com", Password: &Password{},
			TLSPort: defaultTLSPort, QUICPort: defaultQUICPort}
	}
	return &Config{
		Inbounds:  Inbounds{HTTPSOCKS: &HTTPSOCKS{Port: defaultHTTPSOCKSPort}},
		Outbounds: outbounds,
		Routing:   &Routing{Transport: Transport{TCP: NaiveProxyTransport}, Final: DirectPolicy},
	}
}
