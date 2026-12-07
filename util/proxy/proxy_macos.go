package proxy

import (
	"regexp"

	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/log"
	"github.com/floating-cat/heteroglossia/util/strutil"
)

// setMacOSSystemProxy does not work if 'System Settings -> VPN' is enabled.
func setMacOSSystemProxy(host string, port uint16, userPassword *transport.UserPassword) (unsetProxy func()) {
	serviceName, err := currentNetworkServiceName()
	if err != nil {
		log.WarnWithError("unable to get the current network info to set the macOS's system proxy", err)
		return nil
	}

	portStr := strutil.Uint16ToA(port)
	authArgs := []string{"off"}
	if !userPassword.IsEmpty() {
		// Attempt to unset the authentication info for the system proxy. This
		// may also unset the authentication info that the user or other apps
		// configured.
		unsetAuthInfo(host)
		authArgs = []string{"on", userPassword.Username, userPassword.Password}
	}
	var cmds [][]string
	for _, subcommand := range []string{"-setwebproxy", "-setsecurewebproxy", "-setsocksfirewallproxy"} {
		cmds = append(cmds, append([]string{"networksetup", subcommand, serviceName, host, portStr}, authArgs...))
	}
	err = runAll(cmds...)
	if err != nil {
		log.WarnWithError("fail to set the macOS's system proxy", err)
	}
	return func() {
		unsetMacOSSystemProxy(serviceName, host, !userPassword.IsEmpty())
	}
}

func unsetMacOSSystemProxy(serviceName, proxyHost string, hasAuthInfo bool) {
	log.Info("unsetting the system proxy")
	// Run each command, so that one failure does not leave a proxy enabled.
	err := runEach(
		[]string{"networksetup", "-setwebproxy", serviceName, "", "", "off"},
		[]string{"networksetup", "-setwebproxystate", serviceName, "off"},
		[]string{"networksetup", "-setsecurewebproxy", serviceName, "", "", "off"},
		[]string{"networksetup", "-setsecurewebproxystate", serviceName, "off"},
		[]string{"networksetup", "-setsocksfirewallproxy", serviceName, "", "", "off"},
		[]string{"networksetup", "-setsocksfirewallproxystate", serviceName, "off"},
	)
	if err != nil {
		log.WarnWithError("fail to unset the macOS's system proxy when shutdown", err)
	}
	if hasAuthInfo {
		unsetAuthInfo(proxyHost)
	}
}

func unsetAuthInfo(proxyHost string) {
	// Delete the authentication info three times, one time each for the HTTP,
	// HTTPS, and SOCKS proxies.
	// https://apple.stackexchange.com/a/351729
	unsetCmd := []string{"security", "delete-internet-password", "-s", proxyHost}
	_ = runAll(unsetCmd, unsetCmd, unsetCmd)
}

func currentNetworkServiceName() (string, error) {
	interfaceOutput, err := runWithInput("/usr/sbin/scutil", "show State:/Network/Global/IPv4\n")
	if err != nil {
		return "", err
	}
	primaryServiceIDRegex := regexp.MustCompile(`PrimaryService\s*:\s*(.+)`)
	match := primaryServiceIDRegex.FindStringSubmatch(interfaceOutput)
	if len(match) <= 0 {
		return "", errors.New("fail to find the primary service")
	}
	primaryServiceID := match[1]

	serviceNameOutput, err := runWithInput("/usr/sbin/scutil", "show Setup:/Network/Service/"+primaryServiceID+"\n")
	if err != nil {
		return "", err
	}
	serviceNameRegex := regexp.MustCompile(`UserDefinedName\s*:\s*(.+)`)
	match = serviceNameRegex.FindStringSubmatch(serviceNameOutput)
	if len(match) <= 0 {
		return "", errors.Newf("fail to find the service name corresponding to primary service ID '%v'", primaryServiceID)
	}
	return match[1], nil
}
