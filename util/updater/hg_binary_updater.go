package updater

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"os"
	"runtime"

	"github.com/floating-cat/heteroglossia/util/cli"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/log"
	"golang.org/x/mod/semver"
)

const (
	hgBinaryLatestVersionURL        = "https://api.github.com/repos/floating-cat/heteroglossia/releases/latest"
	hgBinaryURLTemplate             = "https://github.com/floating-cat/heteroglossia/releases/download/%v/heteroglossia_%v_%v_%v.tar.gz"
	hgBinaryURLSHA256SumURLTemplate = "https://github.com/floating-cat/heteroglossia/releases/download/%v/sha256sums.txt"
)

// hgBinaryName is the binary name in the release archive. It must match the
// binary name in the .goreleaser.yaml file.
var hgBinaryName = func() string {
	if runtime.GOOS == "windows" {
		return "hg.exe"
	}
	return "hg"
}()

// UpdateHgBinary updates the hg binary to the latest release and returns the
// latest version tag, or "" if the binary is already the latest one.
func UpdateHgBinary(client *http.Client) (string, error) {
	currentVersion := "v" + cli.Version
	if !semver.IsValid(currentVersion) {
		return "", errors.New("the current binary has an invalid semantic version, so skip the update")
	}
	latestVersion, err := latestVersionTag(client)
	if err != nil {
		return "", err
	}
	if !semver.IsValid(latestVersion) {
		return "", errors.New("the latest version from GitHub is an invalid semantic version so skipping update")
	}

	if semver.Compare(latestVersion, currentVersion) > 0 {
		log.Info("start to update to the latest release version of heteroglossia", "version", latestVersion)
		// os.Executable returns an absolute path.
		executablePath, err := os.Executable()
		if err != nil {
			return "", errors.WithStack(err)
		}
		err = updateFile(client, executablePath, hgBinaryURL(latestVersion), hgBinarySHA256SumURL(latestVersion))
		if err != nil {
			return "", err
		}
		return latestVersion, nil
	}
	return "", nil
}

func latestVersionTag(client *http.Client) (string, error) {
	resp, err := client.Get(hgBinaryLatestVersionURL)
	if err != nil {
		return "", errors.WithStack(err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return "", errors.Newf("bad status %v when checking the latest heteroglossia version", resp.Status)
	}

	var latest latest
	err = json.UnmarshalRead(resp.Body, &latest)
	if err != nil {
		return "", errors.WithStack(err)
	}
	if latest.TagName == "" {
		return "", errors.New("fail to get the latest tag name from GitHub")
	}
	return latest.TagName, nil
}

type latest struct {
	TagName string `json:"tag_name"`
}

func hgBinaryURL(version string) string {
	return fmt.Sprintf(hgBinaryURLTemplate, version, version[1:], runtime.GOOS, runtime.GOARCH)
}

func hgBinarySHA256SumURL(version string) string {
	return fmt.Sprintf(hgBinaryURLSHA256SumURLTemplate, version)
}
