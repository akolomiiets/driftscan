package runner

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
)

// cacheSetting matches plugin_cache_dir in an HCL or JSON CLI config.
var cacheSetting = regexp.MustCompile(`(?m)^\s*"?plugin_cache_dir"?\s*[=:]`)

// DefaultPluginCache creates a temp dir to use as TF_PLUGIN_CACHE_DIR in CI, so every Root links one
// copy of each provider instead of downloading it into its own .terraform (the AWS provider alone is
// over 700 MB, which fills a hosted runner's disk after about 15 Roots). It returns "" when not in CI or
// when TF_PLUGIN_CACHE_DIR or the terraform CLI config already sets a cache. Locally it is never set:
// the cache is removed at exit and would leave the user's .terraform with dangling links. The caller
// removes the returned dir.
func DefaultPluginCache(getenv func(string) string) (string, error) {
	if getenv("CI") != "true" && getenv("GITHUB_ACTIONS") != "true" {
		return "", nil
	}
	if getenv("TF_PLUGIN_CACHE_DIR") != "" {
		return "", nil
	}
	for _, p := range cliConfigPaths(getenv) {
		if b, err := os.ReadFile(p); err == nil && cacheSetting.Match(b) {
			return "", nil
		}
	}
	return os.MkdirTemp("", "driftscan-plugins-")
}

// cliConfigPaths lists the files terraform reads its CLI config from: TF_CLI_CONFIG_FILE alone, or the
// default file plus *.tfrc and *.tfrc.json in the config dir.
func cliConfigPaths(getenv func(string) string) []string {
	file, dir := filepath.Join(getenv("HOME"), ".terraformrc"), filepath.Join(getenv("HOME"), ".terraform.d")
	if runtime.GOOS == "windows" {
		file, dir = filepath.Join(getenv("APPDATA"), "terraform.rc"), filepath.Join(getenv("APPDATA"), "terraform.d")
	}
	if p := getenv("TF_CLI_CONFIG_FILE"); p != "" {
		return []string{p}
	}
	paths := []string{file}
	for _, pat := range []string{"*.tfrc", "*.tfrc.json"} {
		m, _ := filepath.Glob(filepath.Join(dir, pat))
		paths = append(paths, m...)
	}
	return paths
}
