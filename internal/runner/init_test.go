package runner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/akolomiiets/driftscan/internal/discover"
)

// noSpace is terraform's init stderr when the disk fills while installing a provider.
const noSpace = `
╷
│ Error: Failed to install provider
│ 
│ Error while installing hashicorp/aws v6.74.0: write
│ .terraform/providers/registry.terraform.io/hashicorp/aws/6.74.0/linux_amd64/terraform-provider-aws_v6.74.0_x5:
│ no space left on device
╵
`

// resetInits clears the package-level failure streak now and after the test.
func resetInits(t *testing.T) {
	t.Helper()
	reset := func() {
		initMu.Lock()
		defer initMu.Unlock()
		lastInitErr, failedDirs = "", map[string]bool{}
	}
	reset()
	t.Cleanup(reset)
}

func failInit(t *testing.T, stderr string) {
	t.Helper()
	if err := os.WriteFile(os.Getenv("FAIL_INIT"), []byte(stderr), 0o644); err != nil {
		t.Fatal(err)
	}
}

func roots(t *testing.T, work string, n int) []discover.Root {
	t.Helper()
	var rs []discover.Root
	for i := 0; i < n; i++ {
		p := "r" + string(rune('a'+i))
		if err := os.Mkdir(filepath.Join(work, p), 0o755); err != nil {
			t.Fatal(err)
		}
		rs = append(rs, discover.Root{Path: p})
	}
	return rs
}

func TestInitDetailKeepsTheCause(t *testing.T) {
	got := InitDetail(noSpace)

	if !strings.HasPrefix(got, "Error: Failed to install provider | output: Error while installing") || !strings.HasSuffix(got, "no space left on device") {
		t.Errorf("got %q", got)
	}
}

func TestInitDetailRedactsQuotedStringsAndURLCredentials(t *testing.T) {
	stderr := "Error: Failed to download module\n\nCould not download module \"vpc\" source code from\ngit::https://user:tok3n@git.example.com/mods.git: auth failed\n"

	got := InitDetail(stderr)

	if strings.Contains(got, "tok3n") || strings.Contains(got, `"vpc"`) || !strings.Contains(got, "git::https://...@git.example.com") {
		t.Errorf("got %q", got)
	}
}

func TestInitDetailDropsLogLines(t *testing.T) {
	stderr := "2026-12-03T10:00:00.000Z [DEBUG] request:\n---[ REQUEST POST-SIGN ]---\nAuthorization: AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/x\nError: Failed to get existing workspaces\nS3 bucket does not exist.\n"

	got := InitDetail(stderr)

	if got != "Error: Failed to get existing workspaces" {
		t.Errorf("got %q", got)
	}
}

func TestInitDetailKeepsOnlyTheTailAndIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("Error: Failed to install provider\n")
	for i := 0; i < 50; i++ {
		b.WriteString(strings.Repeat("x", 150) + "\n")
	}
	b.WriteString("last line\n")

	got := InitDetail(b.String())

	if len(got) > MaxInitErrorLen+3 || !strings.HasSuffix(got, "...") {
		t.Errorf("not bounded: %d", len(got))
	}
	if got := InitDetail("Error: a\n1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n"); !strings.HasSuffix(got, "output: 2 3 4 5 6 7 8 9 10 11") {
		t.Errorf("tail = %q", got)
	}
}

func TestFailedInitReportsTerraformOutput(t *testing.T) {
	resetInits(t)
	bin, _ := fake(t)
	work := t.TempDir()
	r := roots(t, work, 1)[0]
	failInit(t, noSpace)

	_, err := Exec{Binary: bin, Dir: work}.Run(context.Background(), r, false)

	if err == nil || !strings.HasPrefix(err.Error(), "init: Error: Failed to install provider | output: ") || !strings.Contains(err.Error(), "no space left on device") {
		t.Fatalf("err = %v", err)
	}
}

func TestRepeatedProviderInstallFailuresSkipTheRest(t *testing.T) {
	resetInits(t)
	bin, log := fake(t)
	work := t.TempDir()
	rs := roots(t, work, MaxInitFailures+2)
	failInit(t, noSpace)
	e := Exec{Binary: bin, Dir: work}

	var errs []string
	for _, r := range rs {
		_, err := e.Run(context.Background(), r, false)
		errs = append(errs, err.Error())
	}

	b, _ := os.ReadFile(log)
	if got := strings.Count(string(b), "init "); got != MaxInitFailures {
		t.Errorf("init ran %d times, want %d", got, MaxInitFailures)
	}
	want := "init: skipped after 5 repeated init failures: Error: Failed to install provider (no space left on device)"
	if errs[MaxInitFailures] != want || errs[MaxInitFailures+1] != want {
		t.Errorf("errs = %q", errs[MaxInitFailures:])
	}
}

func TestRootSpecificInitFailuresNeverSkip(t *testing.T) {
	for name, stderr := range map[string]string{
		"access":    "Error: Failed to get existing workspaces: AccessDenied\n",
		"lock file": "Error: Failed to install provider\n\nError while installing hashicorp/aws v6.74.0: the local package doesn't match any of the checksums previously recorded in the dependency lock file\n",
		"private":   "Error: Failed to query available provider packages\n\nCould not retrieve the list of available versions: 401 Unauthorized\n",
		"backend":   "Error: Failed to get existing workspaces: dial tcp 10.0.0.1:8500: i/o timeout\n",
	} {
		t.Run(name, func(t *testing.T) {
			resetInits(t)
			bin, log := fake(t)
			work := t.TempDir()
			rs := roots(t, work, MaxInitFailures+2)
			failInit(t, stderr)
			e := Exec{Binary: bin, Dir: work}

			for _, r := range rs {
				_, _ = e.Run(context.Background(), r, false)
			}

			b, _ := os.ReadFile(log)
			if got := strings.Count(string(b), "init "); got != len(rs) {
				t.Errorf("init ran %d times, want %d", got, len(rs))
			}
		})
	}
}

func TestWorkspacesOfOneDirectoryCountOnce(t *testing.T) {
	resetInits(t)
	bin, log := fake(t)
	work := t.TempDir()
	if err := os.Mkdir(filepath.Join(work, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	failInit(t, noSpace)
	e := Exec{Binary: bin, Dir: work}

	if err := os.Mkdir(filepath.Join(work, "web"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Interleaved, as concurrent workers init them: two directories, four workspaces each.
	for i := 0; i < 8; i++ {
		ws, d := string(rune('a'+i/2)), []string{"app", "web"}[i%2]
		_, _ = e.Run(context.Background(), discover.Root{Path: d + "@" + ws, Dir: d, Workspace: ws, Env: map[string]string{"TF_WORKSPACE": ws}}, false)
	}

	b, _ := os.ReadFile(log)
	if got := strings.Count(string(b), "init "); got != 8 {
		t.Errorf("init ran %d times, want 8", got)
	}
}

func TestDifferentCausesDoNotFormOneStreak(t *testing.T) {
	resetInits(t)
	bin, log := fake(t)
	work := t.TempDir()
	rs := roots(t, work, 2*MaxInitFailures)
	e := Exec{Binary: bin, Dir: work}
	unreachable := "Error: Failed to query available provider packages\n\ndial tcp: lookup registry.terraform.io: no such host\n"

	for i, r := range rs {
		if i%2 == 0 {
			failInit(t, noSpace)
		} else {
			failInit(t, unreachable)
		}
		_, _ = e.Run(context.Background(), r, false)
	}

	b, _ := os.ReadFile(log)
	if got := strings.Count(string(b), "init "); got != len(rs) {
		t.Errorf("init ran %d times, want %d", got, len(rs))
	}
}

func TestSuccessfulInitResetsTheStreak(t *testing.T) {
	resetInits(t)
	bin, log := fake(t)
	work := t.TempDir()
	rs := roots(t, work, 2*MaxInitFailures)
	e := Exec{Binary: bin, Dir: work}

	for i, r := range rs {
		if i == MaxInitFailures-1 {
			_ = os.Remove(os.Getenv("FAIL_INIT"))
		} else {
			failInit(t, noSpace)
		}
		_, _ = e.Run(context.Background(), r, false)
	}

	b, _ := os.ReadFile(log)
	if got := strings.Count(string(b), "init "); got != len(rs) {
		t.Errorf("init ran %d times, want %d", got, len(rs))
	}
}

func TestPluginCacheDirIsPassedUnlessTheRootSetsIt(t *testing.T) {
	bin, _ := fake(t)
	cacheLog := filepath.Join(t.TempDir(), "cache")
	t.Setenv("CACHE_LOG", cacheLog)
	work := t.TempDir()
	rs := roots(t, work, 2)
	rs[1].Env = map[string]string{"TF_PLUGIN_CACHE_DIR": "/root/own"}
	e := Exec{Binary: bin, Dir: work, PluginCacheDir: "/shared"}

	for _, r := range rs {
		if _, err := e.Run(context.Background(), r, false); err != nil {
			t.Fatal(err)
		}
	}

	if b, _ := os.ReadFile(cacheLog); string(b) != "/shared true\n/root/own \n" {
		t.Errorf("TF_PLUGIN_CACHE_DIR per init = %q", b)
	}
}

func TestDefaultPluginCache(t *testing.T) {
	home := t.TempDir()
	withCache := filepath.Join(t.TempDir(), "with.tfrc")
	if err := os.WriteFile(withCache, []byte("plugin_cache_dir = \"/x\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rcHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(rcHome, ".terraformrc"), []byte("plugin_cache_dir = \"/x\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	commentHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(commentHome, ".terraformrc"), []byte("# plugin_cache_dir = \"/x\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	jsonHome := t.TempDir()
	if err := os.Mkdir(filepath.Join(jsonHome, ".terraform.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jsonHome, ".terraform.d", "cache.tfrc.json"), []byte("{\n  \"plugin_cache_dir\": \"/x\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		env  map[string]string
		want bool
	}{
		{"~/.terraformrc sets a cache", map[string]string{"CI": "true", "HOME": rcHome}, false},
		{"commented-out setting", map[string]string{"CI": "true", "HOME": commentHome}, true},
		{"~/.terraform.d JSON sets a cache", map[string]string{"CI": "true", "HOME": jsonHome}, false},
		{"local run", map[string]string{"HOME": home}, false},
		{"CI", map[string]string{"CI": "true", "HOME": home}, true},
		{"GitHub Actions", map[string]string{"GITHUB_ACTIONS": "true", "HOME": home}, true},
		{"env sets a cache", map[string]string{"CI": "true", "HOME": home, "TF_PLUGIN_CACHE_DIR": "/c"}, false},
		{"CLI config sets a cache", map[string]string{"CI": "true", "HOME": home, "TF_CLI_CONFIG_FILE": withCache}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir, err := DefaultPluginCache(func(k string) string { return c.env[k] })

			if err != nil || (dir != "") != c.want {
				t.Fatalf("dir=%q err=%v, want created=%v", dir, err, c.want)
			}
			if dir != "" {
				os.RemoveAll(dir)
			}
		})
	}
}
