package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/openconnectcfg"
	"github.com/relux-works/wave-tun/desktop/internal/stack"
	"github.com/relux-works/wave-tun/desktop/internal/vless/amnezia"
	"github.com/relux-works/wave-tun/desktop/internal/vless/awg"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/model"
	"github.com/relux-works/wave-tun/desktop/internal/vless/session"
	"github.com/relux-works/wave-tun/desktop/internal/vless/singbox"
	"github.com/relux-works/wave-tun/desktop/internal/vless/subscription"
)

type fakeStackCLI struct {
	calls     []string
	selectors []string
	replace   bool
	force     bool
	refresh   bool
	timeout   time.Duration
}

func (f *fakeStackCLI) StartStack(ctx context.Context, selectors []string, o stack.StartStackOptions) (stack.StackReport, error) {
	f.calls = append(f.calls, "start")
	f.selectors = append([]string(nil), selectors...)
	f.refresh = o.Refresh
	return stack.StackReport{Verdict: stack.VerdictAdmit, State: stack.StateActive}, nil
}
func (f *fakeStackCLI) Up(ctx context.Context, s string, o stack.UpOptions) (stack.StackReport, error) {
	f.calls = append(f.calls, "up")
	f.selectors = []string{s}
	f.replace, f.refresh, f.timeout = o.Replace, o.Refresh, o.Timeout
	return stack.StackReport{Verdict: stack.VerdictAdmit, State: stack.StateActive}, nil
}
func (f *fakeStackCLI) Down(ctx context.Context, s string, o stack.DownOptions) (stack.StackReport, error) {
	f.calls = append(f.calls, "down")
	f.selectors = []string{s}
	f.force, f.timeout = o.Force, o.Timeout
	return stack.StackReport{Verdict: stack.VerdictClose}, nil
}
func (f *fakeStackCLI) StopStack(ctx context.Context, o stack.DownOptions) (stack.StackReport, error) {
	f.calls = append(f.calls, "stop")
	f.force, f.timeout = o.Force, o.Timeout
	return stack.StackReport{Verdict: stack.VerdictClose}, nil
}
func (f *fakeStackCLI) Status(ctx context.Context) (stack.StackStatus, error) {
	f.calls = append(f.calls, "status")
	return stack.StackStatus{State: stack.StateActive}, nil
}
func stackCLIConfig(t *testing.T) (string, config.ProjectConfig) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	cfg.Artifacts.SingboxConfigPath = filepath.Join(dir, "sing-box.json")
	cfg.Current = &config.CurrentConfig{Server: "amnezia", Profile: "us"}
	cfg.Servers = map[string]config.ServerConfig{
		"amnezia": {Engine: &config.EngineConfig{Type: config.EngineVLESS}, Source: config.SourceConfig{Mode: config.SourceModeDirect, URL: amneziaTestURI}, Profiles: map[string]config.ProfileConfig{"us": {Selector: "USA"}, "de": {Selector: "DE"}}},
		"corp-a":  {Engine: &config.EngineConfig{Type: config.EngineOpenConnect}, Source: config.SourceConfig{Mode: config.SourceModeOpenConnect}, OpenConnect: &config.OpenConnectServerConfig{ServerURL: "https://vpn.example"}, Profiles: map[string]config.ProfileConfig{"outside": {OpenConnect: &openconnectcfg.ProfileConfig{Name: "Native Outside"}}}},
	}
	path := filepath.Join(dir, "config.json")
	if _, err := config.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	return path, cfg
}
func TestStartStackDisambiguationPreservesLegacy(t *testing.T) {
	_, cfg := stackCLIConfig(t)
	for _, tc := range []struct {
		args  []string
		stack bool
	}{{nil, false}, {[]string{"amnezia", "us"}, false}, {[]string{"amnezia/us"}, false}, {[]string{"amnezia"}, false}, {[]string{"corp-a/outside"}, true}, {[]string{"corp-a"}, true}, {[]string{"corp-a/outside", "amnezia/us"}, true}, {[]string{"corp-a", "amnezia"}, true}, {[]string{"amnezia", "us", "extra"}, true}} {
		if got := shouldStartStack(cfg, tc.args); got != tc.stack {
			t.Fatalf("classification %v = %t", tc.args, got)
		}
	}
	cfg.Stack = []string{"amnezia/us"}
	if !shouldStartStack(cfg, nil) {
		t.Fatal("configured stack ignored")
	}
}
func TestUnifiedCLIStackLifecycleDispatch(t *testing.T) {
	path, cfg := stackCLIConfig(t)
	fake := &fakeStackCLI{}
	previous, previousStop := newStackCoordinatorCLI, stopCurrentSessionFunc
	newStackCoordinatorCLI = func(a *App, c config.ProjectConfig, p string, refresh bool) (stackController, error) {
		if p != path {
			t.Fatal("lost config path")
		}
		return fake, nil
	}
	stopCurrentSessionFunc = func(string, config.PrivilegedLaunchConfig, bool, time.Duration) (*session.CurrentSession, string, error) {
		return nil, "none", nil
	}
	defer func() { newStackCoordinatorCLI, stopCurrentSessionFunc = previous, previousStop }()
	run := func(args ...string) {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := NewWithName(&out, &errOut, "wave-tun").Run(args); code != 0 {
			t.Fatalf("%v: exit=%d %s", args, code, errOut.String())
		}
	}
	run("start", "--config", path, "corp-a/outside", "amnezia/us")
	if !reflect.DeepEqual(fake.selectors, []string{"corp-a/outside", "amnezia/us"}) {
		t.Fatal("lost explicit stack selectors")
	}
	cfg.Stack = []string{"amnezia/us"}
	if _, err := config.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	run("start", "--config", path)
	if !reflect.DeepEqual(fake.selectors, cfg.Stack) {
		t.Fatal("configured stack ignored")
	}
	cfg.Current = &config.CurrentConfig{Server: "corp-a", Profile: "outside"}
	if _, err := config.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	run("start", "--config", path)
	if !reflect.DeepEqual(fake.selectors, cfg.Stack) {
		t.Fatal("current openconnect selection overrode configured stack")
	}
	cfg.Current = &config.CurrentConfig{Server: "amnezia", Profile: "us"}
	if _, err := config.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	run("start", "--config", path, "corp-a/outside")
	if !reflect.DeepEqual(fake.selectors, []string{"corp-a/outside"}) {
		t.Fatal("single OC selector not dispatched")
	}
	run("up", "--config", path, "--refresh", "--replace", "amnezia/us")
	if !fake.replace || !fake.refresh || fake.calls[len(fake.calls)-1] != "up" {
		t.Fatal("up flags lost")
	}
	run("down", "--config", path, "--force", "--timeout", "2s", "corp-a/outside")
	if !fake.force || fake.timeout != 2*time.Second || fake.calls[len(fake.calls)-1] != "down" {
		t.Fatal("down flags lost")
	}
	run("stop", "--config", path, "corp-a/outside")
	if fake.calls[len(fake.calls)-1] != "down" {
		t.Fatal("member stop did not use coordinator")
	}
	run("stop", "--config", path)
	if fake.calls[len(fake.calls)-1] != "stop" {
		t.Fatal("stop all did not use coordinator")
	}
	run("status", "--config", path)
	if fake.calls[len(fake.calls)-1] != "status" {
		t.Fatal("status did not inspect stack")
	}
	cfg.Stack = nil
	if _, err := config.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	app := New(io.Discard, io.Discard)
	for _, args := range [][]string{{"--config", path, "amnezia", "us"}, {"--config", path, "amnezia/us"}, {"--config", path, "--server", "amnezia", "--profile", "us"}, {"--config", path}} {
		if handled, _ := app.maybeStackStart(args); handled {
			t.Fatalf("legacy path captured by stack: %v", args)
		}
	}
}
func TestCoordinatedRouteOnlyExclusionDoesNotInventDNS(t *testing.T) {
	input := []byte(`{"inbounds":[{"type":"tun","interface_name":"utun233","address":["172.19.0.1/30"]}],"dns":{"rules":[]},"route":{"rules":[]}}`)
	result, addresses, err := applyCoordinatedRouting(input, stack.RoutingFragment{RouteExcludes: []string{"172.19.0.0/16", "203.0.113.1/32"}, DirectProcess: []string{"openconnect"}})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(result, &doc); err != nil {
		t.Fatal(err)
	}
	inbound := doc["inbounds"].([]any)[0].(map[string]any)
	if len(inbound["route_exclude_address"].([]any)) != 2 || len(addresses) != 1 || addresses[0] == "172.19.0.1/30" {
		t.Fatalf("gateway exclusion/subnet avoidance missing: %s", result)
	}
	if strings.Contains(string(result), "nameservers") || strings.Contains(string(result), "corp.example") {
		t.Fatal("route-only reconciliation invented DNS")
	}
	if _, _, err := applyCoordinatedRouting(input, stack.RoutingFragment{RouteExcludes: []string{"bad-route"}}); err == nil {
		t.Fatal("invalid overlay route accepted")
	}
}
func TestPACServeIsRegisteredInUnifiedCLI(t *testing.T) {
	var stderr bytes.Buffer
	if code := NewWithName(io.Discard, &stderr, "wave-tun").Run([]string{"__pac-serve", "--upstream-url"}); code != 2 || strings.Contains(stderr.String(), "unknown command") {
		t.Fatalf("PAC dispatch exit %d: %s", code, stderr.String())
	}
}
func TestStackStateUsesConfigCache(t *testing.T) {
	path, cfg := stackCLIConfig(t)
	coordinator, err := New(io.Discard, io.Discard).buildStackCoordinator(cfg, path, false)
	if err != nil || coordinator == nil {
		t.Fatal(err)
	}
	// Construction must be inert: no cache, process or credentials are touched.
	if _, err := os.Stat(cfg.CacheDir); !os.IsNotExist(err) {
		t.Fatal("coordinator construction touched runtime state")
	}
}

func TestStackPreparationPreservesPreviousRenderAndUsesExplicitFragments(t *testing.T) {
	path, cfg := stackCLIConfig(t)
	target := cfg.Artifacts.SingboxConfigPath
	previous := []byte("previous rendered bytes\n")
	if err := os.WriteFile(target, previous, 0o600); err != nil {
		t.Fatal(err)
	}
	oldLookup, oldLaunch, oldRender, oldRefresh := lookPathFunc, resolveLaunchModeCLI, resolveRenderOptionsCLI, refreshSourceFunc
	lookPathFunc = func(string) (string, error) { return "/fake/sing-box", nil }
	resolveLaunchModeCLI = func(string, config.PrivilegedLaunchConfig) (string, error) { return config.LaunchModeDirect, nil }
	resolveRenderOptionsCLI = func(string) singbox.RenderOptions {
		t.Fatal("coordinated preparation scraped overlay state")
		return singbox.RenderOptions{}
	}
	profile, err := subscription.ParseVLESSURI(amneziaTestURI)
	if err != nil {
		t.Fatal(err)
	}
	refreshSourceFunc = func(config.ProjectConfig) (subscription.CacheSnapshot, error) {
		return subscription.CacheSnapshot{Profiles: []model.Profile{profile}}, nil
	}
	defer func() {
		lookPathFunc, resolveLaunchModeCLI, resolveRenderOptionsCLI, refreshSourceFunc = oldLookup, oldLaunch, oldRender, oldRefresh
	}()
	spec := stack.MemberSpec{Selector: "amnezia/us", Server: "amnezia", Profile: "us", Kind: stack.ProviderVLESS, Role: "egress"}
	prepared, err := New(io.Discard, io.Discard).prepareStackTUN(context.Background(), cfg, path, spec, stack.RoutingFragment{RouteExcludes: []string{"203.0.113.1/32"}}, stack.DNSFragment{Domains: []string{"corp.example"}, Nameservers: []string{"10.20.0.53"}}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(actual, previous) {
		t.Fatal("prevalidation replaced the running session's rendered file")
	}
	var candidate []byte
	for _, file := range prepared.rendered {
		if file.path == target {
			candidate = file.data
		}
	}
	for _, want := range []string{"corp.example", "10.20.0.53", "203.0.113.1/32"} {
		if !bytes.Contains(candidate, []byte(want)) {
			t.Fatalf("candidate lost explicit fragment %s", want)
		}
	}
}

type trapRoundTripper struct {
	calls atomic.Int64
}

func (tr *trapRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	tr.calls.Add(1)
	return nil, io.ErrUnexpectedEOF
}

func TestReconcileStackTUNReusesActiveAWGConfigWithoutNegotiate(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	amneziaCache := filepath.Join(cacheDir, "amnezia")
	singboxPath := filepath.Join(dir, "sing-box_amnezia.json")
	awgPath := filepath.Join(dir, "awg_amnezia.json")
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.MkdirAll(amneziaCache, 0o700); err != nil {
		t.Fatal(err)
	}

	// Write a valid 0600 active AWG runtime config pinned on synthetic endpoint :51820.
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	activeAWG := awg.RuntimeConfig{
		Listen:              "127.0.0.1:20809",
		MTU:                 1280,
		Addresses:           []string{"10.8.1.2/32"},
		DNS:                 []string{"1.1.1.1", "8.8.4.4"},
		Endpoint:            "198.51.100.10:51820",
		PrivateKey:          key(1),
		PublicKey:           key(2),
		PresharedKey:        key(3),
		AllowedIPs:          []string{"0.0.0.0/0", "::/0"},
		PersistentKeepalive: "25",
		Jc:                  4,
		Jmin:                40,
		Jmax:                70,
		S1:                  10,
		S2:                  20,
		S3:                  30,
		S4:                  40,
		H1:                  "100-200",
		H2:                  "300",
		H3:                  "400",
		H4:                  "500",
	}
	if err := awg.WriteRuntimeConfig(awgPath, activeAWG); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(singboxPath, []byte(`{"previous":true}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed catalog cache with Amnezia Premium v2 gateway profile.
	catalogProfile := model.Profile{
		ID:          "amnezia-us-west",
		Name:        "USA West",
		CountryCode: "US",
		Protocol:    "amnezia-awg",
		Network:     "udp",
		Query: map[string]string{
			"amnezia_gateway":             "v2",
			"amnezia_server_country_code": "us-west",
			"amnezia_service_protocol":    "awg",
		},
	}
	if err := subscription.SaveCache(amneziaCache, subscription.CacheSnapshot{
		SourceURL:     "keychain://wave-tun/amnezia/key",
		SourceMode:    config.SourceModeAmnezia,
		FetchedAt:     time.Now().UTC(),
		PayloadFormat: "amnezia-premium-v2",
		Profiles:      []model.Profile{catalogProfile},
	}); err != nil {
		t.Fatal(err)
	}

	_, cfg := stackCLIConfig(t)
	cfg.CacheDir = cacheDir
	cfg.Network.Mode = config.RenderModeTun
	cfg.Servers = map[string]config.ServerConfig{
		"amnezia": {
			Source: config.SourceConfig{
				Mode: config.SourceModeAmnezia,
				Auth: &config.SourceAuthConfig{Mode: "keychain", Record: "amnezia/key"},
			},
			CacheDir: amneziaCache,
			Artifacts: &config.ArtifactsConfig{
				SingboxConfigPath: singboxPath,
				AWGConfigPath:     awgPath,
			},
			Engine: &config.EngineConfig{Type: config.EngineSingbox},
			Profiles: map[string]config.ProfileConfig{
				"us":      {Selector: "amnezia-us-west"},
				"us-east": {Selector: "amnezia-us-east"},
			},
		},
	}
	cfgData, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, cfgData, 0o600); err != nil {
		t.Fatal(err)
	}

	// Stub hooks: trap Amnezia gateway HTTP calls so any NegotiateConfig attempt fails.
	trap := &trapRoundTripper{}
	prevGW := amneziaGatewayClientFunc
	prevLookup := lookPathFunc
	prevLaunch := resolveLaunchModeCLI
	prevCur := currentSessionStateForSelection
	prevAWGExe := awgSidecarExecutableFunc
	prevStop := stopCurrentSessionFunc
	prevStart := startSessionFunc
	t.Cleanup(func() {
		amneziaGatewayClientFunc = prevGW
		lookPathFunc = prevLookup
		resolveLaunchModeCLI = prevLaunch
		currentSessionStateForSelection = prevCur
		awgSidecarExecutableFunc = prevAWGExe
		stopCurrentSessionFunc = prevStop
		startSessionFunc = prevStart
	})
	amneziaGatewayClientFunc = func() *amnezia.GatewayClient {
		return &amnezia.GatewayClient{
			Endpoint:            "https://gateway.example.invalid/",
			HTTPClient:          &http.Client{Transport: trap},
			S3PrimaryEndpoints:  []string{},
			S3FallbackEndpoints: []string{},
		}
	}
	lookPathFunc = func(string) (string, error) { return "/fake/sing-box", nil }
	resolveLaunchModeCLI = func(string, config.PrivilegedLaunchConfig) (string, error) { return config.LaunchModeDirect, nil }
	awgSidecarExecutableFunc = func() (string, error) { return "/fake/wave-tun", nil }

	activeSess := &session.CurrentSession{
		ID:              "20261201T122319Z",
		PID:             4242,
		Engine:          config.EngineAWG,
		InterfaceName:   "utun233",
		ConfigPath:      singboxPath,
		ProfileID:       "amnezia-us-west",
		ProfileName:     "USA West",
		ProfileEndpoint: "198.51.100.10:51820",
		ResolvedServer:  "amnezia",
		ResolvedAlias:   "us",
	}
	sessAlive := true
	currentSessionStateForSelection = func(string, config.PrivilegedLaunchConfig) (*session.CurrentSession, string, bool, error) {
		if !sessAlive {
			return nil, "inactive", false, nil
		}
		cp := *activeSess
		return &cp, "active", true, nil
	}
	stopCurrentSessionFunc = func(string, config.PrivilegedLaunchConfig, bool, time.Duration) (*session.CurrentSession, string, error) {
		cp := *activeSess
		return &cp, "stopped", nil
	}
	var startedProfile model.Profile
	startSessionFunc = func(dir, configPath string, profile model.Profile, options session.StartOptions) (session.CurrentSession, error) {
		startedProfile = profile
		return session.CurrentSession{
			ID:            "20261205T122734Z",
			PID:           4243,
			Engine:        options.Engine,
			InterfaceName: "utun233",
			ConfigPath:    configPath,
		}, nil
	}

	// 1. Positive: reconcileStackTUN with drifted overlay fragments reuses active :51820 AWG config
	// and NEVER invokes NegotiateConfig().
	spec := stack.MemberSpec{Selector: "amnezia/us", Server: "amnezia", Profile: "us", Kind: stack.ProviderAmneziaAWG, Role: "egress"}
	st, err := New(io.Discard, io.Discard).reconcileStackTUN(
		context.Background(), cfg, cfgPath, spec,
		stack.RoutingFragment{RouteExcludes: []string{"203.0.113.55/32"}, DirectProcess: []string{"openconnect"}},
		stack.DNSFragment{Domains: []string{"corp.example.invalid"}, Nameservers: []string{"10.20.0.99"}, Interface: "utun8"},
	)
	if err != nil {
		t.Fatalf("reconcileStackTUN() error = %v", err)
	}
	if !st.Active || st.Status != "active" {
		t.Fatalf("unexpected reconciled member state: %+v", st)
	}
	if trap.calls.Load() != 0 {
		t.Fatalf("NegotiateConfig gateway called %d times during fragment reconcile, want 0", trap.calls.Load())
	}
	if startedProfile.Host != "198.51.100.10" || startedProfile.Port != 51820 {
		t.Fatalf("reconciled profile endpoint = %s:%d, want preserved 198.51.100.10:51820", startedProfile.Host, startedProfile.Port)
	}
	gotAWG, err := awg.ReadRuntimeConfig(awgPath)
	if err != nil {
		t.Fatalf("ReadRuntimeConfig() error = %v", err)
	}
	if gotAWG.Endpoint != "198.51.100.10:51820" || gotAWG.PrivateKey != activeAWG.PrivateKey || gotAWG.PublicKey != activeAWG.PublicKey {
		t.Fatalf("AWG config mutated during reconcile: got endpoint=%s", gotAWG.Endpoint)
	}
	gotSingbox, err := os.ReadFile(singboxPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"198.51.100.10/32", "203.0.113.55/32", "corp.example.invalid", "10.20.0.99", "utun8"} {
		if !bytes.Contains(gotSingbox, []byte(want)) {
			t.Fatalf("reconciled sing-box config missing %q", want)
		}
	}

	// 2. Negative controls for tryReuseActiveAWGRuntime:
	eff, _, err := cfg.Effective(config.SelectionOptions{Server: "amnezia", Profile: "us"})
	if err != nil {
		t.Fatal(err)
	}
	// (a) Non-reconcile start/recovery (reuseActiveAWG=false) must NOT reuse.
	if _, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us", reuseActiveAWG: false}, nil); ok {
		t.Fatal("tryReuseActiveAWGRuntime must return false when reuseActiveAWG=false")
	}
	// (b) Different profile alias must NOT reuse.
	if _, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us-east", reuseActiveAWG: true}, nil); ok {
		t.Fatal("tryReuseActiveAWGRuntime must refuse alias mismatch")
	}
	// (c) Dead session must NOT reuse.
	sessAlive = false
	if _, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us", reuseActiveAWG: true}, nil); ok {
		t.Fatal("tryReuseActiveAWGRuntime must refuse inactive session")
	}
	sessAlive = true
	// (d) Endpoint mismatch between live session and overwritten awg.json must NOT reuse.
	activeSess.ProfileEndpoint = "198.51.100.99:51829"
	if _, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us", reuseActiveAWG: true}, nil); ok {
		t.Fatal("tryReuseActiveAWGRuntime must refuse mismatched session vs awg.json endpoint")
	}
	activeSess.ProfileEndpoint = "198.51.100.10:51820"
	// (f) Active sibling profile must carry its true ID/server code and respect eligibleCatalog exclusions.
	eastCatalog := model.Profile{
		ID: "amnezia-us-east", Name: "USA East", CountryCode: "US",
		Query: map[string]string{"amnezia_gateway": "v2", "amnezia_server_country_code": "us-east", "amnezia_service_protocol": "awg"},
	}
	activeSess.ProfileID = "amnezia-us-east"
	activeSess.ProfileName = "USA East"
	if _, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us", reuseActiveAWG: true}, []model.Profile{catalogProfile}); ok {
		t.Fatal("tryReuseActiveAWGRuntime must refuse active sibling excluded from eligibleCatalog")
	}
	reusedEast, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us", reuseActiveAWG: true}, []model.Profile{catalogProfile, eastCatalog})
	if !ok {
		t.Fatal("tryReuseActiveAWGRuntime should reuse eligible active sibling")
	}
	if reusedEast.ID != "amnezia-us-east" || reusedEast.Query["amnezia_server_country_code"] != "us-east" {
		t.Fatalf("tryReuseActiveAWGRuntime ran East under wrong identity: id=%q code=%q", reusedEast.ID, reusedEast.Query["amnezia_server_country_code"])
	}
	activeSess.ProfileID = "amnezia-us-west"
	activeSess.ProfileName = "USA West"
	// (g) World-readable AWG config permissions must NOT be reused.
	if err := os.Chmod(awgPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := tryReuseActiveAWGRuntime(eff, catalogProfile, startOptions{serverName: "amnezia", configProfile: "us", reuseActiveAWG: true}, nil); ok {
		t.Fatal("tryReuseActiveAWGRuntime must refuse non-0600 AWG config file")
	}
}

func TestWaveTunCLISessionOutputUsesCanonicalBrand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "xdg-cache"))
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	cfg.Artifacts.SingboxConfigPath = filepath.Join(dir, "sing-box.json")
	cfg.Current = &config.CurrentConfig{Server: "edge", Profile: "us"}
	cfg.Servers = map[string]config.ServerConfig{
		"edge": {
			Engine: &config.EngineConfig{Type: config.EngineVLESS},
			Source: config.SourceConfig{Mode: config.SourceModeDirect, URL: amneziaTestURI},
			Profiles: map[string]config.ProfileConfig{
				"us": {Selector: "USA"},
			},
		},
	}
	cfgPath := filepath.Join(dir, "config.json")
	if _, err := config.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	profile, err := subscription.ParseVLESSURI(amneziaTestURI)
	if err != nil {
		t.Fatal(err)
	}
	prevRefresh := refreshSourceFunc
	prevLookup := lookPathFunc
	prevLaunch := resolveLaunchModeCLI
	prevCur := currentSessionStateForSelection
	prevCurCLI := currentSessionStateCLI
	prevStart := startSessionFunc
	prevStop := stopCurrentSessionFunc
	prevRestore := restoreIdleHostStateCLI
	prevAvail := vpncoreAvailableCLI
	prevPS := cleanupProcessListFunc
	t.Cleanup(func() {
		refreshSourceFunc = prevRefresh
		lookPathFunc = prevLookup
		resolveLaunchModeCLI = prevLaunch
		currentSessionStateForSelection = prevCur
		currentSessionStateCLI = prevCurCLI
		startSessionFunc = prevStart
		stopCurrentSessionFunc = prevStop
		restoreIdleHostStateCLI = prevRestore
		vpncoreAvailableCLI = prevAvail
		cleanupProcessListFunc = prevPS
	})
	refreshSourceFunc = func(config.ProjectConfig) (subscription.CacheSnapshot, error) {
		return subscription.CacheSnapshot{Profiles: []model.Profile{profile}}, nil
	}
	lookPathFunc = func(string) (string, error) { return "/fake/sing-box", nil }
	resolveLaunchModeCLI = func(string, config.PrivilegedLaunchConfig) (string, error) { return config.LaunchModeDirect, nil }
	currentSessionStateForSelection = func(string, config.PrivilegedLaunchConfig) (*session.CurrentSession, string, bool, error) {
		return nil, "inactive", false, nil
	}
	currentSessionStateCLI = currentSessionStateForSelection
	vpncoreAvailableCLI = func() bool { return false }
	cleanupProcessListFunc = func() ([]byte, error) { return nil, nil }
	restoreIdleHostStateCLI = func(context.Context) error { return nil }
	startSessionFunc = func(_ string, target string, p model.Profile, opts session.StartOptions) (session.CurrentSession, error) {
		return session.CurrentSession{
			ID:          "sess-brand-1",
			PID:         4242,
			ProfileID:   p.ID,
			ProfileName: p.Name,
			Engine:      opts.Engine,
			Mode:        opts.Mode,
			LaunchMode:  opts.PrivilegedLaunch.Mode,
			ConfigPath:  target,
			LogPath:     filepath.Join(dir, "sess.log"),
		}, nil
	}
	stopCurrentSessionFunc = func(string, config.PrivilegedLaunchConfig, bool, time.Duration) (*session.CurrentSession, string, error) {
		return &session.CurrentSession{ID: "sess-brand-1", PID: 4242, LogPath: filepath.Join(dir, "sess.log")}, "stopped", nil
	}

	var stdout, stderr bytes.Buffer
	app := NewWithName(&stdout, &stderr, "wave-tun")

	if code := app.Run([]string{"start", "--config", cfgPath, "edge", "us"}); code != 0 {
		t.Fatalf("start exit=%d stderr=%q", code, stderr.String())
	}
	startOut := stdout.String()
	for _, want := range []string{
		"started wave-tun session sess-brand-1",
		"use `wave-tun status` to inspect state and `wave-tun stop` to stop it",
	} {
		if !strings.Contains(startOut, want) {
			t.Fatalf("start stdout missing %q:\n%s", want, startOut)
		}
	}
	if strings.Contains(startOut+stderr.String(), "vless-tun") {
		t.Fatalf("start output leaked legacy vless-tun hint:\nstdout=%s\nstderr=%s", startOut, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := app.Run([]string{"stop", "--config", cfgPath}); code != 0 {
		t.Fatalf("stop exit=%d stderr=%q", code, stderr.String())
	}
	stopOut := stdout.String()
	if !strings.Contains(stopOut, "stopped wave-tun session sess-brand-1") {
		t.Fatalf("stop stdout missing canonical brand:\n%s", stopOut)
	}
	if strings.Contains(stopOut+stderr.String(), "vless-tun") {
		t.Fatalf("stop output leaked legacy vless-tun hint:\nstdout=%s\nstderr=%s", stopOut, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := app.Run([]string{"list", "--config", filepath.Join(dir, "missing.json")}); code != 1 {
		t.Fatalf("missing config exit=%d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "wave-tun init --config") || strings.Contains(stderr.String(), "vless-tun") {
		t.Fatalf("missing config stderr = %q, want canonical wave-tun init hint", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := app.Run([]string{"diagnose", "tunnel", "extra-arg"}); code != 2 {
		t.Fatalf("diagnose extra-arg exit=%d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "wave-tun diagnose config") || strings.Contains(stderr.String(), "vless-tun") {
		t.Fatalf("diagnose stderr = %q, want canonical wave-tun diagnose hint", stderr.String())
	}
}

func TestStackStopIdleRestoreFailureEmitsProviderStopFailed(t *testing.T) {
	path, _ := stackCLIConfig(t)
	dir := filepath.Dir(path)
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "xdg-cache"))

	prevRestore := restoreIdleHostStateCLI
	prevAvail := vpncoreAvailableCLI
	prevPS := cleanupProcessListFunc
	prevCur := currentSessionStateForSelection
	prevStop := stopCurrentSessionFunc
	t.Cleanup(func() {
		restoreIdleHostStateCLI = prevRestore
		vpncoreAvailableCLI = prevAvail
		cleanupProcessListFunc = prevPS
		currentSessionStateForSelection = prevCur
		stopCurrentSessionFunc = prevStop
	})
	vpncoreAvailableCLI = func() bool { return false }
	cleanupProcessListFunc = func() ([]byte, error) { return nil, nil }
	currentSessionStateForSelection = func(string, config.PrivilegedLaunchConfig) (*session.CurrentSession, string, bool, error) {
		return nil, "inactive", false, nil
	}
	stopCurrentSessionFunc = func(string, config.PrivilegedLaunchConfig, bool, time.Duration) (*session.CurrentSession, string, error) {
		return nil, "none", nil
	}
	restoreIdleHostStateCLI = func(context.Context) error { return io.ErrUnexpectedEOF }

	var stdout, stderr bytes.Buffer
	code := NewWithName(&stdout, &stderr, "wave-tun").Run([]string{"stop", "--config", path})
	if code != 1 {
		t.Fatalf("stop exit=%d, want 1; stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), string(stack.ProviderStopFailed)) || strings.Contains(stderr.String(), string(stack.ProviderStartFailed)) {
		t.Fatalf("stop stderr = %q, want PROVIDER_STOP_FAILED without PROVIDER_START_FAILED", stderr.String())
	}

	// Legacy-only config (no OpenConnect server, no active-stack.json) must also emit PROVIDER_STOP_FAILED on stop/idle errors.
	legacyDir := t.TempDir()
	legacyCfg := config.Default()
	legacyCfg.CacheDir = filepath.Join(legacyDir, "cache")
	legacyCfg.Network.Mode = config.RenderModeTun
	legacyCfg.Servers = map[string]config.ServerConfig{
		"edge": {
			Engine:   &config.EngineConfig{Type: config.EngineVLESS},
			Source:   config.SourceConfig{Mode: config.SourceModeDirect, URL: amneziaTestURI},
			Profiles: map[string]config.ProfileConfig{"us": {Selector: "USA"}},
		},
	}
	legacyPath := filepath.Join(legacyDir, "config.json")
	if _, err := config.SaveConfig(legacyPath, legacyCfg); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = NewWithName(&stdout, &stderr, "wave-tun").Run([]string{"stop", "--config", legacyPath})
	if code != 1 {
		t.Fatalf("legacy stop exit=%d, want 1; stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), string(stack.ProviderStopFailed)) || strings.Contains(stderr.String(), string(stack.ProviderStartFailed)) {
		t.Fatalf("legacy stop stderr = %q, want PROVIDER_STOP_FAILED without PROVIDER_START_FAILED", stderr.String())
	}
}

func TestClearRuntimeStateFilesRespectsProviderAndPreservesLiveVLESS(t *testing.T) {
	cache := t.TempDir()
	// Write a live VLESS session record using this test process's real identity
	// so session.SessionAlive confirms live while openconnect.ClearCurrentIfInactive
	// must recognize it as a non-OpenConnect record and leave it intact.
	pid := os.Getpid()
	comm, start, err := cleanupIdentityFunc(pid)
	if err != nil {
		t.Skipf("processidentity unavailable on this platform: %v", err)
	}
	vlessCur := session.CurrentSession{
		ID:           "live-vless-shared-path",
		PID:          pid,
		ProcessComm:  comm,
		ProcessStart: start,
		Engine:       config.EngineSingbox,
	}
	if err := session.SaveCurrent(cache, vlessCur); err != nil {
		t.Fatal(err)
	}
	_ = clearRuntimeStateFiles(context.Background(), []string{cache}, false, false, time.Now().UTC())
	got, loadErr := session.LoadCurrent(cache)
	if loadErr != nil || got.ID != vlessCur.ID {
		t.Fatalf("clearRuntimeStateFiles deleted live VLESS record: got=%+v err=%v", got, loadErr)
	}
}

func TestStackTunProviderUnresolvedFailedStartEmitsErrStartOutcomeUnknown(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "xdg-cache"))
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	cfg.Network.Mode = config.RenderModeTun
	cfg.Servers = map[string]config.ServerConfig{
		"edge": {
			Engine:   &config.EngineConfig{Type: config.EngineVLESS},
			Source:   config.SourceConfig{Mode: config.SourceModeDirect, URL: amneziaTestURI},
			Profiles: map[string]config.ProfileConfig{"us": {Selector: "USA"}},
		},
	}
	cfgPath := filepath.Join(dir, "config.json")
	if _, err := config.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	prevRefresh, prevLookup, prevLaunch, prevValidate, prevStart := refreshSourceFunc, lookPathFunc, resolveLaunchModeCLI, validateHelperConfigCLI, startSessionFunc
	prevStopped, prevLoad, prevStopRet, prevAvail := sessionStoppedFunc, loadCurrentFunc, stopReturnedFunc, vpncoreAvailableCLI
	t.Cleanup(func() {
		refreshSourceFunc, lookPathFunc, resolveLaunchModeCLI, validateHelperConfigCLI, startSessionFunc = prevRefresh, prevLookup, prevLaunch, prevValidate, prevStart
		sessionStoppedFunc, loadCurrentFunc, stopReturnedFunc, vpncoreAvailableCLI = prevStopped, prevLoad, prevStopRet, prevAvail
	})
	validateHelperConfigCLI = func([]byte) error { return nil }
	vpncoreAvailableCLI = func() bool { return false }
	profile := model.Profile{ID: "p-us", Name: "USA", Protocol: "vless", Host: "203.0.113.10", Port: 443, UUID: "11111111-1111-1111-1111-111111111111", Network: "tcp", Security: "reality", PublicKey: "pub", SNI: "example.com"}
	refreshSourceFunc = func(config.ProjectConfig) (subscription.CacheSnapshot, error) {
		return subscription.CacheSnapshot{Profiles: []model.Profile{profile}}, nil
	}
	lookPathFunc = func(string) (string, error) { return "/fake/sing-box", nil }
	resolveLaunchModeCLI = func(string, config.PrivilegedLaunchConfig) (string, error) { return config.LaunchModeHelper, nil }
	// Simulate failed start that launched PID 9191, failed termination AND failed persistence (no record on disk).
	startSessionFunc = func(string, string, model.Profile, session.StartOptions) (session.CurrentSession, error) {
		return session.CurrentSession{ID: "failed-9191", PID: 9191, Handle: strings.Repeat("a", 48), LaunchMode: config.LaunchModeHelper}, errors.Join(errors.New("startup failed"), session.ErrCleanupUnresolved)
	}
	sessionStoppedFunc = func(session.CurrentSession) (bool, error) { return false, nil }
	loadCurrentFunc = func(string) (session.CurrentSession, error) { return session.CurrentSession{}, os.ErrNotExist }
	stopReturnedCalls := 0
	stopReturnedFunc = func(session.CurrentSession) error {
		stopReturnedCalls++
		return errors.New("direct stop still failed")
	}

	app := New(&bytes.Buffer{}, &bytes.Buffer{})
	coord, err := app.buildStackCoordinator(cfg, cfgPath, false)
	if err != nil {
		t.Fatal(err)
	}
	_, upErr := coord.Up(context.Background(), "edge/us", stack.UpOptions{})
	if upErr == nil {
		t.Fatal("expected Up() failure")
	}
	var se *stack.StackError
	if !errors.As(upErr, &se) || se.Code != stack.RollbackFailed {
		t.Fatalf("expected RollbackFailed (via ErrStartOutcomeUnknown), got %v", upErr)
	}
	if stopReturnedCalls == 0 {
		t.Fatal("expected StartFunc to directly reconcile returned attempt via stopFailedReplacement/StopReturned")
	}

	// R3-P0-4: An existing corrupt/occupied record in the target cache must refuse launch BEFORE startSessionFunc runs.
	if err := os.WriteFile(session.CurrentPath(cfg.CacheDir), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	startCalls := 0
	startSessionFunc = func(string, string, model.Profile, session.StartOptions) (session.CurrentSession, error) {
		startCalls++
		return session.CurrentSession{}, nil
	}
	if _, upErr := coord.Up(context.Background(), "edge/us", stack.UpOptions{}); upErr == nil {
		t.Fatal("expected Up() refusal when cache is occupied by unreadable record")
	}
	if startCalls != 0 {
		t.Fatalf("must NOT invoke startSessionFunc when target cache occupancy is unresolved (calls=%d)", startCalls)
	}
}

func TestStackDownInactiveTrackedMemberDoesNotRecycleWebKit(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "xdg-cache"))
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	cfg.Network.Mode = config.RenderModeTun
	flushTrue := true
	cfg.DNS.FlushWebKitNetworking = &flushTrue
	cfg.Servers = map[string]config.ServerConfig{
		"edge": {
			Engine:   &config.EngineConfig{Type: config.EngineVLESS},
			Source:   config.SourceConfig{Mode: config.SourceModeDirect, URL: amneziaTestURI},
			Profiles: map[string]config.ProfileConfig{"us": {Selector: "USA"}},
		},
	}
	cfgPath := filepath.Join(dir, "config.json")
	if _, err := config.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	// Seed active-stack.json with an inactive tracked member (no current-session.json on disk).
	if err := os.MkdirAll(cfg.CacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stateRaw := `{"Version":1,"Members":[{"Spec":{"Selector":"edge/us","Server":"edge","Profile":"us","Kind":"vless","Role":"egress"},"Active":false,"Status":"inactive"}]}`
	if err := os.WriteFile(filepath.Join(cfg.CacheDir, "active-stack.json"), []byte(stateRaw), 0o600); err != nil {
		t.Fatal(err)
	}

	prevAvail, prevRestore, prevPS, prevRestart := vpncoreAvailableCLI, restoreIdleHostStateCLI, cleanupProcessListFunc, restartWebKitNetworkingCLI
	t.Cleanup(func() {
		vpncoreAvailableCLI, restoreIdleHostStateCLI, cleanupProcessListFunc, restartWebKitNetworkingCLI = prevAvail, prevRestore, prevPS, prevRestart
	})
	vpncoreAvailableCLI = func() bool { return false }
	restoreIdleHostStateCLI = func(context.Context) error { return nil }
	cleanupProcessListFunc = func() ([]byte, error) { return nil, nil }
	restarts := 0
	restartWebKitNetworkingCLI = func(string, int) { restarts++ }

	var stdout, stderr bytes.Buffer
	app := NewWithName(&stdout, &stderr, "wave-tun")
	if code := app.Run([]string{"down", "--config", cfgPath, "edge/us"}); code != 0 {
		t.Fatalf("down exit=%d stderr=%q", code, stderr.String())
	}
	if restarts != 0 {
		t.Fatalf("removing inactive tracked member with no stopped session must NOT recycle WebKit (restarts=%d)", restarts)
	}
}

type fakeConcurrentStackStopController struct {
	stackPath   string
	publishJSON string
}

func (f fakeConcurrentStackStopController) StartStack(context.Context, []string, stack.StartStackOptions) (stack.StackReport, error) {
	return stack.StackReport{}, nil
}
func (f fakeConcurrentStackStopController) Up(context.Context, string, stack.UpOptions) (stack.StackReport, error) {
	return stack.StackReport{}, nil
}
func (f fakeConcurrentStackStopController) Down(context.Context, string, stack.DownOptions) (stack.StackReport, error) {
	return stack.StackReport{}, nil
}
func (f fakeConcurrentStackStopController) Status(context.Context) (stack.StackStatus, error) {
	return stack.StackStatus{
		State: stack.StateActive,
		Members: []stack.MemberState{{
			Spec:   stack.MemberSpec{Selector: "edge/us", Server: "edge", Profile: "us", Kind: stack.ProviderVLESS, Role: "egress"},
			Active: true,
			Status: "active",
			PID:    9999,
		}},
	}, nil
}
func (f fakeConcurrentStackStopController) StopStack(context.Context, stack.DownOptions) (stack.StackReport, error) {
	// Simulate concurrent activation publishing member B right after StopStack releases its lock.
	_ = os.WriteFile(f.stackPath, []byte(f.publishJSON), 0o600)
	return stack.StackReport{State: stack.StateIdle, Verdict: stack.VerdictClose, Transitions: []stack.State{stack.StateStopping, stack.StateIdle}}, nil
}

func TestMaybeStackStopPreservesConcurrentActivationPublishedAfterStopStack(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "xdg-cache"))
	cfg := config.Default()
	cfg.CacheDir = filepath.Join(dir, "cache")
	cfg.Network.Mode = config.RenderModeTun
	cfg.Servers = map[string]config.ServerConfig{
		"edge": {
			Engine:   &config.EngineConfig{Type: config.EngineVLESS},
			Source:   config.SourceConfig{Mode: config.SourceModeDirect, URL: amneziaTestURI},
			Profiles: map[string]config.ProfileConfig{"us": {Selector: "USA"}},
		},
	}
	cfgPath := filepath.Join(dir, "config.json")
	if _, err := config.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.CacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stackPath := filepath.Join(cfg.CacheDir, "active-stack.json")
	if err := os.WriteFile(stackPath, []byte(`{"Version":1,"Members":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	liveState := `{"Version":1,"Members":[{"Spec":{"Selector":"edge/us","Server":"edge","Profile":"us","Kind":"vless","Role":"egress"},"Active":true,"Status":"active","PID":9999}]}`

	prevNew, prevStop, prevRestore, prevAvail := newStackCoordinatorCLI, stopCurrentSessionFunc, restoreIdleHostStateCLI, vpncoreAvailableCLI
	t.Cleanup(func() {
		newStackCoordinatorCLI, stopCurrentSessionFunc, restoreIdleHostStateCLI, vpncoreAvailableCLI = prevNew, prevStop, prevRestore, prevAvail
	})
	newStackCoordinatorCLI = func(*App, config.ProjectConfig, string, bool) (stackController, error) {
		return fakeConcurrentStackStopController{stackPath: stackPath, publishJSON: liveState}, nil
	}
	stopCalls := 0
	stopCurrentSessionFunc = func(string, config.PrivilegedLaunchConfig, bool, time.Duration) (*session.CurrentSession, string, error) {
		stopCalls++
		return nil, "", nil
	}
	restoreCalls := 0
	restoreIdleHostStateCLI = func(context.Context) error {
		restoreCalls++
		return nil
	}
	vpncoreAvailableCLI = func() bool { return false }

	var stdout, stderr bytes.Buffer
	app := NewWithName(&stdout, &stderr, "wave-tun")
	handled, code := app.maybeStackStop(cfgPath, "", nil, false, time.Second)
	if !handled || code != 0 {
		t.Fatalf("maybeStackStop() = (%v, %d), stderr=%q", handled, code, stderr.String())
	}
	if stopCalls != 0 || restoreCalls != 0 {
		t.Fatalf("concurrent activation B was disturbed: stopCalls=%d restoreCalls=%d", stopCalls, restoreCalls)
	}
	if raw, err := os.ReadFile(stackPath); err != nil || !strings.Contains(string(raw), `"PID":9999`) {
		t.Fatalf("concurrent activation active-stack.json was removed/corrupted: %q (err=%v)", raw, err)
	}
	// R4-P2-1: Refreshed stop output must NOT claim "all tunnels stopped" while B is active.
	if strings.Contains(stdout.String(), "all tunnels stopped") || !strings.Contains(stdout.String(), "pid=9999") {
		t.Fatalf("stop output should reflect concurrent active member B, got:\n%s", stdout.String())
	}

	// R4-P1-2: Retained inactive member written before stopBegin must NOT suppress idle restoration.
	past := time.Now().UTC().Add(-time.Minute)
	inactiveRaw := `{"Version":1,"Members":[{"Spec":{"Selector":"corp/main","Server":"corp","Profile":"main","Kind":"openconnect","Role":"overlay"},"Active":false,"Status":"inactive"}],"UpdatedAt":"` + past.Format(time.RFC3339) + `"}`
	if err := os.WriteFile(stackPath, []byte(inactiveRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if hasActive, err := stack.StateHasActiveOrUpdatedMembersLocked(stackPath, time.Now().UTC()); err != nil || hasActive {
		t.Fatalf("retained inactive member should not block idle restoration: hasActive=%v err=%v", hasActive, err)
	}
}
