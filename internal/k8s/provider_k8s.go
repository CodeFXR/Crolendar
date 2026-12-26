package k8s

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	k8sjson "k8s.io/apimachinery/pkg/runtime/serializer/json"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/util/flowcontrol"
)

const (
	k8sDefaultColor        = "#0284C7"
	maxK8sNamespaces       = 200
	maxK8sPageSize         = 200
	maxK8sPagesPerList     = 10
	maxK8sCronJobsTotal    = 2000
	maxK8sJobsPerNamespace = 2000
	maxK8sJobsTotal        = 8000 // cluster-wide Jobs cap across namespaces (K1)
	maxK8sWorkers          = 4
	maxK8sResponseBytes    = 8 * 1024 * 1024 // 8 MiB hard per-page response cap (K-8)
	maxK8sWarningsInline   = 64
	maxK8sItemsPerPageMult = 4
	k8sSoftDeadlineMargin  = 400 * time.Millisecond
	maxKubeconfigFiles     = 16
	maxKubeconfigFileBytes = 4 * 1024 * 1024 // 4 MiB hard per-kubeconfig-file cap
)

type k8sWarningCapper struct {
	items      []string
	suppressed int
	limit      int
}

func newK8sWarningCapper(limit int) *k8sWarningCapper {
	if limit <= 0 {
		limit = maxK8sWarningsInline
	}
	return &k8sWarningCapper{limit: limit}
}

func (w *k8sWarningCapper) Add(msg string) {
	if msg == "" {
		return
	}
	if len(w.items) < w.limit {
		w.items = append(w.items, core.TruncateUTF8Bytes(core.SanitizeText(msg), 512))
		return
	}
	w.suppressed++
}

func (w *k8sWarningCapper) AddAll(msgs []string) {
	for _, m := range msgs {
		w.Add(m)
	}
}

func (w *k8sWarningCapper) Slice() []string {
	if w.suppressed > 0 {
		return append(w.items, fmt.Sprintf("... and %d more warning(s) suppressed", w.suppressed))
	}
	return w.items
}

// maxK8sPageItems sets a hard upper bound on items decoded from a single list
// page when a hostile API server ignores ?limit=200. The 1000-item floor ensures
// small custom pageSize overrides in tests/configs do not prematurely truncate
// normal pages while still bounding memory and CPU on hostile responses (K2).
func maxK8sPageItems(pageSize int) int {
	n := pageSize * maxK8sItemsPerPageMult
	if n < 1000 {
		n = 1000
	}
	return n
}

var (
	// Minimal local scheme registering only meta/v1 (for metav1.Status API errors),
	// core/v1, and batch/v1 instead of the full kubernetes/scheme clientset registry.
	k8sScheme = newMinimalK8sScheme()
	k8sCodecs = serializer.NewCodecFactory(k8sScheme)

	k8sStrictCodec = k8sjson.NewSerializerWithOptions(
		k8sjson.DefaultMetaFactory,
		k8sScheme,
		k8sScheme,
		k8sjson.SerializerOptions{Strict: true},
	)
	k8sCronJobGVK = schema.GroupVersionKind{Group: "batch", Version: "v1", Kind: "CronJob"}
	k8sJobGVK     = schema.GroupVersionKind{Group: "batch", Version: "v1", Kind: "Job"}
)

func newMinimalK8sScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	metav1.AddToGroupVersion(s, schema.GroupVersion{Version: "v1"})
	if err := corev1.AddToScheme(s); err != nil {
		panic(fmt.Sprintf("register core/v1 scheme: %v", err))
	}
	if err := batchv1.AddToScheme(s); err != nil {
		panic(fmt.Sprintf("register batch/v1 scheme: %v", err))
	}
	return s
}

// ValidateKubeContext delegates to core.ValidateKubeContext.
func ValidateKubeContext(name string) error {
	return core.ValidateKubeContext(name)
}

// KubeScopeNotice holds bounded, secret-free pre-use scope metadata extracted
// by parsing a kubeconfig without invoking any credential plugin, kubectl, or
// cluster API call.
type KubeScopeNotice struct {
	Context             string
	ServerHost          string
	UserName            string
	Namespace           string
	AuthMechanism       string
	HasCredentialPlugin bool
	InsecureTLS         bool
	ReadScope           string
}

// WarningText returns a single honest pre-use scope warning string naming the
// context, server host (never userinfo/credentials), user identity name, auth
// mechanism (never values/args/env), insecure-TLS state, and read-only scope.
func (n KubeScopeNotice) WarningText() string {
	if strings.TrimSpace(n.Context) == "" {
		return ""
	}
	var parts []string
	parts = append(parts, fmt.Sprintf("k8s pre-use scope (context=%s", n.Context))
	if n.ServerHost != "" {
		parts = append(parts, "server="+n.ServerHost)
	}
	if n.UserName != "" {
		parts = append(parts, "user="+n.UserName)
	}
	if n.AuthMechanism != "" {
		parts = append(parts, "auth="+n.AuthMechanism)
	}
	head := strings.Join(parts, ", ") + "): " + n.ReadScope
	if n.HasCredentialPlugin {
		head += "; credential plugin executes as your OS user on first fetch (notice only, not sandboxing)"
	}
	if n.InsecureTLS {
		head += "; insecure-skip-tls-verify=true (TLS verification disabled)"
	}
	return core.TruncateUTF8Bytes(core.SanitizeText(head), 512)
}

func boundedKubeLoadingRules(kubeconfigPath string) (*clientcmd.ClientConfigLoadingRules, error) {
	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	explicitPath := strings.TrimSpace(kubeconfigPath)
	if explicitPath != "" {
		loadingRules.ExplicitPath = explicitPath
	}
	prec := loadingRules.GetLoadingPrecedence()
	if len(prec) > maxKubeconfigFiles {
		return nil, fmt.Errorf("KUBECONFIG path list exceeds %d-file limit", maxKubeconfigFiles)
	}
	for _, candidate := range prec {
		if candidate == "" {
			continue
		}
		info, statErr := os.Stat(candidate)
		if statErr != nil {
			continue
		}
		if info.IsDir() {
			continue
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("refusing non-regular kubeconfig file")
		}
		if info.Size() > maxKubeconfigFileBytes {
			return nil, fmt.Errorf("kubeconfig file exceeds %d-byte limit", maxKubeconfigFileBytes)
		}
	}
	return loadingRules, nil
}

func safeKubeScopeIdent(raw string) string {
	clean := core.TruncateUTF8Bytes(strings.TrimSpace(core.SanitizeText(raw)), 128)
	if clean == "" {
		return ""
	}
	if core.LooksLikeSecretToken(clean) || strings.ContainsAny(clean, " \t\r\n=") || strings.Contains(clean, "://") {
		return "[redacted]"
	}
	return clean
}

func safeKubeServerHost(rawServer string) string {
	trimmed := strings.TrimSpace(rawServer)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "[redacted]"
	}
	host := core.TruncateUTF8Bytes(core.SanitizeText(u.Host), 128)
	if host == "" || core.LooksLikeSecretToken(host) {
		return "[redacted]"
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme == "https" || scheme == "http" {
		return scheme + "://" + host
	}
	return host
}

func buildKubeScopeNotice(contextName, defaultNS, userName string, restCfg *rest.Config) KubeScopeNotice {
	ctxClean := core.TruncateUTF8Bytes(strings.TrimSpace(core.SanitizeText(contextName)), 128)
	nsClean := safeKubeScopeIdent(defaultNS)
	if nsClean == "" {
		nsClean = "default"
	}
	userClean := safeKubeScopeIdent(userName)
	serverHost := ""
	authMech := "none"
	hasPlugin := false
	insecure := false
	if restCfg != nil {
		serverHost = safeKubeServerHost(restCfg.Host)
		insecure = restCfg.TLSClientConfig.Insecure
		switch {
		case restCfg.ExecProvider != nil:
			hasPlugin = true
			cmdLabel := "unknown"
			if cmd := strings.TrimSpace(restCfg.ExecProvider.Command); cmd != "" {
				if base := safeKubeScopeIdent(filepath.Base(cmd)); base != "" {
					cmdLabel = base
				}
			}
			authMech = fmt.Sprintf("exec plugin (%s)", cmdLabel)
		case restCfg.AuthProvider != nil:
			hasPlugin = true
			name := safeKubeScopeIdent(restCfg.AuthProvider.Name)
			if name == "" {
				name = "unknown"
			}
			authMech = fmt.Sprintf("auth-provider (%s)", name)
		case len(restCfg.TLSClientConfig.CertData) > 0 || strings.TrimSpace(restCfg.TLSClientConfig.CertFile) != "":
			authMech = "client-certificate"
		case strings.TrimSpace(restCfg.BearerToken) != "" || strings.TrimSpace(restCfg.BearerTokenFile) != "":
			authMech = "bearer-token"
		case strings.TrimSpace(restCfg.Username) != "" || strings.TrimSpace(restCfg.Password) != "":
			authMech = "basic-auth"
		}
	}
	return KubeScopeNotice{
		Context:             ctxClean,
		ServerHost:          serverHost,
		UserName:            userClean,
		Namespace:           nsClean,
		AuthMechanism:       authMech,
		HasCredentialPlugin: hasPlugin,
		InsecureTLS:         insecure,
		ReadScope:           fmt.Sprintf("read-only: attempts cluster-wide namespace list (falls back to namespace %s on 403) + batch/v1 CronJobs/Jobs only", nsClean),
	}
}

// InspectKubeScope parses kubeconfig files strictly within bounded file-count
// and size limits to produce a pre-use scope notice without executing any exec
// credential plugin, kubectl, or network request.
func InspectKubeScope(kubeconfigPath, requestedContext string) (KubeScopeNotice, bool, error) {
	restCfg, ctxName, defaultNS, userName, available, err := resolveKubeConfigWithUser(kubeconfigPath, requestedContext)
	if err != nil || !available {
		return KubeScopeNotice{}, available, err
	}
	return buildKubeScopeNotice(ctxName, defaultNS, userName, restCfg), true, nil
}

// ResolveKubeConfig resolves a read-only Kubernetes rest.Config from kubeconfigPath
// (or standard $KUBECONFIG / ~/.kube/config rules) for requestedContext.
//
// Modes:
//   - "off": explicitly disabled (available=false, err=nil).
//   - "" or "auto": quietly unavailable if no kubeconfig file exists or current-context is empty.
//   - "<context>": validates context name and requires it to exist in kubeconfig.
//
// Crolendar never prompts interactively or stores kubeconfig credentials.
func ResolveKubeConfig(kubeconfigPath, requestedContext string) (restCfg *rest.Config, contextName string, defaultNS string, available bool, err error) {
	restCfg, contextName, defaultNS, _, available, err = resolveKubeConfigWithUser(kubeconfigPath, requestedContext)
	return restCfg, contextName, defaultNS, available, err
}

func resolveKubeConfigWithUser(kubeconfigPath, requestedContext string) (restCfg *rest.Config, contextName string, defaultNS string, userName string, available bool, err error) {
	req := strings.TrimSpace(requestedContext)
	if strings.EqualFold(req, "off") {
		return nil, "", "", "", false, nil
	}
	autoMode := req == "" || strings.EqualFold(req, "auto")
	if !autoMode {
		if err := ValidateKubeContext(req); err != nil {
			return nil, "", "", "", false, err
		}
	}

	loadingRules, err := boundedKubeLoadingRules(kubeconfigPath)
	if err != nil {
		return nil, "", "", "", false, err
	}

	// In auto mode, avoid errors or network calls when no kubeconfig file exists on disk.
	if autoMode {
		hasFile := false
		for _, candidate := range loadingRules.GetLoadingPrecedence() {
			if candidate == "" {
				continue
			}
			if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
				hasFile = true
				break
			}
		}
		if !hasFile {
			return nil, "", "", "", false, nil
		}
	}

	overrides := &clientcmd.ConfigOverrides{}
	if !autoMode {
		overrides.CurrentContext = req
	}
	clientCfg := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, overrides)
	rawCfg, err := clientCfg.RawConfig()
	if err != nil {
		if autoMode && os.IsNotExist(err) {
			return nil, "", "", "", false, nil
		}
		return nil, "", "", "", false, fmt.Errorf("load kubeconfig: %w", err)
	}

	if autoMode {
		contextName = strings.TrimSpace(rawCfg.CurrentContext)
		if contextName == "" {
			return nil, "", "", "", false, nil
		}
		if err := ValidateKubeContext(contextName); err != nil {
			return nil, "", "", "", false, fmt.Errorf("kubeconfig current-context: %w", err)
		}
	} else {
		contextName = req
		if _, ok := rawCfg.Contexts[contextName]; !ok {
			return nil, "", "", "", false, fmt.Errorf("kubeconfig context %q not found", core.SanitizeText(contextName))
		}
	}
	if ctxObj := rawCfg.Contexts[contextName]; ctxObj != nil {
		userName = strings.TrimSpace(ctxObj.AuthInfo)
	}

	ns, _, nsErr := clientCfg.Namespace()
	if nsErr != nil || strings.TrimSpace(ns) == "" {
		ns = "default"
	}
	defaultNS = strings.TrimSpace(ns)

	restCfg, err = clientCfg.ClientConfig()
	if err != nil {
		return nil, "", "", "", false, fmt.Errorf("build kubernetes client config for context %q: %w", core.SanitizeText(contextName), err)
	}
	restCfg.Timeout = core.DefaultProviderTimeout
	if restCfg.QPS == 0 {
		restCfg.QPS = 25
	}
	if restCfg.Burst == 0 {
		restCfg.Burst = 50
	}
	// Never leave client-go WarningHandler nil (which falls back to klog -> raw stderr).
	if restCfg.WarningHandler == nil {
		restCfg.WarningHandler = rest.NoWarnings{}
	}
	return restCfg, contextName, defaultNS, userName, true, nil
}

type k8sSanitizingWarningHandler struct {
	ctxName string
	mu      sync.Mutex
	capper  *k8sWarningCapper
}

func newK8sSanitizingWarningHandler(ctxName string) *k8sSanitizingWarningHandler {
	return &k8sSanitizingWarningHandler{
		ctxName: ctxName,
		capper:  newK8sWarningCapper(maxK8sWarningsInline),
	}
}

func (h *k8sSanitizingWarningHandler) HandleWarningHeader(code int, _ string, text string) {
	if h == nil {
		return
	}
	clean := core.TruncateUTF8Bytes(core.SanitizeText(text), 256)
	if clean == "" {
		return
	}
	h.mu.Lock()
	if h.capper == nil {
		h.capper = newK8sWarningCapper(maxK8sWarningsInline)
	}
	h.capper.Add(fmt.Sprintf("k8s context %s: API warning (%d): %s", core.SanitizeText(h.ctxName), code, clean))
	h.mu.Unlock()
}

func (h *k8sSanitizingWarningHandler) Reset() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.capper = newK8sWarningCapper(maxK8sWarningsInline)
	h.mu.Unlock()
}

func (h *k8sSanitizingWarningHandler) Drain() []string {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	var out []string
	if h.capper != nil {
		out = h.capper.Slice()
		h.capper = newK8sWarningCapper(maxK8sWarningsInline)
	}
	h.mu.Unlock()
	return out
}

// K8sProvider is a read-only JobProvider that lists batch/v1 CronJobs and owned
// batch/v1 Jobs from one Kubernetes kubeconfig context (one cluster = one source).
type K8sProvider struct {
	contextName        string
	defaultNS          string
	kubeconfigPath     string
	restCfg            *rest.Config
	initErr            error
	scopeNotice        KubeScopeNotice
	pluginWarning      string
	insecureTLSWarning string
	warningHandler     *k8sSanitizingWarningHandler
	nowFn              func() time.Time

	requireConfirm atomic.Bool
	confirmed      atomic.Bool

	// Overridable limits for deterministic testing (zero uses production defaults).
	maxNamespaces    int
	maxPageSize      int
	maxPagesPerList  int
	maxCronJobsTotal int
	maxJobsPerNS     int
	maxJobsTotal     int
	workers          int

	clientOnce  sync.Once
	coreClient  rest.Interface
	batchClient rest.Interface
	clientErr   error
}

// NewProvider implements core.KubeProviderFactory, avoiding typed-nil
// JobProvider interfaces when Kubernetes is disabled or unavailable.
func NewProvider(kubeconfigPath, requestedContext string) (core.JobProvider, error) {
	kp, err := NewK8sProvider(kubeconfigPath, requestedContext)
	if err != nil || kp == nil {
		return nil, err
	}
	return kp, nil
}

// NewK8sProvider creates a read-only Kubernetes provider for the given kubeconfig
// path and context name. Returns (nil, nil) when Kubernetes is disabled or no
// kubeconfig is present in auto mode (quiet unavailable state).
func NewK8sProvider(kubeconfigPath, requestedContext string) (*K8sProvider, error) {
	req := strings.TrimSpace(requestedContext)
	if strings.EqualFold(req, "off") {
		return nil, nil
	}
	restCfg, ctxName, defaultNS, userName, available, err := resolveKubeConfigWithUser(kubeconfigPath, req)
	if err != nil {
		// In explicit context mode, return a provider that surfaces the error cleanly
		// inside ProviderLoader rather than crashing local/SSH startup.
		if req != "" && !strings.EqualFold(req, "auto") {
			if vErr := ValidateKubeContext(req); vErr != nil {
				return nil, vErr
			}
			return &K8sProvider{
				contextName:    req,
				defaultNS:      "default",
				kubeconfigPath: kubeconfigPath,
				initErr:        err,
				nowFn:          time.Now,
			}, nil
		}
		// In auto mode with a broken kubeconfig, surface a provider error on k8s:auto.
		return &K8sProvider{
			contextName:    "kubeconfig",
			defaultNS:      "default",
			kubeconfigPath: kubeconfigPath,
			initErr:        err,
			nowFn:          time.Now,
		}, nil
	}
	if !available {
		return nil, nil
	}
	kp, err := NewK8sProviderFromRESTConfig(ctxName, defaultNS, restCfg)
	if err != nil {
		return nil, err
	}
	kp.kubeconfigPath = kubeconfigPath
	kp.scopeNotice = buildKubeScopeNotice(ctxName, defaultNS, userName, kp.restCfg)
	return kp, nil
}

// NewK8sProviderFromRESTConfig constructs a read-only K8sProvider from an explicit
// client-go *rest.Config (used by both production kubeconfig loading and real-HTTP
// fake API server fixtures).
func NewK8sProviderFromRESTConfig(contextName, defaultNS string, restCfg *rest.Config) (*K8sProvider, error) {
	ctxName := strings.TrimSpace(contextName)
	if err := ValidateKubeContext(ctxName); err != nil {
		return nil, err
	}
	if restCfg == nil {
		return nil, errors.New("kubernetes rest config must not be nil")
	}
	cfgCopy := rest.CopyConfig(restCfg)
	if cfgCopy.Timeout == 0 {
		cfgCopy.Timeout = core.DefaultProviderTimeout
	}
	if cfgCopy.QPS == 0 {
		cfgCopy.QPS = 25
	}
	if cfgCopy.Burst == 0 {
		cfgCopy.Burst = 50
	}
	ns := strings.TrimSpace(defaultNS)
	if ns == "" {
		ns = "default"
	}
	warnHandler := newK8sSanitizingWarningHandler(ctxName)
	cfgCopy.WarningHandler = warnHandler
	return &K8sProvider{
		contextName:        ctxName,
		defaultNS:          ns,
		restCfg:            cfgCopy,
		scopeNotice:        buildKubeScopeNotice(ctxName, ns, "", cfgCopy),
		pluginWarning:      kubeCredentialPluginWarning(ctxName, cfgCopy),
		insecureTLSWarning: kubeInsecureTLSWarning(ctxName, cfgCopy),
		warningHandler:     warnHandler,
		nowFn:              time.Now,
	}, nil
}

// ScopeNotice returns the bounded, secret-free pre-use scope metadata parsed
// from kubeconfig before any API call or credential plugin executes.
func (p *K8sProvider) ScopeNotice() KubeScopeNotice {
	if p == nil {
		return KubeScopeNotice{}
	}
	return p.scopeNotice
}

// PreUseScopeWarning implements core.PreUseScopeWarner.
func (p *K8sProvider) PreUseScopeWarning() string {
	if p == nil || p.initErr != nil {
		return ""
	}
	return p.scopeNotice.WarningText()
}

// SetRequirePreUseConfirm configures whether ListJobs pauses before the first
// API call until ConfirmPreUse is called (local TTY friction guard per M3).
func (p *K8sProvider) SetRequirePreUseConfirm(require bool) {
	if p == nil {
		return
	}
	p.requireConfirm.Store(require)
}

// NeedsPreUseConfirm reports whether this provider is awaiting interactive
// confirmation before its first Kubernetes fetch.
func (p *K8sProvider) NeedsPreUseConfirm() bool {
	if p == nil || p.initErr != nil {
		return false
	}
	return p.requireConfirm.Load() && !p.confirmed.Load()
}

// ConfirmPreUse records interactive confirmation for this context in-session so
// subsequent ListJobs calls may execute.
func (p *K8sProvider) ConfirmPreUse() {
	if p == nil {
		return
	}
	p.confirmed.Store(true)
}

func kubeInsecureTLSWarning(ctxName string, restCfg *rest.Config) string {
	if restCfg == nil || !restCfg.TLSClientConfig.Insecure {
		return ""
	}
	return fmt.Sprintf("k8s context %s: kubeconfig sets insecure-skip-tls-verify=true (TLS certificate verification disabled)", core.SanitizeText(ctxName))
}

func kubeCredentialPluginWarning(ctxName string, restCfg *rest.Config) string {
	if restCfg == nil {
		return ""
	}
	if restCfg.ExecProvider != nil {
		cmd := strings.TrimSpace(restCfg.ExecProvider.Command)
		cmdLabel := "unknown"
		if cmd != "" {
			cmdLabel = core.SanitizeText(filepath.Base(cmd))
			if cmdLabel == "" {
				cmdLabel = "unknown"
			}
		}
		return fmt.Sprintf("k8s context %s: kubeconfig uses exec credential plugin (%s); credential plugins execute as your OS user", core.SanitizeText(ctxName), cmdLabel)
	}
	if restCfg.AuthProvider != nil {
		name := core.SanitizeText(strings.TrimSpace(restCfg.AuthProvider.Name))
		if name == "" {
			name = "unknown"
		}
		return fmt.Sprintf("k8s context %s: kubeconfig uses auth-provider credential plugin (%s); credential plugins execute as your OS user", core.SanitizeText(ctxName), name)
	}
	return ""
}

// Name returns the cluster source identifier "k8s:<context>" (one cluster = one source, U-2/K-9).
func (p *K8sProvider) Name() string {
	return core.K8sSourcePrefix + p.contextName
}

func buildK8sRESTClients(baseCfg *rest.Config) (coreClient, batchClient rest.Interface, err error) {
	if baseCfg == nil {
		return nil, nil, errors.New("kubernetes rest config must not be nil")
	}
	sharedCfg := rest.CopyConfig(baseCfg)
	if sharedCfg.UserAgent == "" {
		sharedCfg.UserAgent = rest.DefaultKubernetesUserAgent()
	}
	if sharedCfg.RateLimiter == nil && sharedCfg.QPS > 0 {
		if sharedCfg.Burst <= 0 {
			return nil, nil, errors.New("burst is required to be greater than 0 when RateLimiter is not set and QPS is set to greater than 0")
		}
		sharedCfg.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(sharedCfg.QPS, sharedCfg.Burst)
	}
	httpClient, err := rest.HTTPClientFor(sharedCfg)
	if err != nil {
		return nil, nil, err
	}
	negotiated := k8sCodecs.WithoutConversion()

	coreCfg := *sharedCfg
	coreGV := corev1.SchemeGroupVersion
	coreCfg.GroupVersion = &coreGV
	coreCfg.APIPath = "/api"
	coreCfg.NegotiatedSerializer = negotiated
	coreClient, err = rest.RESTClientForConfigAndClient(&coreCfg, httpClient)
	if err != nil {
		return nil, nil, err
	}

	batchCfg := *sharedCfg
	batchGV := batchv1.SchemeGroupVersion
	batchCfg.GroupVersion = &batchGV
	batchCfg.APIPath = "/apis"
	batchCfg.NegotiatedSerializer = negotiated
	batchClient, err = rest.RESTClientForConfigAndClient(&batchCfg, httpClient)
	if err != nil {
		return nil, nil, err
	}
	return coreClient, batchClient, nil
}

func (p *K8sProvider) ensureClients() (coreClient, batchClient rest.Interface, err error) {
	if p.initErr != nil {
		return nil, nil, p.initErr
	}
	p.clientOnce.Do(func() {
		if p.restCfg != nil && p.restCfg.WarningHandler == nil {
			if p.warningHandler == nil {
				p.warningHandler = newK8sSanitizingWarningHandler(p.contextName)
			}
			p.restCfg.WarningHandler = p.warningHandler
		}
		cc, bc, cErr := buildK8sRESTClients(p.restCfg)
		if cErr != nil {
			p.clientErr = fmt.Errorf("create kubernetes client: %w", cErr)
			return
		}
		p.coreClient = cc
		p.batchClient = bc
	})
	return p.coreClient, p.batchClient, p.clientErr
}

func (p *K8sProvider) effectiveLimits() (maxNS, pageSize, maxPages, maxCJs, maxJobsNS, maxJobsCluster, workers int) {
	maxNS = p.maxNamespaces
	if maxNS <= 0 {
		maxNS = maxK8sNamespaces
	}
	pageSize = p.maxPageSize
	if pageSize <= 0 {
		pageSize = maxK8sPageSize
	}
	maxPages = p.maxPagesPerList
	if maxPages <= 0 {
		maxPages = maxK8sPagesPerList
	}
	maxCJs = p.maxCronJobsTotal
	if maxCJs <= 0 {
		maxCJs = maxK8sCronJobsTotal
	}
	maxJobsNS = p.maxJobsPerNS
	if maxJobsNS <= 0 {
		maxJobsNS = maxK8sJobsPerNamespace
	}
	maxJobsCluster = p.maxJobsTotal
	if maxJobsCluster <= 0 {
		maxJobsCluster = maxK8sJobsTotal
	}
	workers = p.workers
	if workers <= 0 {
		workers = maxK8sWorkers
	}
	return
}

type k8sBoundedListPage struct {
	APIVersion          string
	Kind                string
	Continue            string
	Items               []json.RawMessage
	ExceededItemCap     bool
	VersionKindMismatch bool
}

const (
	maxK8sSkipDepth     = 64
	maxK8sContinueBytes = 1024
)

var errK8sPageTooLarge = errors.New("kubernetes list page exceeded byte cap")

type k8sCountingLimitReader struct {
	r        io.Reader
	limit    int64
	n        int64
	exceeded bool
}

func (l *k8sCountingLimitReader) Read(p []byte) (int, error) {
	if l.exceeded {
		return 0, errK8sPageTooLarge
	}
	rem := l.limit + 1 - l.n
	if rem <= 0 {
		l.exceeded = true
		return 0, errK8sPageTooLarge
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := l.r.Read(p)
	l.n += int64(n)
	if l.n > l.limit {
		l.exceeded = true
		return 0, errK8sPageTooLarge
	}
	return n, err
}

func skipK8sJSONValue(ctx context.Context, dec *json.Decoder, depth int) error {
	if depth > maxK8sSkipDepth {
		return errors.New("JSON nesting depth exceeded")
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		n := 0
		for dec.More() {
			if n&63 == 0 && ctx != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			n++
			if _, err := dec.Token(); err != nil {
				return err
			}
			if err := skipK8sJSONValue(ctx, dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		n := 0
		for dec.More() {
			if n&63 == 0 && ctx != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			n++
			if err := skipK8sJSONValue(ctx, dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}

// decodeK8sListPageBounded decodes a bounded page from an in-memory slice (used by tests).
func decodeK8sListPageBounded(ctx context.Context, raw []byte, expectedAPI, expectedKind string, maxItems int) (k8sBoundedListPage, error) {
	return decodeK8sListPageBoundedReader(ctx, bytes.NewReader(raw), expectedAPI, expectedKind, maxItems)
}

// decodeK8sListPageBoundedReader streams a Kubernetes *List JSON response directly
// from r (without buffering an entire 8 MiB page in memory first) and bounds item
// materialization AT decode time to maxItems while periodically checking ctx.Err() (K2).
func decodeK8sListPageBoundedReader(ctx context.Context, r io.Reader, expectedAPI, expectedKind string, maxItems int) (k8sBoundedListPage, error) {
	if maxItems <= 0 {
		maxItems = 1
	}
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return k8sBoundedListPage{}, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return k8sBoundedListPage{}, errors.New("expected JSON object")
	}

	var page k8sBoundedListPage
	for dec.More() {
		if ctx != nil && ctx.Err() != nil {
			return page, ctx.Err()
		}
		keyTok, err := dec.Token()
		if err != nil {
			return page, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return page, errors.New("expected string key in list envelope")
		}
		switch key {
		case "apiVersion":
			if err := dec.Decode(&page.APIVersion); err != nil {
				return page, err
			}
			if expectedAPI != "" && page.APIVersion != "" && page.APIVersion != expectedAPI {
				page.VersionKindMismatch = true
			}
		case "kind":
			if err := dec.Decode(&page.Kind); err != nil {
				return page, err
			}
			if expectedKind != "" && page.Kind != "" && page.Kind != expectedKind {
				page.VersionKindMismatch = true
			}
		case "metadata":
			metaTok, err := dec.Token()
			if err != nil {
				return page, err
			}
			if metaTok == nil {
				continue
			}
			metaDelim, ok := metaTok.(json.Delim)
			if !ok || metaDelim != '{' {
				return page, errors.New("expected metadata object")
			}
			for dec.More() {
				if ctx != nil && ctx.Err() != nil {
					return page, ctx.Err()
				}
				mkTok, err := dec.Token()
				if err != nil {
					return page, err
				}
				mk, ok := mkTok.(string)
				if !ok {
					return page, errors.New("expected string key in metadata")
				}
				if mk == "continue" {
					var c string
					if err := dec.Decode(&c); err != nil {
						return page, err
					}
					if len(c) > maxK8sContinueBytes {
						page.ExceededItemCap = true
						return page, nil
					}
					page.Continue = c
				} else {
					if err := skipK8sJSONValue(ctx, dec, 1); err != nil {
						return page, err
					}
				}
			}
			if _, err := dec.Token(); err != nil {
				return page, err
			}
		case "items":
			if page.VersionKindMismatch {
				// Avoid decoding any items when APIVersion/Kind already failed K-10 check.
				return page, nil
			}
			arrTok, err := dec.Token()
			if err != nil {
				return page, err
			}
			if arrTok == nil {
				continue
			}
			arrDelim, ok := arrTok.(json.Delim)
			if !ok || arrDelim != '[' {
				return page, errors.New("expected items array")
			}
			for dec.More() {
				if len(page.Items)&63 == 0 && ctx != nil && ctx.Err() != nil {
					return page, ctx.Err()
				}
				if len(page.Items) >= maxItems {
					// Stop immediately at maxItems without materializing trailing items (K2).
					page.ExceededItemCap = true
					return page, nil
				}
				var item json.RawMessage
				if err := dec.Decode(&item); err != nil {
					return page, err
				}
				page.Items = append(page.Items, item)
			}
			if _, err := dec.Token(); err != nil {
				return page, err
			}
		default:
			if err := skipK8sJSONValue(ctx, dec, 1); err != nil {
				return page, err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return page, err
	}
	return page, nil
}

type k8sNamespaceItemMeta struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name string `json:"name"`
	} `json:"metadata"`
}

// Safe, secret-free CronJob metadata extracted immediately after strict decoding (K-11).
// Spec.JobTemplate (pod spec, env, secrets, command/args) is intentionally discarded.
type k8sSafeCronJob struct {
	Name                       string
	Namespace                  string
	UID                        string
	Schedule                   string
	TimeZone                   string
	HasTimeZone                bool
	Suspend                    bool
	ConcurrencyPolicy          string
	StartingDeadlineSeconds    *int64
	SuccessfulJobsHistoryLimit *int32
	FailedJobsHistoryLimit     *int32
	LastScheduleTime           *time.Time
	LastSuccessfulTime         *time.Time
}

// Safe, secret-free Job run metadata extracted immediately after strict decoding (K-5/K-6/K-11).
type k8sSafeJob struct {
	Name              string
	Namespace         string
	OwnerCronJobUIDs  []string
	ControllerUID     string
	StartTime         *time.Time
	CompletionTime    *time.Time
	CreationTimestamp time.Time
	Active            int32
	Succeeded         int32
	Failed            int32
	CompleteCondition bool
	FailedCondition   bool
}

type k8sNSResult struct {
	namespace        string
	jobs             []core.JobSpec
	warnings         []string
	skippedCount     int
	strayCount       int
	loadedJobsCount  int
	forbidden        bool
	partialErr       bool
	truncated        bool
	truncatedCount   int
	timedOut         bool
	historyCovered   bool
	perJobDropped    int
	cjCappedByBudget bool
	jobsCappedGlobal bool
}

// ListJobs queries the configured Kubernetes cluster read-only for all readable
// namespaces' batch/v1 CronJobs and owned batch/v1 Jobs, honoring K-1..K-11.
func (p *K8sProvider) ListJobs(ctx context.Context) (core.ProviderResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p.NeedsPreUseConfirm() {
		var pausedWarns []string
		if w := p.PreUseScopeWarning(); w != "" {
			pausedWarns = append(pausedWarns, w)
		}
		pausedWarns = append(pausedWarns, fmt.Sprintf("k8s context %s: fetch paused pending interactive confirmation (local TTY friction guard; credential plugins have not executed)", core.SanitizeText(p.contextName)))
		return core.ProviderResult{
			Warnings: core.SanitizeAndCapWarnings(pausedWarns),
		}, nil
	}
	coreClient, batchClient, err := p.ensureClients()
	if err != nil {
		var initWarns []string
		if w := p.PreUseScopeWarning(); w != "" {
			initWarns = append(initWarns, w)
		}
		if p.pluginWarning != "" {
			initWarns = append(initWarns, p.pluginWarning)
		}
		if p.insecureTLSWarning != "" {
			initWarns = append(initWarns, p.insecureTLSWarning)
		}
		if len(initWarns) > 0 {
			return core.ProviderResult{Warnings: core.SanitizeAndCapWarnings(initWarns)}, err
		}
		return core.ProviderResult{}, err
	}
	if p.warningHandler != nil {
		p.warningHandler.Reset()
	}

	// Reserve a small margin before ProviderLoader's hard deadline so large/slow clusters
	// can return partial namespace data cleanly instead of losing everything on timeout (K-8).
	workCtx := ctx
	var workCancel context.CancelFunc
	if dl, ok := ctx.Deadline(); ok {
		remaining := time.Until(dl)
		if remaining > 2*k8sSoftDeadlineMargin {
			workCtx, workCancel = context.WithDeadline(ctx, dl.Add(-k8sSoftDeadlineMargin))
			defer workCancel()
		}
	}

	maxNS, pageSize, maxPages, maxCJs, maxJobsNS, maxJobsCluster, workers := p.effectiveLimits()
	now := time.Now()
	if p.nowFn != nil {
		now = p.nowFn()
	}

	var topWarnings []string
	if w := p.PreUseScopeWarning(); w != "" {
		topWarnings = append(topWarnings, w)
	}
	if p.pluginWarning != "" {
		topWarnings = append(topWarnings, p.pluginWarning)
	}
	if p.insecureTLSWarning != "" {
		topWarnings = append(topWarnings, p.insecureTLSWarning)
	}
	topTruncated := false
	topTruncatedCount := 0
	topPartialErr := false
	topSkipped := 0

	// 1. Discover readable namespaces (paginated, bounded per K-8; 403 falls back cleanly per K-7).
	namespaces, nsTrunc, nsSkipped, nsWarn, nsErr := listK8sNamespaces(workCtx, coreClient, pageSize, maxPages, maxNS)
	topSkipped += nsSkipped
	if len(nsWarn) > 0 {
		topWarnings = append(topWarnings, nsWarn...)
	}
	if nsTrunc {
		topTruncated = true
		topTruncatedCount += len(namespaces)
	}
	if nsErr != nil {
		if apierrors.IsForbidden(nsErr) {
			// K-7: cluster-wide namespace listing denied -> warn and fall back to context namespace.
			topPartialErr = true
			topWarnings = append(topWarnings, fmt.Sprintf("k8s: cluster-wide namespace list forbidden; falling back to namespace %s", core.SanitizeText(p.defaultNS)))
			namespaces = []string{p.defaultNS}
		} else {
			if p.warningHandler != nil {
				topWarnings = append(topWarnings, p.warningHandler.Drain()...)
			}
			return core.ProviderResult{Warnings: core.SanitizeAndCapWarnings(topWarnings)}, fmt.Errorf("k8s context %s: %s", core.SanitizeText(p.contextName), sanitizeK8sErr(nsErr))
		}
	}
	if len(namespaces) == 0 {
		if p.warningHandler != nil {
			topWarnings = append(topWarnings, p.warningHandler.Drain()...)
		}
		return core.ProviderResult{
			Warnings:     core.SanitizeAndCapWarnings(topWarnings),
			SkippedCount: topSkipped,
			History: &core.HistorySummary{
				Availability:   core.HistoryAvailable,
				CoveredSources: []string{"kubernetes"},
				Warnings:       core.SanitizeAndCapWarnings(topWarnings),
			},
		}, nil
	}
	sort.Strings(namespaces)

	// 2. Query CronJobs + Jobs per namespace in deterministic sorted waves of `workers`
	// namespaces with shared atomic global Jobs budget and bounded in-wave CronJob
	// concurrency (K-7, K-8, K1). Committing wave results in sorted namespace order
	// preserves deterministic CronJob survivor selection while guaranteeing total
	// loaded Jobs never exceed maxJobsCluster even with workers > 1.
	if workers > len(namespaces) {
		workers = len(namespaces)
	}
	if workers < 1 {
		workers = 1
	}

	var allJobs []core.JobSpec
	warnings := append([]string{}, topWarnings...)
	skipped := topSkipped
	unattributedTotal := 0
	unattributedByNS := make(map[string]int)
	truncated := topTruncated
	truncatedCount := topTruncatedCount
	timedOutNS := 0
	forbiddenNS := 0
	partialErrNS := 0
	coveredNS := 0
	perJobDroppedTotal := 0
	jobCapReached := false

	var remainingJobsAtom atomic.Int64
	remainingJobsAtom.Store(int64(maxJobsCluster))
	var globalJobsHit atomic.Bool

	for waveStart := 0; waveStart < len(namespaces); {
		if workCtx.Err() != nil {
			timedOutNS += len(namespaces) - waveStart
			break
		}
		remainingCJs := maxCJs - len(allJobs)
		if remainingCJs <= 0 {
			// K1: Exact CronJob budget reached at wave boundary — probe remaining
			// namespaces with limit=1 before claiming Truncated so empty trailing
			// namespaces never trigger a false truncation warning.
			hasMore, pTimedOut, pForbidden, pPartial, pWarns := probeK8sCronJobsInNamespaces(workCtx, batchClient, namespaces[waveStart:], workers, maxPages)
			warnings = append(warnings, pWarns...)
			if hasMore {
				if !jobCapReached {
					jobCapReached = true
					truncated = true
					truncatedCount += len(allJobs)
					warnings = append(warnings, fmt.Sprintf("k8s: truncated at %d CronJobs (cluster has more)", maxCJs))
				}
			} else {
				timedOutNS += pTimedOut
				forbiddenNS += pForbidden
				partialErrNS += pPartial
				if unverified := pTimedOut + pForbidden + pPartial; unverified > 0 {
					truncated = true
					warnings = append(warnings, fmt.Sprintf("k8s: reached %d CronJobs cap; could not verify %d remaining namespace(s) empty", maxCJs, unverified))
				}
			}
			break
		}

		// Bound wave width to remainingCJs when remainingCJs < workers so we do
		// not launch excess namespace fetches past the remaining CronJob budget (K1).
		waveWidth := workers
		if remainingCJs < waveWidth {
			waveWidth = remainingCJs
		}
		waveEnd := waveStart + waveWidth
		if waveEnd > len(namespaces) {
			waveEnd = len(namespaces)
		}
		waveLen := waveEnd - waveStart
		waveResults := make([]k8sNSResult, waveLen)

		// Per-namespace CronJob work cap within the wave: split evenly when a
		// wave has multiple namespaces? No — a single namespace may legitimately
		// hold all remainingCJs while siblings hold 0. Bounding waveWidth to
		// min(workers, remainingCJs) and using an in-wave atomic work ceiling
		// (remainingCJs + waveLen - 1? No: exact remainingCJs per namespace,
		// capped at maxCJs) keeps work bounded to at most workers * remainingCJs
		// while never falsely dropping CronJobs from the first namespace.
		var wg sync.WaitGroup
		for i := 0; i < waveLen; i++ {
			idx := i
			ns := namespaces[waveStart+i]
			wg.Add(1)
			go func() {
				defer wg.Done()
				if workCtx.Err() != nil {
					waveResults[idx] = k8sNSResult{namespace: ns, timedOut: true}
					return
				}
				waveResults[idx] = p.loadNamespace(workCtx, batchClient, ns, pageSize, maxPages, remainingCJs, maxJobsNS, &remainingJobsAtom, &globalJobsHit, now)
			}()
		}
		wg.Wait()
		waveStart = waveEnd

		// Commit wave results strictly in sorted namespace order (K1 determinism),
		// preserving warnings even from namespaces after the CronJob cap is hit.
		stopWaves := false
		for _, r := range waveResults {
			warnings = append(warnings, r.warnings...)
			if len(allJobs) >= maxCJs {
				if len(r.jobs) > 0 || r.cjCappedByBudget {
					if !jobCapReached {
						jobCapReached = true
						truncated = true
						truncatedCount += len(allJobs)
						warnings = append(warnings, fmt.Sprintf("k8s: truncated at %d CronJobs (cluster has more)", maxCJs))
					}
					stopWaves = true
				}
				continue
			}

			skipped += r.skippedCount
			if r.timedOut {
				timedOutNS++
			}
			if r.forbidden {
				forbiddenNS++
			}
			if r.partialErr {
				partialErrNS++
			}
			if r.truncated {
				truncated = true
				truncatedCount += r.truncatedCount
			}
			if r.jobsCappedGlobal {
				globalJobsHit.Store(true)
				truncated = true
			}
			if r.historyCovered {
				coveredNS++
			}
			perJobDroppedTotal += r.perJobDropped
			if r.strayCount > 0 {
				unattributedTotal += r.strayCount
				unattributedByNS[r.namespace] = r.strayCount
			}

			for _, j := range r.jobs {
				if len(allJobs) >= maxCJs {
					if !jobCapReached {
						jobCapReached = true
						truncated = true
						truncatedCount += len(allJobs)
						warnings = append(warnings, fmt.Sprintf("k8s: truncated at %d CronJobs (cluster has more)", maxCJs))
					}
					stopWaves = true
					break
				}
				allJobs = append(allJobs, j)
			}
			if r.cjCappedByBudget && !jobCapReached {
				jobCapReached = true
				truncated = true
				truncatedCount += len(allJobs)
				warnings = append(warnings, fmt.Sprintf("k8s: truncated at %d CronJobs (cluster has more)", maxCJs))
				stopWaves = true
			}
		}
		if stopWaves {
			break
		}
	}

	if globalJobsHit.Load() {
		truncated = true
		warnings = append(warnings, fmt.Sprintf("k8s: global Job history cap (%d) reached; remaining namespaces omitted Job history", maxJobsCluster))
	}
	if timedOutNS > 0 {
		truncated = true
		warnings = append(warnings, fmt.Sprintf("k8s: timed out after %d/%d namespaces; showing partial cluster data", len(namespaces)-timedOutNS, len(namespaces)))
	}
	if perJobDroppedTotal > 0 {
		truncated = true
		warnings = append(warnings, fmt.Sprintf("k8s: job history capped at %d runs/CronJob (%d older omitted)", core.MaxRunRecordsPerJob, perJobDroppedTotal))
	}

	// If every single namespace timed out or failed with zero loaded jobs and zero accessible
	// namespaces, surface an error only when the cluster was unreachable (not pure 403 RBAC).
	if len(allJobs) == 0 && timedOutNS == len(namespaces) && forbiddenNS == 0 {
		return core.ProviderResult{Warnings: core.SanitizeAndCapWarnings(warnings)}, fmt.Errorf("k8s context %s: timed out listing cluster CronJobs", core.SanitizeText(p.contextName))
	}

	histAvail := core.HistoryAvailable
	if coveredNS == 0 && (forbiddenNS > 0 || partialErrNS > 0 || timedOutNS > 0) {
		histAvail = core.HistoryPartial
	} else if topPartialErr || forbiddenNS > 0 || partialErrNS > 0 || timedOutNS > 0 || truncated {
		histAvail = core.HistoryPartial
	}

	var unattrMap map[string]int
	if len(unattributedByNS) > 0 {
		unattrMap = unattributedByNS
	}
	coveredSources := []string{}
	if coveredNS > 0 || (len(allJobs) == 0 && forbiddenNS == 0 && partialErrNS == 0 && timedOutNS == 0) {
		coveredSources = []string{"kubernetes"}
	}

	if p.warningHandler != nil {
		warnings = append(warnings, p.warningHandler.Drain()...)
	}
	cleanWarnings := core.SanitizeAndCapWarnings(warnings)
	histSummary := &core.HistorySummary{
		Availability:            histAvail,
		CoveredSources:          coveredSources,
		UnattributedRuns:        unattributedTotal,
		UnattributedByNamespace: unattrMap,
		Truncated:               truncated,
		TruncatedCount:          truncatedCount,
		Warnings:                cleanWarnings,
	}

	return core.ProviderResult{
		Jobs:         allJobs,
		Warnings:     cleanWarnings,
		SkippedCount: skipped,
		History:      histSummary,
	}, nil
}

func listK8sNamespaces(ctx context.Context, coreClient rest.Interface, pageSize, maxPages, maxNS int) (namespaces []string, truncated bool, skipped int, warnings []string, err error) {
	seen := make(map[string]struct{})
	warns := newK8sWarningCapper(maxK8sWarningsInline)
	maxItems := maxK8sPageItems(pageSize)
	cont := ""
	for page := 0; page < maxPages; page++ {
		if ctx.Err() != nil {
			if len(namespaces) > 0 {
				truncated = true
				warns.Add(fmt.Sprintf("k8s: namespace discovery timed out at %d namespaces", len(namespaces)))
				return namespaces, truncated, skipped, warns.Slice(), nil
			}
			return nil, false, skipped, warns.Slice(), ctx.Err()
		}
		pageObj, streamErr := streamK8sListPage(ctx, coreClient, "", "namespaces", pageSize, cont, "v1", "NamespaceList", maxItems)
		if streamErr != nil {
			if errors.Is(streamErr, errK8sPageTooLarge) {
				return nil, false, skipped, warns.Slice(), fmt.Errorf("namespace list response exceeds %d-byte cap", maxK8sResponseBytes)
			}
			if errors.Is(streamErr, context.DeadlineExceeded) || errors.Is(streamErr, context.Canceled) || ctx.Err() != nil {
				if len(namespaces) > 0 {
					truncated = true
					warns.Add(fmt.Sprintf("k8s: namespace discovery timed out at %d namespaces", len(namespaces)))
					return namespaces, truncated, skipped, warns.Slice(), nil
				}
				return nil, false, skipped, warns.Slice(), ctx.Err()
			}
			if len(namespaces) > 0 {
				warns.Add(fmt.Sprintf("k8s: namespace pagination stopped early: %s", sanitizeK8sErr(streamErr)))
				truncated = true
				return namespaces, truncated, skipped, warns.Slice(), nil
			}
			return nil, false, skipped, warns.Slice(), streamErr
		}
		if pageObj.VersionKindMismatch {
			return nil, false, skipped, warns.Slice(), fmt.Errorf("unexpected namespace list version/kind %q/%q", core.SanitizeText(pageObj.APIVersion), core.SanitizeText(pageObj.Kind))
		}
		if pageObj.ExceededItemCap {
			truncated = true
			skipped++
			warns.Add(fmt.Sprintf("k8s: namespace page exceeded %d-item cap; truncating", maxItems))
		}
		for i, itemRaw := range pageObj.Items {
			if i&63 == 0 && ctx.Err() != nil {
				truncated = true
				warns.Add(fmt.Sprintf("k8s: namespace discovery timed out at %d namespaces", len(namespaces)))
				return namespaces, truncated, skipped, warns.Slice(), nil
			}
			var meta k8sNamespaceItemMeta
			if uErr := json.Unmarshal(itemRaw, &meta); uErr != nil {
				skipped++
				warns.Add("k8s: skipped unparseable namespace entry")
				continue
			}
			name := strings.TrimSpace(meta.Metadata.Name)
			if name == "" || len(name) > core.MaxJobSpecOwnerBytes {
				skipped++
				continue
			}
			if _, dup := seen[name]; dup {
				continue
			}
			if len(namespaces) >= maxNS {
				truncated = true
				warns.Add(fmt.Sprintf("k8s: truncated at %d namespaces (cluster has more)", maxNS))
				return namespaces, truncated, skipped, warns.Slice(), nil
			}
			seen[name] = struct{}{}
			namespaces = append(namespaces, name)
		}
		if pageObj.ExceededItemCap || pageObj.Continue == "" {
			return namespaces, truncated, skipped, warns.Slice(), nil
		}
		if pageObj.Continue == cont {
			truncated = true
			warns.Add("k8s: namespace pagination token repeated; stopping")
			return namespaces, truncated, skipped, warns.Slice(), nil
		}
		cont = pageObj.Continue
	}
	if cont != "" {
		truncated = true
		warns.Add(fmt.Sprintf("k8s: namespace pagination cap (%d pages) reached", maxPages))
	}
	return namespaces, truncated, skipped, warns.Slice(), nil
}

func (p *K8sProvider) loadNamespace(ctx context.Context, batchClient rest.Interface, ns string, pageSize, maxPages, maxCJs, maxJobsNS int, remainingJobs *atomic.Int64, globalJobsHit *atomic.Bool, now time.Time) (res k8sNSResult) {
	res = k8sNSResult{namespace: ns}
	nsWarns := newK8sWarningCapper(maxK8sWarningsInline)
	defer func() {
		res.warnings = nsWarns.Slice()
	}()

	// 1. List batch/v1 CronJobs in ns (paginated, strict per-object decoding, bounded by remaining budget per K-8/K-10/K-11/K1/K2).
	cronJobs, cjTrunc, cjCapped, cjSkipped, cjWarns, cjErr := listK8sCronJobsInNS(ctx, batchClient, ns, pageSize, maxPages, maxCJs)
	res.skippedCount += cjSkipped
	res.cjCappedByBudget = cjCapped
	nsWarns.AddAll(cjWarns)
	if cjTrunc {
		res.truncated = true
		res.truncatedCount += len(cronJobs)
	}
	if cjErr != nil {
		if apierrors.IsForbidden(cjErr) {
			res.forbidden = true
			nsWarns.Add(fmt.Sprintf("k8s namespace %s: forbidden (RBAC denied listing cronjobs)", core.SanitizeText(ns)))
			return res
		}
		if errors.Is(cjErr, context.DeadlineExceeded) || errors.Is(cjErr, context.Canceled) || ctx.Err() != nil {
			res.timedOut = true
			if len(cronJobs) == 0 {
				return res
			}
		} else {
			res.partialErr = true
			nsWarns.Add(fmt.Sprintf("k8s namespace %s: cronjobs list failed: %s", core.SanitizeText(ns), sanitizeK8sErr(cjErr)))
			if len(cronJobs) == 0 {
				return res
			}
		}
	}
	if len(cronJobs) == 0 {
		if remainingJobs != nil && remainingJobs.Load() <= 0 {
			// K1: Probe with limit=1 before claiming global Jobs truncation so an
			// empty trailing namespace never causes a false or nondeterministic Truncated.
			hasMore, pWarns, pErr := probeK8sHasMoreJobs(ctx, batchClient, ns, "", maxPages)
			nsWarns.AddAll(pWarns)
			if pErr == nil {
				if hasMore {
					res.jobsCappedGlobal = true
					res.truncated = true
					if globalJobsHit != nil {
						globalJobsHit.Store(true)
					}
				} else {
					res.historyCovered = true
				}
			} else if apierrors.IsForbidden(pErr) {
				res.forbidden = true
				res.truncated = true
				nsWarns.Add(fmt.Sprintf("k8s namespace %s: forbidden (RBAC denied listing jobs)", core.SanitizeText(ns)))
			} else if errors.Is(pErr, context.DeadlineExceeded) || errors.Is(pErr, context.Canceled) || ctx.Err() != nil {
				res.timedOut = true
				res.truncated = true
			} else {
				res.partialErr = true
				res.truncated = true
				nsWarns.Add(fmt.Sprintf("k8s namespace %s: jobs list failed: %s", core.SanitizeText(ns), sanitizeK8sErr(pErr)))
			}
			return res
		}
		// Still inspect Jobs (within shared global Job budget) to count stray Jobs and surface partial RBAC/skew errors.
		jobsInNS, jTrunc, jSkipped, jWarns, jErr := listK8sJobsInNS(ctx, batchClient, ns, pageSize, maxPages, maxJobsNS, remainingJobs, globalJobsHit)
		res.loadedJobsCount = len(jobsInNS)
		res.skippedCount += jSkipped
		nsWarns.AddAll(jWarns)
		if jTrunc {
			res.truncated = true
			res.truncatedCount += len(jobsInNS)
		}
		if jSkipped > 0 {
			res.partialErr = true
		}
		if jErr == nil {
			res.historyCovered = true
			res.strayCount = len(jobsInNS)
		} else if apierrors.IsForbidden(jErr) {
			res.forbidden = true
			nsWarns.Add(fmt.Sprintf("k8s namespace %s: forbidden (RBAC denied listing jobs)", core.SanitizeText(ns)))
		} else if errors.Is(jErr, context.DeadlineExceeded) || errors.Is(jErr, context.Canceled) || ctx.Err() != nil {
			res.timedOut = true
		} else {
			res.partialErr = true
			nsWarns.Add(fmt.Sprintf("k8s namespace %s: jobs list failed: %s", core.SanitizeText(ns), sanitizeK8sErr(jErr)))
		}
		return res
	}

	// 2. List batch/v1 Jobs in ns for run history (bounded by shared global Jobs budget; K-5, K-6, K-7, K1).
	var jobsInNS []k8sSafeJob
	var jTrunc bool
	var jSkipped int
	var jWarns []string
	var jErr error
	jobsHistoryUncovered := false
	if remainingJobs != nil && remainingJobs.Load() <= 0 {
		// K1: Probe with limit=1 before marking namespace Jobs history truncated/uncovered.
		hasMore, pWarns, pErr := probeK8sHasMoreJobs(ctx, batchClient, ns, "", maxPages)
		nsWarns.AddAll(pWarns)
		if pErr == nil {
			if hasMore {
				jobsHistoryUncovered = true
				res.jobsCappedGlobal = true
				res.truncated = true
				if globalJobsHit != nil {
					globalJobsHit.Store(true)
				}
			} else {
				res.historyCovered = true
			}
		} else {
			jobsHistoryUncovered = true
			res.truncated = true
			if apierrors.IsForbidden(pErr) {
				res.forbidden = true
				nsWarns.Add(fmt.Sprintf("k8s namespace %s: forbidden (RBAC denied listing jobs; run history unavailable)", core.SanitizeText(ns)))
			} else if errors.Is(pErr, context.DeadlineExceeded) || errors.Is(pErr, context.Canceled) || ctx.Err() != nil {
				res.timedOut = true
			} else {
				res.partialErr = true
				nsWarns.Add(fmt.Sprintf("k8s namespace %s: jobs list failed: %s", core.SanitizeText(ns), sanitizeK8sErr(pErr)))
			}
		}
	} else {
		jobsInNS, jTrunc, jSkipped, jWarns, jErr = listK8sJobsInNS(ctx, batchClient, ns, pageSize, maxPages, maxJobsNS, remainingJobs, globalJobsHit)
		res.loadedJobsCount = len(jobsInNS)
		res.skippedCount += jSkipped
		nsWarns.AddAll(jWarns)
		if jTrunc {
			res.truncated = true
			res.truncatedCount += len(jobsInNS)
		}
		if jSkipped > 0 {
			res.partialErr = true
		}
		if jErr != nil {
			jobsHistoryUncovered = true
			if apierrors.IsForbidden(jErr) {
				res.forbidden = true
				nsWarns.Add(fmt.Sprintf("k8s namespace %s: forbidden (RBAC denied listing jobs; run history unavailable)", core.SanitizeText(ns)))
			} else if errors.Is(jErr, context.DeadlineExceeded) || errors.Is(jErr, context.Canceled) || ctx.Err() != nil {
				res.timedOut = true
			} else {
				res.partialErr = true
				nsWarns.Add(fmt.Sprintf("k8s namespace %s: jobs list failed: %s", core.SanitizeText(ns), sanitizeK8sErr(jErr)))
			}
		} else {
			res.historyCovered = true
		}
	}
	// K-6/K-10: if Jobs list was truncated or any Job object failed strict decoding,
	// history coverage for this namespace is incomplete and must not claim pruned/empty.
	jobsHistoryIncomplete := jobsHistoryUncovered || jTrunc || jSkipped > 0

	// 3. Match Jobs strictly by ownerReference UID (K-5); never by name prefix!
	cjIndexByUID := make(map[string]int, len(cronJobs))
	for i, cj := range cronJobs {
		if cj.UID != "" {
			cjIndexByUID[cj.UID] = i
		}
	}
	runsByCJIdx := make(map[int][]core.RunRecord)
	if !jobsHistoryUncovered {
		for _, job := range jobsInNS {
			matchedIdx := -1
			// Prefer controller ownerReference UID if present.
			if job.ControllerUID != "" {
				if idx, ok := cjIndexByUID[job.ControllerUID]; ok {
					matchedIdx = idx
				}
			}
			if matchedIdx < 0 {
				for _, uid := range job.OwnerCronJobUIDs {
					if idx, ok := cjIndexByUID[uid]; ok {
						matchedIdx = idx
						break
					}
				}
			}
			if matchedIdx < 0 {
				// K-5 / Open Call #4: stray or dangling-owner Job -> count per namespace, never attach or create row.
				res.strayCount++
				continue
			}
			if rec, ok := k8sJobToRunRecord(job); ok {
				runsByCJIdx[matchedIdx] = append(runsByCJIdx[matchedIdx], rec)
			}
		}
	}

	// 4. Build declarative JobSpecs from safe CronJob metadata (K-1..K-4, K-6, K-9, K-11, K2).
	sort.Slice(cronJobs, func(i, j int) bool { return cronJobs[i].Name < cronJobs[j].Name })
	runsByUID := make(map[string][]core.RunRecord, len(runsByCJIdx))
	for uid, origIdx := range cjIndexByUID {
		if r := runsByCJIdx[origIdx]; len(r) > 0 {
			runsByUID[uid] = r
		}
	}

	res.jobs = make([]core.JobSpec, 0, len(cronJobs))
	for i, cj := range cronJobs {
		if i&63 == 0 && ctx.Err() != nil {
			res.timedOut = true
			break
		}
		spec, warns, dropped := p.buildCronJobSpec(cj, runsByUID[cj.UID], jobsHistoryIncomplete, now)
		nsWarns.AddAll(warns)
		res.perJobDropped += dropped
		res.jobs = append(res.jobs, spec)
	}
	return res
}

func (p *K8sProvider) buildCronJobSpec(cj k8sSafeCronJob, rawRuns []core.RunRecord, historyUncovered bool, now time.Time) (core.JobSpec, []string, int) {
	var warns []string
	ns := core.SanitizeText(cj.Namespace)
	name := core.SanitizeText(cj.Name)
	rawSched := strings.TrimSpace(cj.Schedule)

	// K-2: spec.timeZone vs controller default (UTC, never viewer's local timezone).
	effectiveTZ := "UTC"
	tzValid := true
	if cj.HasTimeZone {
		tzCandidate := strings.TrimSpace(cj.TimeZone)
		if tzCandidate == "Local" {
			tzValid = false
			warns = append(warns, fmt.Sprintf("k8s %s/%s: invalid spec.timeZone %q (cannot use Local)", ns, name, core.SanitizeText(tzCandidate)))
		} else {
			normTZ, _, tzErr := core.ValidateTimeZone(tzCandidate)
			if tzErr != nil || normTZ == "" || normTZ == "Local" {
				tzValid = false
				warns = append(warns, fmt.Sprintf("k8s %s/%s: unknown spec.timeZone %q; schedule occurrences omitted", ns, name, core.SanitizeText(tzCandidate)))
			} else {
				effectiveTZ = normTZ
			}
		}
	}

	// K-4: validate concurrencyPolicy & startingDeadlineSeconds.
	policy := ""
	switch cj.ConcurrencyPolicy {
	case "":
		policy = "Allow"
	case "Allow", "Forbid", "Replace":
		policy = cj.ConcurrencyPolicy
	default:
		warns = append(warns, fmt.Sprintf("k8s %s/%s: unknown concurrencyPolicy %q ignored", ns, name, core.SanitizeText(cj.ConcurrencyPolicy)))
	}
	var deadlinePtr *int64
	if cj.StartingDeadlineSeconds != nil {
		if *cj.StartingDeadlineSeconds < 0 {
			warns = append(warns, fmt.Sprintf("k8s %s/%s: negative startingDeadlineSeconds ignored", ns, name))
		} else {
			v := *cj.StartingDeadlineSeconds
			deadlinePtr = &v
		}
	}

	// K-1: parse spec.schedule via the audited 5-field cron parser (B-1/B-2/B-4 preserved).
	sched := core.Schedule{Kind: core.ScheduleNone}
	var nextRun *time.Time
	schedLabel := fmt.Sprintf("%s · %s", ns, core.SanitizeText(rawSched))

	if !tzValid {
		effectiveTZ = ""
		schedLabel = fmt.Sprintf("%s · %s (invalid TZ)", ns, core.SanitizeText(rawSched))
	} else {
		parsed, sErr := core.NewCronSchedule(rawSched, effectiveTZ)
		if sErr != nil {
			// K-1: unparseable schedule is a warning on that CronJob, never silently dropped.
			warns = append(warns, fmt.Sprintf("k8s %s/%s: unsupported schedule %q: %s", ns, name, core.SanitizeText(rawSched), core.SanitizeText(sErr.Error())))
			schedLabel = fmt.Sprintf("%s · %s (unparseable)", ns, core.SanitizeText(rawSched))
		} else {
			sched = parsed
			if cj.Suspend {
				// K-3: suspended job stays visible with schedule shown and NO NextRun.
				schedLabel = fmt.Sprintf("%s · %s (suspended)", ns, core.SanitizeText(rawSched))
			} else {
				loc, lErr := core.LoadLocationCached(effectiveTZ)
				if lErr != nil {
					loc = time.UTC
				}
				if nr, ok := sched.NextOccurrence(now, loc); ok && !nr.IsZero() {
					nrCopy := nr
					nextRun = &nrCopy
				}
			}
		}
	}

	// K-5 & K-6: attach matched Job RunRecords and detect cluster-pruned history.
	cleanRuns, dropped := core.NormalizeJobRuns(rawRuns)
	var lastRun *core.RunRecord
	var duration time.Duration
	if len(cleanRuns) > 0 {
		lr := cleanRuns[0]
		lastRun = &lr
		// D-1 / J-5: only completed runs with positive duration feed Duration overlap.
		for _, r := range cleanRuns {
			if r.HasDuration && r.End != nil && r.Duration > 0 {
				d := r.Duration
				if d > core.MaxDurationLookback {
					d = core.MaxDurationLookback
				}
				duration = d
				break
			}
		}
	}

	historyPruned := false
	if !historyUncovered {
		zeroRetention := cj.SuccessfulJobsHistoryLimit != nil && *cj.SuccessfulJobsHistoryLimit == 0 &&
			cj.FailedJobsHistoryLimit != nil && *cj.FailedJobsHistoryLimit == 0
		if len(cleanRuns) == 0 {
			if cj.LastScheduleTime != nil || cj.LastSuccessfulTime != nil || zeroRetention {
				historyPruned = true
			}
		} else {
			// If CronJob status records a schedule time strictly newer than our newest
			// retained Job (e.g., history limit pruned it), flag pruned.
			if cj.LastScheduleTime != nil && cj.LastScheduleTime.After(cleanRuns[0].Start.Add(2*time.Minute)) {
				historyPruned = true
			} else if zeroRetention {
				historyPruned = true
			}
		}
	}

	return core.JobSpec{
		SchemaVersion:           core.CurrentJobSpecSchemaVersion,
		ID:                      makeK8sJobID(ns, name),
		Source:                  p.Name(),
		Title:                   name, // K-11: CronJob name only, never pod command/args or env!
		Owner:                   ns,
		Namespace:               ns,
		RawSchedule:             rawSched,
		RawSourceRef:            core.TruncateUTF8Bytes(p.Name()+"/"+ns+"/"+name, core.MaxJobSpecRawSourceRefBytes),
		ScheduleLabel:           schedLabel,
		TimeZone:                effectiveTZ,
		Duration:                duration,
		NextRun:                 nextRun,
		LastRun:                 lastRun,
		RecentRuns:              cleanRuns,
		HistoryNotCovered:       historyUncovered,
		HistoryPruned:           historyPruned,
		LastScheduleTime:        cj.LastScheduleTime,
		LastSuccessfulTime:      cj.LastSuccessfulTime,
		Suspended:               cj.Suspend,
		ConcurrencyPolicy:       policy,
		StartingDeadlineSeconds: deadlinePtr,
		Color:                   k8sDefaultColor,
		Schedule:                sched,
	}, warns, dropped
}

func makeK8sJobID(ns, name string) string {
	raw := ns + "/" + name
	if len(raw) <= core.MaxJobKeyBytes {
		return raw
	}
	sum := sha256.Sum256([]byte(raw))
	suffix := "-" + hex.EncodeToString(sum[:8])
	return core.TruncateUTF8Bytes(raw, core.MaxJobKeyBytes-len(suffix)) + suffix
}

func listK8sCronJobsInNS(ctx context.Context, batchClient rest.Interface, ns string, pageSize, maxPages, maxCJs int) (out []k8sSafeCronJob, truncated bool, cappedByBudget bool, skipped int, warnings []string, err error) {
	warns := newK8sWarningCapper(maxK8sWarningsInline)
	maxItems := maxK8sPageItems(pageSize)
	cont := ""
	for page := 0; page < maxPages; page++ {
		if ctx.Err() != nil {
			return out, len(out) > 0, false, skipped, warns.Slice(), ctx.Err()
		}
		pageObj, streamErr := streamK8sListPage(ctx, batchClient, ns, "cronjobs", pageSize, cont, "batch/v1", "CronJobList", maxItems)
		if streamErr != nil {
			if errors.Is(streamErr, errK8sPageTooLarge) {
				warns.Add(fmt.Sprintf("k8s namespace %s: cronjobs page exceeded %d-byte cap", core.SanitizeText(ns), maxK8sResponseBytes))
				return out, true, false, skipped, warns.Slice(), nil
			}
			if errors.Is(streamErr, context.DeadlineExceeded) || errors.Is(streamErr, context.Canceled) || ctx.Err() != nil {
				return out, true, false, skipped, warns.Slice(), ctx.Err()
			}
			return out, len(out) > 0, false, skipped, warns.Slice(), streamErr
		}
		// K-10: reject API/kind skew rather than guess-parsing.
		if pageObj.VersionKindMismatch {
			warns.Add(fmt.Sprintf("k8s namespace %s: unsupported CronJobList version/kind %q/%q (expected batch/v1 CronJobList)", core.SanitizeText(ns), core.SanitizeText(pageObj.APIVersion), core.SanitizeText(pageObj.Kind)))
			return out, len(out) > 0, false, skipped + max(1, len(pageObj.Items)), warns.Slice(), nil
		}
		if pageObj.ExceededItemCap {
			truncated = true
			skipped++
			warns.Add(fmt.Sprintf("k8s namespace %s: cronjobs page exceeded %d-item cap; truncating", core.SanitizeText(ns), maxItems))
		}
		for i, rawItem := range pageObj.Items {
			if i&63 == 0 && ctx.Err() != nil {
				return out, true, false, skipped, warns.Slice(), ctx.Err()
			}
			cj, decWarn, ok := decodeStrictCronJob(rawItem, ns)
			if decWarn != "" {
				warns.Add(decWarn)
			}
			if !ok {
				skipped++
				continue
			}
			// Only flag budget truncation when a valid (maxCJs+1)-th CronJob exists (K1).
			if maxCJs > 0 && len(out) >= maxCJs {
				return out, true, true, skipped, warns.Slice(), nil
			}
			out = append(out, cj)
		}
		if pageObj.ExceededItemCap || pageObj.Continue == "" {
			return out, truncated, false, skipped, warns.Slice(), nil
		}
		if maxCJs > 0 && len(out) >= maxCJs {
			// K1: Probe next page(s) with limit=1 before claiming budget truncation
			// so an empty trailing continue page does not emit a false Truncated.
			hasMore, pWarns, pErr := probeK8sHasMoreCronJobs(ctx, batchClient, ns, pageObj.Continue, maxPages-page-1)
			warns.AddAll(pWarns)
			if pErr != nil {
				return out, true, false, skipped, warns.Slice(), pErr
			}
			if hasMore {
				return out, true, true, skipped, warns.Slice(), nil
			}
			return out, truncated, false, skipped, warns.Slice(), nil
		}
		if pageObj.Continue == cont {
			truncated = true
			warns.Add(fmt.Sprintf("k8s namespace %s: cronjobs pagination token repeated; stopping", core.SanitizeText(ns)))
			return out, truncated, false, skipped, warns.Slice(), nil
		}
		cont = pageObj.Continue
	}
	if cont != "" {
		truncated = true
		warns.Add(fmt.Sprintf("k8s namespace %s: cronjobs pagination cap (%d pages) reached", core.SanitizeText(ns), maxPages))
	}
	return out, truncated, false, skipped, warns.Slice(), nil
}

func listK8sJobsInNS(ctx context.Context, batchClient rest.Interface, ns string, pageSize, maxPages, maxJobs int, remainingJobs *atomic.Int64, globalJobsHit *atomic.Bool) (out []k8sSafeJob, truncated bool, skipped int, warnings []string, err error) {
	warns := newK8sWarningCapper(maxK8sWarningsInline)
	maxItems := maxK8sPageItems(pageSize)
	cont := ""
	for page := 0; page < maxPages; page++ {
		if ctx.Err() != nil {
			return out, len(out) > 0, skipped, warns.Slice(), ctx.Err()
		}
		pageObj, streamErr := streamK8sListPage(ctx, batchClient, ns, "jobs", pageSize, cont, "batch/v1", "JobList", maxItems)
		if streamErr != nil {
			if errors.Is(streamErr, errK8sPageTooLarge) {
				warns.Add(fmt.Sprintf("k8s namespace %s: jobs page exceeded %d-byte cap", core.SanitizeText(ns), maxK8sResponseBytes))
				return out, true, skipped, warns.Slice(), nil
			}
			if errors.Is(streamErr, context.DeadlineExceeded) || errors.Is(streamErr, context.Canceled) || ctx.Err() != nil {
				return out, true, skipped, warns.Slice(), ctx.Err()
			}
			return out, len(out) > 0, skipped, warns.Slice(), streamErr
		}
		// K-10: reject API/kind skew rather than guess-parsing.
		if pageObj.VersionKindMismatch {
			warns.Add(fmt.Sprintf("k8s namespace %s: unsupported JobList version/kind %q/%q (expected batch/v1 JobList)", core.SanitizeText(ns), core.SanitizeText(pageObj.APIVersion), core.SanitizeText(pageObj.Kind)))
			return out, false, skipped + max(1, len(pageObj.Items)), warns.Slice(), nil
		}
		if pageObj.ExceededItemCap {
			truncated = true
			skipped++
			warns.Add(fmt.Sprintf("k8s namespace %s: jobs page exceeded %d-item cap; truncating", core.SanitizeText(ns), maxItems))
		}
		for i, rawItem := range pageObj.Items {
			if i&63 == 0 && ctx.Err() != nil {
				return out, true, skipped, warns.Slice(), ctx.Err()
			}
			job, decWarn, ok := decodeStrictJob(rawItem, ns)
			if decWarn != "" {
				warns.Add(decWarn)
			}
			if !ok {
				skipped++
				continue
			}
			if len(out) >= maxJobs {
				truncated = true
				warns.Add(fmt.Sprintf("k8s namespace %s: job history truncated at %d Jobs", core.SanitizeText(ns), maxJobs))
				return out, truncated, skipped, warns.Slice(), nil
			}
			// K1: Claim 1 slot from the shared global Jobs budget via CAS across
			// concurrent workers BEFORE retaining the Job so a wave neither
			// overshoots nor undershoots maxJobsTotal.
			if !claimK8sJobSlot(remainingJobs) {
				truncated = true
				if globalJobsHit != nil {
					globalJobsHit.Store(true)
				}
				return out, truncated, skipped, warns.Slice(), nil
			}
			out = append(out, job)
		}
		if pageObj.ExceededItemCap || pageObj.Continue == "" {
			return out, truncated, skipped, warns.Slice(), nil
		}
		if len(out) >= maxJobs {
			hasMore, pWarns, pErr := probeK8sHasMoreJobs(ctx, batchClient, ns, pageObj.Continue, maxPages-page-1)
			warns.AddAll(pWarns)
			if pErr != nil {
				return out, true, skipped, warns.Slice(), pErr
			}
			if hasMore {
				truncated = true
				warns.Add(fmt.Sprintf("k8s namespace %s: job history truncated at %d Jobs", core.SanitizeText(ns), maxJobs))
			}
			return out, truncated, skipped, warns.Slice(), nil
		}
		if remainingJobs != nil && remainingJobs.Load() <= 0 {
			// K1: Probe next page(s) with limit=1 before claiming global Jobs truncation
			// so an empty trailing continue page does not emit a false Truncated.
			hasMore, pWarns, pErr := probeK8sHasMoreJobs(ctx, batchClient, ns, pageObj.Continue, maxPages-page-1)
			warns.AddAll(pWarns)
			if pErr != nil {
				return out, true, skipped, warns.Slice(), pErr
			}
			if hasMore {
				truncated = true
				if globalJobsHit != nil {
					globalJobsHit.Store(true)
				}
			}
			return out, truncated, skipped, warns.Slice(), nil
		}
		if pageObj.Continue == cont {
			truncated = true
			warns.Add(fmt.Sprintf("k8s namespace %s: jobs pagination token repeated; stopping", core.SanitizeText(ns)))
			return out, truncated, skipped, warns.Slice(), nil
		}
		cont = pageObj.Continue
	}
	if cont != "" {
		truncated = true
		warns.Add(fmt.Sprintf("k8s namespace %s: jobs pagination cap (%d pages) reached", core.SanitizeText(ns), maxPages))
	}
	return out, truncated, skipped, warns.Slice(), nil
}

// claimK8sJobSlot atomically decrements remaining from >= 1 to cur-1 without
// ever dipping negative under concurrency, ensuring concurrent workers fill
// the exact Jobs budget cleanly (K1).
func claimK8sJobSlot(remaining *atomic.Int64) bool {
	if remaining == nil {
		return true
	}
	for {
		cur := remaining.Load()
		if cur <= 0 {
			return false
		}
		if remaining.CompareAndSwap(cur, cur-1) {
			return true
		}
	}
}

// probeK8sHasMoreCronJobs probes remaining CronJob pages (limit=1) in ns to
// verify whether at least one additional valid CronJob exists before flagging
// budget truncation (K1).
func probeK8sHasMoreCronJobs(ctx context.Context, batchClient rest.Interface, ns, startCont string, maxPages int) (bool, []string, error) {
	if maxPages <= 0 {
		return startCont != "", nil, nil
	}
	warns := newK8sWarningCapper(maxK8sWarningsInline)
	maxItems := maxK8sPageItems(1)
	cont := startCont
	for page := 0; page < maxPages; page++ {
		if ctx.Err() != nil {
			return false, warns.Slice(), ctx.Err()
		}
		pageObj, streamErr := streamK8sListPage(ctx, batchClient, ns, "cronjobs", 1, cont, "batch/v1", "CronJobList", maxItems)
		if streamErr != nil {
			if errors.Is(streamErr, errK8sPageTooLarge) {
				warns.Add(fmt.Sprintf("k8s namespace %s: cronjobs page exceeded %d-byte cap", core.SanitizeText(ns), maxK8sResponseBytes))
				return true, warns.Slice(), nil
			}
			return false, warns.Slice(), streamErr
		}
		if pageObj.VersionKindMismatch {
			msg := fmt.Sprintf("unsupported CronJobList version/kind %q/%q (expected batch/v1 CronJobList)", core.SanitizeText(pageObj.APIVersion), core.SanitizeText(pageObj.Kind))
			warns.Add(fmt.Sprintf("k8s namespace %s: %s", core.SanitizeText(ns), msg))
			return false, warns.Slice(), errors.New(msg)
		}
		if pageObj.ExceededItemCap {
			warns.Add(fmt.Sprintf("k8s namespace %s: cronjobs page exceeded %d-item cap; truncating", core.SanitizeText(ns), maxItems))
			return true, warns.Slice(), nil
		}
		for i, rawItem := range pageObj.Items {
			if i&63 == 0 && ctx.Err() != nil {
				return false, warns.Slice(), ctx.Err()
			}
			_, decWarn, ok := decodeStrictCronJob(rawItem, ns)
			if decWarn != "" {
				warns.Add(decWarn)
			}
			if ok {
				return true, warns.Slice(), nil
			}
		}
		if pageObj.Continue == "" {
			return false, warns.Slice(), nil
		}
		if pageObj.Continue == cont {
			warns.Add(fmt.Sprintf("k8s namespace %s: cronjobs pagination token repeated; stopping", core.SanitizeText(ns)))
			return true, warns.Slice(), nil
		}
		cont = pageObj.Continue
	}
	return cont != "", warns.Slice(), nil
}

// probeK8sCronJobsInNamespaces probes unscanned namespaces (limit=1) with
// bounded concurrency after hitting exact maxCJs at a wave boundary, canceling
// remaining probes as soon as any additional CronJob is confirmed (K1).
func probeK8sCronJobsInNamespaces(ctx context.Context, batchClient rest.Interface, namespaces []string, workers, maxPages int) (hasMore bool, timedOutCount, forbiddenCount, partialErrCount int, warns []string) {
	if len(namespaces) == 0 {
		return false, 0, 0, 0, nil
	}
	if workers < 1 {
		workers = 1
	}
	if workers > len(namespaces) {
		workers = len(namespaces)
	}
	probeCtx, cancelProbe := context.WithCancel(ctx)
	defer cancelProbe()

	type nsProbeOutcome struct {
		timedOut   bool
		forbidden  bool
		partialErr bool
		warns      []string
	}
	outcomes := make([]nsProbeOutcome, len(namespaces))
	var foundMore atomic.Bool
	jobsCh := make(chan int, len(namespaces))
	for i := range namespaces {
		jobsCh <- i
	}
	close(jobsCh)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobsCh {
				if foundMore.Load() {
					return
				}
				ns := namespaces[idx]
				if probeCtx.Err() != nil {
					if !foundMore.Load() {
						outcomes[idx].timedOut = true
					}
					return
				}
				more, pWarns, pErr := probeK8sHasMoreCronJobs(probeCtx, batchClient, ns, "", maxPages)
				if more {
					foundMore.Store(true)
					cancelProbe()
					return
				}
				out := nsProbeOutcome{warns: pWarns}
				if pErr != nil && !foundMore.Load() {
					if apierrors.IsForbidden(pErr) {
						out.forbidden = true
						out.warns = append(out.warns, fmt.Sprintf("k8s namespace %s: forbidden (RBAC denied listing cronjobs)", core.SanitizeText(ns)))
					} else if errors.Is(pErr, context.DeadlineExceeded) || errors.Is(pErr, context.Canceled) || ctx.Err() != nil {
						out.timedOut = true
					} else {
						out.partialErr = true
						out.warns = append(out.warns, fmt.Sprintf("k8s namespace %s: cronjobs list failed: %s", core.SanitizeText(ns), sanitizeK8sErr(pErr)))
					}
				}
				outcomes[idx] = out
			}
		}()
	}
	wg.Wait()

	if foundMore.Load() {
		return true, 0, 0, 0, nil
	}
	for _, o := range outcomes {
		if o.timedOut {
			timedOutCount++
		}
		if o.forbidden {
			forbiddenCount++
		}
		if o.partialErr {
			partialErrCount++
		}
		warns = append(warns, o.warns...)
	}
	return false, timedOutCount, forbiddenCount, partialErrCount, warns
}

// probeK8sHasMoreJobs probes remaining Job pages (limit=1) in ns to verify
// whether at least one additional valid Job exists before flagging per-NS or
// global Jobs budget truncation (K1).
func probeK8sHasMoreJobs(ctx context.Context, batchClient rest.Interface, ns, startCont string, maxPages int) (bool, []string, error) {
	if maxPages <= 0 {
		return startCont != "", nil, nil
	}
	warns := newK8sWarningCapper(maxK8sWarningsInline)
	maxItems := maxK8sPageItems(1)
	cont := startCont
	for page := 0; page < maxPages; page++ {
		if ctx.Err() != nil {
			return false, warns.Slice(), ctx.Err()
		}
		pageObj, streamErr := streamK8sListPage(ctx, batchClient, ns, "jobs", 1, cont, "batch/v1", "JobList", maxItems)
		if streamErr != nil {
			if errors.Is(streamErr, errK8sPageTooLarge) {
				warns.Add(fmt.Sprintf("k8s namespace %s: jobs page exceeded %d-byte cap", core.SanitizeText(ns), maxK8sResponseBytes))
				return true, warns.Slice(), nil
			}
			return false, warns.Slice(), streamErr
		}
		if pageObj.VersionKindMismatch {
			msg := fmt.Sprintf("unsupported JobList version/kind %q/%q (expected batch/v1 JobList)", core.SanitizeText(pageObj.APIVersion), core.SanitizeText(pageObj.Kind))
			warns.Add(fmt.Sprintf("k8s namespace %s: %s", core.SanitizeText(ns), msg))
			return false, warns.Slice(), errors.New(msg)
		}
		if pageObj.ExceededItemCap {
			warns.Add(fmt.Sprintf("k8s namespace %s: jobs page exceeded %d-item cap; truncating", core.SanitizeText(ns), maxItems))
			return true, warns.Slice(), nil
		}
		for i, rawItem := range pageObj.Items {
			if i&63 == 0 && ctx.Err() != nil {
				return false, warns.Slice(), ctx.Err()
			}
			_, decWarn, ok := decodeStrictJob(rawItem, ns)
			if decWarn != "" {
				warns.Add(decWarn)
			}
			if ok {
				return true, warns.Slice(), nil
			}
		}
		if pageObj.Continue == "" {
			return false, warns.Slice(), nil
		}
		if pageObj.Continue == cont {
			warns.Add(fmt.Sprintf("k8s namespace %s: jobs pagination token repeated; stopping", core.SanitizeText(ns)))
			return true, warns.Slice(), nil
		}
		cont = pageObj.Continue
	}
	return cont != "", warns.Slice(), nil
}

// streamK8sListPage streams a single paginated Kubernetes *List response directly
// through a byte-capped reader into decodeK8sListPageBoundedReader so the full
// 8 MiB response is never buffered before item-cap enforcement (K2).
func streamK8sListPage(ctx context.Context, client rest.Interface, ns, resource string, limit int, cont, expectedAPI, expectedKind string, maxItems int) (k8sBoundedListPage, error) {
	req := client.Get().Resource(resource).Param("limit", strconv.Itoa(limit))
	if ns != "" {
		req = req.Namespace(ns)
	}
	if cont != "" {
		req = req.Param("continue", cont)
	}
	rc, err := req.Stream(ctx)
	if err != nil {
		return k8sBoundedListPage{}, err
	}
	defer rc.Close()
	lr := &k8sCountingLimitReader{r: rc, limit: maxK8sResponseBytes}
	page, decErr := decodeK8sListPageBoundedReader(ctx, lr, expectedAPI, expectedKind, maxItems)
	if decErr != nil {
		if lr.exceeded || errors.Is(decErr, errK8sPageTooLarge) {
			return k8sBoundedListPage{}, errK8sPageTooLarge
		}
		return k8sBoundedListPage{}, decErr
	}
	return page, nil
}

func checkItemVersionKind(raw []byte, expectedAPI, expectedKind string) (nameHint string, err error) {
	var probe struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			Name string `json:"name"`
		} `json:"metadata"`
	}
	if uErr := json.Unmarshal(raw, &probe); uErr != nil {
		return "", uErr
	}
	nameHint = core.SanitizeText(probe.Metadata.Name)
	if probe.APIVersion != "" && probe.APIVersion != expectedAPI {
		return nameHint, fmt.Errorf("apiVersion %q != %q", core.SanitizeText(probe.APIVersion), expectedAPI)
	}
	if probe.Kind != "" && probe.Kind != expectedKind {
		return nameHint, fmt.Errorf("kind %q != %q", core.SanitizeText(probe.Kind), expectedKind)
	}
	return nameHint, nil
}

// decodeStrictCronJob decodes a single batch/v1 CronJob strictly (K-10) and extracts
// ONLY safe schedule/identity/status fields, discarding JobTemplate completely (K-11).
func decodeStrictCronJob(raw []byte, fallbackNS string) (k8sSafeCronJob, string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return k8sSafeCronJob{}, fmt.Sprintf("k8s namespace %s: skipped empty CronJob entry", core.SanitizeText(fallbackNS)), false
	}
	nameHint, vkErr := checkItemVersionKind(trimmed, "batch/v1", "CronJob")
	if vkErr != nil {
		return k8sSafeCronJob{}, fmt.Sprintf("k8s %s/%s: skipped skewed CronJob: %s", core.SanitizeText(fallbackNS), fallbackName(nameHint, "<unknown>"), core.SanitizeText(vkErr.Error())), false
	}
	var cj batchv1.CronJob
	_, gvk, err := k8sStrictCodec.Decode(trimmed, &k8sCronJobGVK, &cj)
	if err != nil {
		// K-10: unknown field, duplicate key, or malformed type -> warn + skip object, never guess-parse.
		if runtime.IsStrictDecodingError(err) {
			return k8sSafeCronJob{}, fmt.Sprintf("k8s %s/%s: skipped CronJob due to strict schema skew: %s", core.SanitizeText(fallbackNS), fallbackName(nameHint, "<unknown>"), sanitizeK8sErr(err)), false
		}
		return k8sSafeCronJob{}, fmt.Sprintf("k8s %s/%s: skipped unparseable CronJob: %s", core.SanitizeText(fallbackNS), fallbackName(nameHint, "<unknown>"), sanitizeK8sErr(err)), false
	}
	if gvk != nil && (gvk.Group != "batch" || gvk.Version != "v1" || gvk.Kind != "CronJob") {
		return k8sSafeCronJob{}, fmt.Sprintf("k8s %s/%s: skipped CronJob with unexpected GVK %s", core.SanitizeText(fallbackNS), fallbackName(nameHint, "<unknown>"), core.SanitizeText(gvk.String())), false
	}
	name := strings.TrimSpace(cj.Name)
	if name == "" {
		return k8sSafeCronJob{}, fmt.Sprintf("k8s namespace %s: skipped CronJob missing metadata.name", core.SanitizeText(fallbackNS)), false
	}
	ns := strings.TrimSpace(cj.Namespace)
	if ns == "" {
		ns = fallbackNS
	}

	safe := k8sSafeCronJob{
		Name:              name,
		Namespace:         ns,
		UID:               string(cj.UID),
		Schedule:          cj.Spec.Schedule,
		Suspend:           cj.Spec.Suspend != nil && *cj.Spec.Suspend,
		ConcurrencyPolicy: string(cj.Spec.ConcurrencyPolicy),
	}
	if cj.Spec.TimeZone != nil && strings.TrimSpace(*cj.Spec.TimeZone) != "" {
		safe.TimeZone = *cj.Spec.TimeZone
		safe.HasTimeZone = true
	}
	if cj.Spec.StartingDeadlineSeconds != nil {
		v := *cj.Spec.StartingDeadlineSeconds
		safe.StartingDeadlineSeconds = &v
	}
	if cj.Spec.SuccessfulJobsHistoryLimit != nil {
		v := *cj.Spec.SuccessfulJobsHistoryLimit
		safe.SuccessfulJobsHistoryLimit = &v
	}
	if cj.Spec.FailedJobsHistoryLimit != nil {
		v := *cj.Spec.FailedJobsHistoryLimit
		safe.FailedJobsHistoryLimit = &v
	}
	if cj.Status.LastScheduleTime != nil && !cj.Status.LastScheduleTime.Time.IsZero() {
		t := cj.Status.LastScheduleTime.Time.UTC()
		safe.LastScheduleTime = &t
	}
	if cj.Status.LastSuccessfulTime != nil && !cj.Status.LastSuccessfulTime.Time.IsZero() {
		t := cj.Status.LastSuccessfulTime.Time.UTC()
		safe.LastSuccessfulTime = &t
	}
	// Spec.JobTemplate is dropped here; it never leaves this function (K-11).
	return safe, "", true
}

// decodeStrictJob decodes a single batch/v1 Job strictly (K-10) and extracts ONLY
// ownerReference UIDs and execution timestamps/status, discarding PodSpec (K-11).
func decodeStrictJob(raw []byte, fallbackNS string) (k8sSafeJob, string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return k8sSafeJob{}, "", false
	}
	nameHint, vkErr := checkItemVersionKind(trimmed, "batch/v1", "Job")
	if vkErr != nil {
		return k8sSafeJob{}, fmt.Sprintf("k8s %s/%s: skipped skewed Job: %s", core.SanitizeText(fallbackNS), fallbackName(nameHint, "<unknown>"), core.SanitizeText(vkErr.Error())), false
	}
	var job batchv1.Job
	_, gvk, err := k8sStrictCodec.Decode(trimmed, &k8sJobGVK, &job)
	if err != nil {
		return k8sSafeJob{}, fmt.Sprintf("k8s %s/%s: skipped unparseable Job: %s", core.SanitizeText(fallbackNS), fallbackName(nameHint, "<unknown>"), sanitizeK8sErr(err)), false
	}
	if gvk != nil && (gvk.Group != "batch" || gvk.Version != "v1" || gvk.Kind != "Job") {
		return k8sSafeJob{}, fmt.Sprintf("k8s %s/%s: skipped Job with unexpected GVK %s", core.SanitizeText(fallbackNS), fallbackName(nameHint, "<unknown>"), core.SanitizeText(gvk.String())), false
	}
	ns := strings.TrimSpace(job.Namespace)
	if ns == "" {
		ns = fallbackNS
	}
	safe := k8sSafeJob{
		Name:              strings.TrimSpace(job.Name),
		Namespace:         ns,
		CreationTimestamp: job.CreationTimestamp.Time.UTC(),
		Active:            job.Status.Active,
		Succeeded:         job.Status.Succeeded,
		Failed:            job.Status.Failed,
	}
	for _, ref := range job.OwnerReferences {
		if ref.Kind == "CronJob" && ref.UID != "" {
			uid := string(ref.UID)
			safe.OwnerCronJobUIDs = append(safe.OwnerCronJobUIDs, uid)
			if ref.Controller != nil && *ref.Controller && safe.ControllerUID == "" {
				safe.ControllerUID = uid
			}
		}
	}
	if job.Status.StartTime != nil && !job.Status.StartTime.Time.IsZero() {
		t := job.Status.StartTime.Time.UTC()
		safe.StartTime = &t
	}
	if job.Status.CompletionTime != nil && !job.Status.CompletionTime.Time.IsZero() {
		t := job.Status.CompletionTime.Time.UTC()
		safe.CompletionTime = &t
	}
	for _, cond := range job.Status.Conditions {
		if cond.Status != corev1.ConditionTrue {
			continue
		}
		if cond.Type == batchv1.JobComplete {
			safe.CompleteCondition = true
		} else if cond.Type == batchv1.JobFailed {
			safe.FailedCondition = true
		}
	}
	return safe, "", true
}

func k8sJobToRunRecord(job k8sSafeJob) (core.RunRecord, bool) {
	var start time.Time
	hasStartTime := false
	if job.StartTime != nil && !job.StartTime.IsZero() {
		start = *job.StartTime
		hasStartTime = true
	} else if !job.CreationTimestamp.IsZero() {
		start = job.CreationTimestamp
	} else {
		return core.RunRecord{}, false
	}

	outcome := core.RunOutcomeUnknown
	switch {
	case job.FailedCondition:
		outcome = core.RunOutcomeFailure
	case job.CompleteCondition:
		outcome = core.RunOutcomeSuccess
	case job.Active == 0 && job.Failed > 0 && job.Succeeded == 0:
		outcome = core.RunOutcomeFailure
	case job.Active == 0 && job.Succeeded > 0 && job.Failed == 0:
		outcome = core.RunOutcomeSuccess
	}

	rec := core.RunRecord{
		Start:   start.UTC(),
		Outcome: outcome,
	}
	// J-5 / K-6: only attach End & Duration when BOTH StartTime and CompletionTime exist.
	if hasStartTime && job.CompletionTime != nil && !job.CompletionTime.IsZero() && !job.CompletionTime.Before(start) {
		endCopy := job.CompletionTime.UTC()
		dur := endCopy.Sub(start)
		if dur > core.MaxDurationLookback {
			dur = core.MaxDurationLookback
		}
		if dur < 0 {
			dur = 0
		}
		rec.End = &endCopy
		rec.Duration = dur
		rec.HasDuration = true
	}
	return rec, true
}

func fallbackName(s, def string) string {
	if s != "" {
		return s
	}
	return def
}

func sanitizeK8sErr(err error) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return core.TruncateUTF8Bytes(core.SanitizeText(urlErr.Err.Error()), 200)
	}
	return core.TruncateUTF8Bytes(core.SanitizeText(err.Error()), 200)
}
