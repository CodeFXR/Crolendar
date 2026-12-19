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
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sjson "k8s.io/apimachinery/pkg/runtime/serializer/json"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	k8sDefaultColor        = "#0284C7"
	maxK8sNamespaces       = 200
	maxK8sPageSize         = 200
	maxK8sPagesPerList     = 10
	maxK8sCronJobsTotal    = 2000
	maxK8sJobsPerNamespace = 2000
	maxK8sWorkers          = 4
	maxK8sResponseBytes    = 8 * 1024 * 1024 // 8 MiB hard per-page response cap (K-8)
	maxK8sWarningsInline   = 64
	maxK8sItemsPerPageMult = 4
	k8sSoftDeadlineMargin  = 400 * time.Millisecond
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

func maxK8sPageItems(pageSize int) int {
	n := pageSize * maxK8sItemsPerPageMult
	if n < 1000 {
		n = 1000
	}
	return n
}

var (
	k8sStrictCodec = k8sjson.NewSerializerWithOptions(
		k8sjson.DefaultMetaFactory,
		scheme.Scheme,
		scheme.Scheme,
		k8sjson.SerializerOptions{Strict: true},
	)
	k8sCronJobGVK = schema.GroupVersionKind{Group: "batch", Version: "v1", Kind: "CronJob"}
	k8sJobGVK     = schema.GroupVersionKind{Group: "batch", Version: "v1", Kind: "Job"}
)

// ValidateKubeContext delegates to core.ValidateKubeContext.
func ValidateKubeContext(name string) error {
	return core.ValidateKubeContext(name)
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
	req := strings.TrimSpace(requestedContext)
	if strings.EqualFold(req, "off") {
		return nil, "", "", false, nil
	}
	autoMode := req == "" || strings.EqualFold(req, "auto")
	if !autoMode {
		if err := ValidateKubeContext(req); err != nil {
			return nil, "", "", false, err
		}
	}

	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	explicitPath := strings.TrimSpace(kubeconfigPath)
	if explicitPath != "" {
		loadingRules.ExplicitPath = explicitPath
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
			return nil, "", "", false, nil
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
			return nil, "", "", false, nil
		}
		return nil, "", "", false, fmt.Errorf("load kubeconfig: %w", err)
	}

	if autoMode {
		contextName = strings.TrimSpace(rawCfg.CurrentContext)
		if contextName == "" {
			return nil, "", "", false, nil
		}
		if err := ValidateKubeContext(contextName); err != nil {
			return nil, "", "", false, fmt.Errorf("kubeconfig current-context: %w", err)
		}
	} else {
		contextName = req
		if _, ok := rawCfg.Contexts[contextName]; !ok {
			return nil, "", "", false, fmt.Errorf("kubeconfig context %q not found", core.SanitizeText(contextName))
		}
	}

	ns, _, nsErr := clientCfg.Namespace()
	if nsErr != nil || strings.TrimSpace(ns) == "" {
		ns = "default"
	}
	defaultNS = strings.TrimSpace(ns)

	restCfg, err = clientCfg.ClientConfig()
	if err != nil {
		return nil, "", "", false, fmt.Errorf("build kubernetes client config for context %q: %w", core.SanitizeText(contextName), err)
	}
	restCfg.Timeout = core.DefaultProviderTimeout
	if restCfg.QPS == 0 {
		restCfg.QPS = 25
	}
	if restCfg.Burst == 0 {
		restCfg.Burst = 50
	}
	return restCfg, contextName, defaultNS, true, nil
}

// K8sProvider is a read-only JobProvider that lists batch/v1 CronJobs and owned
// batch/v1 Jobs from one Kubernetes kubeconfig context (one cluster = one source).
type K8sProvider struct {
	contextName    string
	defaultNS      string
	kubeconfigPath string
	restCfg        *rest.Config
	initErr        error
	pluginWarning  string
	nowFn          func() time.Time

	// Overridable limits for deterministic testing (zero uses production defaults).
	maxNamespaces    int
	maxPageSize      int
	maxPagesPerList  int
	maxCronJobsTotal int
	maxJobsPerNS     int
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
	restCfg, ctxName, defaultNS, available, err := ResolveKubeConfig(kubeconfigPath, req)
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
	return NewK8sProviderFromRESTConfig(ctxName, defaultNS, restCfg)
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
	return &K8sProvider{
		contextName:   ctxName,
		defaultNS:     ns,
		restCfg:       cfgCopy,
		pluginWarning: kubeCredentialPluginWarning(ctxName, cfgCopy),
		nowFn:         time.Now,
	}, nil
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

func (p *K8sProvider) ensureClients() (coreClient, batchClient rest.Interface, err error) {
	if p.initErr != nil {
		return nil, nil, p.initErr
	}
	p.clientOnce.Do(func() {
		cs, cErr := kubernetes.NewForConfig(p.restCfg)
		if cErr != nil {
			p.clientErr = fmt.Errorf("create kubernetes client: %w", cErr)
			return
		}
		p.coreClient = cs.CoreV1().RESTClient()
		p.batchClient = cs.BatchV1().RESTClient()
	})
	return p.coreClient, p.batchClient, p.clientErr
}

func (p *K8sProvider) effectiveLimits() (maxNS, pageSize, maxPages, maxCJs, maxJobsNS, workers int) {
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
	workers = p.workers
	if workers <= 0 {
		workers = maxK8sWorkers
	}
	return
}

type k8sRawListEnvelope struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []json.RawMessage `json:"items"`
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
	namespace      string
	jobs           []core.JobSpec
	warnings       []string
	skippedCount   int
	strayCount     int
	forbidden      bool
	partialErr     bool
	truncated      bool
	truncatedCount int
	timedOut       bool
	historyCovered bool
	perJobDropped  int
}

// ListJobs queries the configured Kubernetes cluster read-only for all readable
// namespaces' batch/v1 CronJobs and owned batch/v1 Jobs, honoring K-1..K-11.
func (p *K8sProvider) ListJobs(ctx context.Context) (core.ProviderResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	coreClient, batchClient, err := p.ensureClients()
	if err != nil {
		if p.pluginWarning != "" {
			return core.ProviderResult{Warnings: []string{p.pluginWarning}}, err
		}
		return core.ProviderResult{}, err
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

	maxNS, pageSize, maxPages, maxCJs, maxJobsNS, workers := p.effectiveLimits()
	now := time.Now()
	if p.nowFn != nil {
		now = p.nowFn()
	}

	var topWarnings []string
	if p.pluginWarning != "" {
		topWarnings = append(topWarnings, p.pluginWarning)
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
			return core.ProviderResult{Warnings: core.SanitizeAndCapWarnings(topWarnings)}, fmt.Errorf("k8s context %s: %s", core.SanitizeText(p.contextName), sanitizeK8sErr(nsErr))
		}
	}
	if len(namespaces) == 0 {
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

	// 2. Query CronJobs + Jobs per namespace using bounded worker pool + shared global CronJob budget (K-7, K-8, K1).
	results := make([]k8sNSResult, len(namespaces))
	if workers > len(namespaces) {
		workers = len(namespaces)
	}
	nsIdxCh := make(chan int, len(namespaces))
	for i := range namespaces {
		nsIdxCh <- i
	}
	close(nsIdxCh)

	var remainingCJs atomic.Int64
	remainingCJs.Store(int64(maxCJs))
	var globalCapHit atomic.Bool

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range nsIdxCh {
				ns := namespaces[idx]
				if workCtx.Err() != nil {
					results[idx] = k8sNSResult{namespace: ns, timedOut: true}
					continue
				}
				if remainingCJs.Load() <= 0 {
					globalCapHit.Store(true)
					results[idx] = k8sNSResult{namespace: ns, truncated: true}
					continue
				}
				results[idx] = p.loadNamespace(workCtx, batchClient, ns, pageSize, maxPages, maxCJs, maxJobsNS, &remainingCJs, &globalCapHit, now)
			}
		}()
	}
	wg.Wait()

	// 3. Aggregate deterministically in namespace order, respecting maxK8sCronJobsTotal (K-8).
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

	for _, r := range results {
		skipped += r.skippedCount
		warnings = append(warnings, r.warnings...)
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
				break
			}
			allJobs = append(allJobs, j)
		}
	}

	if globalCapHit.Load() && !jobCapReached {
		jobCapReached = true
		truncated = true
		truncatedCount += len(allJobs)
		warnings = append(warnings, fmt.Sprintf("k8s: truncated at %d CronJobs (cluster has more)", maxCJs))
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
		raw, getErr := doK8sRawList(ctx, coreClient, "", "namespaces", pageSize, cont)
		if getErr != nil {
			if len(namespaces) > 0 {
				warns.Add(fmt.Sprintf("k8s: namespace pagination stopped early: %s", sanitizeK8sErr(getErr)))
				truncated = true
				return namespaces, truncated, skipped, warns.Slice(), nil
			}
			return nil, false, skipped, warns.Slice(), getErr
		}
		if len(raw) > maxK8sResponseBytes {
			return nil, false, skipped, warns.Slice(), fmt.Errorf("namespace list response exceeds %d-byte cap", maxK8sResponseBytes)
		}
		var env k8sRawListEnvelope
		if uErr := json.Unmarshal(raw, &env); uErr != nil {
			return nil, false, skipped, warns.Slice(), fmt.Errorf("invalid namespace list JSON: %w", uErr)
		}
		if (env.APIVersion != "" && env.APIVersion != "v1") || (env.Kind != "" && env.Kind != "NamespaceList") {
			return nil, false, skipped, warns.Slice(), fmt.Errorf("unexpected namespace list version/kind %q/%q", core.SanitizeText(env.APIVersion), core.SanitizeText(env.Kind))
		}
		items := env.Items
		if len(items) > maxItems {
			truncated = true
			skipped += len(items) - maxItems
			warns.Add(fmt.Sprintf("k8s: namespace page exceeded %d-item cap (%d returned); truncating", maxItems, len(items)))
			items = items[:maxItems]
		}
		for i, itemRaw := range items {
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
		if env.Metadata.Continue == "" {
			return namespaces, truncated, skipped, warns.Slice(), nil
		}
		if env.Metadata.Continue == cont {
			truncated = true
			warns.Add("k8s: namespace pagination token repeated; stopping")
			return namespaces, truncated, skipped, warns.Slice(), nil
		}
		cont = env.Metadata.Continue
	}
	if cont != "" {
		truncated = true
		warns.Add(fmt.Sprintf("k8s: namespace pagination cap (%d pages) reached", maxPages))
	}
	return namespaces, truncated, skipped, warns.Slice(), nil
}

func (p *K8sProvider) loadNamespace(ctx context.Context, batchClient rest.Interface, ns string, pageSize, maxPages, maxCJs, maxJobsNS int, remainingCJs *atomic.Int64, globalCapHit *atomic.Bool, now time.Time) k8sNSResult {
	res := k8sNSResult{namespace: ns}

	// 1. List batch/v1 CronJobs in ns (paginated, strict per-object decoding, shared global cap per K-8/K-10/K-11/K1).
	cronJobs, cjTrunc, cjSkipped, cjWarns, cjErr := listK8sCronJobsInNS(ctx, batchClient, ns, pageSize, maxPages, maxCJs, remainingCJs, globalCapHit)
	res.skippedCount += cjSkipped
	res.warnings = append(res.warnings, cjWarns...)
	if cjTrunc {
		res.truncated = true
		res.truncatedCount += len(cronJobs)
	}
	if cjErr != nil {
		if apierrors.IsForbidden(cjErr) {
			res.forbidden = true
			res.warnings = append(res.warnings, fmt.Sprintf("k8s namespace %s: forbidden (RBAC denied listing cronjobs)", core.SanitizeText(ns)))
			return res
		}
		if errors.Is(cjErr, context.DeadlineExceeded) || errors.Is(cjErr, context.Canceled) || ctx.Err() != nil {
			res.timedOut = true
			if len(cronJobs) == 0 {
				return res
			}
		} else {
			res.partialErr = true
			res.warnings = append(res.warnings, fmt.Sprintf("k8s namespace %s: cronjobs list failed: %s", core.SanitizeText(ns), sanitizeK8sErr(cjErr)))
			if len(cronJobs) == 0 {
				return res
			}
		}
	}
	if len(cronJobs) == 0 {
		// Still inspect Jobs to count stray Jobs and surface partial RBAC/skew errors.
		jobsInNS, jTrunc, jSkipped, jWarns, jErr := listK8sJobsInNS(ctx, batchClient, ns, pageSize, maxPages, maxJobsNS)
		res.skippedCount += jSkipped
		res.warnings = append(res.warnings, jWarns...)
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
			res.warnings = append(res.warnings, fmt.Sprintf("k8s namespace %s: forbidden (RBAC denied listing jobs)", core.SanitizeText(ns)))
		} else if errors.Is(jErr, context.DeadlineExceeded) || errors.Is(jErr, context.Canceled) || ctx.Err() != nil {
			res.timedOut = true
		} else {
			res.partialErr = true
			res.warnings = append(res.warnings, fmt.Sprintf("k8s namespace %s: jobs list failed: %s", core.SanitizeText(ns), sanitizeK8sErr(jErr)))
		}
		return res
	}

	// 2. List batch/v1 Jobs in ns for run history (K-5, K-6, K-7).
	jobsInNS, jTrunc, jSkipped, jWarns, jErr := listK8sJobsInNS(ctx, batchClient, ns, pageSize, maxPages, maxJobsNS)
	res.skippedCount += jSkipped
	res.warnings = append(res.warnings, jWarns...)
	if jTrunc {
		res.truncated = true
		res.truncatedCount += len(jobsInNS)
	}
	if jSkipped > 0 {
		res.partialErr = true
	}
	jobsHistoryUncovered := false
	if jErr != nil {
		jobsHistoryUncovered = true
		if apierrors.IsForbidden(jErr) {
			res.forbidden = true
			res.warnings = append(res.warnings, fmt.Sprintf("k8s namespace %s: forbidden (RBAC denied listing jobs; run history unavailable)", core.SanitizeText(ns)))
		} else if errors.Is(jErr, context.DeadlineExceeded) || errors.Is(jErr, context.Canceled) || ctx.Err() != nil {
			res.timedOut = true
		} else {
			res.partialErr = true
			res.warnings = append(res.warnings, fmt.Sprintf("k8s namespace %s: jobs list failed: %s", core.SanitizeText(ns), sanitizeK8sErr(jErr)))
		}
	} else {
		res.historyCovered = true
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

	// 4. Build declarative JobSpecs from safe CronJob metadata (K-1..K-4, K-6, K-9, K-11).
	sort.Slice(cronJobs, func(i, j int) bool { return cronJobs[i].Name < cronJobs[j].Name })
	// Rebuild UID->sorted index map? We already matched using original indices, so preserve runs via UID!
	runsByUID := make(map[string][]core.RunRecord, len(runsByCJIdx))
	for uid, origIdx := range cjIndexByUID {
		if r := runsByCJIdx[origIdx]; len(r) > 0 {
			runsByUID[uid] = r
		}
	}

	res.jobs = make([]core.JobSpec, 0, len(cronJobs))
	for _, cj := range cronJobs {
		spec, warns, dropped := p.buildCronJobSpec(cj, runsByUID[cj.UID], jobsHistoryIncomplete, now)
		res.warnings = append(res.warnings, warns...)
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

func listK8sCronJobsInNS(ctx context.Context, batchClient rest.Interface, ns string, pageSize, maxPages, maxCJs int, remainingCJs *atomic.Int64, globalCapHit *atomic.Bool) (out []k8sSafeCronJob, truncated bool, skipped int, warnings []string, err error) {
	warns := newK8sWarningCapper(maxK8sWarningsInline)
	maxItems := maxK8sPageItems(pageSize)
	cont := ""
	for page := 0; page < maxPages; page++ {
		if ctx.Err() != nil {
			return out, len(out) > 0, skipped, warns.Slice(), ctx.Err()
		}
		if remainingCJs != nil && remainingCJs.Load() <= 0 {
			if globalCapHit != nil {
				globalCapHit.Store(true)
			}
			return out, true, skipped, warns.Slice(), nil
		}
		raw, getErr := doK8sRawList(ctx, batchClient, ns, "cronjobs", pageSize, cont)
		if getErr != nil {
			return out, len(out) > 0, skipped, warns.Slice(), getErr
		}
		if len(raw) > maxK8sResponseBytes {
			warns.Add(fmt.Sprintf("k8s namespace %s: cronjobs page exceeded %d-byte cap", core.SanitizeText(ns), maxK8sResponseBytes))
			return out, true, skipped, warns.Slice(), nil
		}
		var env k8sRawListEnvelope
		if uErr := json.Unmarshal(raw, &env); uErr != nil {
			return out, len(out) > 0, skipped, warns.Slice(), fmt.Errorf("malformed CronJobList JSON: %w", uErr)
		}
		// K-10: reject API/kind skew rather than guess-parsing.
		if (env.APIVersion != "" && env.APIVersion != "batch/v1") || (env.Kind != "" && env.Kind != "CronJobList") {
			warns.Add(fmt.Sprintf("k8s namespace %s: unsupported CronJobList version/kind %q/%q (expected batch/v1 CronJobList)", core.SanitizeText(ns), core.SanitizeText(env.APIVersion), core.SanitizeText(env.Kind)))
			return out, len(out) > 0, skipped + len(env.Items), warns.Slice(), nil
		}
		items := env.Items
		if len(items) > maxItems {
			truncated = true
			skipped += len(items) - maxItems
			warns.Add(fmt.Sprintf("k8s namespace %s: cronjobs page exceeded %d-item cap (%d returned); truncating", core.SanitizeText(ns), maxItems, len(items)))
			items = items[:maxItems]
		}
		for i, rawItem := range items {
			if i&63 == 0 && ctx.Err() != nil {
				return out, true, skipped, warns.Slice(), ctx.Err()
			}
			if maxCJs > 0 && len(out) >= maxCJs {
				truncated = true
				warns.Add(fmt.Sprintf("k8s namespace %s: cronjobs capped at %d", core.SanitizeText(ns), maxCJs))
				return out, truncated, skipped, warns.Slice(), nil
			}
			if remainingCJs != nil && remainingCJs.Load() <= 0 {
				if globalCapHit != nil {
					globalCapHit.Store(true)
				}
				return out, true, skipped, warns.Slice(), nil
			}
			cj, decWarn, ok := decodeStrictCronJob(rawItem, ns)
			if decWarn != "" {
				warns.Add(decWarn)
			}
			if !ok {
				skipped++
				continue
			}
			if remainingCJs != nil && remainingCJs.Add(-1) < 0 {
				if globalCapHit != nil {
					globalCapHit.Store(true)
				}
				return out, true, skipped, warns.Slice(), nil
			}
			out = append(out, cj)
		}
		if env.Metadata.Continue == "" {
			return out, truncated, skipped, warns.Slice(), nil
		}
		if env.Metadata.Continue == cont {
			truncated = true
			warns.Add(fmt.Sprintf("k8s namespace %s: cronjobs pagination token repeated; stopping", core.SanitizeText(ns)))
			return out, truncated, skipped, warns.Slice(), nil
		}
		cont = env.Metadata.Continue
	}
	if cont != "" {
		truncated = true
		warns.Add(fmt.Sprintf("k8s namespace %s: cronjobs pagination cap (%d pages) reached", core.SanitizeText(ns), maxPages))
	}
	return out, truncated, skipped, warns.Slice(), nil
}

func listK8sJobsInNS(ctx context.Context, batchClient rest.Interface, ns string, pageSize, maxPages, maxJobs int) (out []k8sSafeJob, truncated bool, skipped int, warnings []string, err error) {
	warns := newK8sWarningCapper(maxK8sWarningsInline)
	maxItems := maxK8sPageItems(pageSize)
	cont := ""
	for page := 0; page < maxPages; page++ {
		if ctx.Err() != nil {
			return out, len(out) > 0, skipped, warns.Slice(), ctx.Err()
		}
		raw, getErr := doK8sRawList(ctx, batchClient, ns, "jobs", pageSize, cont)
		if getErr != nil {
			return out, len(out) > 0, skipped, warns.Slice(), getErr
		}
		if len(raw) > maxK8sResponseBytes {
			warns.Add(fmt.Sprintf("k8s namespace %s: jobs page exceeded %d-byte cap", core.SanitizeText(ns), maxK8sResponseBytes))
			return out, true, skipped, warns.Slice(), nil
		}
		var env k8sRawListEnvelope
		if uErr := json.Unmarshal(raw, &env); uErr != nil {
			return out, len(out) > 0, skipped, warns.Slice(), fmt.Errorf("malformed JobList JSON: %w", uErr)
		}
		// K-10: reject API/kind skew rather than guess-parsing.
		if (env.APIVersion != "" && env.APIVersion != "batch/v1") || (env.Kind != "" && env.Kind != "JobList") {
			warns.Add(fmt.Sprintf("k8s namespace %s: unsupported JobList version/kind %q/%q (expected batch/v1 JobList)", core.SanitizeText(ns), core.SanitizeText(env.APIVersion), core.SanitizeText(env.Kind)))
			return out, false, skipped + len(env.Items), warns.Slice(), nil
		}
		items := env.Items
		if len(items) > maxItems {
			truncated = true
			skipped += len(items) - maxItems
			warns.Add(fmt.Sprintf("k8s namespace %s: jobs page exceeded %d-item cap (%d returned); truncating", core.SanitizeText(ns), maxItems, len(items)))
			items = items[:maxItems]
		}
		for i, rawItem := range items {
			if i&63 == 0 && ctx.Err() != nil {
				return out, true, skipped, warns.Slice(), ctx.Err()
			}
			if len(out) >= maxJobs {
				truncated = true
				warns.Add(fmt.Sprintf("k8s namespace %s: job history truncated at %d Jobs", core.SanitizeText(ns), maxJobs))
				return out, truncated, skipped, warns.Slice(), nil
			}
			job, decWarn, ok := decodeStrictJob(rawItem, ns)
			if decWarn != "" {
				warns.Add(decWarn)
			}
			if !ok {
				skipped++
				continue
			}
			out = append(out, job)
		}
		if env.Metadata.Continue == "" {
			return out, truncated, skipped, warns.Slice(), nil
		}
		if env.Metadata.Continue == cont {
			truncated = true
			warns.Add(fmt.Sprintf("k8s namespace %s: jobs pagination token repeated; stopping", core.SanitizeText(ns)))
			return out, truncated, skipped, warns.Slice(), nil
		}
		cont = env.Metadata.Continue
	}
	if cont != "" {
		truncated = true
		warns.Add(fmt.Sprintf("k8s namespace %s: jobs pagination cap (%d pages) reached", core.SanitizeText(ns), maxPages))
	}
	return out, truncated, skipped, warns.Slice(), nil
}

func doK8sRawList(ctx context.Context, client rest.Interface, ns, resource string, limit int, cont string) ([]byte, error) {
	req := client.Get().Resource(resource).Param("limit", strconv.Itoa(limit))
	if ns != "" {
		req = req.Namespace(ns)
	}
	if cont != "" {
		req = req.Param("continue", cont)
	}
	rc, err := req.Stream(ctx)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxK8sResponseBytes+1))
	if err != nil {
		return nil, err
	}
	return data, nil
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
