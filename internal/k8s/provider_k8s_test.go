package k8s

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
	batchv1 "k8s.io/api/batch/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/rest"
)

func writeK8sJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func k8sForbiddenStatus(resource, ns string) string {
	return fmt.Sprintf(`{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"%s is forbidden in namespace %s","reason":"Forbidden","code":403}`, resource, ns)
}

func TestK8sRealClusterFixtureAndTrapsK1ToK6K9K11(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	runStart := time.Date(2026, 6, 15, 2, 0, 0, 0, time.UTC)
	runEnd := runStart.Add(45 * time.Second)
	failStart := time.Date(2026, 6, 14, 2, 0, 0, 0, time.UTC)
	prunedSched := time.Date(2026, 6, 15, 1, 0, 0, 0, time.UTC)
	prunedOK := time.Date(2026, 6, 15, 1, 0, 12, 0, time.UTC)

	secretValue := "SUPER_SECRET_DB_PASS_998877"
	secretArg := "--api-token=SECRET_ARG_DO_NOT_LEAK"
	secretCmd := "/usr/local/bin/secret-payment-worker"

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{
			"apiVersion":"v1","kind":"NamespaceList","metadata":{},
			"items":[
				{"metadata":{"name":"payments"}},
				{"metadata":{"name":"ops"}},
				{"metadata":{"name":"analytics"}}
			]
		}`)
	})

	// Namespace: payments (timezone set, policy+deadline, secrets in jobTemplate, suspended job, owned+stray jobs)
	mux.HandleFunc("/apis/batch/v1/namespaces/payments/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, fmt.Sprintf(`{
			"apiVersion":"batch/v1","kind":"CronJobList","metadata":{},
			"items":[
				{
					"metadata":{"name":"billing-sync","namespace":"payments","uid":"uid-pay-billing"},
					"spec":{
						"schedule":"0 9 * * *",
						"timeZone":"America/New_York",
						"concurrencyPolicy":"Forbid",
						"startingDeadlineSeconds":60,
						"successfulJobsHistoryLimit":3,
						"failedJobsHistoryLimit":1,
						"jobTemplate":{
							"spec":{
								"template":{
									"spec":{
										"containers":[{
											"name":"worker",
											"image":"example/billing:v1",
											"command":["%s"],
											"args":["%s"],
											"env":[
												{"name":"DB_PASSWORD","value":"%s"},
												{"name":"API_KEY","valueFrom":{"secretKeyRef":{"name":"billing-creds","key":"api-key"}}}
											]
										}]
									}
								}
							}
						}
					},
					"status":{"lastScheduleTime":"%s","lastSuccessfulTime":"%s"}
				},
				{
					"metadata":{"name":"nightly-cleanup","namespace":"payments","uid":"uid-pay-cleanup"},
					"spec":{
						"schedule":"30 3 * * *",
						"suspend":true,
						"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"c","image":"busybox"}]}}}}
					}
				}
			]
		}`, secretCmd, secretArg, secretValue, runStart.Format(time.RFC3339), runEnd.Format(time.RFC3339)))
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/payments/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, fmt.Sprintf(`{
			"apiVersion":"batch/v1","kind":"JobList","metadata":{},
			"items":[
				{
					"metadata":{
						"name":"billing-sync-286001",
						"namespace":"payments",
						"ownerReferences":[{"apiVersion":"batch/v1","kind":"CronJob","name":"billing-sync","uid":"uid-pay-billing","controller":true}]
					},
					"status":{
						"startTime":"%s",
						"completionTime":"%s",
						"succeeded":1,
						"conditions":[{"type":"Complete","status":"True"}]
					}
				},
				{
					"metadata":{
						"name":"billing-sync-286000",
						"namespace":"payments",
						"ownerReferences":[{"apiVersion":"batch/v1","kind":"CronJob","name":"billing-sync","uid":"uid-pay-billing","controller":true}]
					},
					"status":{
						"startTime":"%s",
						"failed":1,
						"conditions":[{"type":"Failed","status":"True"}]
					}
				},
				{
					"metadata":{
						"name":"billing-sync-999999",
						"namespace":"payments",
						"ownerReferences":[{"apiVersion":"batch/v1","kind":"CronJob","name":"billing-sync","uid":"uid-dangling-other","controller":true}]
					},
					"status":{"startTime":"%s","completionTime":"%s","succeeded":1,"conditions":[{"type":"Complete","status":"True"}]}
				},
				{
					"metadata":{"name":"manual-one-off-migration","namespace":"payments"},
					"status":{"startTime":"%s","completionTime":"%s","succeeded":1,"conditions":[{"type":"Complete","status":"True"}]}
				}
			]
		}`, runStart.Format(time.RFC3339), runEnd.Format(time.RFC3339),
			failStart.Format(time.RFC3339),
			runStart.Format(time.RFC3339), runEnd.Format(time.RFC3339),
			runStart.Format(time.RFC3339), runEnd.Format(time.RFC3339)))
	})

	// Namespace: ops (duplicate name billing-sync K-9, pruned history K-6, impossible Feb 30 K-1, bad sched K-1, unknown TZ K-2)
	mux.HandleFunc("/apis/batch/v1/namespaces/ops/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, fmt.Sprintf(`{
			"apiVersion":"batch/v1","kind":"CronJobList","metadata":{},
			"items":[
				{
					"metadata":{"name":"billing-sync","namespace":"ops","uid":"uid-ops-billing"},
					"spec":{
						"schedule":"0 1 * * *",
						"successfulJobsHistoryLimit":1,
						"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"c","image":"busybox"}]}}}}
					},
					"status":{"lastScheduleTime":"%s","lastSuccessfulTime":"%s"}
				},
				{
					"metadata":{"name":"impossible-feb30","namespace":"ops","uid":"uid-ops-feb30"},
					"spec":{
						"schedule":"0 0 30 2 *",
						"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"c","image":"busybox"}]}}}}
					}
				},
				{
					"metadata":{"name":"bad-schedule","namespace":"ops","uid":"uid-ops-badsched"},
					"spec":{
						"schedule":"not-a-valid-cron-expr",
						"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"c","image":"busybox"}]}}}}
					}
				},
				{
					"metadata":{"name":"bad-tz","namespace":"ops","uid":"uid-ops-badtz"},
					"spec":{
						"schedule":"0 5 * * *",
						"timeZone":"Mars/Olympus_Mons",
						"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"c","image":"busybox"}]}}}}
					}
				}
			]
		}`, prunedSched.Format(time.RFC3339), prunedOK.Format(time.RFC3339)))
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/ops/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","metadata":{},"items":[]}`)
	})

	// Namespace: analytics (never ran K-6)
	mux.HandleFunc("/apis/batch/v1/namespaces/analytics/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{
			"apiVersion":"batch/v1","kind":"CronJobList","metadata":{},
			"items":[
				{
					"metadata":{"name":"never-ran","namespace":"analytics","uid":"uid-ana-never"},
					"spec":{
						"schedule":"@daily",
						"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"c","image":"busybox"}]}}}}
					}
				}
			]
		}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/analytics/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","metadata":{},"items":[]}`)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	p, err := NewK8sProviderFromRESTConfig("prod-cluster", "default", &rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatalf("NewK8sProviderFromRESTConfig: %v", err)
	}
	p.nowFn = func() time.Time { return now }

	loader := core.NewProviderLoaderWithHistory([]core.JobProvider{p}, core.NewJournalHistoryProvider())
	loadRes := loader.Load(context.Background())

	if len(loadRes.Statuses) != 1 || loadRes.Statuses[0].Err != nil {
		t.Fatalf("expected 1 healthy k8s status, got %+v", loadRes.Statuses)
	}
	st := loadRes.Statuses[0]
	if st.Kind != core.SourceKindCluster || st.Name != "k8s:prod-cluster" {
		t.Fatalf("U-2 expected core.SourceKindCluster k8s:prod-cluster, got kind=%q name=%q", st.Kind, st.Name)
	}
	if len(loadRes.Jobs) != 7 {
		t.Fatalf("expected 7 CronJobs (none dropped), got %d: %+v", len(loadRes.Jobs), loadRes.Jobs)
	}

	byID := make(map[string]core.JobSpec, len(loadRes.Jobs))
	for _, j := range loadRes.Jobs {
		byID[j.ID] = j
	}

	// K-2, K-4, K-5, K-9, K-11 on payments/billing-sync
	payBilling := byID["payments/billing-sync"]
	if payBilling.TimeZone != "America/New_York" || payBilling.Namespace != "payments" || payBilling.DisplaySource() != "k8s:prod-cluster/payments" {
		t.Fatalf("K-2/K-9 mismatch on payments/billing-sync: tz=%q ns=%q disp=%q", payBilling.TimeZone, payBilling.Namespace, payBilling.DisplaySource())
	}
	if payBilling.ConcurrencyPolicy != "Forbid" || payBilling.StartingDeadlineSeconds == nil || *payBilling.StartingDeadlineSeconds != 60 {
		t.Fatalf("K-4 policy/deadline mismatch: policy=%q deadline=%v", payBilling.ConcurrencyPolicy, payBilling.StartingDeadlineSeconds)
	}
	if !payBilling.IsOccurrenceDeadlineAffected(now.Add(-2*time.Minute), now) || payBilling.IsOccurrenceDeadlineAffected(now.Add(-30*time.Second), now) {
		t.Fatal("K-4 IsOccurrenceDeadlineAffected returned unexpected result")
	}
	if payBilling.LastRun == nil || payBilling.LastRun.Outcome != core.RunOutcomeSuccess || !payBilling.LastRun.HasDuration || payBilling.LastRun.Duration != 45*time.Second {
		t.Fatalf("K-5/K-6 expected completed success run (45s), got %+v", payBilling.LastRun)
	}
	if len(payBilling.RecentRuns) != 2 {
		t.Fatalf("K-5 expected exactly 2 UID-owned runs (dangling UID & stray excluded), got %d: %+v", len(payBilling.RecentRuns), payBilling.RecentRuns)
	}
	if payBilling.RecentRuns[1].Outcome != core.RunOutcomeFailure || payBilling.RecentRuns[1].HasDuration || payBilling.RecentRuns[1].End != nil {
		t.Fatalf("J-5/K-6 expected failed run without completionTime to keep HasDuration=false, got %+v", payBilling.RecentRuns[1])
	}

	// K-5 / Open Call #4: 2 stray/dangling Jobs counted per namespace, never attached or rows.
	if st.History == nil || st.History.UnattributedRuns != 2 || st.History.UnattributedByNamespace["payments"] != 2 {
		t.Fatalf("K-5 expected 2 unattributed jobs in payments, got %+v", st.History)
	}

	// K-3: suspended job stays visible with schedule shown, NO NextRun, zero occurrences.
	susp := byID["payments/nightly-cleanup"]
	if !susp.Suspended || susp.NextRun != nil || susp.TimeZone != "UTC" {
		t.Fatalf("K-3/K-2 suspended job mismatch: suspended=%v next=%v tz=%q", susp.Suspended, susp.NextRun, susp.TimeZone)
	}
	if susp.HasOccurrenceInRange(now, now.AddDate(0, 1, 0)) || len(susp.OccurrencesInRange(now, now.AddDate(0, 1, 0))) != 0 {
		t.Fatal("K-3 suspended CronJob must never produce calendar occurrences")
	}
	if susp.Schedule.Kind != core.ScheduleCron || susp.RawSchedule != "30 3 * * *" {
		t.Fatalf("K-3 suspended CronJob must preserve schedule data, got kind=%q raw=%q", susp.Schedule.Kind, susp.RawSchedule)
	}

	// K-9: same CronJob name in ops namespace is distinct key + K-6 pruned history.
	opsBilling := byID["ops/billing-sync"]
	if opsBilling.Key() == payBilling.Key() || opsBilling.DisplaySource() != "k8s:prod-cluster/ops" {
		t.Fatalf("K-9 namespace key collision: pay=%+v ops=%+v", payBilling.Key(), opsBilling.Key())
	}
	if !opsBilling.HistoryPruned || opsBilling.LastRun != nil || opsBilling.LastScheduleTime == nil || opsBilling.LastSuccessfulTime == nil {
		t.Fatalf("K-6 expected HistoryPruned=true with status timestamps and nil LastRun, got %+v", opsBilling)
	}
	if opsBilling.TimeZone != "UTC" {
		t.Fatalf("K-2 unset spec.timeZone must default to UTC, got %q", opsBilling.TimeZone)
	}

	// K-6: never-ran job is NOT marked pruned.
	neverRan := byID["analytics/never-ran"]
	if neverRan.HistoryPruned || neverRan.LastRun != nil || neverRan.LastScheduleTime != nil {
		t.Fatalf("K-6 never-ran job must not be marked HistoryPruned, got %+v", neverRan)
	}

	// K-1: impossible Feb 30 produces zero occurrences & nil NextRun (B-1/B-2/B-4).
	feb30 := byID["ops/impossible-feb30"]
	if feb30.NextRun != nil || feb30.HasOccurrenceInRange(now, now.AddDate(5, 0, 0)) {
		t.Fatalf("K-1/B-1 Feb 30 schedule must never fire, got next=%v", feb30.NextRun)
	}

	// K-1: bad schedule is NOT silently dropped; emits warning.
	badSched := byID["ops/bad-schedule"]
	if badSched.Schedule.Kind != core.ScheduleNone || badSched.NextRun != nil {
		t.Fatalf("K-1 bad-schedule should degrade to core.ScheduleNone, got %+v", badSched)
	}

	// K-2: unknown spec.timeZone is NOT silently guessed as UTC; emits warning.
	badTZ := byID["ops/bad-tz"]
	if badTZ.TimeZone != "" || badTZ.Schedule.Kind != core.ScheduleNone || badTZ.NextRun != nil {
		t.Fatalf("K-2 unknown spec.timeZone must not guess UTC, got tz=%q sched=%+v", badTZ.TimeZone, badTZ.Schedule)
	}
	joinedWarns := strings.Join(st.Warnings, "\n")
	if !strings.Contains(joinedWarns, "ops/bad-schedule") || !strings.Contains(joinedWarns, "ops/bad-tz") {
		t.Fatalf("K-1/K-2 expected warnings for bad-schedule and bad-tz, got: %s", joinedWarns)
	}

	// K-11: zero secrets, env values, or pod command/args anywhere in core.JobSpec or core.DumpEnvelope JSON.
	env, err := core.BuildDumpEnvelope(loadRes, "UTC", now)
	if err != nil {
		t.Fatalf("core.BuildDumpEnvelope: %v", err)
	}
	blob, err := core.EncodeDumpEnvelope(env)
	if err != nil {
		t.Fatalf("core.EncodeDumpEnvelope: %v", err)
	}
	wireStr := string(blob)
	for _, forbidden := range []string{secretValue, secretArg, secretCmd, "billing-creds", "DB_PASSWORD"} {
		if strings.Contains(wireStr, forbidden) {
			t.Fatalf("K-11 secret/pod-spec token %q leaked into core.JobSpec/core.DumpEnvelope JSON!", forbidden)
		}
	}

	// K-9 across two clusters: same namespace/name in cluster-b has distinct core.JobKey.
	p2, _ := NewK8sProviderFromRESTConfig("staging-cluster", "default", &rest.Config{Host: srv.URL})
	p2.nowFn = func() time.Time { return now }
	res2 := core.NewProviderLoader([]core.JobProvider{p, p2}).Load(context.Background())
	keys := make(map[core.JobKey]bool)
	for _, j := range res2.Jobs {
		if keys[j.Key()] {
			t.Fatalf("K-9 duplicate core.JobKey across clusters: %+v", j.Key())
		}
		keys[j.Key()] = true
	}
	if len(res2.Jobs) != 14 {
		t.Fatalf("K-9 expected 14 distinct jobs across 2 clusters, got %d", len(res2.Jobs))
	}
}

func TestK8sTrapK7_ForbiddenNamespaceAndFallback(t *testing.T) {
	// 1. One forbidden namespace + one Jobs-only forbidden namespace + one healthy namespace.
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[{"metadata":{"name":"good"}},{"metadata":{"name":"restricted"}},{"metadata":{"name":"cron-only"}}]}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/restricted/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusForbidden, k8sForbiddenStatus("cronjobs", "restricted"))
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/good/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[{"metadata":{"name":"ok-job","namespace":"good","uid":"u1"},"spec":{"schedule":"0 * * * *"}}]}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/good/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/cron-only/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[{"metadata":{"name":"no-job-rbac","namespace":"cron-only","uid":"u2"},"spec":{"schedule":"0 2 * * *"}}]}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/cron-only/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusForbidden, k8sForbiddenStatus("jobs", "cron-only"))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	p, _ := NewK8sProviderFromRESTConfig("rbac-cluster", "default", &rest.Config{Host: srv.URL})
	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("K-7 forbidden namespace must not fail whole cluster: %v", err)
	}
	if len(res.Jobs) != 2 {
		t.Fatalf("K-7 expected 2 jobs from good & cron-only namespaces, got %d", len(res.Jobs))
	}
	warnText := strings.Join(res.Warnings, "\n")
	if !strings.Contains(warnText, "restricted") || !strings.Contains(warnText, "cron-only") {
		t.Fatalf("K-7 expected warnings naming both forbidden namespaces, got: %s", warnText)
	}
	var cronOnlyJob core.JobSpec
	for _, j := range res.Jobs {
		if j.Namespace == "cron-only" {
			cronOnlyJob = j
		}
	}
	if !cronOnlyJob.HistoryNotCovered {
		t.Fatal("K-7 expected HistoryNotCovered=true when Jobs list is 403 in cron-only namespace")
	}
	if res.History == nil || res.History.Availability != core.HistoryPartial {
		t.Fatalf("K-7 expected core.HistoryPartial on forbidden namespaces, got %+v", res.History)
	}

	// 2. Cluster-wide namespace list 403 -> falls back cleanly to context default namespace.
	mux2 := http.NewServeMux()
	mux2.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusForbidden, k8sForbiddenStatus("namespaces", ""))
	})
	mux2.HandleFunc("/apis/batch/v1/namespaces/team-a/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[{"metadata":{"name":"team-job","namespace":"team-a","uid":"ua"},"spec":{"schedule":"0 6 * * *"}}]}`)
	})
	mux2.HandleFunc("/apis/batch/v1/namespaces/team-a/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
	})
	srv2 := httptest.NewServer(mux2)
	defer srv2.Close()

	p2, _ := NewK8sProviderFromRESTConfig("scoped-cluster", "team-a", &rest.Config{Host: srv2.URL})
	res2, err := p2.ListJobs(context.Background())
	if err != nil || len(res2.Jobs) != 1 || res2.Jobs[0].ID != "team-a/team-job" {
		t.Fatalf("K-7 fallback to context namespace failed: err=%v jobs=%+v", err, res2.Jobs)
	}
	if !strings.Contains(strings.Join(res2.Warnings, "\n"), "team-a") {
		t.Fatalf("K-7 expected fallback warning naming team-a, got %+v", res2.Warnings)
	}
}

func TestK8sTrapK8_PaginationBoundsAndSlowServerDegradation(t *testing.T) {
	// 1. Multi-page pagination across continue tokens + CronJob total cap truncation.
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("continue") {
		case "":
			writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","metadata":{"continue":"ns-p2"},"items":[{"metadata":{"name":"ns-a"}}]}`)
		default:
			writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","metadata":{},"items":[{"metadata":{"name":"ns-b"}}]}`)
		}
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/ns-a/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("continue") {
		case "":
			writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","metadata":{"continue":"cj-p2"},"items":[{"metadata":{"name":"j1","namespace":"ns-a","uid":"1"},"spec":{"schedule":"0 1 * * *"}}]}`)
		default:
			writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","metadata":{},"items":[{"metadata":{"name":"j2","namespace":"ns-a","uid":"2"},"spec":{"schedule":"0 2 * * *"}}]}`)
		}
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/ns-a/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/ns-b/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[{"metadata":{"name":"j3","namespace":"ns-b","uid":"3"},"spec":{"schedule":"0 3 * * *"}}]}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/ns-b/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	p, _ := NewK8sProviderFromRESTConfig("paged-cluster", "default", &rest.Config{Host: srv.URL})
	p.maxPageSize = 1
	p.maxCronJobsTotal = 2 // cap at 2 of 3 CronJobs to test K-8 truncation
	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("K-8 paginated list failed: %v", err)
	}
	if len(res.Jobs) != 2 {
		t.Fatalf("K-8 expected cap at 2 CronJobs, got %d", len(res.Jobs))
	}
	if res.History == nil || !res.History.Truncated || res.History.Availability != core.HistoryPartial {
		t.Fatalf("K-8 expected Truncated+Partial when CronJob cap hit, got %+v", res.History)
	}

	// 2. Slow API server degrades to partial data within bounded ctx deadline (no hang).
	muxSlow := http.NewServeMux()
	muxSlow.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[{"metadata":{"name":"a-fast"}},{"metadata":{"name":"z-slow"}}]}`)
	})
	muxSlow.HandleFunc("/apis/batch/v1/namespaces/a-fast/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[{"metadata":{"name":"fast-job","namespace":"a-fast","uid":"f1"},"spec":{"schedule":"0 1 * * *"}}]}`)
	})
	muxSlow.HandleFunc("/apis/batch/v1/namespaces/a-fast/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
	})
	muxSlow.HandleFunc("/apis/batch/v1/namespaces/z-slow/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	})
	srvSlow := httptest.NewServer(muxSlow)
	defer srvSlow.Close()

	pSlow, _ := NewK8sProviderFromRESTConfig("slow-cluster", "default", &rest.Config{Host: srvSlow.URL, Timeout: 3 * time.Second})
	pSlow.workers = 1 // process a-fast first, then z-slow hits ctx deadline
	ctxSlow, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	resSlow, err := pSlow.ListJobs(ctxSlow)
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("K-8 slow cluster hung beyond ctx bound: %v", elapsed)
	}
	if err != nil {
		t.Fatalf("K-8 expected partial data instead of total failure, got err=%v", err)
	}
	if len(resSlow.Jobs) != 1 || resSlow.Jobs[0].ID != "a-fast/fast-job" {
		t.Fatalf("K-8 expected a-fast/fast-job preserved on partial timeout, got %+v", resSlow.Jobs)
	}
	if resSlow.History == nil || !resSlow.History.Truncated || resSlow.History.Availability != core.HistoryPartial {
		t.Fatalf("K-8 expected Truncated+Partial on partial timeout, got %+v", resSlow.History)
	}

	// 3. Unreachable API server produces error on cluster provider without blanking local jobs.
	pDead, _ := NewK8sProviderFromRESTConfig("dead-cluster", "default", &rest.Config{Host: "http://127.0.0.1:1", Timeout: 200 * time.Millisecond})
	localStub := &k8sTestStubProvider{name: "cron", jobs: []core.JobSpec{{SchemaVersion: 1, ID: "local-1", Source: "cron", Title: "/bin/true", Schedule: mustCron(t, "0 1 * * *", "UTC")}}}
	loadDead := core.NewProviderLoader([]core.JobProvider{localStub, pDead}).Load(context.Background())
	if len(loadDead.Jobs) != 1 || loadDead.Jobs[0].ID != "local-1" {
		t.Fatalf("unreachable cluster must not blank local jobs: %+v", loadDead.Jobs)
	}
	if loadDead.Statuses[1].Err == nil {
		t.Fatal("expected error status on unreachable cluster")
	}
}

func TestK8sTrapK10_VersionSkewAndUnknownFieldsRejected(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[{"metadata":{"name":"skew-list"}},{"metadata":{"name":"skew-item"}}]}`)
	})
	// Entire list served as legacy batch/v1beta1 -> rejected with warning, not guess-parsed.
	mux.HandleFunc("/apis/batch/v1/namespaces/skew-list/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1beta1","kind":"CronJobList","items":[{"metadata":{"name":"legacy","namespace":"skew-list"},"spec":{"schedule":"0 1 * * *"}}]}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/skew-list/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
	})
	// One item has unknown field, sibling item is valid batch/v1 CronJob -> only skewed item skipped!
	mux.HandleFunc("/apis/batch/v1/namespaces/skew-item/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{
			"apiVersion":"batch/v1","kind":"CronJobList",
			"items":[
				{"metadata":{"name":"unknown-field-job","namespace":"skew-item","uid":"bad1"},"spec":{"schedule":"0 1 * * *","brandNewUnknownField":true}},
				{"metadata":{"name":"valid-sibling","namespace":"skew-item","uid":"ok1"},"spec":{"schedule":"0 4 * * *"}}
			]
		}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/skew-item/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	p, _ := NewK8sProviderFromRESTConfig("skew-cluster", "default", &rest.Config{Host: srv.URL})
	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("K-10 version skew should warn+skip, not crash: %v", err)
	}
	if len(res.Jobs) != 1 || res.Jobs[0].ID != "skew-item/valid-sibling" {
		t.Fatalf("K-10 expected only valid-sibling to survive, got %+v", res.Jobs)
	}
	if res.SkippedCount < 2 {
		t.Fatalf("K-10 expected >=2 skipped objects (v1beta1 + unknown field), got %d", res.SkippedCount)
	}
	warnText := strings.Join(res.Warnings, "\n")
	if !strings.Contains(warnText, "batch/v1beta1") || !strings.Contains(warnText, "unknown-field-job") {
		t.Fatalf("K-10 expected warnings for v1beta1 and unknown-field-job, got: %s", warnText)
	}
}

func TestK8sTransportDumpWithAndWithoutKubeconfigAndConfigKubeContext(t *testing.T) {
	// 1. Acceptance Criterion #4: host with NO kubeconfig -> quiet unavailable state, dump succeeds untouched.
	tmpDir := t.TempDir()
	missingKC := filepath.Join(tmpDir, "nonexistent-kubeconfig")
	t.Setenv("KUBECONFIG", missingKC)

	providersNoKC, err := core.BuildProvidersWithOptions(core.ProviderBuildOptions{
		K8sFactory:   NewProvider,
		CrontabPath:  filepath.Join(tmpDir, "empty.cron"),
		SystemdScope: "off",
		KubeContext:  "auto",
	})
	if err != nil {
		t.Fatalf("missing kubeconfig in auto mode must not error: %v", err)
	}
	for _, pr := range providersNoKC {
		if strings.HasPrefix(pr.Name(), core.K8sSourcePrefix) {
			t.Fatalf("expected no K8s provider when kubeconfig is absent, got %q", pr.Name())
		}
	}

	// 2. Acceptance Criterion #4: remote host WITH kubeconfig -> --dump carries K8s JobSpecs over existing envelope!
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[{"metadata":{"name":"prod"}}]}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/prod/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[{"metadata":{"name":"db-vacuum","namespace":"prod","uid":"u-vac"},"spec":{"schedule":"0 3 * * *","timeZone":"Europe/Berlin","concurrencyPolicy":"Forbid","startingDeadlineSeconds":120}}]}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/prod/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	kcPath := filepath.Join(tmpDir, "kubeconfig")
	kcYAML := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: remote-k8s
clusters:
- name: c1
  cluster:
    server: %s
contexts:
- name: remote-k8s
  context:
    cluster: c1
    user: u1
users:
- name: u1
  user: {}
`, srv.URL)
	if err := os.WriteFile(kcPath, []byte(kcYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	kp, err := NewK8sProvider(kcPath, "auto")
	if err != nil || kp == nil || kp.Name() != "k8s:remote-k8s" {
		t.Fatalf("expected k8s:remote-k8s from kubeconfig, got kp=%v err=%v", kp, err)
	}
	var dumpBuf bytes.Buffer
	if err := core.RunDump(context.Background(), []core.JobProvider{kp}, false, &dumpBuf); err != nil {
		t.Fatalf("core.RunDump with K8sProvider failed: %v", err)
	}
	env, err := core.DecodeDumpEnvelope(dumpBuf.Bytes())
	if err != nil {
		t.Fatalf("core.DecodeDumpEnvelope decoding K8s dump failed: %v", err)
	}
	if len(env.Jobs) != 1 || env.Jobs[0].Namespace != "prod" || env.Jobs[0].ConcurrencyPolicy != "Forbid" || env.Jobs[0].TimeZone != "Europe/Berlin" {
		t.Fatalf("K8s core.JobSpec lost fields over --dump transport: %+v", env.Jobs)
	}

	// 3. Config v2 kube_context persistence, validation, and corrupt-config non-clobber guard.
	// Use a dedicated 0700 subdirectory so group-writable TempDir (e.g. 0770 under umask 0002)
	// does not trigger the intentional S-1 group-writable directory warning (V-1).
	cfgDir := filepath.Join(tmpDir, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.json")
	if err := core.SaveConfigFull(cfgPath, core.ConfigData{
		Overrides:   map[core.JobKey]core.JobOverride{{Source: "k8s:remote-k8s", ID: "prod/db-vacuum"}: {Alias: "Vacuum", HasAlias: true, Color: "#10B981"}},
		KubeContext: "arn:aws:eks:us-east-1:123456789012:cluster/prod",
	}); err != nil {
		t.Fatalf("core.SaveConfigFull with kube_context failed: %v", err)
	}
	loaded, warns, err := core.LoadConfigFull(cfgPath)
	if err != nil || len(warns) != 0 || loaded.KubeContext != "arn:aws:eks:us-east-1:123456789012:cluster/prod" {
		t.Fatalf("core.LoadConfigFull kube_context round-trip failed: data=%+v warns=%v err=%v", loaded, warns, err)
	}
	// Malformed kube_context pauses disk writes without dropping overrides.
	if err := os.WriteFile(cfgPath, []byte(`{"version":2,"overrides":[],"kube_context":["bad"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	app := core.NewAppState(nil, nil)
	app.AttachConfigStore(store)
	if !app.ConfigLoadFailed || !strings.Contains(app.ConfigErr, "kube_context") {
		t.Fatalf("expected ConfigLoadFailed on malformed kube_context, got failed=%v err=%q", app.ConfigLoadFailed, app.ConfigErr)
	}
	// Reject control characters / spaces in kube_context.
	if err := ValidateKubeContext("bad context"); err == nil {
		t.Fatal("expected space in kube_context to be rejected")
	}
	if err := ValidateKubeContext("bad\x1bctx"); err == nil {
		t.Fatal("expected escape char in kube_context to be rejected")
	}
}

type k8sTestStubProvider struct {
	name string
	jobs []core.JobSpec
}

func (s *k8sTestStubProvider) Name() string { return s.name }
func (s *k8sTestStubProvider) ListJobs(ctx context.Context) (core.ProviderResult, error) {
	return core.ProviderResult{Jobs: s.jobs}, nil
}

// Verify ValidateKubeContext JSON marshaling guard on suspended job with next_run.
func TestJobSpecSuspendedCannotCarryNextRunInJSON(t *testing.T) {
	now := time.Now().UTC()
	bad := core.JobSpec{
		SchemaVersion: 1,
		ID:            "ns/susp",
		Source:        "k8s:prod",
		Title:         "susp",
		Suspended:     true,
		NextRun:       &now,
		Schedule:      mustCron(t, "0 1 * * *", "UTC"),
	}
	if _, err := json.Marshal(bad); err == nil {
		t.Fatal("K-3 expected MarshalJSON to reject suspended core.JobSpec with non-nil NextRun")
	}
}

func TestK8sHardeningSEC39_DumpInvalidTZOverflowDeadlineIncompleteJobHistory(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	// 1. K-2 over --dump: invalid-TZ Kubernetes CronJob keeps TimeZone=="" & core.ScheduleNone
	//    across core.BuildDumpEnvelope -> core.EncodeDumpEnvelope -> core.DecodeDumpEnvelope (never stamped with hostTZ).
	invalidTZJob := core.JobSpec{
		SchemaVersion: 1,
		ID:            "ops/bad-tz",
		Source:        "k8s:prod",
		Namespace:     "ops",
		Title:         "bad-tz",
		RawSchedule:   "0 5 * * *",
		TimeZone:      "",
		Schedule:      core.Schedule{Kind: core.ScheduleNone},
	}
	env, err := core.BuildDumpEnvelope(core.ProviderLoadResult{Jobs: []core.JobSpec{invalidTZJob}}, "America/New_York", now)
	if err != nil {
		t.Fatalf("core.BuildDumpEnvelope: %v", err)
	}
	if env.Jobs[0].TimeZone != "" {
		t.Fatalf("K-2 core.BuildDumpEnvelope overwrote unknown K8s timezone with %q", env.Jobs[0].TimeZone)
	}
	blob, err := core.EncodeDumpEnvelope(env)
	if err != nil {
		t.Fatalf("core.EncodeDumpEnvelope: %v", err)
	}
	dec, err := core.DecodeDumpEnvelope(blob)
	if err != nil {
		t.Fatalf("core.DecodeDumpEnvelope: %v", err)
	}
	if dec.Jobs[0].TimeZone != "" {
		t.Fatalf("K-2 core.DecodeDumpEnvelope overwrote unknown K8s timezone with %q", dec.Jobs[0].TimeZone)
	}

	// 2. K-4 overflow guard: huge int64 startingDeadlineSeconds (math.MaxInt64) must NOT overflow
	//    and falsely classify a recent occurrence as deadline-affected.
	hugeDeadline := int64(1<<63 - 1)
	jobHuge := core.JobSpec{
		SchemaVersion:           1,
		ID:                      "ops/huge-deadline",
		Source:                  "k8s:prod",
		Namespace:               "ops",
		Title:                   "huge-deadline",
		StartingDeadlineSeconds: &hugeDeadline,
		TimeZone:                "UTC",
		Schedule:                mustCron(t, "0 9 * * *", "UTC"),
	}
	if jobHuge.IsOccurrenceDeadlineAffected(now.Add(-1*time.Hour), now) {
		t.Fatal("K-4 math.MaxInt64 startingDeadlineSeconds overflowed and falsely marked 1h-old occurrence as deadline-affected")
	}
	smallDeadline := int64(60)
	jobSmall := jobHuge
	jobSmall.StartingDeadlineSeconds = &smallDeadline
	if !jobSmall.HasDeadlineAffectedOccurrenceOnDay(now, now) {
		t.Fatal("K-4 expected 09:00 UTC occurrence to be deadline-affected at 12:00 UTC with 60s deadline")
	}
	if jobSmall.HasDeadlineAffectedOccurrenceOnDay(now.AddDate(0, 0, 1), now) {
		t.Fatal("K-4 future day occurrence must not be marked deadline-affected")
	}

	// 3. K-6/K-10: skipped/unparseable Job in namespace marks HistoryNotCovered=true,
	//    HistoryPruned=false, and core.HistorySummary.Availability=core.HistoryPartial.
	prunedSched := now.Add(-1 * time.Hour)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[{"metadata":{"name":"skew-jobs"}}]}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/skew-jobs/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, fmt.Sprintf(`{
			"apiVersion":"batch/v1","kind":"CronJobList",
			"items":[{"metadata":{"name":"cj1","namespace":"skew-jobs","uid":"u1"},"spec":{"schedule":"0 1 * * *"},"status":{"lastScheduleTime":"%s"}}]
		}`, prunedSched.Format(time.RFC3339)))
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/skew-jobs/jobs", func(w http.ResponseWriter, r *http.Request) {
		// Unparseable / unknown-field Job triggers jSkipped > 0.
		writeK8sJSON(w, http.StatusOK, `{
			"apiVersion":"batch/v1","kind":"JobList",
			"items":[{"metadata":{"name":"cj1-bad","namespace":"skew-jobs"},"spec":{"futureUnknownJobField":123}}]
		}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p, _ := NewK8sProviderFromRESTConfig("skew-jobs-cluster", "default", &rest.Config{Host: srv.URL})
	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("ListJobs: %v", err)
	}
	if len(res.Jobs) != 1 {
		t.Fatalf("expected 1 CronJob, got %d", len(res.Jobs))
	}
	if !res.Jobs[0].HistoryNotCovered || res.Jobs[0].HistoryPruned {
		t.Fatalf("K-6/K-10 skipped Job must mark HistoryNotCovered=true and HistoryPruned=false, got notCovered=%v pruned=%v", res.Jobs[0].HistoryNotCovered, res.Jobs[0].HistoryPruned)
	}
	if res.History == nil || res.History.Availability != core.HistoryPartial {
		t.Fatalf("K-6/K-10 expected core.HistoryPartial when a Job was skipped, got %+v", res.History)
	}

	// 4. SEC-40: extreme time.Unix() span (>MaxInt64 seconds) must NEVER overflow/wrap;
	//    and a namespace with 0 CronJobs + a strictly-skipped Job must report core.HistoryPartial.
	if !jobSmall.IsOccurrenceDeadlineAffected(time.Unix(-1<<62, 0).UTC(), time.Unix(1<<62, 0).UTC()) {
		t.Fatal("SEC-40 extreme time span (>MaxInt64 seconds) wrapped and failed to report missed 60s deadline")
	}
	if !jobHuge.IsOccurrenceDeadlineAffected(time.Unix(-1<<62, 0).UTC(), time.Unix(1<<62, 500).UTC()) {
		t.Fatal("SEC-40 extreme time span exceeding MaxInt64 seconds failed to report missed MaxInt64 deadline")
	}
	muxEmptyCJ := http.NewServeMux()
	muxEmptyCJ.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[{"metadata":{"name":"empty-cj"}}]}`)
	})
	muxEmptyCJ.HandleFunc("/apis/batch/v1/namespaces/empty-cj/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[]}`)
	})
	muxEmptyCJ.HandleFunc("/apis/batch/v1/namespaces/empty-cj/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[{"metadata":{"name":"bad-job","namespace":"empty-cj"},"spec":{"futureUnknownField":1}}]}`)
	})
	srvEmptyCJ := httptest.NewServer(muxEmptyCJ)
	defer srvEmptyCJ.Close()
	pEmptyCJ, _ := NewK8sProviderFromRESTConfig("empty-cj-cluster", "default", &rest.Config{Host: srvEmptyCJ.URL})
	resEmptyCJ, err := pEmptyCJ.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("empty-cj ListJobs: %v", err)
	}
	if resEmptyCJ.History == nil || resEmptyCJ.History.Availability != core.HistoryPartial {
		t.Fatalf("SEC-40 expected core.HistoryPartial when Job was skipped in zero-CronJob namespace, got %+v", resEmptyCJ.History)
	}
	// Equal/future wall-clock timestamps must return false without uint64 underflow.
	if jobSmall.IsOccurrenceDeadlineAffected(now, now) || jobSmall.IsOccurrenceDeadlineAffected(now.Add(10*time.Second), now) {
		t.Fatal("equal or future occurrence must never be marked deadline-affected")
	}
}

func mustCron(t *testing.T, expr, tz string) core.Schedule {
	t.Helper()
	s, err := core.NewCronSchedule(expr, tz)
	if err != nil {
		t.Fatalf("NewCronSchedule(%q, %q): %v", expr, tz, err)
	}
	return s
}

func TestK8sCredentialPluginWarningVisibilityAndStaticTokenClean(t *testing.T) {
	// Fake read-only HTTPS Kubernetes API server (client-go only activates auth/exec plugins on TLS).
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/namespaces":
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"NamespaceList","items":[{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default"}}]}`))
		case "/apis/batch/v1/namespaces/default/cronjobs":
			_, _ = w.Write([]byte(`{"apiVersion":"batch/v1","kind":"CronJobList","items":[]}`))
		case "/apis/batch/v1/namespaces/default/jobs":
			_, _ = w.Write([]byte(`{"apiVersion":"batch/v1","kind":"JobList","items":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()

	// 1. Plain static bearer-token kubeconfig -> ZERO credential-plugin warning.
	plainPath := filepath.Join(dir, "plain.kubeconfig")
	plainYAML := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: plain-ctx
clusters:
- name: c1
  cluster:
    server: %s
    insecure-skip-tls-verify: true
contexts:
- name: plain-ctx
  context:
    cluster: c1
    user: u1
users:
- name: u1
  user:
    token: test-static-token
`, srv.URL)
	if err := os.WriteFile(plainPath, []byte(plainYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	kpPlain, err := NewK8sProvider(plainPath, "plain-ctx")
	if err != nil || kpPlain == nil {
		t.Fatalf("NewK8sProvider(plain) failed: kp=%v err=%v", kpPlain, err)
	}
	plainRes, err := kpPlain.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("kpPlain.ListJobs failed: %v", err)
	}
	for _, w := range plainRes.Warnings {
		if strings.Contains(w, "credential plugin") {
			t.Fatalf("unexpected credential plugin warning on static token kubeconfig: %q", w)
		}
	}

	// 2. Fixture kubeconfig with an exec credential plugin (harmless logging stub on Unix) ->
	// surfaces warning in ListJobs AND RunDump without refusing, and stub executes as expected.
	if runtime.GOOS != "windows" {
		markerFile := filepath.Join(dir, "exec-ran.txt")
		stubExec := filepath.Join(dir, "cred-stub.sh")
		stubBody := fmt.Sprintf(`#!/bin/sh
echo "ran" >> %q
printf '{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"stub-token"}}\n'
`, markerFile)
		if err := os.WriteFile(stubExec, []byte(stubBody), 0o755); err != nil {
			t.Fatal(err)
		}
		execPath := filepath.Join(dir, "exec.kubeconfig")
		execYAML := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: exec-ctx
clusters:
- name: c1
  cluster:
    server: %s
    insecure-skip-tls-verify: true
contexts:
- name: exec-ctx
  context:
    cluster: c1
    user: u-exec
users:
- name: u-exec
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: %s
      interactiveMode: Never
`, srv.URL, stubExec)
		if err := os.WriteFile(execPath, []byte(execYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		kpExec, err := NewK8sProvider(execPath, "exec-ctx")
		if err != nil || kpExec == nil {
			t.Fatalf("NewK8sProvider(exec) failed: kp=%v err=%v", kpExec, err)
		}
		execRes, err := kpExec.ListJobs(context.Background())
		if err != nil {
			t.Fatalf("kpExec.ListJobs failed: %v", err)
		}
		foundWarn := false
		for _, w := range execRes.Warnings {
			if strings.Contains(w, "exec-ctx") && strings.Contains(w, "exec credential plugin") && strings.Contains(w, "cred-stub.sh") {
				foundWarn = true
			}
		}
		if !foundWarn {
			t.Fatalf("expected exec credential plugin warning, got warnings=%v pluginWarning=%q exec=%+v auth=%+v", execRes.Warnings, kpExec.pluginWarning, kpExec.restCfg.ExecProvider, kpExec.restCfg.AuthProvider)
		}
		if _, statErr := os.Stat(markerFile); statErr != nil {
			t.Fatalf("expected exec plugin stub to have executed during API call: %v", statErr)
		}

		// Also verify warning surfaces in headless --dump JSON output.
		var dumpBuf bytes.Buffer
		if err := core.RunDump(context.Background(), []core.JobProvider{kpExec}, false, &dumpBuf); err != nil {
			t.Fatalf("core.RunDump(kpExec) failed: %v", err)
		}
		var env core.DumpEnvelope
		if err := json.Unmarshal(dumpBuf.Bytes(), &env); err != nil {
			t.Fatalf("decode dump failed: %v", err)
		}
		foundInDump := false
		for _, st := range env.Statuses {
			for _, w := range st.Warnings {
				if strings.Contains(w, "exec credential plugin") {
					foundInDump = true
				}
			}
		}
		if !foundInDump {
			t.Fatalf("expected exec credential plugin warning in dump statuses, got %+v", env.Statuses)
		}

		// 3. Host-local BuildProvidersWithOptions without K8sFactory MUST NOT create a K8s provider
		// or execute the kubeconfig exec plugin even when KubeConfigPath points directly at execPath.
		markerHostLocal := filepath.Join(dir, "host-local-should-not-run.txt")
		stubHostLocal := filepath.Join(dir, "host-local-stub.sh")
		if err := os.WriteFile(stubHostLocal, []byte(fmt.Sprintf("#!/bin/sh\necho ran >> %q\n", markerHostLocal)), 0o755); err != nil {
			t.Fatal(err)
		}
		hlKC := filepath.Join(dir, "hl.kubeconfig")
		if err := os.WriteFile(hlKC, []byte(strings.ReplaceAll(execYAML, stubExec, stubHostLocal)), 0o600); err != nil {
			t.Fatal(err)
		}
		provs, err := core.BuildProvidersWithOptions(core.ProviderBuildOptions{
			SystemdScope:   "off",
			KubeConfigPath: hlKC,
			KubeContext:    "exec-ctx",
			DisableOwnJobs: true,
		})
		if err != nil {
			t.Fatalf("BuildProvidersWithOptions(host-local) failed: %v", err)
		}
		for _, pr := range provs {
			if strings.HasPrefix(pr.Name(), core.K8sSourcePrefix) {
				t.Fatalf("host-local BuildProvidersWithOptions unexpectedly created K8s provider %q", pr.Name())
			}
		}
		if _, statErr := os.Stat(markerHostLocal); !os.IsNotExist(statErr) {
			t.Fatalf("host-local BuildProvidersWithOptions executed kubeconfig plugin: statErr=%v", statErr)
		}
	}
}

func TestStep7ExportedK8sCronJobYAMLStrictBatchV1Validity(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS != "windows" {
		_ = os.Chmod(dir, 0o700)
	}
	store, err := core.NewProposalStore(filepath.Join(dir, "proposals.json"))
	if err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "backup-cronjob.yaml")
	prop, err := store.Propose(core.ProposeInput{
		Title:         "Cluster backup",
		Command:       `echo "hello $USER" && /usr/local/bin/snap --tag='daily'`,
		ScheduleKind:  core.ScheduleCron,
		ScheduleExpr:  "15 3 * * 1-5",
		TimeZone:      "America/New_York",
		Target:        core.ExportTargetK8sYAML,
		K8sNamespace:  "ops-prod",
		K8sImage:      "alpine:3.21",
		K8sOutputPath: outPath,
		Proposer:      "mcp:k8s-planner/1.0",
	})
	if err != nil {
		t.Fatalf("Propose(k8s_yaml) failed: %v", err)
	}
	approver, _ := core.NewHumanApprover("cli")
	exported, err := store.ApproveAndExport(context.Background(), approver, prop.ID, prop.ContentHash, core.ExportOptions{
		K8sOutputPath: outPath,
	})
	if err != nil || exported.State != core.ProposalExported {
		t.Fatalf("ApproveAndExport(k8s_yaml) failed: err=%v state=%v", err, exported.State)
	}

	rawYAML, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read exported YAML failed: %v", err)
	}
	jsonBytes, err := k8syaml.ToJSON(rawYAML)
	if err != nil {
		t.Fatalf("k8s YAML->JSON failed: %v\n%s", err, string(rawYAML))
	}
	obj, _, err := k8sStrictCodec.Decode(jsonBytes, &k8sCronJobGVK, &batchv1.CronJob{})
	if err != nil {
		t.Fatalf("strict batch/v1 CronJob decode failed: %v\n%s", err, string(rawYAML))
	}
	cj, ok := obj.(*batchv1.CronJob)
	if !ok {
		t.Fatalf("expected *batchv1.CronJob, got %T", obj)
	}
	if cj.Namespace != "ops-prod" || cj.Name != "crolendar-"+prop.ID {
		t.Fatalf("unexpected CronJob metadata: %s/%s", cj.Namespace, cj.Name)
	}
	if cj.Spec.Schedule != "15 3 * * 1-5" {
		t.Fatalf("unexpected CronJob schedule: %q", cj.Spec.Schedule)
	}
	if cj.Spec.TimeZone == nil || *cj.Spec.TimeZone != "America/New_York" {
		t.Fatalf("unexpected CronJob timeZone: %v", cj.Spec.TimeZone)
	}
	if cj.Spec.StartingDeadlineSeconds == nil || *cj.Spec.StartingDeadlineSeconds != 300 {
		t.Fatalf("unexpected CronJob startingDeadlineSeconds: %v", cj.Spec.StartingDeadlineSeconds)
	}
	if cj.Spec.SuccessfulJobsHistoryLimit == nil || *cj.Spec.SuccessfulJobsHistoryLimit != 3 {
		t.Fatalf("unexpected CronJob successfulJobsHistoryLimit: %v", cj.Spec.SuccessfulJobsHistoryLimit)
	}
	if cj.Spec.FailedJobsHistoryLimit == nil || *cj.Spec.FailedJobsHistoryLimit != 1 {
		t.Fatalf("unexpected CronJob failedJobsHistoryLimit: %v", cj.Spec.FailedJobsHistoryLimit)
	}
	if cj.Spec.JobTemplate.Spec.BackoffLimit == nil || *cj.Spec.JobTemplate.Spec.BackoffLimit != 3 {
		t.Fatalf("unexpected CronJob backoffLimit: %v", cj.Spec.JobTemplate.Spec.BackoffLimit)
	}
	containers := cj.Spec.JobTemplate.Spec.Template.Spec.Containers
	if len(containers) != 1 || containers[0].Image != "alpine:3.21" {
		t.Fatalf("unexpected containers: %+v", containers)
	}
	if len(containers[0].Command) != 3 || containers[0].Command[0] != "/bin/sh" || containers[0].Command[1] != "-c" || containers[0].Command[2] != prop.Command {
		t.Fatalf("unexpected container command: %#v", containers[0].Command)
	}
}

func TestAuditR2_K2_StreamingDecodeAndSpecWarningCapper(t *testing.T) {
	// (a) Streaming decode MUST stop at maxItems without parsing trailing malformed items.
	var sb strings.Builder
	sb.WriteString(`{"apiVersion":"batch/v1","kind":"CronJobList","items":[`)
	for i := 0; i < 5; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(fmt.Sprintf(`{"metadata":{"name":"cj-%d"}}`, i))
	}
	// Item #6 is intentionally invalid JSON; old json.Unmarshal would fail or materialize everything.
	sb.WriteString(`,{INVALID_TRAILING_JSON`)

	page, err := decodeK8sListPageBounded(context.Background(), []byte(sb.String()), "batch/v1", "CronJobList", 5)
	if err != nil {
		t.Fatalf("K2: expected streaming decode to stop cleanly at maxItems=5 before invalid item #6, got err: %v", err)
	}
	if !page.ExceededItemCap || len(page.Items) != 5 {
		t.Fatalf("K2: expected ExceededItemCap=true len=5, got capped=%v len=%d", page.ExceededItemCap, len(page.Items))
	}

	// (b) Streaming decode respects canceled context immediately.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := decodeK8sListPageBounded(cctx, []byte(sb.String()), "batch/v1", "CronJobList", 5); !errors.Is(err, context.Canceled) {
		t.Fatalf("K2: expected context.Canceled from decodeK8sListPageBounded, got: %v", err)
	}

	// (c) Per-CronJob spec warnings inside loadNamespace MUST be capped inline via k8sWarningCapper.
	var cjItems []string
	for i := 0; i < 100; i++ {
		cjItems = append(cjItems, fmt.Sprintf(
			`{"metadata":{"name":"bad-cj-%03d","namespace":"noisy","uid":"u-%03d"},"spec":{"schedule":"invalid-cron-%d"}}`,
			i, i, i,
		))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[{"metadata":{"name":"noisy"}}]}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/noisy/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[`+strings.Join(cjItems, ",")+`]}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/noisy/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p, err := NewK8sProviderFromRESTConfig("k2-noisy", "default", &rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	coreClient, batchClient, err := p.ensureClients()
	if err != nil {
		t.Fatal(err)
	}
	_ = coreClient
	nsRes := p.loadNamespace(context.Background(), batchClient, "noisy", 200, 2, 200, 200, nil, nil, time.Now())
	if len(nsRes.warnings) > maxK8sWarningsInline+1 {
		t.Fatalf("K2: per-CronJob spec warnings bypassed capper: got %d warnings (limit %d+1)", len(nsRes.warnings), maxK8sWarningsInline)
	}
	if !strings.Contains(strings.Join(nsRes.warnings, "\n"), "suppressed") {
		t.Fatalf("K2: expected suppressed-count warning summary, got %d warnings: %v", len(nsRes.warnings), nsRes.warnings)
	}
}

func TestAuditR2_K1_ExactBudgetGlobalJobsCapAndDeterministicSurvivors(t *testing.T) {
	// (a) Exact maxCronJobsTotal with ZERO extra items and ZERO remaining namespaces MUST NOT set Truncated=true.
	t.Run("exact_budget_not_truncated", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
			writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[{"metadata":{"name":"ns-a"}},{"metadata":{"name":"ns-b"}}]}`)
		})
		for _, ns := range []string{"ns-a", "ns-b"} {
			nsName := ns
			mux.HandleFunc("/apis/batch/v1/namespaces/"+nsName+"/cronjobs", func(w http.ResponseWriter, r *http.Request) {
				writeK8sJSON(w, http.StatusOK, fmt.Sprintf(
					`{"apiVersion":"batch/v1","kind":"CronJobList","items":[`+
						`{"metadata":{"name":"cj-1","namespace":%q,"uid":"%s-1"},"spec":{"schedule":"0 1 * * *"}},`+
						`{"metadata":{"name":"cj-2","namespace":%q,"uid":"%s-2"},"spec":{"schedule":"0 2 * * *"}}`+
						`]}`, nsName, nsName, nsName, nsName))
			})
			mux.HandleFunc("/apis/batch/v1/namespaces/"+nsName+"/jobs", func(w http.ResponseWriter, r *http.Request) {
				writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
			})
		}
		srv := httptest.NewServer(mux)
		defer srv.Close()

		p, _ := NewK8sProviderFromRESTConfig("exact-cap", "default", &rest.Config{Host: srv.URL})
		p.maxCronJobsTotal = 4
		res, err := p.ListJobs(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Jobs) != 4 {
			t.Fatalf("K1: expected 4 CronJobs, got %d", len(res.Jobs))
		}
		if res.History != nil && res.History.Truncated {
			t.Fatalf("K1: exact budget hit with zero extra CronJobs falsely reported Truncated=true (warnings=%v)", res.Warnings)
		}
	})

	// (b) Sparse-CronJob cluster MUST respect global Jobs budget across namespaces.
	t.Run("global_jobs_budget", func(t *testing.T) {
		mux := http.NewServeMux()
		nsNames := []string{"ns-1", "ns-2", "ns-3", "ns-4", "ns-5"}
		var nsItems []string
		for _, n := range nsNames {
			nsItems = append(nsItems, fmt.Sprintf(`{"metadata":{"name":%q}}`, n))
		}
		mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
			writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[`+strings.Join(nsItems, ",")+`]}`)
		})
		for _, n := range nsNames {
			nsName := n
			mux.HandleFunc("/apis/batch/v1/namespaces/"+nsName+"/cronjobs", func(w http.ResponseWriter, r *http.Request) {
				writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[]}`)
			})
			mux.HandleFunc("/apis/batch/v1/namespaces/"+nsName+"/jobs", func(w http.ResponseWriter, r *http.Request) {
				writeK8sJSON(w, http.StatusOK, fmt.Sprintf(
					`{"apiVersion":"batch/v1","kind":"JobList","items":[`+
						`{"metadata":{"name":"j1","namespace":%q,"creationTimestamp":"2026-01-01T00:00:00Z"}},`+
						`{"metadata":{"name":"j2","namespace":%q,"creationTimestamp":"2026-01-01T00:00:00Z"}},`+
						`{"metadata":{"name":"j3","namespace":%q,"creationTimestamp":"2026-01-01T00:00:00Z"}}`+
						`]}`, nsName, nsName, nsName))
			})
		}
		srv := httptest.NewServer(mux)
		defer srv.Close()

		p, _ := NewK8sProviderFromRESTConfig("jobs-cap", "default", &rest.Config{Host: srv.URL})
		p.workers = 1
		p.maxJobsTotal = 5
		res, err := p.ListJobs(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if res.History == nil || !res.History.Truncated {
			t.Fatalf("K1: expected Truncated=true when global Jobs cap is hit, got %+v", res.History)
		}
		if res.History.UnattributedRuns != 5 {
			t.Fatalf("K1: global Jobs cap mismatch: loaded %d stray Jobs (want exact 5)", res.History.UnattributedRuns)
		}
		if !strings.Contains(strings.Join(res.Warnings, "\n"), "global Job history cap") {
			t.Fatalf("K1: expected global Job history cap warning, got %v", res.Warnings)
		}
	})

	// (c) Deterministic survivor selection across repeated runs even with skewed latencies.
	t.Run("deterministic_survivors", func(t *testing.T) {
		nsNames := []string{"ns-01", "ns-02", "ns-03", "ns-04", "ns-05", "ns-06"}
		var nsItems []string
		for _, n := range nsNames {
			nsItems = append(nsItems, fmt.Sprintf(`{"metadata":{"name":%q}}`, n))
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
			writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[`+strings.Join(nsItems, ",")+`]}`)
		})
		for idx, n := range nsNames {
			nsName := n
			delay := time.Duration(len(nsNames)-idx) * 2 * time.Millisecond // deliberately slow earlier namespaces
			mux.HandleFunc("/apis/batch/v1/namespaces/"+nsName+"/cronjobs", func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(delay)
				writeK8sJSON(w, http.StatusOK, fmt.Sprintf(
					`{"apiVersion":"batch/v1","kind":"CronJobList","items":[{"metadata":{"name":"cj","namespace":%q,"uid":"u-%s"},"spec":{"schedule":"0 1 * * *"}}]}`,
					nsName, nsName))
			})
			mux.HandleFunc("/apis/batch/v1/namespaces/"+nsName+"/jobs", func(w http.ResponseWriter, r *http.Request) {
				writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
			})
		}
		srv := httptest.NewServer(mux)
		defer srv.Close()

		p, _ := NewK8sProviderFromRESTConfig("det-cap", "default", &rest.Config{Host: srv.URL})
		p.maxCronJobsTotal = 3
		p.workers = 4
		wantIDs := []string{"ns-01/cj", "ns-02/cj", "ns-03/cj"}
		for run := 0; run < 4; run++ {
			res, err := p.ListJobs(context.Background())
			if err != nil {
				t.Fatalf("run %d: %v", run, err)
			}
			var got []string
			for _, j := range res.Jobs {
				got = append(got, j.ID)
			}
			if strings.Join(got, ",") != strings.Join(wantIDs, ",") {
				t.Fatalf("K1 run %d: nondeterministic survivors got=%v want=%v", run, got, wantIDs)
			}
		}
	})

	// (d) Concurrent wave (workers = 4) MUST enforce global Jobs budget across all
	// concurrent workers (old code fetched 4 * 5 = 20 > 7) AND preserve warnings.
	t.Run("concurrent_wave_jobs_budget_workers_gt_1", func(t *testing.T) {
		nsNames := []string{"ns-01", "ns-02", "ns-03", "ns-04", "ns-05", "ns-06", "ns-07", "ns-08"}
		var nsItems []string
		for _, n := range nsNames {
			nsItems = append(nsItems, fmt.Sprintf(`{"metadata":{"name":%q}}`, n))
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
			writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[`+strings.Join(nsItems, ",")+`]}`)
		})
		for _, n := range nsNames {
			nsName := n
			mux.HandleFunc("/apis/batch/v1/namespaces/"+nsName+"/cronjobs", func(w http.ResponseWriter, r *http.Request) {
				writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[]}`)
			})
			mux.HandleFunc("/apis/batch/v1/namespaces/"+nsName+"/jobs", func(w http.ResponseWriter, r *http.Request) {
				var jobItems []string
				for j := 0; j < 5; j++ {
					jobItems = append(jobItems, fmt.Sprintf(`{"metadata":{"name":"j-%d","namespace":%q,"creationTimestamp":"2026-01-01T00:00:00Z"}}`, j, nsName))
				}
				writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[`+strings.Join(jobItems, ",")+`]}`)
			})
		}
		srv := httptest.NewServer(mux)
		defer srv.Close()

		p, _ := NewK8sProviderFromRESTConfig("concurrent-jobs-cap", "default", &rest.Config{Host: srv.URL})
		p.workers = 4
		p.maxJobsTotal = 7
		res, err := p.ListJobs(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if res.History == nil || !res.History.Truncated {
			t.Fatalf("K1 (workers=4): expected Truncated=true when global Jobs cap hit, got %+v", res.History)
		}
		if res.History.UnattributedRuns != 7 {
			t.Fatalf("K1 (workers=4): concurrent wave Jobs budget mismatch: got %d (want exact 7)", res.History.UnattributedRuns)
		}
	})

	// (e) Streaming decoder rejects excessive nesting depth in unknown fields and oversized continue tokens.
	t.Run("k2_skip_depth_and_continue_bounds", func(t *testing.T) {
		deep := `{"apiVersion":"v1","kind":"NamespaceList","extra":` + strings.Repeat("[", 70) + strings.Repeat("]", 70) + `,"items":[]}`
		if _, err := decodeK8sListPageBounded(context.Background(), []byte(deep), "v1", "NamespaceList", 10); err == nil {
			t.Fatal("K2: expected excessive nesting depth in unknown field to fail")
		}
		hugeCont := `{"apiVersion":"v1","kind":"NamespaceList","metadata":{"continue":"` + strings.Repeat("c", maxK8sContinueBytes+10) + `"},"items":[]}`
		pg, err := decodeK8sListPageBounded(context.Background(), []byte(hugeCont), "v1", "NamespaceList", 10)
		if err != nil || !pg.ExceededItemCap || pg.Continue != "" {
			t.Fatalf("K2: expected oversized continue token to stop cleanly with ExceededItemCap=true, got pg=%+v err=%v", pg, err)
		}
	})
}

func TestAuditR4_K1_ExactBudgetHonesty(t *testing.T) {
	// (a) CronJob budget fills cleanly at wave boundary with unscanned empty namespaces:
	// MUST NOT set Truncated=true unless a trailing namespace actually contains a CronJob.
	t.Run("cronjobs_wave_boundary_exact_vs_overflow", func(t *testing.T) {
		nsNames := []string{"ns-01", "ns-02", "ns-03", "ns-04", "ns-05", "ns-06"}
		var nsItems []string
		for _, n := range nsNames {
			nsItems = append(nsItems, fmt.Sprintf(`{"metadata":{"name":%q}}`, n))
		}
		var ns05HasCJ atomic.Bool
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
			writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[`+strings.Join(nsItems, ",")+`]}`)
		})
		for _, n := range nsNames {
			nsName := n
			mux.HandleFunc("/apis/batch/v1/namespaces/"+nsName+"/cronjobs", func(w http.ResponseWriter, r *http.Request) {
				switch {
				case nsName == "ns-01" || nsName == "ns-02":
					writeK8sJSON(w, http.StatusOK, fmt.Sprintf(
						`{"apiVersion":"batch/v1","kind":"CronJobList","items":[`+
							`{"metadata":{"name":"cj-1","namespace":%q,"uid":"%s-1"},"spec":{"schedule":"0 1 * * *"}},`+
							`{"metadata":{"name":"cj-2","namespace":%q,"uid":"%s-2"},"spec":{"schedule":"0 2 * * *"}}`+
							`]}`, nsName, nsName, nsName, nsName))
				case nsName == "ns-05" && ns05HasCJ.Load():
					writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[{"metadata":{"name":"cj-extra","namespace":"ns-05","uid":"ns-05-1"},"spec":{"schedule":"0 3 * * *"}}]}`)
				default:
					writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[]}`)
				}
			})
			mux.HandleFunc("/apis/batch/v1/namespaces/"+nsName+"/jobs", func(w http.ResponseWriter, r *http.Request) {
				writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
			})
		}
		srv := httptest.NewServer(mux)
		defer srv.Close()

		p, err := NewK8sProviderFromRESTConfig("wave-exact", "default", &rest.Config{Host: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		p.workers = 2
		p.maxCronJobsTotal = 4

		// Exact 4 CronJobs in wave 1, ns-03..ns-06 empty -> MUST NOT claim Truncated.
		resExact, err := p.ListJobs(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(resExact.Jobs) != 4 {
			t.Fatalf("K1: expected exact 4 CronJobs, got %d", len(resExact.Jobs))
		}
		if resExact.History != nil && resExact.History.Truncated {
			t.Fatalf("K1: exact wave-boundary CronJob budget with empty trailing namespaces falsely reported Truncated=true (warnings=%v)", resExact.Warnings)
		}

		// Add 1 CronJob in ns-05 -> MUST detect overflow via probe and report Truncated=true.
		ns05HasCJ.Store(true)
		resOver, err := p.ListJobs(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(resOver.Jobs) != 4 {
			t.Fatalf("K1: expected capped 4 CronJobs on overflow, got %d", len(resOver.Jobs))
		}
		if resOver.History == nil || !resOver.History.Truncated {
			t.Fatalf("K1: expected Truncated=true when trailing ns-05 contains an extra CronJob, got %+v", resOver.History)
		}
	})

	// (b) Exact Jobs budget with empty continue page + empty trailing namespaces (both
	// empty-CJ and non-empty-CJ namespaces under workers=4): MUST stay deterministic
	// and NOT claim Truncated=true unless an extra Job actually exists.
	t.Run("jobs_exact_budget_empty_continue_and_trailing_ns", func(t *testing.T) {
		nsNames := []string{"ns-01", "ns-02", "ns-03", "ns-04"}
		var nsItems []string
		for _, n := range nsNames {
			nsItems = append(nsItems, fmt.Sprintf(`{"metadata":{"name":%q}}`, n))
		}
		var page2HasJob atomic.Bool
		var ns03HasJob atomic.Bool
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
			writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[`+strings.Join(nsItems, ",")+`]}`)
		})
		for _, n := range nsNames {
			nsName := n
			mux.HandleFunc("/apis/batch/v1/namespaces/"+nsName+"/cronjobs", func(w http.ResponseWriter, r *http.Request) {
				if nsName == "ns-02" {
					// Include a CronJob in ns-02 so the len(cronJobs) > 0 branch is exercised too.
					time.Sleep(15 * time.Millisecond)
					writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[{"metadata":{"name":"cj-2","namespace":"ns-02","uid":"u-ns02"},"spec":{"schedule":"0 4 * * *"}}]}`)
					return
				}
				if nsName != "ns-01" {
					// Delay siblings so ns-01 reliably drains remainingJobs to 0 first.
					time.Sleep(15 * time.Millisecond)
				}
				writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[]}`)
			})
			mux.HandleFunc("/apis/batch/v1/namespaces/"+nsName+"/jobs", func(w http.ResponseWriter, r *http.Request) {
				switch nsName {
				case "ns-01":
					if r.URL.Query().Get("continue") == "" {
						var items []string
						for i := 0; i < 5; i++ {
							items = append(items, fmt.Sprintf(`{"metadata":{"name":"j-%d","namespace":"ns-01","creationTimestamp":"2026-01-01T00:00:00Z"}}`, i))
						}
						writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","metadata":{"continue":"p2"},"items":[`+strings.Join(items, ",")+`]}`)
						return
					}
					if page2HasJob.Load() {
						writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[{"metadata":{"name":"j-extra-p2","namespace":"ns-01","creationTimestamp":"2026-01-01T00:00:00Z"}}]}`)
						return
					}
					writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
				case "ns-03":
					if ns03HasJob.Load() {
						writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[{"metadata":{"name":"j-extra-ns3","namespace":"ns-03","creationTimestamp":"2026-01-01T00:00:00Z"}}]}`)
						return
					}
					writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
				default:
					writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
				}
			})
		}
		srv := httptest.NewServer(mux)
		defer srv.Close()

		p, err := NewK8sProviderFromRESTConfig("jobs-exact", "default", &rest.Config{Host: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		p.workers = 4
		p.maxJobsTotal = 5

		// 1. Exact 5 Jobs on ns-01 page 1, empty page 2, empty ns-02..ns-04 -> Truncated MUST be false.
		for run := 0; run < 3; run++ {
			res, err := p.ListJobs(context.Background())
			if err != nil {
				t.Fatalf("run %d: %v", run, err)
			}
			if res.History == nil || res.History.UnattributedRuns != 5 {
				t.Fatalf("K1 run %d: expected exact 5 UnattributedRuns, got %+v", run, res.History)
			}
			if res.History.Truncated {
				t.Fatalf("K1 run %d: exact Jobs budget with empty continue page & empty trailing namespaces falsely set Truncated=true (warnings=%v)", run, res.Warnings)
			}
		}

		// 2. Real Job on ns-01 page 2 -> Truncated MUST be true and total still exact 5.
		page2HasJob.Store(true)
		resP2, err := p.ListJobs(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if resP2.History == nil || resP2.History.UnattributedRuns != 5 || !resP2.History.Truncated {
			t.Fatalf("K1: expected exact 5 Jobs + Truncated=true when page 2 has an extra Job, got %+v", resP2.History)
		}

		// 3. Empty page 2, real Job in trailing ns-03 -> Truncated MUST be true and total still exact 5.
		page2HasJob.Store(false)
		ns03HasJob.Store(true)
		resNS3, err := p.ListJobs(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if resNS3.History == nil || resNS3.History.UnattributedRuns != 5 || !resNS3.History.Truncated {
			t.Fatalf("K1: expected exact 5 Jobs + Truncated=true when trailing ns-03 has an extra Job, got %+v", resNS3.History)
		}
	})

	// (c) Single-namespace CronJob pagination where page 1 fills exact maxCronJobsTotal
	// with a continue token pointing to an empty page 2 MUST NOT report Truncated=true.
	t.Run("cronjobs_exact_budget_empty_continue_page", func(t *testing.T) {
		var p2HasCJ atomic.Bool
		mux := http.NewServeMux()
		mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
			writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[{"metadata":{"name":"ns-only"}}]}`)
		})
		mux.HandleFunc("/apis/batch/v1/namespaces/ns-only/cronjobs", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("continue") == "" {
				writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","metadata":{"continue":"p2"},"items":[`+
					`{"metadata":{"name":"cj-1","namespace":"ns-only","uid":"u1"},"spec":{"schedule":"0 1 * * *"}},`+
					`{"metadata":{"name":"cj-2","namespace":"ns-only","uid":"u2"},"spec":{"schedule":"0 2 * * *"}}]}`)
				return
			}
			if p2HasCJ.Load() {
				writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[{"metadata":{"name":"cj-3","namespace":"ns-only","uid":"u3"},"spec":{"schedule":"0 3 * * *"}}]}`)
				return
			}
			writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[]}`)
		})
		mux.HandleFunc("/apis/batch/v1/namespaces/ns-only/jobs", func(w http.ResponseWriter, r *http.Request) {
			writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()

		p, err := NewK8sProviderFromRESTConfig("cj-cont-exact", "default", &rest.Config{Host: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		p.maxCronJobsTotal = 2

		resEmpty, err := p.ListJobs(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(resEmpty.Jobs) != 2 || (resEmpty.History != nil && resEmpty.History.Truncated) {
			t.Fatalf("K1: exact CronJob budget with empty continue page falsely set Truncated=true: jobs=%d hist=%+v", len(resEmpty.Jobs), resEmpty.History)
		}

		p2HasCJ.Store(true)
		resMore, err := p.ListJobs(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(resMore.Jobs) != 2 || resMore.History == nil || !resMore.History.Truncated {
			t.Fatalf("K1: expected capped 2 CronJobs + Truncated=true when page 2 has an extra CronJob, got jobs=%d hist=%+v", len(resMore.Jobs), resMore.History)
		}
	})
}

func TestPreV030_K8sWarningHandlerAndInsecureTLSWarning(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Warning", `299 - "batch/v1beta1 deprecated \x1b[31mINJECT\x1b[0m"`)
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[{"metadata":{"name":"ns-a"}}]}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/ns-a/cronjobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[]}`)
	})
	mux.HandleFunc("/apis/batch/v1/namespaces/ns-a/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := &rest.Config{
		Host:            srv.URL,
		TLSClientConfig: rest.TLSClientConfig{Insecure: true},
	}
	kp, err := NewK8sProviderFromRESTConfig("insecure-ctx", "ns-a", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if kp.restCfg.WarningHandler == nil {
		t.Fatal("expected non-nil sanitizing WarningHandler on K8sProvider restCfg")
	}

	// Also verify ResolveKubeConfig sets a non-nil WarningHandler so client-go never falls back to klog stderr.
	kcPath := filepath.Join(t.TempDir(), "kubeconfig")
	kcBody := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: test-ctx
clusters:
- name: c1
  cluster:
    server: %s
    insecure-skip-tls-verify: true
contexts:
- name: test-ctx
  context:
    cluster: c1
    user: u1
users:
- name: u1
  user:
    token: test-token
`, srv.URL)
	if err := os.WriteFile(kcPath, []byte(kcBody), 0o600); err != nil {
		t.Fatal(err)
	}
	resolvedCfg, _, _, ok, err := ResolveKubeConfig(kcPath, "test-ctx")
	if err != nil || !ok || resolvedCfg == nil || resolvedCfg.WarningHandler == nil {
		t.Fatalf("expected ResolveKubeConfig to set non-nil WarningHandler, ok=%v err=%v cfg=%+v", ok, err, resolvedCfg)
	}

	res, err := kp.ListJobs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(res.Warnings, "\n")
	if !strings.Contains(joined, "insecure-skip-tls-verify=true") {
		t.Fatalf("expected insecure-skip-tls-verify warning in ProviderResult.Warnings, got %v", res.Warnings)
	}
	if !strings.Contains(joined, "API warning (299)") || strings.Contains(joined, "\x1b") {
		t.Fatalf("expected sanitized API Warning header captured in ProviderResult.Warnings without raw escapes, got %v", res.Warnings)
	}
}

func TestPreV030_K1_ExactBudgetProbeFailureAndVersionMismatchNotFalseClean(t *testing.T) {
	for _, tc := range []struct {
		name      string
		nsBStatus int
		nsBBody   string
	}{
		{
			name:      "probe_403_forbidden",
			nsBStatus: http.StatusForbidden,
			nsBBody:   `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403}`,
		},
		{
			name:      "probe_version_kind_mismatch",
			nsBStatus: http.StatusOK,
			nsBBody:   `{"apiVersion":"batch/v1beta1","kind":"CronJobList","items":[]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
				writeK8sJSON(w, http.StatusOK, `{"apiVersion":"v1","kind":"NamespaceList","items":[{"metadata":{"name":"ns-a"}},{"metadata":{"name":"ns-b"}}]}`)
			})
			mux.HandleFunc("/apis/batch/v1/namespaces/ns-a/cronjobs", func(w http.ResponseWriter, r *http.Request) {
				writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[{"metadata":{"name":"cj-1","namespace":"ns-a","uid":"u1"},"spec":{"schedule":"0 1 * * *"}}]}`)
			})
			mux.HandleFunc("/apis/batch/v1/namespaces/ns-a/jobs", func(w http.ResponseWriter, r *http.Request) {
				writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
			})
			mux.HandleFunc("/apis/batch/v1/namespaces/ns-b/cronjobs", func(w http.ResponseWriter, r *http.Request) {
				writeK8sJSON(w, tc.nsBStatus, tc.nsBBody)
			})
			mux.HandleFunc("/apis/batch/v1/namespaces/ns-b/jobs", func(w http.ResponseWriter, r *http.Request) {
				writeK8sJSON(w, http.StatusOK, `{"apiVersion":"batch/v1","kind":"JobList","items":[]}`)
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			p, err := NewK8sProviderFromRESTConfig("probe-fail", "ns-a", &rest.Config{Host: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			p.workers = 1
			p.maxCronJobsTotal = 1

			res, err := p.ListJobs(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if res.History == nil || !res.History.Truncated {
				t.Fatalf("K1 (%s): expected Truncated=true when exact-budget probe could not verify ns-b empty, got hist=%+v warnings=%v", tc.name, res.History, res.Warnings)
			}
			if !strings.Contains(strings.Join(res.Warnings, "\n"), "could not verify") {
				t.Fatalf("K1 (%s): expected explicit unverified-namespace warning, got %v", tc.name, res.Warnings)
			}
		})
	}
}

func TestTrimReaper_MinimalSchemeStatusErrorAndStrictDecode(t *testing.T) {
	// 1. Verify metav1.Status decoding over HTTP produces typed apierrors for
	// both coreClient (/api/v1) and batchClient (/apis/batch/v1).
	for _, tc := range []struct {
		name     string
		code     int
		reason   string
		checkErr func(error) bool
	}{
		{name: "401_unauthorized", code: http.StatusUnauthorized, reason: "Unauthorized", checkErr: apierrors.IsUnauthorized},
		{name: "403_forbidden", code: http.StatusForbidden, reason: "Forbidden", checkErr: apierrors.IsForbidden},
		{name: "404_not_found", code: http.StatusNotFound, reason: "NotFound", checkErr: apierrors.IsNotFound},
		{name: "500_internal", code: http.StatusInternalServerError, reason: "InternalError", checkErr: apierrors.IsInternalError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statusBody := fmt.Sprintf(`{"kind":"Status","apiVersion":"v1","status":"Failure","message":"denied","reason":%q,"code":%d}`, tc.reason, tc.code)
			mux := http.NewServeMux()
			mux.HandleFunc("/api/v1/namespaces", func(w http.ResponseWriter, r *http.Request) {
				writeK8sJSON(w, tc.code, statusBody)
			})
			mux.HandleFunc("/apis/batch/v1/namespaces/prod/cronjobs", func(w http.ResponseWriter, r *http.Request) {
				writeK8sJSON(w, tc.code, statusBody)
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			p, err := NewK8sProviderFromRESTConfig("trim-status", "prod", &rest.Config{Host: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			coreClient, batchClient, err := p.ensureClients()
			if err != nil {
				t.Fatalf("ensureClients: %v", err)
			}

			_, coreErr := streamK8sListPage(context.Background(), coreClient, "", "namespaces", 10, "", "v1", "NamespaceList", 100)
			if coreErr == nil || !tc.checkErr(coreErr) {
				t.Fatalf("coreClient expected %s apierror, got: %v", tc.reason, coreErr)
			}
			_, batchErr := streamK8sListPage(context.Background(), batchClient, "prod", "cronjobs", 10, "", "batch/v1", "CronJobList", 100)
			if batchErr == nil || !tc.checkErr(batchErr) {
				t.Fatalf("batchClient expected %s apierror, got: %v", tc.reason, batchErr)
			}
		})
	}

	// 2. Verify k8sStrictCodec still accepts valid batch/v1 CronJob and Job objects
	// and rejects unknown/typo fields in strict mode.
	t.Run("strict_decode", func(t *testing.T) {
		validCJ := []byte(`{"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"nightly","namespace":"prod","uid":"u1"},"spec":{"schedule":"0 2 * * *"}}`)
		cj, warn, ok := decodeStrictCronJob(validCJ, "prod")
		if !ok || warn != "" || cj.Name != "nightly" || cj.Schedule != "0 2 * * *" {
			t.Fatalf("expected valid CronJob decode, got cj=%+v warn=%q ok=%v", cj, warn, ok)
		}

		typoCJ := []byte(`{"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"typo","namespace":"prod","uid":"u2"},"spec":{"schedul":"0 2 * * *"}}`)
		if _, _, ok := decodeStrictCronJob(typoCJ, "prod"); ok {
			t.Fatal("expected strict decode to reject unknown field spec.schedul")
		}

		validJob := []byte(`{"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"nightly-1","namespace":"prod","uid":"j1"},"status":{"succeeded":1}}`)
		j, jWarn, jOk := decodeStrictJob(validJob, "prod")
		if !jOk || jWarn != "" || j.Name != "nightly-1" {
			t.Fatalf("expected valid Job decode, got job=%+v warn=%q ok=%v", j, jWarn, jOk)
		}
	})

	// 3. Verify nil config and invalid burst fail cleanly.
	t.Run("config_validation", func(t *testing.T) {
		if _, _, err := buildK8sRESTClients(nil); err == nil {
			t.Fatal("expected error for nil rest.Config")
		}
		if _, _, err := buildK8sRESTClients(&rest.Config{Host: "http://127.0.0.1:1", QPS: 10, Burst: 0}); err == nil {
			t.Fatal("expected error when QPS > 0 with Burst <= 0")
		}
	})
}

func TestAuditFix_R1_IsolatedXDGInK8sTests(t *testing.T) {
	xdg := os.Getenv("XDG_CONFIG_HOME")
	if xdg == "" || !strings.Contains(filepath.Base(xdg), "crolendar-k8s-test-xdg-") {
		t.Fatalf("R-1: expected TestMain to unconditionally isolate XDG_CONFIG_HOME, got %q", xdg)
	}
	// Exercise malformed config.write_paused WITHOUT calling t.Setenv (the path
	// in internal/k8s that previously wrote into the developer's real audit sink).
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "bad_config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"version":2,"kube_context":123}`), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := core.NewConfigStore(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	app := core.NewAppState(nil, nil)
	app.AttachConfigStore(store)
	if !app.ConfigLoadFailed {
		t.Fatal("expected ConfigLoadFailed for malformed kube_context")
	}
	auditPath, err := core.ResolveSecurityAuditPath("")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(filepath.Clean(auditPath), filepath.Clean(xdg)+string(filepath.Separator)) {
		t.Fatalf("R-1: audit path %q escaped isolated XDG dir %q", auditPath, xdg)
	}
	if _, err := os.Stat(auditPath); err != nil {
		t.Fatalf("R-1: expected config.write_paused inside isolated temp XDG %s: %v", auditPath, err)
	}
}

func TestPhase5_Item4_K8sPreUseScopeInspectConfirmGateMultiFileAndCanaries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell exec credential plugin stub is unix-specific")
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := strings.TrimPrefix(r.URL.Path, "/subpath")
		switch p {
		case "/api/v1/namespaces":
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"NamespaceList","items":[{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"batch-ops"}}]}`))
		case "/apis/batch/v1/namespaces/batch-ops/cronjobs":
			_, _ = w.Write([]byte(`{"apiVersion":"batch/v1","kind":"CronJobList","items":[]}`))
		case "/apis/batch/v1/namespaces/batch-ops/jobs":
			_, _ = w.Write([]byte(`{"apiVersion":"batch/v1","kind":"JobList","items":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	markerFile := filepath.Join(dir, "preuse-exec.marker")
	stubExec := filepath.Join(dir, "exec-probe.sh")
	stubBody := fmt.Sprintf(`#!/bin/sh
echo "ran" >> %q
printf '{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"stub-tok"}}\n'
`, markerFile)
	if err := os.WriteFile(stubExec, []byte(stubBody), 0o755); err != nil {
		t.Fatal(err)
	}

	// Build a second kubeconfig with embedded server URL userinfo/query credentials
	// to prove InspectKubeScope strips userinfo/path/query/fragment without ever dialing.
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	credServerURL := fmt.Sprintf("https://ghp_SrvUserCanary111:sk-SrvPassCanary222@%s/subpath?token=ghp_SrvQCanary333", u.Host)
	credKCPath := filepath.Join(dir, "userinfo.kubeconfig")
	if err := os.WriteFile(credKCPath, []byte(fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: cred-ctx
clusters:
- name: c-cred
  cluster:
    server: %s
contexts:
- name: cred-ctx
  context:
    cluster: c-cred
    user: u-cred
users:
- name: u-cred
  user:
    token: ghp_StaticTokCanary000
`, credServerURL)), 0o600); err != nil {
		t.Fatal(err)
	}
	credNotice, credAvail, credErr := InspectKubeScope(credKCPath, "cred-ctx")
	if credErr != nil || !credAvail {
		t.Fatalf("InspectKubeScope(userinfo) failed: avail=%v err=%v", credAvail, credErr)
	}
	credWarn := credNotice.WarningText()
	if !strings.Contains(credWarn, "https://"+u.Host) {
		t.Fatalf("expected stripped server host https://%s in warning, got: %s", u.Host, credWarn)
	}
	for _, canary := range []string{"SrvUserCanary111", "SrvPassCanary222", "SrvQCanary333", "StaticTokCanary000", "subpath"} {
		if strings.Contains(credWarn, canary) {
			t.Fatalf("PreUseScopeWarning(userinfo) leaked %q: %s", canary, credWarn)
		}
	}

	kcPath := filepath.Join(dir, "exec.kubeconfig")
	kcYAML := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: prod-exec
clusters:
- name: c-prod
  cluster:
    server: %s
    insecure-skip-tls-verify: true
contexts:
- name: prod-exec
  context:
    cluster: c-prod
    user: ops-user
    namespace: batch-ops
users:
- name: ops-user
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: %s
      interactiveMode: Never
      args:
      - "ghp_ArgPrefCanary444"
      - "com.example.sk-ArgEmbCanary555"
      - "curl token ghp_ArgSpcCanary666"
      - "password=ghp_ArgKVCanary777"
      env:
      - name: API_KEY
        value: "ghp_EnvCanary888"
`, srv.URL, stubExec)
	if err := os.WriteFile(kcPath, []byte(kcYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. InspectKubeScope + NewK8sProvider + PreUseScopeWarning MUST NOT execute the exec plugin.
	notice, avail, err := InspectKubeScope(kcPath, "prod-exec")
	if err != nil || !avail {
		t.Fatalf("InspectKubeScope failed: avail=%v err=%v", avail, err)
	}
	if _, statErr := os.Stat(markerFile); statErr == nil {
		t.Fatal("InspectKubeScope executed exec credential plugin")
	}
	warnText := notice.WarningText()
	for _, want := range []string{"prod-exec", u.Host, "ops-user", "exec plugin (exec-probe.sh)", "batch/v1", "namespace", "insecure-skip-tls-verify=true"} {
		if !strings.Contains(warnText, want) {
			t.Fatalf("PreUseScopeWarning missing %q: %s", want, warnText)
		}
	}
	for _, canary := range []string{
		"SrvUserCanary111", "SrvPassCanary222", "SrvQCanary333",
		"ArgPrefCanary444", "ArgEmbCanary555", "ArgSpcCanary666", "ArgKVCanary777", "EnvCanary888",
	} {
		if strings.Contains(warnText, canary) {
			t.Fatalf("PreUseScopeWarning leaked canary %q: %s", canary, warnText)
		}
	}

	kp, err := NewK8sProvider(kcPath, "prod-exec")
	if err != nil || kp == nil {
		t.Fatalf("NewK8sProvider failed: kp=%v err=%v", kp, err)
	}
	kp.SetRequirePreUseConfirm(true)
	if !kp.NeedsPreUseConfirm() {
		t.Fatal("expected NeedsPreUseConfirm=true before ConfirmPreUse")
	}
	pausedRes, err := kp.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("unconfirmed ListJobs returned unexpected error: %v", err)
	}
	if _, statErr := os.Stat(markerFile); statErr == nil {
		t.Fatal("unconfirmed ListJobs executed exec credential plugin")
	}
	if len(pausedRes.Warnings) < 2 || !strings.Contains(strings.Join(pausedRes.Warnings, "\n"), "exec-probe.sh") {
		t.Fatalf("expected pre-use scope + paused warnings, got %v", pausedRes.Warnings)
	}

	// Only AFTER ConfirmPreUse + explicit ListJobs may the exec plugin marker appear.
	kp.ConfirmPreUse()
	if kp.NeedsPreUseConfirm() {
		t.Fatal("expected NeedsPreUseConfirm=false after ConfirmPreUse")
	}
	fetchedRes, err := kp.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("confirmed ListJobs failed: %v", err)
	}
	if _, statErr := os.Stat(markerFile); statErr != nil {
		t.Fatalf("expected exec plugin marker after explicit confirmed fetch: %v", statErr)
	}
	joinedFetched := strings.Join(fetchedRes.Warnings, "\n")
	if !strings.Contains(joinedFetched, "k8s pre-use scope") || !strings.Contains(joinedFetched, "exec credential plugin") {
		t.Fatalf("expected additive pre-use + existing plugin warnings after fetch, got %v", fetchedRes.Warnings)
	}

	// 2. Multi-file KUBECONFIG merge, auth-provider variant, off/auto/missing modes, and bounded file-list cap.
	kc1 := filepath.Join(dir, "part1.kubeconfig")
	kc2 := filepath.Join(dir, "part2.kubeconfig")
	if err := os.WriteFile(kc1, []byte(`apiVersion: v1
kind: Config
current-context: oidc-ctx
clusters:
- name: c-oidc
  cluster:
    server: https://cluster.example.internal:6443
contexts:
- name: oidc-ctx
  context:
    cluster: c-oidc
    user: oidc-user
    namespace: analytics
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kc2, []byte(`apiVersion: v1
kind: Config
users:
- name: oidc-user
  user:
    auth-provider:
      name: oidc
      config:
        id-token: ghp_OIDCConfigCanary999
        refresh-token: com.example.sk-OIDCRefreshCanary000
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", kc1+string(os.PathListSeparator)+kc2)

	oidcNotice, avail, err := InspectKubeScope("", "auto")
	if err != nil || !avail {
		t.Fatalf("multi-file KUBECONFIG InspectKubeScope(auto) failed: avail=%v err=%v", avail, err)
	}
	oidcWarn := oidcNotice.WarningText()
	for _, want := range []string{"oidc-ctx", "cluster.example.internal:6443", "oidc-user", "auth-provider (oidc)", "analytics"} {
		if !strings.Contains(oidcWarn, want) {
			t.Fatalf("multi-file auth-provider notice missing %q: %s", want, oidcWarn)
		}
	}
	if strings.Contains(oidcWarn, "OIDCConfigCanary999") || strings.Contains(oidcWarn, "OIDCRefreshCanary000") {
		t.Fatalf("auth-provider config canary leaked: %s", oidcWarn)
	}
	if _, availOff, err := InspectKubeScope("", "off"); err != nil || availOff {
		t.Fatalf("InspectKubeScope(off) expected (false, nil), got (%v, %v)", availOff, err)
	}
	if _, _, err := InspectKubeScope("", "missing-ctx"); err == nil {
		t.Fatal("expected error for missing kubeconfig context")
	}

	// Exceeding maxKubeconfigFiles (16) fails closed.
	var many []string
	for i := 0; i < maxKubeconfigFiles+2; i++ {
		many = append(many, filepath.Join(dir, fmt.Sprintf("f%d.kubeconfig", i)))
	}
	t.Setenv("KUBECONFIG", strings.Join(many, string(os.PathListSeparator)))
	if _, _, err := InspectKubeScope("", "auto"); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("expected KUBECONFIG file-count cap error, got %v", err)
	}
}
