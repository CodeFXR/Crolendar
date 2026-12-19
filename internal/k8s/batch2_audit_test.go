package k8s

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"k8s.io/client-go/rest"
)

func TestAuditK1K2_GlobalCronJobBudgetAndBoundedHostilePageWarnings(t *testing.T) {
	// K1: Shared global CronJob budget stops fetching remaining namespaces once maxCJs is hit.
	t.Run("global_budget_stops_ns_fetches", func(t *testing.T) {
		var nsCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/api/v1/namespaces" {
				var items []string
				for i := 0; i < 20; i++ {
					items = append(items, fmt.Sprintf(`{"metadata":{"name":"ns-%02d"}}`, i))
				}
				_, _ = fmt.Fprintf(w, `{"apiVersion":"v1","kind":"NamespaceList","items":[%s]}`, strings.Join(items, ","))
				return
			}
			if strings.HasSuffix(r.URL.Path, "/cronjobs") {
				nsCalls.Add(1)
				parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
				ns := parts[3]
				var items []string
				for i := 0; i < 5; i++ {
					items = append(items, fmt.Sprintf(`{"apiVersion":"batch/v1","kind":"CronJob","metadata":{"name":"cj-%d","namespace":"%s","uid":"%s-%d"},"spec":{"schedule":"0 1 * * *"}}`, i, ns, ns, i))
				}
				_, _ = fmt.Fprintf(w, `{"apiVersion":"batch/v1","kind":"CronJobList","items":[%s]}`, strings.Join(items, ","))
				return
			}
			_, _ = w.Write([]byte(`{"apiVersion":"batch/v1","kind":"JobList","items":[]}`))
		}))
		defer srv.Close()

		p, err := NewK8sProviderFromRESTConfig("test-ctx", "default", &rest.Config{Host: srv.URL, QPS: 100, Burst: 100})
		if err != nil {
			t.Fatal(err)
		}
		p.maxCronJobsTotal = 6
		p.workers = 1 // deterministic sequential stopping

		res, err := p.ListJobs(context.Background())
		if err != nil {
			t.Fatalf("ListJobs failed: %v", err)
		}
		if len(res.Jobs) != 6 {
			t.Fatalf("K1 expected exactly 6 CronJobs at global budget, got %d", len(res.Jobs))
		}
		if gotCalls := nsCalls.Load(); gotCalls > 3 {
			t.Fatalf("K1 expected namespace fetches to stop once global cap hit (<=3), got %d calls across 20 namespaces", gotCalls)
		}
		if res.History == nil || !res.History.Truncated {
			t.Fatalf("K1 expected Truncated=true when global budget hit, got %+v", res.History)
		}
	})

	// K2: Hostile page returning 3000 empty items in one response is capped inline with bounded warnings.
	t.Run("hostile_oversized_page_capped_inline", func(t *testing.T) {
		emptyItems := strings.Repeat("{},", 2999) + "{}"
		body := `{"apiVersion":"batch/v1","kind":"CronJobList","items":[` + emptyItems + `]}`
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/api/v1/namespaces" {
				_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"NamespaceList","items":[{"metadata":{"name":"default"}}]}`))
				return
			}
			if strings.HasSuffix(r.URL.Path, "/cronjobs") {
				_, _ = w.Write([]byte(body))
				return
			}
			_, _ = w.Write([]byte(`{"apiVersion":"batch/v1","kind":"JobList","items":[]}`))
		}))
		defer srv.Close()

		p, err := NewK8sProviderFromRESTConfig("test-ctx", "default", &rest.Config{Host: srv.URL, QPS: 100, Burst: 100})
		if err != nil {
			t.Fatal(err)
		}
		p.maxPageSize = 50

		res, err := p.ListJobs(context.Background())
		if err != nil {
			t.Fatalf("ListJobs failed: %v", err)
		}
		if len(res.Warnings) > 25 {
			t.Fatalf("K2 expected warnings bounded, got %d", len(res.Warnings))
		}
		if res.History == nil || !res.History.Truncated {
			t.Fatalf("K2 expected Truncated=true on hostile oversized page, got %+v", res.History)
		}
	})
}
