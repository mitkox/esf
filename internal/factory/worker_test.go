package factory

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.temporal.io/api/workflowservice/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/tomlx"
)

// Use real SDK workers. Hold the long polls open until the worker stops.
type workerService struct {
	workflowservice.UnimplementedWorkflowServiceServer
	polls        chan string
	namespaceErr error
	server       *grpc.Server
}

func (s *workerService) GetSystemInfo(context.Context, *workflowservice.GetSystemInfoRequest) (*workflowservice.GetSystemInfoResponse, error) {
	return &workflowservice.GetSystemInfoResponse{Capabilities: &workflowservice.GetSystemInfoResponse_Capabilities{}}, nil
}

func (s *workerService) DescribeNamespace(context.Context, *workflowservice.DescribeNamespaceRequest) (*workflowservice.DescribeNamespaceResponse, error) {
	return &workflowservice.DescribeNamespaceResponse{}, s.namespaceErr
}

func (s *workerService) PollWorkflowTaskQueue(ctx context.Context, req *workflowservice.PollWorkflowTaskQueueRequest) (*workflowservice.PollWorkflowTaskQueueResponse, error) {
	s.polls <- "workflow/" + req.TaskQueue.Name
	<-ctx.Done()
	return nil, ctx.Err()
}

func (s *workerService) PollActivityTaskQueue(ctx context.Context, req *workflowservice.PollActivityTaskQueueRequest) (*workflowservice.PollActivityTaskQueueResponse, error) {
	s.polls <- "activity/" + req.TaskQueue.Name
	<-ctx.Done()
	return nil, ctx.Err()
}

func (s *workerService) listen(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.polls = make(chan string, 64)
	s.server = grpc.NewServer()
	workflowservice.RegisterWorkflowServiceServer(s.server, s)
	go func() { _ = s.server.Serve(listener) }()
	t.Cleanup(s.server.Stop)
	return listener.Addr().String()
}

// GracefulStop waits for every outstanding poll RPC. A leaked worker with a
// live long poll would leave the server waiting here.
func (s *workerService) checkStopped(t *testing.T, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("workers did not shut down")
	}
	stopped := make(chan struct{})
	go func() {
		s.server.GracefulStop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("worker returned with active poll RPCs")
	}
}

type workerLog chan string

func (w workerLog) Write(data []byte) (int, error) {
	w <- string(data)
	return len(data), nil
}

func workerTestConfig(t *testing.T, apiURL string) Config {
	t.Helper()
	cfg := forgeTestConfig(t)
	cfg.Storage.DataDir = t.TempDir()
	cfg.Temporal.Namespace = "default"
	cfg.Limits.WorkerStopTimeout = tomlx.FromStd(time.Second)
	cfg.Forge.Mapping.Repository = apiURL + "/acme/service"
	cfg.Repositories.Allowed = []string{apiURL + "/acme"}
	cfg.ForgeConnector.GitHub = forge.DefaultGitHubConfig()
	cfg.ForgeConnector.GitHub.Enabled = true
	cfg.ForgeConnector.GitHub.MaxAttempts = 1
	cfg.ForgeConnector.GitHub.APIBaseURL = apiURL
	cfg.ForgeConnector.GitHub.TokenFile = writeIdentityTokenFixture(t, t.TempDir(), "forge-write", strings.Repeat("x", 40), 0600)
	cfg.ForgeConnector.Outbox = ForgeOutboxConfig{Enabled: true, MaxAttempts: 1, DrainInterval: tomlx.FromStd(time.Second)}
	return cfg
}

func newWorkerRuntime(t *testing.T, cfg Config, provider sandbox.Provider) (*Runtime, workerLog) {
	t.Helper()
	logs := make(workerLog, 256)
	r, err := NewRuntime(t.Context(), RuntimeOptions{Config: cfg, Logger: slog.New(slog.NewTextHandler(logs, nil)), SandboxProvider: provider})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(context.Background()) })
	return r, logs
}

func TestWorkerRejectsCollidingLifecycleQueue(t *testing.T) {
	cfg := forgeTestConfig(t)
	cfg.Lifecycle.TaskQueue = cfg.Temporal.TaskQueue
	if _, err := NewRuntime(t.Context(), RuntimeOptions{Config: cfg}); err == nil || !strings.Contains(err.Error(), "task_queue must differ") {
		t.Fatalf("colliding queue error = %v", err)
	}
}

func TestWorkerDisabledLifecyclePollsOnlyFactory(t *testing.T) {
	service := &workerService{}
	cfg := forgeTestConfig(t)
	cfg.Forge = forge.Config{}
	cfg.Lifecycle.Enabled = false
	cfg.Storage.DataDir = t.TempDir()
	cfg.Temporal.HostPort = service.listen(t)
	r, logs := newWorkerRuntime(t, cfg, sandbox.NewFake())
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.RunWorker(ctx) }()
	want := map[string]bool{"workflow/" + cfg.Temporal.TaskQueue: true, "activity/" + cfg.Temporal.TaskQueue: true}
	for len(want) > 0 {
		select {
		case err := <-done:
			t.Fatalf("worker stopped before polling: %v", err)
		case <-ctx.Done():
			t.Fatalf("missing polls %v", want)
		case poll := <-service.polls:
			if strings.HasSuffix(poll, "/"+cfg.Lifecycle.TaskQueue) {
				t.Fatalf("disabled lifecycle poll %q", poll)
			}
			delete(want, poll)
		}
	}
	service.checkStopped(t, cancel, done)
	for len(service.polls) > 0 {
		if poll := <-service.polls; strings.HasSuffix(poll, "/"+cfg.Lifecycle.TaskQueue) {
			t.Fatalf("disabled lifecycle poll %q", poll)
		}
	}
	for len(logs) > 0 {
		if strings.Contains(<-logs, "lifecycle worker starting") {
			t.Fatal("worker started with lifecycle disabled")
		}
	}
}

func TestWorkerPublicationUsesConfiguredGitHubHost(t *testing.T) {
	cfg := workerTestConfig(t, "https://forge.example.org/api/v3")
	delivery, err := lifecycleDeliveryFromConfig(cfg, cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := delivery.CommitPublisher.(*GitPublicationCommitter).providerHost; got != "forge.example.org" {
		t.Fatalf("commit publisher bound to %q", got)
	}
}

type brokenWorkerProvider struct{ *sandbox.Fake }

func (brokenWorkerProvider) Ping(context.Context) error { return errors.New("ping failed") }

func TestWorkerSetupFailureNeverStartsDrain(t *testing.T) {
	for _, tt := range []struct {
		name         string
		provider     sandbox.Provider
		namespaceErr error
		want         string
	}{
		{"ping", brokenWorkerProvider{sandbox.NewFake()}, nil, "ping failed"},
		{"poller", sandbox.NewFake(), status.Error(codes.InvalidArgument, "namespace failed"), "namespace failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := workerTestConfig(t, "https://forge.example.org")
			service := &workerService{namespaceErr: tt.namespaceErr}
			cfg.Temporal.HostPort = service.listen(t)
			r, logs := newWorkerRuntime(t, cfg, tt.provider)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := r.RunWorker(ctx); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("startup error = %v", err)
			}
			for len(logs) > 0 {
				if strings.Contains(<-logs, "status-drain loop starting") {
					t.Fatal("started drain before worker setup succeeded")
				}
			}
		})
	}
}

func TestWorkerRestartRecoversExhaustedStatus(t *testing.T) {
	var requests atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.Method {
		case http.MethodGet:
			_, _ = io.WriteString(w, "[]")
		case http.MethodPost:
			if requests.Add(1) == 1 {
				http.Error(w, "private failure detail", http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, `{"id":123,"state":"pending","context":"esf/change-lifecycle","description":"review pending"}`)
		}
	}))
	defer api.Close()
	cfg := workerTestConfig(t, api.URL)
	delivery, err := lifecycleDeliveryFromConfig(cfg, cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	entry, _, err := delivery.Outbox.Enqueue(forge.StatusPublication{
		Repository: "acme/service", CommitSHA: testSHA, Context: "esf/change-lifecycle",
		State: forge.StatusPending, Description: "review pending",
	})
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		service := &workerService{}
		cfg.Temporal.HostPort = service.listen(t)
		r, logs := newWorkerRuntime(t, cfg, sandbox.NewFake())
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- r.RunWorker(ctx) }()
		wantPolls := map[string]bool{
			"workflow/" + cfg.Temporal.TaskQueue: true, "activity/" + cfg.Temporal.TaskQueue: true,
			"workflow/" + cfg.Lifecycle.TaskQueue: true, "activity/" + cfg.Lifecycle.TaskQueue: true,
		}
		drained := false
		for len(wantPolls) != 0 || !drained {
			select {
			case err := <-done:
				t.Fatalf("worker stopped before draining on startup %d, missing polls %v, error %v", attempt, wantPolls, err)
			case poll := <-service.polls:
				delete(wantPolls, poll)
			case line := <-logs:
				if strings.Contains(line, "private failure detail") {
					t.Fatal("provider response leaked into worker log")
				}
				if strings.Contains(line, "status-writeback") {
					drained = true
					if attempt == 1 && (!strings.Contains(line, "level=WARN") || !strings.Contains(line, entry.ID)) {
						t.Errorf("missing exhausted entry ID in warning %q", line)
					}
				}
			case <-ctx.Done():
				t.Fatalf("worker startup %d, missing polls %v, drained %v", attempt, wantPolls, drained)
			}
		}
		service.checkStopped(t, cancel, done)
		got, err := delivery.Outbox.Get(entry.ID)
		if err != nil {
			t.Fatal(err)
		}
		if attempt == 1 && (!got.Failed || got.Recovery != nil) {
			t.Fatalf("first worker did not leave exhausted entry: %+v", got)
		}
		if attempt == 2 && (!got.Delivered || got.Recovery == nil || got.Recovery.Count != 1 || requests.Load() != 2) {
			t.Fatalf("restart did not deliver the original entry once: %+v", got)
		}
	}
}

func TestStartImplementationPreservesConcurrentCancellation(t *testing.T) {
	f := newLifecycleFixture(t, "change-start-race", "run-start-race")
	unlock, err := f.changes.lockChange(f.changeID)
	if err != nil {
		t.Fatal(err)
	}
	change := f.loadChange(t)
	if err := change.Lifecycle.Advance(LifecycleCancelled, LifecycleSystemActor, "cancel", time.Now().UTC()); err != nil {
		unlock()
		t.Fatal(err)
	}
	started, result := make(chan struct{}), make(chan error, 1)
	go func() {
		close(started)
		_, err := f.acts.StartImplementation(t.Context(), LifecycleStartInput{ChangeID: f.changeID, RunID: f.runID})
		result <- err
	}()
	<-started
	select {
	case err := <-result:
		unlock()
		t.Fatalf("start ignored the change lock: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	err = f.changes.save(change)
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	err = <-result
	if got := f.loadChange(t); err == nil || got.Lifecycle.State != LifecycleCancelled || len(got.Activations) != 0 {
		t.Fatalf("start overwrote cancellation, error=%v state=%v activations=%d", err, got.Lifecycle.State, len(got.Activations))
	}
}

type blockingWorkerForge struct {
	*fakeLifecycleForge
	started, cancelled, release chan struct{}
}

func (f *blockingWorkerForge) PublishStatus(ctx context.Context, _ forge.StatusPublication) (forge.StatusReceipt, error) {
	close(f.started)
	<-ctx.Done()
	close(f.cancelled)
	<-f.release
	return forge.StatusReceipt{}, ctx.Err()
}

func TestWorkerFatalErrorCancelsAndJoinsDrain(t *testing.T) {
	cfg := workerTestConfig(t, "https://forge.example.org")
	delivery, err := lifecycleDeliveryFromConfig(cfg, cfg.Storage.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = delivery.Outbox.Enqueue(forge.StatusPublication{
		Repository: "acme/service", CommitSHA: testSHA, Context: "esf/change-lifecycle",
		State: forge.StatusPending, Description: "review pending",
	})
	if err != nil {
		t.Fatal(err)
	}
	publisher := &blockingWorkerForge{
		fakeLifecycleForge: newFakeLifecycleForge(),
		started:            make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{}),
	}
	delivery.Forge = publisher
	cfg.ForgeConnector.Outbox.DrainInterval = tomlx.FromStd(time.Millisecond)
	r := &Runtime{Config: cfg, Log: slog.New(slog.DiscardHandler)}
	fatalErrors, done := make(chan error, 1), make(chan error, 1)
	go func() { done <- r.waitForWorkerShutdown(t.Context(), fatalErrors, delivery) }()
	select {
	case <-publisher.started:
	case <-time.After(2 * time.Second):
		close(publisher.release)
		t.Fatal("scheduled delivery did not start")
	}
	fatal := errors.New("poller stopped")
	notifyFatalError(fatalErrors, fatal)
	select {
	case <-publisher.cancelled:
	case <-time.After(2 * time.Second):
		close(publisher.release)
		t.Fatal("fatal error did not cancel in-flight status delivery")
	}
	select {
	case err := <-done:
		close(publisher.release)
		t.Fatalf("worker returned while drain was still running: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(publisher.release)
	select {
	case err := <-done:
		if !errors.Is(err, fatal) {
			t.Fatalf("worker error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("worker never returned after status delivery exited")
	}
}
