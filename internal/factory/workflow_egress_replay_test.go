package factory

import (
	"strconv"
	"testing"
	"time"

	commonpb "go.temporal.io/api/common/v1"
	enumspb "go.temporal.io/api/enums/v1"
	historypb "go.temporal.io/api/history/v1"
	taskqueuepb "go.temporal.io/api/taskqueue/v1"
	"go.temporal.io/sdk/converter"
	"go.temporal.io/sdk/worker"

	"github.com/mitkox/esf/internal/sandbox"
)

// Replay actual SDK commands across both unversioned paths through a denied
// remote checkout. The old path scheduled CreateSandbox and the run timer.
// The first early-rejection implementation went straight to FinalizeResult.
func TestWorkflowReplaysRemoteEgressDenial(t *testing.T) {
	for _, tt := range []struct {
		name              string
		assurance, intake bool
		nextActivity      string
	}{
		{"before version markers", false, false, "CreateSandbox"},
		{"before assurance", false, true, "CreateSandbox"},
		{"before early rejection", true, true, "CreateSandbox"},
		{"unversioned early rejection", true, false, "FinalizeResult"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := &historypb.History{}
			queue := &taskqueuepb.TaskQueue{Name: "factory"}
			add := func(kind enumspb.EventType) *historypb.HistoryEvent {
				e := &historypb.HistoryEvent{EventId: int64(len(h.Events) + 1), EventType: kind}
				h.Events = append(h.Events, e)
				return e
			}
			encode := func(value any) *commonpb.Payloads {
				p, err := converter.GetDefaultDataConverter().ToPayloads(value)
				if err != nil {
					t.Fatal(err)
				}
				return p
			}
			task := func() int64 {
				scheduled := add(enumspb.EVENT_TYPE_WORKFLOW_TASK_SCHEDULED)
				scheduled.Attributes = &historypb.HistoryEvent_WorkflowTaskScheduledEventAttributes{
					WorkflowTaskScheduledEventAttributes: &historypb.WorkflowTaskScheduledEventAttributes{}}
				started := add(enumspb.EVENT_TYPE_WORKFLOW_TASK_STARTED)
				finished := add(enumspb.EVENT_TYPE_WORKFLOW_TASK_COMPLETED)
				finished.Attributes = &historypb.HistoryEvent_WorkflowTaskCompletedEventAttributes{
					WorkflowTaskCompletedEventAttributes: &historypb.WorkflowTaskCompletedEventAttributes{
						ScheduledEventId: scheduled.EventId, StartedEventId: started.EventId}}
				return finished.EventId
			}
			version := func(completed int64, id string) {
				add(enumspb.EVENT_TYPE_MARKER_RECORDED).Attributes = &historypb.HistoryEvent_MarkerRecordedEventAttributes{
					MarkerRecordedEventAttributes: &historypb.MarkerRecordedEventAttributes{
						MarkerName: "Version", WorkflowTaskCompletedEventId: completed,
						Details: map[string]*commonpb.Payloads{"change-id": encode(id), "version": encode(1)}}}
				add(enumspb.EVENT_TYPE_UPSERT_WORKFLOW_SEARCH_ATTRIBUTES).Attributes = &historypb.HistoryEvent_UpsertWorkflowSearchAttributesEventAttributes{
					UpsertWorkflowSearchAttributesEventAttributes: &historypb.UpsertWorkflowSearchAttributesEventAttributes{
						WorkflowTaskCompletedEventId: completed, SearchAttributes: &commonpb.SearchAttributes{
							IndexedFields: map[string]*commonpb.Payload{"TemporalChangeVersion": encode([]string{id + "-1"}).Payloads[0]}}}}
			}
			schedule := func(name string) int64 {
				e := add(enumspb.EVENT_TYPE_ACTIVITY_TASK_SCHEDULED)
				e.Attributes = &historypb.HistoryEvent_ActivityTaskScheduledEventAttributes{
					ActivityTaskScheduledEventAttributes: &historypb.ActivityTaskScheduledEventAttributes{
						ActivityId: strconv.FormatInt(e.EventId, 10), ActivityType: &commonpb.ActivityType{Name: name}, TaskQueue: queue}}
				return e.EventId
			}

			add(enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_STARTED).Attributes = &historypb.HistoryEvent_WorkflowExecutionStartedEventAttributes{
				WorkflowExecutionStartedEventAttributes: &historypb.WorkflowExecutionStartedEventAttributes{
					WorkflowType: &commonpb.WorkflowType{Name: WorkflowName}, TaskQueue: queue,
					Input: encode(RunRequest{RunID: "run-denied", Repository: "https://github.com/acme/service", RepositoryKind: "remote"})}}
			initial := task()
			if tt.assurance {
				version(initial, "assurance-control-plane-v1")
			}
			validate := schedule("ValidateRequest")
			start := add(enumspb.EVENT_TYPE_ACTIVITY_TASK_STARTED)
			start.Attributes = &historypb.HistoryEvent_ActivityTaskStartedEventAttributes{
				ActivityTaskStartedEventAttributes: &historypb.ActivityTaskStartedEventAttributes{ScheduledEventId: validate}}
			deny := false
			add(enumspb.EVENT_TYPE_ACTIVITY_TASK_COMPLETED).Attributes = &historypb.HistoryEvent_ActivityTaskCompletedEventAttributes{
				ActivityTaskCompletedEventAttributes: &historypb.ActivityTaskCompletedEventAttributes{
					ScheduledEventId: validate, StartedEventId: start.EventId, Result: encode(ValidateOutput{
						Kind: "remote", TotalTimeout: time.Hour, Resources: ResolvedResources{Egress: sandbox.Network{AllowInternet: &deny}}})}}
			validated := task()
			if tt.intake {
				version(validated, "intake-advisory")
			}
			schedule(tt.nextActivity)
			if tt.nextActivity == "CreateSandbox" {
				timer := add(enumspb.EVENT_TYPE_TIMER_STARTED)
				timer.Attributes = &historypb.HistoryEvent_TimerStartedEventAttributes{
					TimerStartedEventAttributes: &historypb.TimerStartedEventAttributes{TimerId: strconv.FormatInt(timer.EventId, 10)}}
			}
			// End after the recorded commands. The SDK skips the final
			// uncompleted workflow task when replaying a partial history.
			add(enumspb.EVENT_TYPE_WORKFLOW_EXECUTION_TERMINATED).Attributes = &historypb.HistoryEvent_WorkflowExecutionTerminatedEventAttributes{
				WorkflowExecutionTerminatedEventAttributes: &historypb.WorkflowExecutionTerminatedEventAttributes{}}
			replayer := worker.NewWorkflowReplayer()
			replayer.RegisterWorkflowWithOptions(SoftwareChangeWorkflow, workflowRegistrationOptions())
			if err := replayer.ReplayWorkflowHistory(nil, h); err != nil {
				t.Fatal(err)
			}
		})
	}
}
