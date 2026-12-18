package factory

import (
	"testing"
	"time"
)

func TestV2FlowHeartbeatSkipsRecordOutsideActivity(t *testing.T) {
	stop := v2FlowHeartbeatEvery(t.Context(), time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	stop()
}
