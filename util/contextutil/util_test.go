package contextutil

import (
	"testing"

	"github.com/shoenig/test/must"
)

func TestWithSourceAndInboundValues(t *testing.T) {
	ctx := WithSourceAndInboundValues(t.Context(), "127.0.0.1:1234", "test inbound")
	must.Eq[any](t, "127.0.0.1:1234", ctx.Value(SourceTag))
	must.Eq[any](t, "test inbound", ctx.Value(InboundTag))
}
