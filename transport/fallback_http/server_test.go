package fallback_http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/util/testutil/testconst"
	"github.com/shoenig/test/must"
)

func TestServeRequest(t *testing.T) {
	server := NewServer(t.Context(), &conf.Hg{TLSBadAuthFallbackSiteDir: testconst.SiteDir})
	recorder := httptest.NewRecorder()
	server.ServeRequest(recorder, httptest.NewRequest(http.MethodGet, "/", nil), "example.com:443", "test inbound")

	must.EqOp(t, http.StatusOK, recorder.Code)
}
