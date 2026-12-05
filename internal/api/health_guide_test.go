package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHealthGuide(t *testing.T) {
	e := newEnv(t)
	e.srv.Version = "test"
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	w := httptest.NewRecorder()
	e.srv.AgentHandler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("content type %q", ct)
	}
	body := w.Body.String()
	for _, phrase := range []string{
		"BW_CLIENTID",
		"BW_CLIENTSECRET",
		"BW_MASTER_PASSWORD",
		"BROKER_APPROVAL_PASSWORD",
		"broker start",
		"broker login",
		"broker unlock",
		"broker restart",
		"broker lock",
		"broker status",
		"broker doctor",
		"POST /v1/requests",
		"GET /health",
		"bw-broker-ops",
		"2FA",
		"totp",
		`"vault": "unlocked"`,
	} {
		if !strings.Contains(body, phrase) {
			t.Errorf("missing %q", phrase)
		}
	}
	for _, secret := range []string{e.token, approve, "pg-secret-1", "JBSWY3DPEHPK3PXP", "auto-secret"} {
		if strings.Contains(body, secret) {
			t.Errorf("health leaked %q", secret)
		}
	}
	var doc healthDocument
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Status != "ok" || doc.Version != "test" || doc.Vault != "unlocked" {
		t.Fatalf("doc %+v", doc)
	}
	if doc.API["requests"] != "POST /v1/requests" || doc.API["health"] != "GET /health" {
		t.Fatalf("api %+v", doc.API)
	}

	authed := httptest.NewRequest(http.MethodGet, "/health", nil)
	authed.Header.Set("Authorization", "Bearer "+e.token)
	w2 := httptest.NewRecorder()
	e.srv.AgentHandler().ServeHTTP(w2, authed)
	if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), "broker restart") {
		t.Fatalf("authed health %d %s", w2.Code, w2.Body.String())
	}
}
