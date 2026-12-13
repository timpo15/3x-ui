package controller

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
	"github.com/mhsanaei/3x-ui/v3/internal/util/crypto"
	"github.com/mhsanaei/3x-ui/v3/internal/web/session"
)

const provisionRoot = "/custom/panel/api/nodes/provision"

func provisionRequest(t *testing.T, socket string) (*gin.Engine, func(string, string, string) *http.Request) {
	t.Helper()
	t.Setenv("XUI_NODE_PROVISION_SOCKET", socket)
	engine, api := newAPIAuthTestEngine(t)
	api.addProvisionRoutes(api.apiGroup(engine.Group("/custom")).Group("/nodes"))
	if _, err := api.userService.GetFirstUser(); database.IsNotFound(err) {
		if err := database.GetDB().Create(&model.User{Username: "tester", Password: "x"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	engine.GET("/test-csrf", func(c *gin.Context) {
		token, err := session.EnsureCSRFToken(c)
		if err != nil {
			t.Fatal(err)
		}
		c.String(http.StatusOK, "%s", token)
	})
	login := httptest.NewRecorder()
	engine.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "/test-login", nil))
	csrf := httptest.NewRecorder()
	get := httptest.NewRequest(http.MethodGet, "/test-csrf", nil)
	get.AddCookie(login.Result().Cookies()[0])
	engine.ServeHTTP(csrf, get)
	cookie := csrf.Result().Cookies()[0]
	return engine, func(method, path, body string) *http.Request {
		req := httptest.NewRequest(method, provisionRoot+path, strings.NewReader(body))
		req.Host = "panel.example.org"
		req.RemoteAddr = "127.0.0.1:5000"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("Origin", "https://panel.example.org")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		req.Header.Set(session.CSRFHeaderName, csrf.Body.String())
		req.AddCookie(cookie)
		return req
	}
}

func TestProvisionRejectsUnauthenticatedOrCrossOriginAccess(t *testing.T) {
	engine, request := provisionRequest(t, filepath.Join(t.TempDir(), "absent.sock"))
	for _, scope := range []string{model.ApiScopeAdmin, model.ApiScopeMonitor, model.ApiScopeNodeSync, model.ApiScopeNodeAdmin} {
		if err := database.GetDB().Create(&model.ApiToken{
			Name: scope, Token: crypto.HashTokenSHA256("test-" + scope), Scope: scope, Enabled: true,
		}).Error; err != nil {
			t.Fatal(err)
		}
		req := request(http.MethodGet, "/jobs", "")
		req.Header.Set("Authorization", "Bearer test-"+scope)
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s token status = %d, want 403", scope, w.Code)
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*http.Request)
		want int
	}{
		{"guest", func(r *http.Request) { r.Header.Del("Cookie") }, http.StatusUnauthorized},
		{"missing CSRF", func(r *http.Request) { r.Header.Del(session.CSRFHeaderName) }, http.StatusForbidden},
		{"missing origin", func(r *http.Request) { r.Header.Del("Origin") }, http.StatusForbidden},
		{"duplicate origin", func(r *http.Request) { r.Header.Add("Origin", "https://example.net") }, http.StatusForbidden},
		{"missing proxy protocol", func(r *http.Request) { r.Header.Del("X-Forwarded-Proto") }, http.StatusForbidden},
		{"different port", func(r *http.Request) { r.Header.Set("Origin", "https://panel.example.org:8888") }, http.StatusForbidden},
		{"different scheme", func(r *http.Request) { r.Header.Set("Origin", "http://panel.example.org") }, http.StatusForbidden},
		{"untrusted proxy", func(r *http.Request) { r.RemoteAddr = "192.0.2.1:8080" }, http.StatusForbidden},
		{"node certificate", func(r *http.Request) {
			r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
		}, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := request(http.MethodPost, "/fingerprint", `{"address":"8.8.8.8","domain":"host.example.org"}`)
			tc.edit(req)
			w := httptest.NewRecorder()
			engine.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d", w.Code, tc.want)
			}
		})
	}
}

func TestProvisionRejectsCatchAllProxyAndHidesSocketErrors(t *testing.T) {
	engine, request := provisionRequest(t, filepath.Join(t.TempDir(), "absent.sock"))
	if err := database.GetDB().Create(&model.Setting{
		Key: "trustedProxyCIDRs", Value: "0.0.0.0/0,::/0,192.0.2.10/32",
	}).Error; err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		peer string
		want int
	}{
		{"192.0.2.11:8080", http.StatusForbidden},
		{"[2001:db8::1]:8080", http.StatusForbidden},
		{"192.0.2.10:8080", http.StatusServiceUnavailable},
	} {
		r := request(http.MethodGet, "/capabilities", "")
		r.RemoteAddr = tc.peer
		r.Header.Del("Origin")
		r.Header.Set("X-Forwarded-For", "192.0.2.10")
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, r)
		if w.Code != tc.want || strings.Contains(w.Body.String(), "absent.sock") {
			t.Errorf("peer %s received %d %s, want %d without private paths", tc.peer, w.Code, w.Body, tc.want)
		}
	}
}

func TestProvisionDisabledHidesCapabilitiesAndRejectsJobs(t *testing.T) {
	engine, request := provisionRequest(t, "")
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, request(http.MethodGet, "/capabilities", ""))
	if got := w.Body.String(); got != `{"success":true,"msg":"","obj":{"enabled":false}}` {
		t.Fatalf("unexpected capabilities %s", got)
	}
	w = httptest.NewRecorder()
	engine.ServeHTTP(w, request(http.MethodGet, "/jobs", ""))
	if w.Code != http.StatusNotFound {
		t.Fatalf("disabled jobs status = %d, want 404", w.Code)
	}
}

func TestProvisionForwardsOnlyTypedDataToLocalSocket(t *testing.T) {
	// Use a short directory to fit sockaddr_un even with long test names.
	base := os.TempDir()
	if len(base) > 75 {
		base, _ = os.Getwd()
	}
	dir, err := os.MkdirTemp(base, "np-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "bridge.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	const jobID = "e8f63bfa49f84e9f9416a9c561300ece"
	const body = `{"address":"8.8.8.8","domain":"host.example.org","fingerprint":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","name":"eu-1","profile":"xhttp-caddy"}`
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get(session.CSRFHeaderName) != "" || r.URL.RawQuery != "" {
			t.Error("forwarded browser credentials or query parameters")
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /fingerprint":
			_, _ = io.WriteString(w, "null")
		case "GET /jobs/" + jobID:
			_, _ = io.WriteString(w, `{"error":"secret"}`)
		case "POST /jobs":
			input, err := io.ReadAll(r.Body)
			if err != nil || string(input) != body {
				t.Errorf("unexpected provisioning payload: %s (%v)", input, err)
			}
			_, _ = io.WriteString(w, `{"id":"`+jobID+`","status":"queued","api_token":"sensitive","fingerprint":"secret"}`)
		case "POST /jobs/" + jobID + "/retry":
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"Already running"}`)
		case "GET /jobs":
			http.Redirect(w, r, "/capabilities", http.StatusFound)
		case "GET /capabilities":
			_, _ = io.WriteString(w, `{"profiles":{"xhttp-caddy":true,"reality-vision":false},"public_key":""}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	engine, request := provisionRequest(t, socket)
	for _, tc := range []struct {
		method, path, body string
		want               int
		text               string
	}{
		{"GET", "/capabilities", "", 200, `"enabled":true`},
		{"GET", "/jobs/" + jobID, "", 502, `"success":false`},
		{"POST", "/fingerprint", `{"address":"8.8.8.8","domain":"host.example.org"}`, 502, `"success":false`},
		{"POST", "/jobs", body, 200, jobID},
		{"POST", "/jobs/" + jobID + "/retry", "{}", 409, "Already running"},
		{"GET", "/jobs", "", 502, `"success":false`},
		{"GET", "/jobs/..", "", 400, `"success":false`},
		{"POST", "/jobs", body + "{}", 400, `"success":false`},
		{"POST", "/jobs", strings.Replace(body, "name", "ssh", 1), 400, `"success":false`},
		{"POST", "/fingerprint", strings.Repeat("x", 4097), 413, `"success":false`},
	} {
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, request(tc.method, tc.path, tc.body))
		got := w.Body.String()
		if w.Code != tc.want || !json.Valid(w.Body.Bytes()) || !strings.Contains(got, tc.text) ||
			strings.Contains(got, "secret") || strings.Contains(got, "sensitive") {
			t.Errorf("%s %s = %d %s, want %d containing %s", tc.method, tc.path, w.Code, got, tc.want, tc.text)
		}
	}
}
