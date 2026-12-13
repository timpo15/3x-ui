package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/mhsanaei/3x-ui/v3/internal/web/session"
)

// ProvisionCapabilities contains only values that the browser needs to enroll a VPS.
type ProvisionCapabilities struct {
	Enabled   bool               `json:"enabled" example:"true"`
	Profiles  *ProvisionProfiles `json:"profiles,omitempty"`
	PublicKey *string            `json:"public_key,omitempty"`
}

type ProvisionProfiles struct {
	XHTTP   bool `json:"xhttp-caddy" example:"true"`
	Reality bool `json:"reality-vision"`
}

type ProvisionFingerprint struct {
	Fingerprint string `json:"fingerprint" example:"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`
}

type ProvisionJob struct {
	ID           string `json:"id" example:"e8f63bfa49f84e9f9416a9c561300ece"`
	Name         string `json:"name" example:"node-01"`
	Domain       string `json:"domain" example:"node-01.example.org"`
	Address      string `json:"address" example:"203.0.113.10"`
	Profile      string `json:"profile" example:"xhttp-caddy"`
	Status       string `json:"status" example:"running"`
	Phase        string `json:"phase" example:"install"`
	Error        string `json:"error"`
	Subscription string `json:"subscription" example:"not_checked"`
	Attempt      int    `json:"attempt" example:"1"`
	CreatedAt    int64  `json:"created_at" example:"1735689600"`
	UpdatedAt    int64  `json:"updated_at" example:"1735689601"`
}

type ProvisionJobList struct {
	Jobs []ProvisionJob `json:"jobs"`
}

var provisionID = regexp.MustCompile("^[0-9a-f]{32}$")

func (a *APIController) addProvisionRoutes(nodes *gin.RouterGroup) {
	var bridge *http.Transport
	if socket := os.Getenv("XUI_NODE_PROVISION_SOCKET"); filepath.IsAbs(socket) {
		dialer := net.Dialer{Timeout: 2 * time.Second}
		bridge = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", socket)
			},
			DisableKeepAlives:      true,
			DisableCompression:     true,
			MaxResponseHeaderBytes: 8192,
		}
	}
	group := nodes.Group("/provision", a.requireProvisionSession)
	bindProvision[ProvisionCapabilities](group, bridge, http.MethodGet, "/capabilities")
	bindProvision[ProvisionFingerprint](group, bridge, http.MethodPost, "/fingerprint", "address", "domain")
	bindProvision[ProvisionJob](group, bridge, http.MethodPost, "/jobs", "name", "address", "domain", "profile", "fingerprint")
	bindProvision[ProvisionJobList](group, bridge, http.MethodGet, "/jobs")
	bindProvision[ProvisionJob](group, bridge, http.MethodGet, "/jobs/:id")
	bindProvision[ProvisionJob](group, bridge, http.MethodPost, "/jobs/:id/retry")
}

// API tokens and mTLS can populate a synthetic login user and bypass CSRF.
func (a *APIController) requireProvisionSession(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if !c.GetBool("api_authed") && c.GetHeader("Authorization") == "" {
		user := session.GetLoginUser(c)
		if admin, err := a.userService.GetFirstUser(); err == nil && user != nil && admin.Id == user.Id {
			c.Next()
			return
		}
	}
	c.Abort()
	pureJsonMsg(c, http.StatusForbidden, false, "Administrator session required")
}

// Only the management proxy should be able to reach these routes. Ignore client-supplied X-Forwarded-For.
func provisionOriginOK(r *http.Request) bool {
	peer, ok := extractTrustedIP(r.RemoteAddr)
	proto := r.Header.Values("X-Forwarded-Proto")
	if !ok || !matchesProxy(peer, trustedProxyCIDRs(), false) || len(proto) != 1 || proto[0] != "https" {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) == 0 && r.Method == http.MethodGet {
		return true
	}
	return len(origins) == 1 && strings.EqualFold(origins[0], "https://"+r.Host)
}

func bindProvision[T any](group *gin.RouterGroup, bridge *http.Transport, method, path string, fields ...string) {
	group.Handle(method, path, func(c *gin.Context) {
		if bridge == nil {
			if path == "/capabilities" {
				jsonObj(c, ProvisionCapabilities{}, nil)
			} else {
				pureJsonMsg(c, http.StatusNotFound, false, "Provisioning disabled")
			}
			return
		}
		if !provisionOriginOK(c.Request) {
			pureJsonMsg(c, http.StatusForbidden, false, "Use the trusted HTTPS panel origin")
			return
		}
		id := c.Param("id")
		if strings.Contains(path, ":id") && !provisionID.MatchString(id) {
			pureJsonMsg(c, http.StatusBadRequest, false, "Invalid job ID")
			return
		}
		var body io.Reader
		if method == http.MethodPost {
			payload, status := provisionPayload(c, fields)
			if status != http.StatusOK {
				pureJsonMsg(c, status, false, "Invalid provisioning request")
				return
			}
			body = bytes.NewReader(payload)
		}
		ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, method, "http://bridge"+strings.Replace(path, ":id", id, 1), body)
		if err != nil {
			pureJsonMsg(c, http.StatusBadRequest, false, "Invalid provisioning request")
			return
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		sendProvision(c, bridge, req, new(T))
	})
}

func provisionPayload(c *gin.Context, fields []string) ([]byte, int) {
	const limit = 4096
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, limit+1))
	if err != nil {
		return nil, http.StatusBadRequest
	}
	if len(raw) > limit {
		return nil, http.StatusRequestEntityTooLarge
	}
	if len(raw) == 0 && len(fields) == 0 {
		return []byte("{}"), http.StatusOK
	}
	if c.ContentType() != gin.MIMEJSON {
		return nil, http.StatusUnsupportedMediaType
	}
	var data map[string]string
	if err := json.Unmarshal(raw, &data); err != nil || data == nil || len(data) != len(fields) {
		return nil, http.StatusBadRequest
	}
	for _, field := range fields {
		if strings.TrimSpace(data[field]) == "" {
			return nil, http.StatusBadRequest
		}
	}
	// Preserve duplicate keys so the bridge can reject ambiguous submissions.
	return raw, http.StatusOK
}

func validProvisionReply(reply any) bool {
	switch value := reply.(type) {
	case *ProvisionCapabilities:
		value.Enabled = true
		return value.Profiles != nil && value.PublicKey != nil
	case *ProvisionFingerprint:
		return len(value.Fingerprint) == 50 && strings.HasPrefix(value.Fingerprint, "SHA256:")
	case *ProvisionJob:
		return provisionID.MatchString(value.ID) && value.Status != ""
	case *ProvisionJobList:
		for i := range value.Jobs {
			if !validProvisionReply(&value.Jobs[i]) {
				return false
			}
		}
		return value.Jobs != nil
	default:
		return false
	}
}

// RoundTrip never follows redirects. Only the registered response fields reach the browser.
func sendProvision(c *gin.Context, bridge *http.Transport, req *http.Request, reply any) {
	resp, err := bridge.RoundTrip(req)
	if err != nil {
		pureJsonMsg(c, http.StatusServiceUnavailable, false, "Provisioning service unavailable")
		return
	}
	defer resp.Body.Close()
	const maxReply = 256 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err == nil && len(raw) <= maxReply {
		if resp.StatusCode == http.StatusOK && json.Unmarshal(raw, reply) == nil && validProvisionReply(reply) {
			jsonObj(c, reply, nil)
			return
		}
		var failure struct {
			Error string `json:"error"`
		}
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && json.Unmarshal(raw, &failure) == nil &&
			len(failure.Error) > 0 && len(failure.Error) <= 512 {
			pureJsonMsg(c, resp.StatusCode, false, failure.Error)
			return
		}
	}
	pureJsonMsg(c, http.StatusBadGateway, false, "Invalid provisioning service response")
}
