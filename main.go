// Binary `plugin-vmh` (`official.vmh`) dynamically bridges Vantaloom Hub's official LLM gateway,
// cloud web search, and JEV semantic judge into `core.model-gateway`, `builtin.web-search`, and
// `builtin.jev` without ever holding or exposing raw Hub JWTs (all upstream requests route via
// `builtin.account`'s allowlisted proxy using short-lived HMAC-SHA256 signed VMH sessions).
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	loomnetv1 "vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1"
	"vantaloom.dev/proto/gen/vantaloom/plugins/loomnet/v1/loomnetv1connect"
	"vantaloom.dev/sdk/go/plugin"
	"vantaloom.dev/sdk/go/transport"
)

const (
	vmhRuntimeUA    = "vantaloom/1.0.0"
	catalogCacheTTL = 25 * time.Second
)

type vmhModel struct {
	ID            string `json:"id"`
	DisplayName   string `json:"displayName"`
	Protocol      string `json:"protocol"`
	Vendor        string `json:"vendor"`
	ContextWindow uint32 `json:"contextWindow"`
	SupportsTools bool   `json:"supportsTools"`
}

type vmhSignedSession struct {
	accountKey string
	sessionID  string
	secret     []byte
	machineID  string
	renewAfter time.Time
	expiresAt  time.Time
}

type cachedCatalogEntry struct {
	accountKey   string
	hubEndpoint  string
	machineID    string
	jevAvailable bool
	models       []vmhModel
	expiresAt    time.Time
}

type vmhStateCache struct {
	mu      sync.Mutex
	session *vmhSignedSession
	catalog *cachedCatalogEntry
}

func (c *vmhStateCache) invalidateAll() {
	c.mu.Lock()
	c.session = nil
	c.catalog = nil
	c.mu.Unlock()
}

func signVMHHeaders(sess *vmhSignedSession, method, hubPath string, body []byte) map[string]string {
	nonceRaw := make([]byte, 24)
	_, _ = rand.Read(nonceRaw)
	nonce := base64.RawURLEncoding.EncodeToString(nonceRaw)
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	sum := sha256.Sum256(body)
	canonical := strings.ToUpper(method) + "\n" + hubPath + "\n" + ts + "\n" + nonce + "\n" + hex.EncodeToString(sum[:]) + "\n" + sess.machineID
	mac := hmac.New(sha256.New, sess.secret)
	mac.Write([]byte(canonical))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return map[string]string{
		"X-VMH-Session":       sess.sessionID,
		"X-VMH-Timestamp":     ts,
		"X-VMH-Nonce":         nonce,
		"X-VMH-Signature":     sig,
		"X-Vantaloom-Runtime": vmhRuntimeUA,
	}
}

func main() {
	plugin.Run("official.vmh", func(env plugin.RuntimeEnv, _ *plugin.Scope, mux *http.ServeMux) error {
		acctClient := env.CapabilityClient("account")
		kernelBase := strings.TrimRight(env.KernelURL, "/")
		state := &vmhStateCache{}
		fleet := loomnetv1connect.NewLoomNetServiceClient(env.CapabilityClient("loomnet"), kernelBase, transport.DefaultConnectOptions()...)

		doHubEnvelope := func(ctx context.Context, payload map[string]any) (*http.Response, error) {
			raw, _ := json.Marshal(payload)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, kernelBase+"/internal/account/hub-forward", bytes.NewReader(raw))
			if err != nil {
				return nil, err
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := acctClient.Do(req)
			if err == nil && resp != nil && resp.StatusCode == http.StatusUnauthorized {
				state.invalidateAll()
			}
			return resp, err
		}

		callHubForward := func(ctx context.Context, method, path string, headers map[string]string, body json.RawMessage, stream bool) (*http.Response, error) {
			return doHubEnvelope(ctx, map[string]any{
				"method":  method,
				"path":    path,
				"headers": headers,
				"body":    body,
				"stream":  stream,
			})
		}

		probeLocalAccount := func(ctx context.Context) (signedIn bool, accountKey, hubEndpoint, machineID string) {
			pCtx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
			defer cancel()
			resp, err := doHubEnvelope(pCtx, map[string]any{"localCheckOnly": true})
			if err != nil || resp == nil {
				return false, "", "", ""
			}
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var doc struct {
					SignedIn    bool   `json:"signedIn"`
					UserID      string `json:"userId"`
					HubEndpoint string `json:"hubEndpoint"`
					MachineID   string `json:"machineId"`
				}
				if json.NewDecoder(resp.Body).Decode(&doc) == nil && doc.SignedIn {
					ep := strings.TrimRight(strings.TrimSpace(doc.HubEndpoint), "/")
					uid := strings.TrimSpace(doc.UserID)
					return true, ep + "|" + uid, ep, strings.TrimSpace(doc.MachineID)
				}
			}
			return false, "", "", ""
		}

		acquireSession := func(ctx context.Context, accountKey, machineID string, forceRefresh bool) (*vmhSignedSession, int, []byte, error) {
			now := time.Now()
			state.mu.Lock()
			if !forceRefresh && state.session != nil &&
				state.session.accountKey == accountKey &&
				state.session.machineID == machineID &&
				now.Before(state.session.renewAfter) &&
				now.Before(state.session.expiresAt) {
				cur := state.session
				state.mu.Unlock()
				return cur, 0, nil, nil
			}
			state.mu.Unlock()

			reqRaw, _ := json.Marshal(map[string]string{
				"machineId": machineID,
				"runtime":   vmhRuntimeUA,
			})
			resp, err := callHubForward(ctx, http.MethodPost, "/api/official/session", nil, reqRaw, false)
			if err != nil {
				return nil, 0, nil, err
			}
			defer resp.Body.Close()
			respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			if resp.StatusCode != http.StatusOK {
				return nil, resp.StatusCode, respBytes, nil
			}
			var parsed struct {
				SessionID  string    `json:"sessionId"`
				Secret     string    `json:"secret"`
				ExpiresAt  time.Time `json:"expiresAt"`
				RenewAfter time.Time `json:"renewAfter"`
			}
			if err := json.Unmarshal(respBytes, &parsed); err != nil {
				return nil, http.StatusBadGateway, respBytes, nil
			}
			secBytes, err := base64.RawURLEncoding.DecodeString(parsed.Secret)
			if err != nil || parsed.SessionID == "" || len(secBytes) == 0 {
				return nil, http.StatusBadGateway, respBytes, nil
			}
			next := &vmhSignedSession{
				accountKey: accountKey,
				sessionID:  parsed.SessionID,
				secret:     secBytes,
				machineID:  machineID,
				renewAfter: parsed.RenewAfter,
				expiresAt:  parsed.ExpiresAt,
			}
			state.mu.Lock()
			state.session = next
			state.mu.Unlock()
			return next, http.StatusOK, nil, nil
		}

		resolveStatusAndCatalog := func(ctx context.Context) (signedIn bool, accountKey, hubEndpoint, machineID string, jevAvailable bool, models []vmhModel) {
			okLocal, acctKey, hubEP, mid := probeLocalAccount(ctx)
			if !okLocal {
				state.invalidateAll()
				return false, "", "", "", false, nil
			}

			now := time.Now()
			state.mu.Lock()
			if state.catalog != nil && state.catalog.accountKey == acctKey && now.Before(state.catalog.expiresAt) {
				cached := *state.catalog
				modelsCopy := append([]vmhModel(nil), cached.models...)
				state.mu.Unlock()
				resolvedMid := mid
				if resolvedMid == "" {
					resolvedMid = cached.machineID
				}
				return true, acctKey, cached.hubEndpoint, resolvedMid, cached.jevAvailable, modelsCopy
			}
			state.mu.Unlock()

			cCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
			defer cancel()
			catResp, cErr := callHubForward(cCtx, http.MethodGet, "/api/official/catalog", nil, nil, false)
			if cErr == nil && catResp != nil {
				defer catResp.Body.Close()
				if catResp.StatusCode == http.StatusUnauthorized {
					state.invalidateAll()
					return false, "", "", "", false, nil
				}
				if mid == "" {
					mid = catResp.Header.Get("X-Vantaloom-Machine-Id")
				}
				if hubEP == "" {
					hubEP = catResp.Header.Get("X-Vantaloom-Hub-Endpoint")
				}
				if catResp.StatusCode == http.StatusOK {
					var cat struct {
						Jev struct {
							Available bool `json:"available"`
						} `json:"jev"`
						Models []struct {
							ID          string `json:"id"`
							DisplayName string `json:"displayName"`
							Protocol    string `json:"protocol"`
							ContextK    int    `json:"contextK"`
						} `json:"models"`
					}
					if json.NewDecoder(catResp.Body).Decode(&cat) == nil {
						jevAvailable = cat.Jev.Available
						for _, m := range cat.Models {
							id := strings.TrimSpace(m.ID)
							if id == "" {
								continue
							}
							disp := strings.TrimSpace(m.DisplayName)
							if disp == "" {
								disp = id
							}
							ctxWin := uint32(128000)
							if m.ContextK > 0 {
								ctxWin = uint32(m.ContextK) * 1000
							}
							models = append(models, vmhModel{
								ID:            id,
								DisplayName:   disp,
								Protocol:      m.Protocol,
								Vendor:        "vantaloom",
								ContextWindow: ctxWin,
								SupportsTools: true,
							})
						}
					}
				}
			}

			state.mu.Lock()
			state.catalog = &cachedCatalogEntry{
				accountKey:   acctKey,
				hubEndpoint:  hubEP,
				machineID:    mid,
				jevAvailable: jevAvailable,
				models:       append([]vmhModel(nil), models...),
				expiresAt:    time.Now().Add(catalogCacheTTL),
			}
			state.mu.Unlock()
			return true, acctKey, hubEP, mid, jevAvailable, models
		}

		// Hub only issues signed sessions to an online, registered machine.
		onlineMachine := func(ctx context.Context, endpoint string) string {
			res, err := fleet.GetFleetSnapshot(ctx, connect.NewRequest(&loomnetv1.GetFleetSnapshotRequest{}))
			if err != nil {
				return ""
			}
			hub := res.Msg.GetSnapshot().GetHub()
			if !hub.GetLoggedIn() || !hub.GetConnected() || strings.TrimRight(hub.GetHubEndpoint(), "/") != endpoint {
				return ""
			}
			return hub.GetMachineId()
		}

		forwardSignedOfficial := func(w http.ResponseWriter, r *http.Request, hubPath string, body []byte, isStream bool) {
			ok, acctKey, endpoint, _ := probeLocalAccount(r.Context())
			if !ok {
				state.invalidateAll()
				http.Error(w, `{"error":"not signed in to Vantaloom Hub"}`, http.StatusUnauthorized)
				return
			}
			// The first login may still be registering the machine with Hub.
			var machineID string
			ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
			defer cancel()
			for {
				machineID = onlineMachine(ctx, endpoint)
				if machineID != "" {
					break
				}
				select {
				case <-ctx.Done():
					http.Error(w, `{"error":"请检查多机互联插件和 Hub 设备连接"}`, http.StatusFailedDependency)
					return
				case <-time.After(250 * time.Millisecond):
				}
			}
			for attempt := 0; attempt < 2; attempt++ {
				sess, errCode, errBody, err := acquireSession(r.Context(), acctKey, machineID, attempt > 0)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				if sess == nil {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(errCode)
					_, _ = w.Write(errBody)
					return
				}
				hdrs := signVMHHeaders(sess, http.MethodPost, hubPath, body)
				resp, err := callHubForward(r.Context(), http.MethodPost, hubPath, hdrs, body, isStream)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
					_ = resp.Body.Close()
					continue
				}
				defer resp.Body.Close()
				if ct := resp.Header.Get("Content-Type"); ct != "" {
					w.Header().Set("Content-Type", ct)
				}
				w.WriteHeader(resp.StatusCode)
				_ = transport.CopyResponseStreaming(w, resp, false)
				return
			}
		}

		writeStatus := func(w http.ResponseWriter, r *http.Request) {
			ok, _, hubEP, _, jevAvail, models := resolveStatusAndCatalog(r.Context())
			w.Header().Set("Content-Type", "application/json")
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"available": false})
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 800*time.Millisecond)
			defer cancel()
			if onlineMachine(ctx, hubEP) == "" {
				// Search uses the account directly, without a signed machine session.
				_ = json.NewEncoder(w).Encode(map[string]any{
					"available": true, "hubEndpoint": hubEP, "searchUrl": kernelBase + "/official.vmh/search",
					"jevAvailable": false, "models": []vmhModel{},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"available":    true,
				"hubEndpoint":  hubEP,
				"llmBaseUrl":   kernelBase + "/official.vmh/llm/v1",
				"jevAvailable": jevAvail,
				"jevBaseUrl":   kernelBase + "/official.vmh/jev/v1",
				"searchUrl":    kernelBase + "/official.vmh/search",
				"token":        "vmh-local-session",
				"channelName":  "VMH 官方聚合",
				"models":       models,
			})
		}

		mux.HandleFunc("POST /internal/vmh/v1/status", writeStatus)
		mux.HandleFunc("GET /official.vmh/api/status", writeStatus)

		mux.HandleFunc("POST /official.vmh/search", func(w http.ResponseWriter, r *http.Request) {
			raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			resp, err := callHubForward(r.Context(), http.MethodPost, "/api/search", nil, raw, false)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			if ct := resp.Header.Get("Content-Type"); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		})

		handleJev := func(w http.ResponseWriter, r *http.Request) {
			raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			forwardSignedOfficial(w, r, "/api/official/v1/jev", raw, false)
		}
		mux.HandleFunc("POST /official.vmh/jev/v1/systemone", handleJev)
		mux.HandleFunc("POST /official.vmh/jev/systemone", handleJev)

		mux.HandleFunc("/official.vmh/llm/", func(w http.ResponseWriter, r *http.Request) {
			subPath := strings.TrimPrefix(r.URL.Path, "/official.vmh/llm")
			if !strings.HasPrefix(subPath, "/v1/") {
				subPath = "/v1/" + strings.TrimLeft(subPath, "/")
			}
			raw, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			isStream := bytes.Contains(raw, []byte(`"stream":true`)) || bytes.Contains(raw, []byte(`"stream": true`))
			forwardSignedOfficial(w, r, "/api/official"+subPath, raw, isStream)
		})

		return nil
	})
}
