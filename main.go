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

	"vantaloom.dev/sdk/go/plugin"
	"vantaloom.dev/sdk/go/transport"
)

const vmhRuntimeUA = "vantaloom/1.0.0"

type vmhModel struct {
	ID            string `json:"id"`
	DisplayName   string `json:"displayName"`
	Protocol      string `json:"protocol"`
	Vendor        string `json:"vendor"`
	ContextWindow uint32 `json:"contextWindow"`
	SupportsTools bool   `json:"supportsTools"`
}

type vmhSignedSession struct {
	sessionID  string
	secret     []byte
	machineID  string
	renewAfter time.Time
	expiresAt  time.Time
}

type sessionManager struct {
	mu      sync.Mutex
	current *vmhSignedSession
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
		sessMgr := &sessionManager{}

		callHubForward := func(ctx context.Context, method, path string, headers map[string]string, body json.RawMessage, stream bool) (*http.Response, error) {
			payload, _ := json.Marshal(map[string]any{
				"method":  method,
				"path":    path,
				"headers": headers,
				"body":    body,
				"stream":  stream,
			})
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, kernelBase+"/internal/account/hub-forward", bytes.NewReader(payload))
			if err != nil {
				return nil, err
			}
			req.Header.Set("Content-Type", "application/json")
			return acctClient.Do(req)
		}

		acquireSession := func(ctx context.Context, machineID string, forceRefresh bool) (*vmhSignedSession, int, []byte, error) {
			now := time.Now()
			sessMgr.mu.Lock()
			if !forceRefresh && sessMgr.current != nil && sessMgr.current.machineID == machineID && now.Before(sessMgr.current.renewAfter) && now.Before(sessMgr.current.expiresAt) {
				cur := sessMgr.current
				sessMgr.mu.Unlock()
				return cur, 0, nil, nil
			}
			sessMgr.mu.Unlock()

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
				sessionID:  parsed.SessionID,
				secret:     secBytes,
				machineID:  machineID,
				renewAfter: parsed.RenewAfter,
				expiresAt:  parsed.ExpiresAt,
			}
			sessMgr.mu.Lock()
			sessMgr.current = next
			sessMgr.mu.Unlock()
			return next, http.StatusOK, nil, nil
		}

		checkSignedIn := func(ctx context.Context) (signedIn bool, hubEndpoint, machineID string, jevAvailable bool, models []vmhModel) {
			cCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			resp, err := callHubForward(cCtx, http.MethodGet, "/api/auth/me", nil, nil, false)
			if err != nil {
				return false, "", "", false, nil
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return false, "", "", false, nil
			}
			hubEP := resp.Header.Get("X-Vantaloom-Hub-Endpoint")
			mid := resp.Header.Get("X-Vantaloom-Machine-Id")

			catResp, cErr := callHubForward(cCtx, http.MethodGet, "/api/official/catalog", nil, nil, false)
			if cErr == nil {
				defer catResp.Body.Close()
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
			return true, hubEP, mid, jevAvailable, models
		}

		forwardSignedOfficial := func(w http.ResponseWriter, r *http.Request, hubPath string, body []byte, isStream bool) {
			ok, _, machineID, _, _ := checkSignedIn(r.Context())
			if !ok {
				http.Error(w, `{"error":"not signed in to Vantaloom Hub"}`, http.StatusUnauthorized)
				return
			}
			if machineID == "" {
				http.Error(w, `{"error":"local machine identity missing"}`, http.StatusFailedDependency)
				return
			}
			for attempt := 0; attempt < 2; attempt++ {
				sess, errCode, errBody, err := acquireSession(r.Context(), machineID, attempt > 0)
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
			ok, hubEP, _, jevAvail, models := checkSignedIn(r.Context())
			w.Header().Set("Content-Type", "application/json")
			if !ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"available": false})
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
