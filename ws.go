package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type WSMessage struct {
	Type       string `json:"type"`
	ID         string `json:"id,omitempty"`
	Region     string `json:"region,omitempty"`
	Host       string `json:"host,omitempty"`
	Port       string `json:"port,omitempty"`
	BaseDir    string `json:"baseDir,omitempty"`
	Proxy      string `json:"proxy,omitempty"`
	LoginFirst bool   `json:"loginFirst,omitempty"`
	Data       string `json:"data,omitempty"`
	Payload    any    `json:"payload,omitempty"`
}

type WSClient struct {
	hub         *Hub
	conn        *websocket.Conn
	send        chan []byte
	session     *AuthSession
	publicToken string
}

func (c *WSClient) writePump() {
	defer c.conn.Close()
	for msg := range c.send {
		_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
			return
		}
	}
}

func (c *WSClient) isAdmin() bool {
	return c.session != nil && c.session.Role == RoleAdmin
}

func (c *WSClient) canSeeOwner(ownerID string) bool {
	if c.isAdmin() {
		return true
	}
	return c.session != nil && ownerID != "" && c.session.UserID == ownerID
}

type Hub struct {
	mu      sync.RWMutex
	clients map[*WSClient]bool
}

func NewHub() *Hub {
	return &Hub{
		clients: make(map[*WSClient]bool),
	}
}

func (h *Hub) Run(ctx context.Context) {
	<-ctx.Done()
	h.mu.Lock()
	for c := range h.clients {
		delete(h.clients, c)
		close(c.send)
	}
	h.mu.Unlock()
}

func (h *Hub) Register(c *WSClient) {
	h.mu.Lock()
	h.clients[c] = true
	h.mu.Unlock()
}

func (h *Hub) Unregister(c *WSClient) {
	h.mu.Lock()
	if _, ok := h.clients[c]; ok {
		delete(h.clients, c)
		close(c.send)
	}
	h.mu.Unlock()
}

func (h *Hub) sendToClient(c *WSClient, msg WSMessage) {
	data, err := json.Marshal(msg)
	if err != nil {
		return
	}
	select {
	case c.send <- data:
	default:
	}
}

func (h *Hub) BroadcastStateUpdate(snap ProcessSnapshot) {
	data, err := json.Marshal(WSMessage{
		Type:    "state_update",
		ID:      snap.ID,
		Payload: snap,
	})
	if err != nil {
		return
	}
	h.mu.RLock()
	for c := range h.clients {
		if c.publicToken != "" {
			continue
		}
		if c.canSeeOwner(snap.OwnerID) {
			select {
			case c.send <- data:
			default:
			}
		}
	}
	h.mu.RUnlock()
}

func (h *Hub) BroadcastStateBatch(snaps []ProcessSnapshot) {
	if len(snaps) == 0 {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if len(h.clients) == 0 {
		return
	}
	var adminPayload []byte
	for c := range h.clients {
		if c.publicToken != "" {
			continue
		}
		if c.isAdmin() {
			if adminPayload == nil {
				adminPayload, _ = json.Marshal(WSMessage{Type: "state_batch", Payload: snaps})
			}
			if adminPayload != nil {
				select {
				case c.send <- adminPayload:
				default:
				}
			}
			continue
		}
		if c.session == nil {
			continue
		}
		var mine []ProcessSnapshot
		for _, s := range snaps {
			if s.OwnerID != "" && s.OwnerID == c.session.UserID {
				mine = append(mine, s)
			}
		}
		if len(mine) == 0 {
			continue
		}
		if raw, err := json.Marshal(WSMessage{Type: "state_batch", Payload: mine}); err == nil {
			select {
			case c.send <- raw:
			default:
			}
		}
	}
}

func (h *Hub) BroadcastRawLog(ownerID string, pubTok string, id string, chunk string) {
	data, err := json.Marshal(WSMessage{
		Type: "log_raw",
		ID:   id,
		Data: chunk,
	})
	if err != nil {
		return
	}
	h.mu.RLock()
	for c := range h.clients {
		if c.publicToken != "" {
			if pubTok != "" && c.publicToken == pubTok {
				select {
				case c.send <- data:
				default:
				}
			}
			continue
		}
		if c.canSeeOwner(ownerID) {
			select {
			case c.send <- data:
			default:
			}
		}
	}
	h.mu.RUnlock()
}

func (h *Hub) BroadcastProcessRemoved(ownerID string, id string) {
	data, err := json.Marshal(WSMessage{
		Type: "process_removed",
		ID:   id,
	})
	if err != nil {
		return
	}
	h.mu.RLock()
	for c := range h.clients {
		if c.publicToken != "" {
			continue
		}
		if c.canSeeOwner(ownerID) {
			select {
			case c.send <- data:
			default:
			}
		}
	}
	h.mu.RUnlock()
}

func (h *Hub) BroadcastSystemStats(stats SystemStats) {
	data, err := json.Marshal(WSMessage{
		Type:    "system_stats",
		Payload: stats,
	})
	if err != nil {
		return
	}
	h.mu.RLock()
	for c := range h.clients {
		if c.isAdmin() {
			select {
			case c.send <- data:
			default:
			}
		}
	}
	h.mu.RUnlock()
}

func (h *Hub) BroadcastPublicLoginResult(pubTok string, payload map[string]any) {
	if pubTok == "" {
		return
	}
	data, err := json.Marshal(WSMessage{
		Type:    "public_login_result",
		Payload: payload,
	})
	if err != nil {
		return
	}
	h.mu.RLock()
	for c := range h.clients {
		if c.publicToken == pubTok {
			select {
			case c.send <- data:
			default:
			}
		}
	}
	h.mu.RUnlock()
}

func HandleWebSocket(hub *Hub, auth *AuthService, manager *Manager) http.HandlerFunc {
	upgrader := websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool {
			return auth.CheckSameOrigin(r)
		},
	}

	return func(w http.ResponseWriter, r *http.Request) {
		pubTok := strings.TrimSpace(r.URL.Query().Get("public_token"))
		var sess *AuthSession
		if pubTok != "" {
			if !auth.PublicLoginEnabled() {
				writeJSONPayload(w, http.StatusForbidden, map[string]any{"ok": false, "msg": "public login disabled"})
				return
			}
			if manager.FindProcessByPublicToken(pubTok) == nil {
				writeJSONPayload(w, http.StatusUnauthorized, map[string]any{"ok": false, "msg": "invalid public login token"})
				return
			}
		} else {
			s, status, msg := auth.CheckAuth(r)
			if status != http.StatusOK || s == nil {
				writeJSONPayload(w, status, map[string]any{"ok": false, "msg": msg})
				return
			}
			sess = s
		}

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			log.Printf("ws upgrade failed: %v", err)
			return
		}
		client := &WSClient{
			hub:         hub,
			conn:        conn,
			send:        make(chan []byte, 256),
			session:     sess,
			publicToken: pubTok,
		}
		hub.Register(client)
		go client.writePump()

		if pubTok != "" {
			if p := manager.FindProcessByPublicToken(pubTok); p != nil {
				p.mutex.Lock()
				rawCopy := string(p.rawLogBuf)
				pid := p.ID
				p.mutex.Unlock()
				hub.sendToClient(client, WSMessage{Type: "full_log_raw", ID: pid, Data: rawCopy})
			}
		} else {
			hub.sendToClient(client, WSMessage{
				Type:    "full_status",
				Payload: manager.GetSnapshotsForSession(sess),
			})
		}

		for {
			msgType, message, err := conn.ReadMessage()
			if err != nil {
				hub.Unregister(client)
				if pubTok != "" {
					if p := manager.FindProcessByPublicToken(pubTok); p != nil {
						go func(proc *ManagedProcess) {
							time.Sleep(15 * time.Second)
							proc.mutex.Lock()
							stillTemp := proc.isPublicTemp && proc.State == StateLoggingIn
							pid := proc.ID
							proc.mutex.Unlock()
							if stillTemp {
								_ = manager.RemoveProcess(pid)
							}
						}(p)
					}
				}
				break
			}
			if msgType != websocket.TextMessage {
				continue
			}
			var msg WSMessage
			if err := json.Unmarshal(message, &msg); err != nil {
				continue
			}

			if pubTok != "" {
				p := manager.FindProcessByPublicToken(pubTok)
				if p == nil {
					hub.sendToClient(client, WSMessage{Type: "error", Data: "login session expired"})
					continue
				}
				switch msg.Type {
				case "stdin":
					if err := p.Write(msg.Data, false); err != nil {
						hub.sendToClient(client, WSMessage{Type: "log_raw", ID: p.ID, Data: fmt.Sprintf("\r\n\033[31mwrite failed: %v\033[0m\r\n", err)})
					}
				case "get_logs":
					p.mutex.Lock()
					rawCopy := string(p.rawLogBuf)
					p.mutex.Unlock()
					hub.sendToClient(client, WSMessage{Type: "full_log_raw", ID: p.ID, Data: rawCopy})
				}
				continue
			}

			isAdmin := auth.IsAdmin(sess)

			switch msg.Type {
			case "add_process":
				var cfg ProcessConfig
				if isAdmin {
					cfg = ProcessConfig{
						Region:  msg.Region,
						Host:    msg.Host,
						Port:    msg.Port,
						BaseDir: msg.BaseDir,
						Proxy:   msg.Proxy,
						Enabled: true,
					}
				} else {
					if manager.CountUserProcesses(sess.UserID) >= manager.AppCfg.Server.MaxAccountsPerUser {
						hub.sendToClient(client, WSMessage{
							Type: "error",
							Data: fmt.Sprintf("account limit reached (%d)", manager.AppCfg.Server.MaxAccountsPerUser),
						})
						continue
					}
					cfg = ProcessConfig{
						OwnerID:    sess.UserID,
						OwnerEmail: sess.Email,
						Region:     msg.Region,
						Host:       "127.0.0.1",
						Enabled:    true,
					}
					msg.LoginFirst = true
				}
				if _, err := manager.AddOrUpdateProcess(cfg, msg.LoginFirst); err != nil {
					hub.sendToClient(client, WSMessage{Type: "error", Data: err.Error()})
				}

			case "login_process":
				p := manager.GetProcess(msg.ID)
				if p == nil || !auth.CanManageProcess(sess, p.OwnerID) {
					hub.sendToClient(client, WSMessage{Type: "error", Data: "forbidden"})
					continue
				}
				go p.StartLogin()

			case "start_process", "restart_process":
				p := manager.GetProcess(msg.ID)
				if p == nil || !auth.CanManageProcess(sess, p.OwnerID) {
					hub.sendToClient(client, WSMessage{Type: "error", Data: "forbidden"})
					continue
				}
				go p.StartServer()

			case "stop_process":
				p := manager.GetProcess(msg.ID)
				if p == nil || !auth.CanManageProcess(sess, p.OwnerID) {
					hub.sendToClient(client, WSMessage{Type: "error", Data: "forbidden"})
					continue
				}
				go p.Stop()

			case "remove_process":
				p := manager.GetProcess(msg.ID)
				if p == nil || !auth.CanManageProcess(sess, p.OwnerID) {
					hub.sendToClient(client, WSMessage{Type: "error", Data: "forbidden"})
					continue
				}
				go func(id string) {
					if err := manager.RemoveProcess(id); err != nil {
						log.Printf("remove process [%s] failed: %v", id, err)
					}
				}(msg.ID)

			case "stdin":
				p := manager.GetProcess(msg.ID)
				if p == nil || !auth.CanManageProcess(sess, p.OwnerID) {
					hub.sendToClient(client, WSMessage{Type: "error", Data: "forbidden"})
					continue
				}
				if err := p.Write(msg.Data, isAdmin); err != nil {
					hub.sendToClient(client, WSMessage{
						Type: "log_raw",
						ID:   msg.ID,
						Data: fmt.Sprintf("\r\n\033[31mwrite failed: %v\033[0m\r\n", err),
					})
				}

			case "get_logs":
				p := manager.GetProcess(msg.ID)
				if p == nil || !auth.CanManageProcess(sess, p.OwnerID) {
					hub.sendToClient(client, WSMessage{Type: "error", Data: "forbidden"})
					continue
				}
				p.mutex.Lock()
				rawCopy := string(p.rawLogBuf)
				p.mutex.Unlock()
				hub.sendToClient(client, WSMessage{
					Type: "full_log_raw",
					ID:   p.ID,
					Data: rawCopy,
				})
			}
		}
	}
}