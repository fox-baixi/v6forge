package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/fox-baixi/v6forge/internal/auth"
	"github.com/fox-baixi/v6forge/internal/model"
)

var (
	ErrNotFound = errors.New("item not found")
)

// Store provides thread-safe atomic JSON persistence for AppState.
type Store struct {
	mu            sync.RWMutex
	filePath      string
	state         model.AppState
	generatedPass string
}

// New initializes a Store at filePath, creating defaults if it does not exist.
func New(filePath string, panelPort int, defaultUser, defaultPass string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(filePath), 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	s := &Store{filePath: filePath}
	if _, err := os.Stat(filePath); errors.Is(err, os.ErrNotExist) {
		secret, err := randomHex(32)
		if err != nil {
			return nil, err
		}
		if defaultUser == "" {
			defaultUser = "admin"
		}
		if defaultPass == "" {
			genPass, err := auth.GenerateRandomPassword(16)
			if err != nil {
				return nil, fmt.Errorf("generate initial password: %w", err)
			}
			defaultPass = genPass
			s.generatedPass = genPass
		}
		passHash, err := auth.HashPassword(defaultPass)
		if err != nil {
			return nil, err
		}
		s.state = model.AppState{
			Settings: model.Settings{
				PanelPort:         panelPort,
				SSHPort:           22,
				ProtectedPorts:    []int{22, panelPort},
				RealmBinaryPath:   "/usr/local/bin/realm",
				RealmDNSMode:      "ipv4_and_ipv6",
				RealmLogLevel:     "warn",
				DDNSIntervalSec:   60,
				AutoApplyOnBoot:   true,
				AdminUsername:     defaultUser,
				AdminPasswordHash: passHash,
				SessionSecret:     secret,
			},
			ManagedIPs:  []model.ManagedIP{},
			AnyIPRoutes: []model.AnyIPRoute{},
			Rules:       []model.Rule{},
			WireGuard:   defaultWGConfig(),
		}
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
		return s, nil
	}

	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read state file: %w", err)
	}
	if err := json.Unmarshal(raw, &s.state); err != nil {
		return nil, fmt.Errorf("parse state file: %w", err)
	}
	// Backfill missing defaults on upgrades
	dirty := false
	if s.state.Settings.PanelPort == 0 {
		s.state.Settings.PanelPort = panelPort
		dirty = true
	}
	if s.state.Settings.ProtectedPorts == nil {
		sshP := s.state.Settings.SSHPort
		if sshP <= 0 {
			sshP = 22
		}
		s.state.Settings.ProtectedPorts = []int{sshP, s.state.Settings.PanelPort}
		dirty = true
	}
	if s.state.Settings.RealmBinaryPath == "" {
		s.state.Settings.RealmBinaryPath = "/usr/local/bin/realm"
		dirty = true
	}
	if s.state.Settings.RealmDNSMode == "" {
		s.state.Settings.RealmDNSMode = "ipv4_and_ipv6"
		dirty = true
	}
	if s.state.Settings.RealmLogLevel == "" {
		s.state.Settings.RealmLogLevel = "warn"
		dirty = true
	}
	if s.state.Settings.DDNSIntervalSec <= 0 {
		s.state.Settings.DDNSIntervalSec = 60
		dirty = true
	}
	if s.state.Settings.SessionSecret == "" {
		secret, err := randomHex(32)
		if err != nil {
			return nil, err
		}
		s.state.Settings.SessionSecret = secret
		dirty = true
	}
	if backfillWGDefaults(&s.state.WireGuard) {
		dirty = true
	}
	if s.state.ManagedIPs == nil {
		s.state.ManagedIPs = []model.ManagedIP{}
	}
	if s.state.AnyIPRoutes == nil {
		s.state.AnyIPRoutes = []model.AnyIPRoute{}
	}
	if s.state.Rules == nil {
		s.state.Rules = []model.Rule{}
	}
	if dirty {
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func defaultWGConfig() model.WGConfig {
	return model.WGConfig{
		Interface:             "wg-v6",
		ListenPort:            51820,
		MTU:                   1420,
		StaleDays:             3,
		EnrollDefaultPrefix:   128,
		EnrollDefaultPriority: model.WGPriorityAuto,
		EnrollMaxPeers:        50,
		Peers:                 []model.WGPeer{},
	}
}

func backfillWGDefaults(wg *model.WGConfig) bool {
	dirty := false
	if wg.Interface == "" {
		wg.Interface = "wg-v6"
		dirty = true
	}
	if wg.ListenPort <= 0 || wg.ListenPort > 65535 {
		wg.ListenPort = 51820
		dirty = true
	}
	if wg.MTU < 1280 || wg.MTU > 1500 {
		wg.MTU = 1420
		dirty = true
	}
	if wg.StaleDays < 0 {
		wg.StaleDays = 3
		dirty = true
	}
	if wg.EnrollDefaultPrefix == 0 {
		wg.EnrollDefaultPrefix = 128
		dirty = true
	}
	if wg.EnrollDefaultPriority == "" {
		wg.EnrollDefaultPriority = model.WGPriorityAuto
		dirty = true
	}
	if wg.EnrollMaxPeers <= 0 {
		wg.EnrollMaxPeers = 50
		dirty = true
	}
	if wg.Peers == nil {
		wg.Peers = []model.WGPeer{}
	}
	return dirty
}

// GeneratedPassword returns the random password generated during first-run
// initialization, or an empty string if an explicit password or existing state was used.
func (s *Store) GeneratedPassword() string {
	return s.generatedPass
}

// RotateSessionSecret generates and persists a new random SessionSecret,
// immediately invalidating all previously issued session tokens.
func (s *Store) RotateSessionSecret() (string, error) {
	secret, err := randomHex(32)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Settings.SessionSecret = secret
	if err := s.saveLocked(); err != nil {
		return "", err
	}
	return secret, nil
}

// Snapshot returns a deep copy of the current AppState.
func (s *Store) Snapshot() model.AppState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cp := s.state
	cp.Settings.ProtectedPorts = append([]int(nil), s.state.Settings.ProtectedPorts...)
	cp.ManagedIPs = append([]model.ManagedIP(nil), s.state.ManagedIPs...)
	cp.AnyIPRoutes = append([]model.AnyIPRoute(nil), s.state.AnyIPRoutes...)
	cp.Rules = append([]model.Rule(nil), s.state.Rules...)
	cp.WireGuard.Peers = append([]model.WGPeer(nil), s.state.WireGuard.Peers...)
	return cp
}

// Settings returns a copy of current settings.
func (s *Store) Settings() model.Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.state.Settings
	cp.ProtectedPorts = append([]int(nil), s.state.Settings.ProtectedPorts...)
	return cp
}

// UpdateSettings updates settings atomically.
func (s *Store) UpdateSettings(fn func(*model.Settings) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(&s.state.Settings); err != nil {
		return err
	}
	return s.saveLocked()
}

// ListManagedIPs returns all managed IPs.
func (s *Store) ListManagedIPs() []model.ManagedIP {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]model.ManagedIP(nil), s.state.ManagedIPs...)
}

// AddManagedIPs inserts new managed IPs (skipping exact address duplicates).
func (s *Store) AddManagedIPs(items []model.ManagedIP) ([]model.ManagedIP, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing := make(map[string]struct{}, len(s.state.ManagedIPs))
	for _, ip := range s.state.ManagedIPs {
		existing[ip.Address] = struct{}{}
	}

	var added []model.ManagedIP
	now := time.Now().UTC()
	for _, item := range items {
		if _, dup := existing[item.Address]; dup {
			continue
		}
		if item.ID == "" {
			id, err := randomHex(8)
			if err != nil {
				return nil, err
			}
			item.ID = id
		}
		if item.CreatedAt.IsZero() {
			item.CreatedAt = now
		}
		s.state.ManagedIPs = append(s.state.ManagedIPs, item)
		existing[item.Address] = struct{}{}
		added = append(added, item)
	}
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return added, nil
}

// UpdateManagedIP updates a managed IP by ID.
func (s *Store) UpdateManagedIP(id string, fn func(*model.ManagedIP)) (model.ManagedIP, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.ManagedIPs {
		if s.state.ManagedIPs[i].ID == id {
			fn(&s.state.ManagedIPs[i])
			if err := s.saveLocked(); err != nil {
				return model.ManagedIP{}, err
			}
			return s.state.ManagedIPs[i], nil
		}
	}
	return model.ManagedIP{}, ErrNotFound
}

// DeleteManagedIP removes a managed IP by ID and returns the removed entry.
func (s *Store) DeleteManagedIP(id string) (model.ManagedIP, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, ip := range s.state.ManagedIPs {
		if ip.ID == id {
			s.state.ManagedIPs = append(s.state.ManagedIPs[:i], s.state.ManagedIPs[i+1:]...)
			if err := s.saveLocked(); err != nil {
				return model.ManagedIP{}, err
			}
			return ip, nil
		}
	}
	return model.ManagedIP{}, ErrNotFound
}

// ListRules returns all forwarding rules.
func (s *Store) ListRules() []model.Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]model.Rule(nil), s.state.Rules...)
}

// AddRule creates a new rule.
func (s *Store) AddRule(rule model.Rule) (model.Rule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rule.ID == "" {
		id, err := randomHex(8)
		if err != nil {
			return model.Rule{}, err
		}
		rule.ID = id
	}
	now := time.Now().UTC()
	rule.CreatedAt = now
	rule.UpdatedAt = now
	s.state.Rules = append(s.state.Rules, rule)
	if err := s.saveLocked(); err != nil {
		return model.Rule{}, err
	}
	return rule, nil
}

// UpdateRule updates an existing rule by ID.
func (s *Store) UpdateRule(id string, updated model.Rule) (model.Rule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.state.Rules {
		if r.ID == id {
			updated.ID = id
			updated.CreatedAt = r.CreatedAt
			updated.UpdatedAt = time.Now().UTC()
			s.state.Rules[i] = updated
			if err := s.saveLocked(); err != nil {
				return model.Rule{}, err
			}
			return updated, nil
		}
	}
	return model.Rule{}, ErrNotFound
}

// UpdateRuleResolvedRemote updates cached DDNS resolved IP for a rule.
func (s *Store) UpdateRuleResolvedRemote(id, resolvedIP string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Rules {
		if s.state.Rules[i].ID == id {
			if s.state.Rules[i].ResolvedRemote == resolvedIP {
				return nil
			}
			s.state.Rules[i].ResolvedRemote = resolvedIP
			return s.saveLocked()
		}
	}
	return nil
}

// DeleteRule removes a rule by ID.
func (s *Store) DeleteRule(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.state.Rules {
		if r.ID == id {
			s.state.Rules = append(s.state.Rules[:i], s.state.Rules[i+1:]...)
			return s.saveLocked()
		}
	}
	return ErrNotFound
}

// WGConfig returns a deep copy of current WireGuard configuration and peers.
func (s *Store) WGConfig() model.WGConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.state.WireGuard
	cp.Peers = append([]model.WGPeer(nil), s.state.WireGuard.Peers...)
	return cp
}

// UpdateWGConfig atomically mutates WireGuard configuration and persists state.
func (s *Store) UpdateWGConfig(fn func(*model.WGConfig) error) (model.WGConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(&s.state.WireGuard); err != nil {
		return model.WGConfig{}, err
	}
	if err := s.saveLocked(); err != nil {
		return model.WGConfig{}, err
	}
	cp := s.state.WireGuard
	cp.Peers = append([]model.WGPeer(nil), s.state.WireGuard.Peers...)
	return cp, nil
}

// AddWGPeer appends a new WireGuard peer with generated ID and DownloadToken.
func (s *Store) AddWGPeer(peer model.WGPeer) (model.WGPeer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if peer.ID == "" {
		id, err := randomHex(8)
		if err != nil {
			return model.WGPeer{}, err
		}
		peer.ID = id
	}
	if peer.DownloadToken == "" {
		tok, err := randomHex(24)
		if err != nil {
			return model.WGPeer{}, err
		}
		peer.DownloadToken = tok
	}
	if peer.CreatedAt.IsZero() {
		peer.CreatedAt = time.Now().UTC()
	}
	if peer.Priority == "" {
		peer.Priority = model.WGPriorityDeprecated
	}
	if peer.Status == "" {
		if peer.Enabled {
			peer.Status = "active"
		} else {
			peer.Status = "disabled"
		}
	}
	s.state.WireGuard.Peers = append(s.state.WireGuard.Peers, peer)
	if err := s.saveLocked(); err != nil {
		return model.WGPeer{}, err
	}
	return peer, nil
}

// UpdateWGPeer updates a peer by ID.
func (s *Store) UpdateWGPeer(id string, fn func(*model.WGPeer) error) (model.WGPeer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.WireGuard.Peers {
		if s.state.WireGuard.Peers[i].ID == id {
			if err := fn(&s.state.WireGuard.Peers[i]); err != nil {
				return model.WGPeer{}, err
			}
			if err := s.saveLocked(); err != nil {
				return model.WGPeer{}, err
			}
			return s.state.WireGuard.Peers[i], nil
		}
	}
	return model.WGPeer{}, ErrNotFound
}

// DeleteWGPeer removes a WireGuard peer by ID and returns the removed entry.
func (s *Store) DeleteWGPeer(id string) (model.WGPeer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.state.WireGuard.Peers {
		if p.ID == id {
			s.state.WireGuard.Peers = append(s.state.WireGuard.Peers[:i], s.state.WireGuard.Peers[i+1:]...)
			if err := s.saveLocked(); err != nil {
				return model.WGPeer{}, err
			}
			return p, nil
		}
	}
	return model.WGPeer{}, ErrNotFound
}

// PruneExpiredWGPeers removes all peers whose status is "expired" and returns the removed peers.
func (s *Store) PruneExpiredWGPeers() ([]model.WGPeer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var kept, removed []model.WGPeer
	for _, p := range s.state.WireGuard.Peers {
		if p.Status == "expired" {
			removed = append(removed, p)
		} else {
			kept = append(kept, p)
		}
	}
	if len(removed) == 0 {
		return nil, nil
	}
	if kept == nil {
		kept = []model.WGPeer{}
	}
	s.state.WireGuard.Peers = kept
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return removed, nil
}

func (s *Store) saveLocked() error {
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	tmp := s.filePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp state: %w", err)
	}
	if err := os.Rename(tmp, s.filePath); err != nil {
		return fmt.Errorf("commit state: %w", err)
	}
	return nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
