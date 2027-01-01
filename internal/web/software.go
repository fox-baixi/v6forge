package web

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fox-baixi/v6forge/internal/engine"
	"github.com/fox-baixi/v6forge/internal/model"
	"github.com/fox-baixi/v6forge/internal/wg"
)

const realmLatestCacheTTL = 10 * time.Minute

type softwareItem struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Description     string `json:"description"`
	Installed       bool   `json:"installed"`
	Running         bool   `json:"running"`
	Version         string `json:"version,omitempty"`
	LatestVersion   string `json:"latest_version,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	Path            string `json:"path,omitempty"`
	SupportsUpdate  bool   `json:"supports_update"`
}

type softwareUpdateCache struct {
	mu             sync.Mutex
	realmLatest    string
	realmCheckedAt time.Time
	realmFetcher   func() (string, error)
	pkgChecker     func(refresh bool, pkgs ...string) map[string]wg.PackageStatus
}

func newSoftwareUpdateCache() *softwareUpdateCache {
	return &softwareUpdateCache{
		realmFetcher: engine.FetchLatestRealmVersion,
		pkgChecker:   wg.CheckPackagesStatus,
	}
}

func (c *softwareUpdateCache) fetchRealmLatest(force bool) (string, string) {
	c.mu.Lock()
	fetcher := c.realmFetcher
	if !force && c.realmLatest != "" && time.Since(c.realmCheckedAt) < realmLatestCacheTTL {
		v := c.realmLatest
		c.mu.Unlock()
		return v, ""
	}
	cached := c.realmLatest
	c.mu.Unlock()

	if fetcher == nil {
		return cached, ""
	}
	latest, err := fetcher()
	if err != nil {
		return cached, err.Error()
	}

	c.mu.Lock()
	c.realmLatest = latest
	c.realmCheckedAt = time.Now()
	c.mu.Unlock()
	return latest, ""
}

func (c *softwareUpdateCache) checkPackages(refresh bool, pkgs ...string) map[string]wg.PackageStatus {
	c.mu.Lock()
	checker := c.pkgChecker
	c.mu.Unlock()
	if checker == nil {
		return nil
	}
	return checker(refresh, pkgs...)
}

var semverRe = regexp.MustCompile(`\b[vV]?(\d+)\.(\d+)(?:\.(\d+))?\b`)

func parseSemverParts(raw string) ([]int, bool) {
	m := semverRe.FindStringSubmatch(raw)
	if len(m) < 3 {
		return nil, false
	}
	major, err1 := strconv.Atoi(m[1])
	minor, err2 := strconv.Atoi(m[2])
	patch := 0
	var err3 error
	if m[3] != "" {
		patch, err3 = strconv.Atoi(m[3])
	}
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, false
	}
	return []int{major, minor, patch}, true
}

// compareSemver returns -1 if cur < latest, 0 if equal or unparseable, and 1 if cur > latest.
func compareSemver(cur, latest string) int {
	a, okA := parseSemverParts(cur)
	b, okB := parseSemverParts(latest)
	if !okA || !okB {
		return 0
	}
	for i := 0; i < 3; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func (s *Server) registerSoftwareRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/software", s.requireAuth(http.HandlerFunc(s.handleListSoftware)))
	mux.Handle("POST /api/software/{id}/install", s.requireAuth(http.HandlerFunc(s.handleInstallSoftware)))
	mux.Handle("POST /api/software/{id}/uninstall", s.requireAuth(http.HandlerFunc(s.handleUninstallSoftware)))
}

func (s *Server) collectSoftwareItems(forceCheck bool) ([]softwareItem, string) {
	settings := s.store.Settings()
	var engSt model.EngineStatus
	if s.engMgr != nil {
		engSt = s.engMgr.Status()
	}
	var wgSt wg.RuntimeStatus
	if s.wgMgr != nil {
		wgSt = s.wgMgr.Status()
	}

	realmPath := settings.RealmBinaryPath
	if realmPath == "" {
		realmPath = "/usr/local/bin/realm"
	}
	if !engSt.RealmInstalled {
		realmPath = ""
	}

	wgPath, wgFound := wg.FindTool("wg")
	ndpPath, ndpFound := wg.FindTool("ndppd")
	nftPath, nftFound := wg.FindTool("nft")

	ndpVer := ""
	if ndpFound {
		if out, err := exec.Command(ndpPath, "--version").CombinedOutput(); err == nil {
			ndpVer = strings.TrimSpace(strings.Split(string(out), "\n")[0])
		}
	}

	var (
		realmLatest   string
		realmCheckErr string
		pkgStats      map[string]wg.PackageStatus
	)
	if s.swUpdates != nil {
		var wait sync.WaitGroup
		wait.Add(2)
		go func() {
			defer wait.Done()
			realmLatest, realmCheckErr = s.swUpdates.fetchRealmLatest(forceCheck)
		}()
		go func() {
			defer wait.Done()
			pkgStats = s.swUpdates.checkPackages(forceCheck, "wireguard-tools", "ndppd", "nftables")
		}()
		wait.Wait()
	}

	realmUpdate := engSt.RealmInstalled && realmLatest != "" && compareSemver(engSt.RealmVersion, realmLatest) < 0

	wgPkg := pkgStats["wireguard-tools"]
	wgInstalled := wgFound || wgSt.WGInstalled
	wgVer := strings.TrimSpace(wgSt.WGVersion)
	if wgVer == "" {
		wgVer = wgPkg.InstalledVersion
	}

	ndpPkg := pkgStats["ndppd"]
	ndpInstalled := ndpFound || wgSt.NDPPDInstalled
	if ndpVer == "" {
		ndpVer = ndpPkg.InstalledVersion
	}

	nftPkg := pkgStats["nftables"]
	nftInstalled := nftFound || engSt.NftAvailable
	nftVer := strings.TrimSpace(engSt.NftVersion)
	if nftVer == "" {
		nftVer = nftPkg.InstalledVersion
	}

	items := []softwareItem{
		{
			ID:              "realm",
			Name:            "Realm 转发引擎",
			Description:     "高性能端口转发引擎（支持指定端口、跨协议 v4↔v6、域名目标）",
			Installed:       engSt.RealmInstalled,
			Running:         engSt.RealmRunning,
			Version:         engSt.RealmVersion,
			LatestVersion:   realmLatest,
			UpdateAvailable: realmUpdate,
			Path:            realmPath,
			SupportsUpdate:  true,
		},
		{
			ID:              "wireguard-tools",
			Name:            "WireGuard 工具 (wg)",
			Description:     "IPv6 WireGuard 分发服务端与隧道管理工具（wireguard-tools）",
			Installed:       wgInstalled,
			Running:         wgSt.Running,
			Version:         wgVer,
			LatestVersion:   wgPkg.LatestVersion,
			UpdateAvailable: wgInstalled && wgPkg.UpdateAvailable,
			Path:            wgPath,
			SupportsUpdate:  true,
		},
		{
			ID:              "ndppd",
			Name:            "NDP 代理守护进程 (ndppd)",
			Description:     "On-link 机房分发 /80、/96、/112 等子网段时响应上游 NDP（单 /128 无需安装）",
			Installed:       ndpInstalled,
			Running:         false,
			Version:         ndpVer,
			LatestVersion:   ndpPkg.LatestVersion,
			UpdateAvailable: ndpInstalled && ndpPkg.UpdateAvailable,
			Path:            ndpPath,
			SupportsUpdate:  true,
		},
		{
			ID:              "nftables",
			Name:            "nftables 防火墙引擎 (nft)",
			Description:     "Linux 内核级全端口（1-65535）与大端口段高速 NAT 转发",
			Installed:       nftInstalled,
			Running:         engSt.NftRuleCount > 0,
			Version:         nftVer,
			LatestVersion:   nftPkg.LatestVersion,
			UpdateAvailable: nftInstalled && nftPkg.UpdateAvailable,
			Path:            nftPath,
			SupportsUpdate:  true,
		},
	}
	return items, realmCheckErr
}

func (s *Server) handleListSoftware(w http.ResponseWriter, r *http.Request) {
	forceCheck := r.URL.Query().Get("check") == "1"
	items, checkWarn := s.collectSoftwareItems(forceCheck)
	resp := map[string]any{
		"items": items,
	}
	if checkWarn != "" {
		resp["check_warning"] = checkWarn
	}
	writeJSON(w, http.StatusOK, resp)
}

func installOrUpgradePackage(toolBin, pkgName string) error {
	if _, installed := wg.FindTool(toolBin); installed {
		return wg.UpgradePackages(pkgName)
	}
	return wg.InstallPackages(pkgName)
}

func (s *Server) handleInstallSoftware(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var (
		ver     string
		warning string
	)

	switch id {
	case "realm":
		target, err := validateRealmBinaryPath(s.store.Settings().RealmBinaryPath)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		v, err := engine.InstallRealmBinary(target)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		ver = v
		if s.engMgr != nil {
			if err := s.engMgr.ApplyAll(); err != nil {
				warning = err.Error()
			}
		}

	case "wireguard-tools":
		if err := installOrUpgradePackage("wg", "wireguard-tools"); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		wgPath, ok := wg.FindTool("wg")
		if !ok {
			writeError(w, http.StatusInternalServerError, "包管理器执行完毕，但仍未找到 wg 命令，请检查系统软件源")
			return
		}
		if out, err := exec.Command(wgPath, "--version").CombinedOutput(); err == nil {
			ver = strings.TrimSpace(string(out))
		}
		if s.wgMgr != nil {
			s.wgMgr.ClearStaleToolError()
			if err := s.wgMgr.Apply(); err != nil {
				warning = err.Error()
			}
		}

	case "ndppd":
		if err := installOrUpgradePackage("ndppd", "ndppd"); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if _, ok := wg.FindTool("ndppd"); !ok {
			writeError(w, http.StatusInternalServerError, "包管理器执行完毕，但仍未找到 ndppd 命令，请检查系统软件源")
			return
		}
		if s.wgMgr != nil {
			s.wgMgr.ClearStaleToolError()
			if err := s.wgMgr.Apply(); err != nil {
				warning = err.Error()
			}
		}

	case "nftables":
		if err := installOrUpgradePackage("nft", "nftables"); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		nftPath, ok := wg.FindTool("nft")
		if !ok {
			writeError(w, http.StatusInternalServerError, "包管理器执行完毕，但仍未找到 nft 命令，请检查系统软件源")
			return
		}
		if out, err := exec.Command(nftPath, "--version").CombinedOutput(); err == nil {
			ver = strings.TrimSpace(string(out))
		}
		if s.engMgr != nil {
			if err := s.engMgr.ApplyAll(); err != nil {
				warning = err.Error()
			}
		}

	default:
		writeError(w, http.StatusNotFound, fmt.Sprintf("未知软件项: %s", id))
		return
	}

	items, _ := s.collectSoftwareItems(false)
	resp := map[string]any{
		"ok":      true,
		"id":      id,
		"version": ver,
		"items":   items,
	}
	if warning != "" {
		resp["apply_warning"] = warning
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUninstallSoftware(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))

	switch id {
	case "realm":
		if s.engMgr != nil {
			s.engMgr.StopRealm()
		}
		target, err := validateRealmBinaryPath(s.store.Settings().RealmBinaryPath)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
			writeError(w, http.StatusInternalServerError, "删除 realm 二进制失败: "+err.Error())
			return
		}

	case "wireguard-tools":
		if s.wgMgr != nil {
			s.wgMgr.Cleanup()
		}
		_, _ = s.store.UpdateWGConfig(func(c *model.WGConfig) error {
			c.Enabled = false
			c.EnrollEnabled = false
			return nil
		})
		if err := wg.UninstallPackages("wireguard-tools"); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

	case "ndppd":
		if s.wgMgr != nil {
			s.wgMgr.StopNDPPD()
		}
		if err := wg.UninstallPackages("ndppd"); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

	case "nftables":
		if s.engMgr != nil {
			s.engMgr.ClearNftTable()
		}
		if err := wg.UninstallPackages("nftables"); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}

	default:
		writeError(w, http.StatusNotFound, fmt.Sprintf("未知软件项: %s", id))
		return
	}

	items, _ := s.collectSoftwareItems(false)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"id":    id,
		"items": items,
	})
}
