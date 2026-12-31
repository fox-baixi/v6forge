package web

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"

	"github.com/fox-baixi/v6forge/internal/engine"
	"github.com/fox-baixi/v6forge/internal/model"
	"github.com/fox-baixi/v6forge/internal/wg"
)

type softwareItem struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	Installed      bool   `json:"installed"`
	Running        bool   `json:"running"`
	Version        string `json:"version,omitempty"`
	Path           string `json:"path,omitempty"`
	SupportsUpdate bool   `json:"supports_update"`
}

func (s *Server) registerSoftwareRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/software", s.requireAuth(http.HandlerFunc(s.handleListSoftware)))
	mux.Handle("POST /api/software/{id}/install", s.requireAuth(http.HandlerFunc(s.handleInstallSoftware)))
	mux.Handle("POST /api/software/{id}/uninstall", s.requireAuth(http.HandlerFunc(s.handleUninstallSoftware)))
}

func (s *Server) collectSoftwareItems() []softwareItem {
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

	return []softwareItem{
		{
			ID:             "realm",
			Name:           "Realm 转发引擎",
			Description:    "高性能端口转发引擎（支持指定端口、跨协议 v4↔v6、域名目标）",
			Installed:      engSt.RealmInstalled,
			Running:        engSt.RealmRunning,
			Version:        engSt.RealmVersion,
			Path:           realmPath,
			SupportsUpdate: true,
		},
		{
			ID:             "wireguard-tools",
			Name:           "WireGuard 工具 (wg)",
			Description:    "IPv6 WireGuard 分发服务端与隧道管理工具（wireguard-tools）",
			Installed:      wgFound || wgSt.WGInstalled,
			Running:        wgSt.Running,
			Version:        wgSt.WGVersion,
			Path:           wgPath,
			SupportsUpdate: false,
		},
		{
			ID:             "ndppd",
			Name:           "NDP 代理守护进程 (ndppd)",
			Description:    "On-link 机房分发 /80、/96、/112 等子网段时响应上游 NDP（单 /128 无需安装）",
			Installed:      ndpFound || wgSt.NDPPDInstalled,
			Running:        false,
			Version:        ndpVer,
			Path:           ndpPath,
			SupportsUpdate: false,
		},
		{
			ID:             "nftables",
			Name:           "nftables 防火墙引擎 (nft)",
			Description:    "Linux 内核级全端口（1-65535）与大端口段高速 NAT 转发",
			Installed:      nftFound || engSt.NftAvailable,
			Running:        engSt.NftRuleCount > 0,
			Version:        engSt.NftVersion,
			Path:           nftPath,
			SupportsUpdate: false,
		},
	}
}

func (s *Server) handleListSoftware(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"items": s.collectSoftwareItems(),
	})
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
		if err := wg.InstallPackages("wireguard-tools"); err != nil {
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
		if err := wg.InstallPackages("ndppd"); err != nil {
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
		if err := wg.InstallPackages("nftables"); err != nil {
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

	resp := map[string]any{
		"ok":      true,
		"id":      id,
		"version": ver,
		"items":   s.collectSoftwareItems(),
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

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"id":    id,
		"items": s.collectSoftwareItems(),
	})
}
