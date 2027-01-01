package gui

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"sshvpn/internal/bundle"
	"sshvpn/internal/profiles"
)

// Version is shown in exports made from the GUI; main sets it.
var Version = "dev"

const maxExportBody = 64 << 20

// profileList returns the saved profiles, through the daemon when it
// runs.
func (s *Server) profileList() ([]profiles.Profile, error) {
	if s.client.Ping() {
		list, _, err := s.client.ListVPS()
		return list, err
	}
	list, _ := s.store.List()
	return list, nil
}

func (s *Server) profileUpsert(p profiles.Profile) error {
	if s.client.Ping() {
		return s.client.UpsertVPS(p)
	}
	return s.store.Upsert(p)
}

// handleVPSExport returns an encrypted export of the selected profiles
// (all when names is empty) as {filename, content}.
func (s *Server) handleVPSExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Names       []string `json:"names"`
		Passphrase  string   `json:"passphrase"`
		IncludeKeys bool     `json:"include_keys"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	all, err := s.profileList()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	var list []profiles.Profile
	if len(req.Names) == 0 {
		list = all
	} else {
		want := map[string]bool{}
		for _, n := range req.Names {
			want[n] = true
		}
		for _, p := range all {
			if want[p.Name] {
				list = append(list, p)
			}
		}
		if len(list) != len(want) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "some selected VPS profiles no longer exist; reload and try again"})
			return
		}
	}
	data, pl, err := bundle.ExportPayload(list, bundle.ExportOptions{Passphrase: req.Passphrase, IncludeKeys: req.IncludeKeys, SSHVPNVersion: Version})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"filename":  fmt.Sprintf("sshvpn-profiles-%s.sshvpn", time.Now().Format("20060102")),
		"content":   string(data),
		"profiles":  pl.Names(),
		"keys":      len(pl.Keys),
		"host_keys": len(pl.HostKeys),
	})
}

// importPreviewItem describes one profile in an export file.
type importPreviewItem struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
	Key      bool   `json:"key"`
	HostKey  bool   `json:"host_key"`
	Exists   bool   `json:"exists"`
	SSHOnly  bool   `json:"ssh_only"`
	Jump     string `json:"jump,omitempty"` // user@host:port of the jump host
}

// handleVPSImport opens an export file. With preview it lists the
// profiles; otherwise it imports the selected ones.
func (s *Server) handleVPSImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Content    string   `json:"content"`
		Passphrase string   `json:"passphrase"`
		Preview    bool     `json:"preview"`
		Replace    bool     `json:"replace"`
		Names      []string `json:"names"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxExportBody)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	pl, err := bundle.Decrypt([]byte(req.Content), req.Passphrase)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, bundle.ErrDecrypt) {
			code = http.StatusUnauthorized
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	existing, err := s.profileList()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	have := map[string]bool{}
	for _, p := range existing {
		have[p.Name] = true
	}
	if req.Preview {
		items := []importPreviewItem{}
		for _, p := range pl.Profiles {
			d := p.Defaults()
			jump := ""
			if j, ok := d.ToConfig("").SSH.Jump(); ok {
				jump = fmt.Sprintf("%s@%s:%d", j.User, j.Host, j.Port)
			}
			items = append(items, importPreviewItem{
				Jump:     jump,
				Name:     p.Name,
				Endpoint: fmt.Sprintf("%s@%s:%d", d.User, d.Host, d.Port),
				Key:      len(pl.Keys[p.Name].Private) > 0,
				HostKey:  len(pl.HostKeys[p.Name]) > 0,
				Exists:   have[p.Name],
				SSHOnly:  p.SSHOnly,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"created": pl.Created, "sshvpn_version": pl.SSHVPNVersion, "profiles": items})
		return
	}
	if len(req.Names) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "select at least one VPS to import"})
		return
	}
	res, err := bundle.Import(pl, bundle.ImportOptions{
		Replace: req.Replace,
		Only:    req.Names,
		Exists:  func(n string) bool { return have[n] },
		Upsert:  s.profileUpsert,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	done, skipped, failed := res.Counts()
	writeJSON(w, http.StatusOK, map[string]any{"result": res, "imported": done, "skipped": skipped, "failed": failed})
}
