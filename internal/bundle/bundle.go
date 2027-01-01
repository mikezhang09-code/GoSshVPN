// Package bundle exports and imports VPS profiles as one encrypted
// file, so the work of setting up profiles (endpoints, keys, pinned
// host keys, tunables) moves to another machine or survives a rebuild.
//
// The whole payload is encrypted: profile settings, each profile's
// private and public key, and the known_hosts lines that pin each
// server's host key. Without the passphrase the file shows only its
// format and key-derivation parameters, not even the server
// addresses. Encryption is AES-256-GCM with a key from
// PBKDF2-HMAC-SHA256 over the passphrase (random salt, 600k
// iterations); the header is bound into the GCM tag, so it cannot be
// altered either. Standard library only.
package bundle

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"sshvpn/internal/config"
	"sshvpn/internal/profiles"
	"sshvpn/internal/sshnative"
)

const (
	// Format and Version identify the file.
	Format  = "sshvpn-profiles"
	Version = 1

	kdfPBKDF2SHA256 = "pbkdf2-sha256"
	// DefaultIterations is the PBKDF2 work factor for new files.
	DefaultIterations = 600_000
	// Accepted range when reading, so a crafted file cannot make
	// import spin for minutes (or derive with a trivial factor).
	minIterations = 100_000
	maxIterations = 10_000_000

	// MinPassphrase is the shortest passphrase accepted for export.
	MinPassphrase = 8
	// maxFileSize bounds what Decrypt will parse.
	maxFileSize = 64 << 20
)

// ErrDecrypt means the passphrase is wrong or the file was altered.
var ErrDecrypt = errors.New("wrong passphrase, or the file is damaged")

// header is the unencrypted part of the file; its JSON encoding is
// the GCM additional data.
type header struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
}

type fileJSON struct {
	header
	Data []byte `json:"data"`
}

// Key is one profile's key pair as exported.
type Key struct {
	Private    []byte `json:"private"`
	Public     string `json:"public,omitempty"`
	SourcePath string `json:"source_path"`
}

// Payload is the decrypted content.
type Payload struct {
	Created       string              `json:"created"`
	SSHVPNVersion string              `json:"sshvpn_version"`
	Profiles      []profiles.Profile  `json:"profiles"`
	Keys          map[string]Key      `json:"keys,omitempty"`      // by profile name
	HostKeys      map[string][]string `json:"host_keys,omitempty"` // known_hosts lines by profile name (VPS and jump host)
	// JumpKeys holds a jump host's own key, by profile name, when it
	// is not the profile's key.
	JumpKeys map[string]Key `json:"jump_keys,omitempty"`
}

// ExportOptions controls Export.
type ExportOptions struct {
	Passphrase string
	// IncludeKeys copies each profile's private key (and .pub when
	// present) into the file. Export fails if a key cannot be read.
	IncludeKeys bool
	// KnownHostsFiles are searched for host-key pins; nil means the
	// running user's and the system's (sshnative.KnownHostsFiles).
	KnownHostsFiles []string
	SSHVPNVersion   string
	// Iterations overrides DefaultIterations (tests only).
	Iterations int
}

// Export encrypts list into a bundle file's bytes.
func Export(list []profiles.Profile, opts ExportOptions) ([]byte, error) {
	data, _, err := ExportPayload(list, opts)
	return data, err
}

// ExportPayload is Export that also returns what went into the file.
func ExportPayload(list []profiles.Profile, opts ExportOptions) ([]byte, *Payload, error) {
	if len(opts.Passphrase) < MinPassphrase {
		return nil, nil, fmt.Errorf("passphrase must be at least %d characters", MinPassphrase)
	}
	if len(list) == 0 {
		return nil, nil, errors.New("no profiles to export")
	}
	files := opts.KnownHostsFiles
	if files == nil {
		files = sshnative.KnownHostsFiles()
	}
	pl := Payload{
		Created:       time.Now().UTC().Format(time.RFC3339),
		SSHVPNVersion: opts.SSHVPNVersion,
		Keys:          map[string]Key{},
		HostKeys:      map[string][]string{},
		JumpKeys:      map[string]Key{},
	}
	for _, p := range list {
		p.LastRTTMs, p.LastTested = 0, ""
		// An unset engine means this platform's default, which differs
		// between Linux and Windows: write the effective engine, so the
		// profile behaves the same wherever it is imported.
		if p.Engine == "" {
			if p.Base != nil && p.Base.SSH.Engine != "" {
				p.Engine = p.Base.SSH.Engine
			} else {
				p.Engine = config.DefaultEngine()
			}
		}
		if p.JumpKeyFile == p.KeyFile {
			// The same key: leave it to the default, so it follows
			// key_file when import rewrites that.
			p.JumpKeyFile = ""
		}
		pl.Profiles = append(pl.Profiles, p)
		if opts.IncludeKeys && p.KeyFile != "" {
			k, err := readKey(p.KeyFile)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: read key: %w", p.Name, err)
			}
			pl.Keys[p.Name] = k
		}
		if opts.IncludeKeys && p.JumpHost != "" && p.JumpKeyFile != "" {
			k, err := readKey(p.JumpKeyFile)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: read jump host key: %w", p.Name, err)
			}
			pl.JumpKeys[p.Name] = k
		}
		d := p.Defaults()
		lines := sshnative.KnownHostsEntries(files, d.Host, d.Port)
		if j, ok := d.ToConfig("").SSH.Jump(); ok {
			lines = appendNew(lines, sshnative.KnownHostsEntries(files, j.Host, j.Port))
		}
		if len(lines) > 0 {
			pl.HostKeys[p.Name] = lines
		}
	}
	plain, err := json.Marshal(pl)
	if err != nil {
		return nil, nil, err
	}
	iter := opts.Iterations
	if iter == 0 {
		iter = DefaultIterations
	}
	h := header{Format: Format, Version: Version, KDF: kdfPBKDF2SHA256, Iterations: iter,
		Salt: randomBytes(16), Nonce: randomBytes(12)}
	aead, err := newAEAD(opts.Passphrase, h)
	if err != nil {
		return nil, nil, err
	}
	aad, _ := json.Marshal(h)
	out := fileJSON{header: h, Data: aead.Seal(nil, h.Nonce, plain, aad)}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return data, &pl, nil
}

func readKey(path string) (Key, error) {
	priv, err := os.ReadFile(path)
	if err != nil {
		return Key{}, err
	}
	k := Key{Private: priv, SourcePath: path}
	if pub, err := os.ReadFile(path + ".pub"); err == nil {
		k.Public = string(pub)
	}
	return k, nil
}

// appendNew appends the lines of more that list does not hold yet.
func appendNew(list, more []string) []string {
	seen := map[string]bool{}
	for _, l := range list {
		seen[l] = true
	}
	for _, l := range more {
		if !seen[l] {
			seen[l] = true
			list = append(list, l)
		}
	}
	return list
}

// Decrypt opens a bundle file with passphrase.
func Decrypt(data []byte, passphrase string) (*Payload, error) {
	if len(data) > maxFileSize {
		return nil, errors.New("file too large to be an sshvpn profile export")
	}
	var f fileJSON
	if err := json.Unmarshal(data, &f); err != nil || f.Format != Format {
		return nil, errors.New("not an sshvpn profile export")
	}
	if f.Version != Version {
		return nil, fmt.Errorf("export format version %d is not supported by this sshvpn (wants %d)", f.Version, Version)
	}
	if f.KDF != kdfPBKDF2SHA256 || f.Iterations < minIterations || f.Iterations > maxIterations ||
		len(f.Salt) < 16 || len(f.Nonce) != 12 {
		return nil, errors.New("unsupported or damaged export header")
	}
	aead, err := newAEAD(passphrase, f.header)
	if err != nil {
		return nil, err
	}
	aad, _ := json.Marshal(f.header)
	plain, err := aead.Open(nil, f.Nonce, f.Data, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	var pl Payload
	if err := json.Unmarshal(plain, &pl); err != nil {
		return nil, fmt.Errorf("decrypted content is damaged: %w", err)
	}
	return &pl, nil
}

// Names lists the payload's profile names in file order.
func (p *Payload) Names() []string {
	out := make([]string, 0, len(p.Profiles))
	for _, pr := range p.Profiles {
		out = append(out, pr.Name)
	}
	return out
}

func newAEAD(passphrase string, h header) (cipher.AEAD, error) {
	key := pbkdf2SHA256([]byte(passphrase), h.Salt, h.Iterations, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	return b
}

// pbkdf2SHA256 is PBKDF2 (RFC 8018) with HMAC-SHA256. Go 1.22's
// standard library has no PBKDF2, and the module takes no
// dependencies.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hLen := prf.Size()
	blocks := (keyLen + hLen - 1) / hLen
	var idx [4]byte
	dk := make([]byte, 0, blocks*hLen)
	u := make([]byte, hLen)
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(idx[:], uint32(block))
		prf.Write(idx[:])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hLen:]
		copy(u, t)
		for i := 2; i <= iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for x := range u {
				t[x] ^= u[x]
			}
		}
	}
	return dk[:keyLen]
}
