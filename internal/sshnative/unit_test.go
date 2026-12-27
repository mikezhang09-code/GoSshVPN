package sshnative

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMpintEncoding(t *testing.T) {
	cases := []struct {
		in, want []byte
	}{
		{nil, []byte{0, 0, 0, 0}},
		{[]byte{0, 0}, []byte{0, 0, 0, 0}},
		{[]byte{0x7f}, []byte{0, 0, 0, 1, 0x7f}},
		{[]byte{0x80}, []byte{0, 0, 0, 2, 0, 0x80}},
		{[]byte{0, 0, 0x12, 0x34}, []byte{0, 0, 0, 2, 0x12, 0x34}},
	}
	for _, c := range cases {
		if got := appendMpint(nil, c.in); !bytes.Equal(got, c.want) {
			t.Errorf("appendMpint(%x) = %x, want %x", c.in, got, c.want)
		}
		r := reader{b: c.want}
		mag := r.mpint()
		trimmed := bytes.TrimLeft(c.in, "\x00")
		if r.err != nil || !bytes.Equal(mag, trimmed) {
			t.Errorf("mpint round trip of %x = %x (%v)", c.in, mag, r.err)
		}
	}
	r := reader{b: []byte{0, 0, 0, 1, 0x80}}
	if r.mpint(); r.err == nil {
		t.Error("negative mpint accepted")
	}
}

func TestReaderStickyError(t *testing.T) {
	r := reader{b: []byte{0, 0, 0, 9, 'a'}}
	if s := r.str(); s != nil || r.err == nil {
		t.Fatalf("short string read %q, err %v", s, r.err)
	}
	if v := r.u32(); v != 0 {
		t.Errorf("read after error returned %d", v)
	}
}

func TestNameList(t *testing.T) {
	var w writer
	w.nameList([]string{"a", "bb", "c"})
	w.nameList(nil)
	r := reader{b: w.b}
	if got := r.nameList(); strings.Join(got, ",") != "a,bb,c" {
		t.Errorf("got %v", got)
	}
	if got := r.nameList(); got != nil || r.err != nil {
		t.Errorf("empty list = %v, %v", got, r.err)
	}
}

func TestChoosePrefersClientOrder(t *testing.T) {
	got, err := choose([]string{"x", "y", "z"}, []string{"z", "y"}, "test")
	if err != nil || got != "y" {
		t.Fatalf("choose = %q, %v", got, err)
	}
	if _, err := choose([]string{"x"}, []string{"q"}, "test"); err == nil {
		t.Fatal("no error for disjoint lists")
	}
}

func TestPreferKnown(t *testing.T) {
	got := preferKnown(hostKeyAlgos, []string{"ssh-rsa"})
	if got[0] != "rsa-sha2-512" || got[1] != "rsa-sha2-256" || got[2] != "ssh-ed25519" {
		t.Fatalf("preferKnown = %v", got)
	}
	if got := preferKnown(hostKeyAlgos, nil); strings.Join(got, ",") != strings.Join(hostKeyAlgos, ",") {
		t.Fatalf("no known types changed the order: %v", got)
	}
}

func TestDeriveKeyExtends(t *testing.T) {
	k := appendMpint(nil, []byte{1, 2, 3})
	h := bytes.Repeat([]byte{7}, 32)
	short := deriveKey(k, h, h, 'C', 16)
	long := deriveKey(k, h, h, 'C', 64)
	if !bytes.Equal(short, long[:16]) || len(long) != 64 {
		t.Fatalf("extended key does not start with the short key")
	}
	if bytes.Equal(deriveKey(k, h, h, 'D', 16), short) {
		t.Fatal("different letters gave the same key")
	}
}

func TestPacketRoundTripGCM(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 16)
	iv := bytes.Repeat([]byte{2}, 12)
	var wire bytes.Buffer
	w := newTransport(nil)
	w.conn = writerConn{&wire}
	r := newTransport(nil)
	var err error
	if w.out, err = newGCMDirection(key, iv); err != nil {
		t.Fatal(err)
	}
	if r.in, err = newGCMDirection(key, iv); err != nil {
		t.Fatal(err)
	}
	msgs := [][]byte{{94}, bytes.Repeat([]byte{94, 0xaa}, 1000), {2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}}
	for _, m := range msgs {
		if err := w.writePacket(m); err != nil {
			t.Fatal(err)
		}
	}
	r.br = newBufReader(&wire)
	for i, m := range msgs {
		got, err := r.readPacket()
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if !bytes.Equal(got, m) {
			t.Fatalf("packet %d: got %d bytes, want %d", i, len(got), len(m))
		}
	}
	if w.out.seq != 3 || r.in.seq != 3 {
		t.Fatalf("sequence numbers %d/%d", w.out.seq, r.in.seq)
	}
}

func TestPacketTamperRejected(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	iv := bytes.Repeat([]byte{2}, 12)
	var wire bytes.Buffer
	w := newTransport(nil)
	w.conn = writerConn{&wire}
	w.out, _ = newGCMDirection(key, iv)
	if err := w.writePacket([]byte{94, 1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	b := wire.Bytes()
	b[len(b)-20] ^= 1
	r := newTransport(nil)
	r.in, _ = newGCMDirection(key, iv)
	r.br = newBufReader(bytes.NewReader(b))
	if _, err := r.readPacket(); err == nil {
		t.Fatal("tampered packet accepted")
	}
}

func TestHostPatterns(t *testing.T) {
	salt := []byte("0123456789abcdefghij")
	m := hmac.New(sha1.New, salt)
	m.Write([]byte("[example.org]:2222"))
	hashed := "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(m.Sum(nil))
	cases := []struct {
		field, name string
		want        bool
	}{
		{"example.org", "example.org", true},
		{"Example.ORG", "example.org", true},
		{"other,example.org", "example.org", true},
		{"*.org", "example.org", true},
		{"*.org,!example.org", "example.org", false},
		{"ex?mple.org", "example.org", true},
		{"example.org", "[example.org]:2222", false},
		{"[example.org]:2222", "[example.org]:2222", true},
		{hashed, "[example.org]:2222", true},
		{hashed, "example.org", false},
	}
	for _, c := range cases {
		if got := hostPatternsMatch(c.field, c.name); got != c.want {
			t.Errorf("hostPatternsMatch(%q, %q) = %v", c.field, c.name, got)
		}
	}
}

func TestCheckHostKeyPolicies(t *testing.T) {
	dir := t.TempDir()
	kh := filepath.Join(dir, "sub", "known_hosts")
	files := []string{kh}
	keyA := []byte("key-a-blob")
	keyB := []byte("key-b-blob")

	if err := checkHostKey(kh, files, PolicyYes, "h", 22, "ssh-ed25519", keyA); !errors.Is(err, ErrHostKeyUnknown) {
		t.Fatalf("strict unknown: %v", err)
	}
	if err := checkHostKey(kh, files, PolicyAcceptNew, "h", 2200, "ssh-ed25519", keyA); err != nil {
		t.Fatalf("accept-new: %v", err)
	}
	data, _ := os.ReadFile(kh)
	if want := "[h]:2200 ssh-ed25519 " + base64.StdEncoding.EncodeToString(keyA) + "\n"; string(data) != want {
		t.Fatalf("known_hosts = %q, want %q", data, want)
	}
	if err := checkHostKey(kh, files, PolicyYes, "h", 2200, "ssh-ed25519", keyA); err != nil {
		t.Fatalf("strict known: %v", err)
	}
	if err := checkHostKey(kh, files, PolicyAcceptNew, "h", 2200, "ssh-ed25519", keyB); !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("changed key: %v", err)
	}
	if err := checkHostKey(kh, files, PolicyNo, "h", 2200, "ssh-ed25519", keyB); err != nil {
		t.Fatalf("policy no: %v", err)
	}
	// A different key type for a known host is a new key, not a change.
	if err := checkHostKey(kh, files, PolicyAcceptNew, "h", 2200, "ecdsa-sha2-nistp256", keyB); err != nil {
		t.Fatalf("new key type: %v", err)
	}
	if types := knownTypesFor(files, "[h]:2200"); strings.Join(types, ",") != "ssh-ed25519,ecdsa-sha2-nistp256" {
		t.Fatalf("known types = %v", types)
	}
	f, _ := os.OpenFile(kh, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("@revoked * ssh-ed25519 " + base64.StdEncoding.EncodeToString(keyA) + "\n")
	f.Close()
	if err := checkHostKey(kh, files, PolicyNo, "h", 2200, "ssh-ed25519", keyA); !errors.Is(err, ErrHostKeyRevoked) {
		t.Fatalf("revoked: %v", err)
	}
}

func TestAppendKnownHostTerminatesLastLine(t *testing.T) {
	kh := filepath.Join(t.TempDir(), "known_hosts")
	os.WriteFile(kh, []byte("other ssh-ed25519 AAAA"), 0o600)
	if err := appendKnownHost(kh, "h", "ssh-ed25519", []byte("k")); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(kh)
	if !strings.HasPrefix(string(data), "other ssh-ed25519 AAAA\nh ssh-ed25519 ") {
		t.Fatalf("known_hosts = %q", data)
	}
}

func TestEncryptedKeyRejected(t *testing.T) {
	// Header of an openssh-key-v1 file with cipher aes256-ctr.
	var w writer
	w.b = append(w.b, opensshMagic...)
	w.strs("aes256-ctr")
	w.strs("bcrypt")
	w.strs("")
	w.u32(1)
	if _, err := parseOpenSSHKey(w.b); !errors.Is(err, ErrEncryptedKey) {
		t.Fatalf("got %v", err)
	}
	pemKey := "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n"
	if _, err := ParsePrivateKey([]byte(pemKey)); !errors.Is(err, ErrEncryptedKey) {
		t.Fatalf("PEM: got %v", err)
	}
}

// windowGrowth feeds one half-window of consumption to a channel at
// the given interval and reports whether its window grew.
func windowGrowth(t *testing.T, rtt, interval time.Duration) bool {
	t.Helper()
	c := &Client{cfg: Config{InitialWindow: 2 << 20, MaxWindow: 32 << 20}, chans: map[uint32]*channel{}}
	c.rttNanos.Store(int64(rtt))
	ch := &channel{c: c, windowSize: 2 << 20, recvWindow: 1 << 20, consumed: 1 << 20,
		lastAdjust: time.Now().Add(-interval)}
	c.windowTotal = int64(ch.windowSize)
	adj := ch.windowAdjustLocked()
	if ch.recvWindow != ch.windowSize || ch.consumed != 0 {
		t.Fatalf("after adjust: recv %d, window %d, consumed %d", ch.recvWindow, ch.windowSize, ch.consumed)
	}
	if int64(ch.windowSize) != c.windowTotal {
		t.Fatalf("budget %d, window %d", c.windowTotal, ch.windowSize)
	}
	return adj > 1<<20
}

func TestWindowGrowthRule(t *testing.T) {
	rtt := 240 * time.Millisecond
	// Window-limited: half a window per round trip, give or take jitter.
	for _, iv := range []time.Duration{200 * time.Millisecond, 250 * time.Millisecond, 300 * time.Millisecond, 450 * time.Millisecond} {
		if !windowGrowth(t, rtt, iv) {
			t.Errorf("half window in %v at RTT %v: window did not grow", iv, rtt)
		}
	}
	// Network-limited well below the window: no growth.
	for _, iv := range []time.Duration{500 * time.Millisecond, 2 * time.Second} {
		if windowGrowth(t, rtt, iv) {
			t.Errorf("half window in %v at RTT %v: window grew", iv, rtt)
		}
	}
	// No RTT measured yet: no growth.
	if windowGrowth(t, 0, time.Millisecond) {
		t.Error("grew without an RTT")
	}
}
