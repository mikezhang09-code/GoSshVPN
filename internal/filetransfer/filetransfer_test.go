package filetransfer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPacketLengthGuard(t *testing.T) {
	var b bytes.Buffer
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], packetMax+1)
	b.Write(length[:])
	if _, err := readPacket(&b); err == nil || !strings.Contains(err.Error(), "packet length") {
		t.Fatalf("readPacket accepted an oversized packet: %v", err)
	}
}

func TestKeepBothNames(t *testing.T) {
	used := map[string]map[string]bool{"/tmp": {"photo 2.jpg": true}}
	if got := keepBothPath(pathOps{remote: true}, "/tmp/photo.jpg", used); got != "/tmp/photo 3.jpg" {
		t.Fatalf("keepBothPath(photo.jpg) = %q", got)
	}
	if got := keepBothPath(pathOps{remote: true}, "/tmp/.profile", used); got != "/tmp/.profile 2" {
		t.Fatalf("keepBothPath(.profile) = %q", got)
	}
}

func TestPartialNameIncludesDirectionServerAndRawPath(t *testing.T) {
	info := Info{Size: 12, ModTime: time.Unix(123, 0)}
	a := partialName(Upload, "seoul root@host:22", string([]byte{'a', 0xff}), info)
	b := partialName(Download, "seoul root@host:22", string([]byte{'a', 0xff}), info)
	if a == b || !strings.HasPrefix(a, ".sshvpn-") || !strings.HasSuffix(a, ".part") {
		t.Fatalf("partial names do not encode the transfer identity: %q %q", a, b)
	}
}

func TestSSHErrorClassification(t *testing.T) {
	cases := []struct {
		stderr   string
		rejected bool
		want     string
	}{
		{"subsystem request failed on channel 0", true, "SFTP is turned off"},
		{"Host key verification failed.", true, "host key"},
		{"Permission denied (publickey).", true, "The login failed"},
		{"Connection timed out", false, "connection was lost"},
	}
	for _, tc := range cases {
		err := classifySSHError(errors.New("ssh exited"), []byte(tc.stderr))
		if IsRejected(err) != tc.rejected || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
			t.Errorf("classifySSHError(%q) = (%v, %q)", tc.stderr, IsRejected(err), err)
		}
	}
}

func TestFileModes(t *testing.T) {
	if got := fileModeFor(Info{Mode: 0o644}, false); got != 0o644 {
		t.Fatalf("fileModeFor = %o", got)
	}
	if got := fileModeFor(Info{Mode: os.FileMode(0o755)}, true); got != 0o755 {
		t.Fatalf("directory mode = %o", got)
	}
}

// fakeAsyncWriter records the order writes are issued in and replies
// after a delay, like an SFTP server applying requests in arrival order.
type fakeAsyncWriter struct {
	mu     sync.Mutex
	issued []int64
}

func (f *fakeAsyncWriter) WriteAtAsync(p []byte, off int64) (<-chan Reply, error) {
	f.mu.Lock()
	f.issued = append(f.issued, off)
	f.mu.Unlock()
	ch := make(chan Reply, 1)
	go func() {
		time.Sleep(time.Duration(off%7) * time.Millisecond)
		ch <- Reply{}
	}()
	return ch, nil
}
func (f *fakeAsyncWriter) WriteAt(p []byte, off int64) (int, error) { return len(p), nil }
func (f *fakeAsyncWriter) Close() error                             { return nil }
func (f *fakeAsyncWriter) SetInfo(os.FileMode, time.Time) error     { return nil }

func TestOrderedWriterIssuesInOffsetOrder(t *testing.T) {
	fake := &fakeAsyncWriter{}
	ow := newOrderedWriter(fake, 0)
	const chunks = 64
	var wg sync.WaitGroup
	for i := chunks - 1; i >= 0; i-- { // spawn in reverse offset order
		wg.Add(1)
		go func(off int64) {
			defer wg.Done()
			if _, err := ow.WriteAt(make([]byte, chunkSize), off); err != nil {
				t.Errorf("WriteAt(%d): %v", off, err)
			}
		}(int64(i * chunkSize))
	}
	wg.Wait()
	if len(fake.issued) != chunks {
		t.Fatalf("issued %d writes, want %d", len(fake.issued), chunks)
	}
	for i, off := range fake.issued {
		if off != int64(i*chunkSize) {
			t.Fatalf("write %d issued at offset %d, want %d (partial would have a hole)", i, off, i*chunkSize)
		}
	}
}
