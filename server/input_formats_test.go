package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"sync/atomic"
	"testing"
)

// TestFFprobeRefusesPlaylists: a file that lists other addresses is refused
// before any of them is requested. Needs the real ffprobe.
func TestFFprobeRefusesPlaylists(t *testing.T) {
	if _, err := exec.LookPath("ffprobe"); err != nil {
		t.Skip("ffprobe not found")
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/a.m3u8" {
			hits.Add(1)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
		_, _ = w.Write([]byte("#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4,\nhttp://" + r.Host + "/listed.ts\n#EXT-X-ENDLIST\n"))
	}))
	defer srv.Close()

	if out, err := ffprobe(context.Background(), srv.URL+"/a.m3u8"); err == nil {
		t.Errorf("playlist was probed: %s", out)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("ffprobe requested the address in the playlist %d times", n)
	}
}
