package main

import (
	"context"
	"testing"
	"time"

	"github.com/go-redis/redis"
)

const linkTestID = "a71016d62482" + "0123456789abcdef0123456789ab"

// ttlCache is memCache keeping the expiry of every Set.
type ttlCache struct {
	memCache
	ttl map[string]time.Duration
}

func (c ttlCache) Set(key string, v interface{}, d time.Duration) *redis.StatusCmd {
	c.ttl[key] = d
	return c.memCache.Set(key, v, d)
}

func newTTLCache() ttlCache { return ttlCache{memCache{}, map[string]time.Duration{}} }

func TestProbeClass(t *testing.T) {
	for id, want := range map[string]string{
		linkTestID: classLink,
		"08ada5a7a6183aae1e09d831df6748d566095a10": classTorrent,
		"":              classTorrent,
		"a71016d62482":  classTorrent,
		linkTestID[:39]: classTorrent,
	} {
		if got := probeClass(id); got != want {
			t.Errorf("probeClass(%q) = %s, want %s", id, got, want)
		}
	}
}

func TestFailureCachedPerClass(t *testing.T) {
	const url = "http://example.invalid/b.mp4"
	const torrentID = "08ada5a7a6183aae1e09d831df6748d566095a10"
	ctx := context.Background()

	fakeFFprobe(t, "exit 1")
	c := newTTLCache()
	s := &server{redis: c}
	if _, err := s.probeRaw(ctx, url, linkTestID, "b.mp4"); err == nil {
		t.Fatal("link: want error")
	}
	if got := c.ttl[buildCacheKey(url, linkTestID, "b.mp4")]; got != 30*time.Second {
		t.Errorf("link failure ttl = %v, want 30s", got)
	}
	if _, err := s.probeRaw(ctx, url, torrentID, "Sintel/Sintel.mp4"); err == nil {
		t.Fatal("torrent: want error")
	}
	if got := c.ttl[buildCacheKey(url, torrentID, "Sintel/Sintel.mp4")]; got != 60*time.Minute {
		t.Errorf("torrent failure ttl = %v, want 60m", got)
	}

	fakeFFprobe(t, "echo '{}'")
	c = newTTLCache()
	if _, err := (&server{redis: c}).probeRaw(ctx, url, linkTestID, "b.mp4"); err != nil {
		t.Fatal(err)
	}
	if got := c.ttl[buildCacheKey(url, linkTestID, "b.mp4")]; got != 7*24*time.Hour {
		t.Errorf("link success ttl = %v, want 7d", got)
	}
}

func TestProbeClassMetric(t *testing.T) {
	const url = "http://example.invalid/m.mp4"
	linkMiss := map[string]string{"outcome": outcomeError, "cache": cacheMiss, "class": classLink}
	torMiss := map[string]string{"outcome": outcomeError, "cache": cacheMiss, "class": classTorrent}
	linkHit := map[string]string{"outcome": outcomeError, "cache": cacheHit, "class": classLink}
	okHit := map[string]string{"outcome": outcomeOK, "cache": cacheHit, "class": classLink}
	okHitBefore := counterValue(t, "prober_probes_total", okHit) // series exists from init
	lm, tm, lh := counterValue(t, "prober_probes_total", linkMiss), counterValue(t, "prober_probes_total", torMiss), counterValue(t, "prober_probes_total", linkHit)

	fakeFFprobe(t, "exit 1")
	s := &server{redis: newTTLCache()}
	for i := 0; i < 2; i++ {
		if _, err := s.probeRaw(context.Background(), url, linkTestID, "m.mp4"); err == nil {
			t.Fatal("want error")
		}
	}
	for name, c := range map[string]struct {
		l    map[string]string
		was  float64
		want float64
	}{"link miss": {linkMiss, lm, 1}, "torrent miss": {torMiss, tm, 0}, "link hit": {linkHit, lh, 1}, "ok hit": {okHit, okHitBefore, 0}} {
		if got := counterValue(t, "prober_probes_total", c.l) - c.was; got != c.want {
			t.Errorf("%s: delta %v, want %v", name, got, c.want)
		}
	}
}
