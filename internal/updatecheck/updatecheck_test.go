package updatecheck

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type rel struct {
	Tag        string `json:"tag_name"`
	Prerelease bool   `json:"prerelease"`
	Draft      bool   `json:"draft"`
	URL        string `json:"html_url"`
}

// feed serves the releases JSON the test sets, counting requests and
// keeping the last one.
type feed struct {
	mu   sync.Mutex
	body []byte
	code int
	hits atomic.Int32
	last *http.Request
	srv  *httptest.Server
}

func newFeed(t *testing.T) *feed {
	f := &feed{code: 200}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.last = r
		if f.code == http.StatusFound {
			http.Redirect(w, r, "https://elsewhere.example/releases", http.StatusFound)
			return
		}
		w.WriteHeader(f.code)
		_, _ = w.Write(f.body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *feed) set(code int, body []byte) { f.mu.Lock(); f.code, f.body = code, body; f.mu.Unlock() }

func (f *feed) releases(t *testing.T, rs ...rel) {
	b, err := json.Marshal(rs)
	if err != nil {
		t.Fatal(err)
	}
	f.set(200, b)
}

func (f *feed) checker(current string) *Checker {
	return New(Config{URL: f.srv.URL + "/releases?per_page=20", Current: current, AllowPrivateNetworks: true,
		RootCAs: []*x509.Certificate{f.srv.Certificate()}, Interval: time.Hour, FirstDelay: time.Millisecond})
}

func TestStableIgnoresPrereleases(t *testing.T) {
	f := newFeed(t)
	f.releases(t, rel{"v1.1.0-rc.1", true, false, "u-rc"}, rel{"v1.0.1", false, false, "https://example.test/v1.0.1"}, rel{"v0.9.0", false, false, "u-090"}, rel{"v2.0.0", false, true, "u-draft"})
	c := f.checker("1.0.0")
	if err := c.poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r, ok := c.Latest(); !ok || r != (Release{Version: "1.0.1", URL: "https://example.test/v1.0.1"}) {
		t.Fatalf("Latest = %+v %v", r, ok)
	}
}

func TestPrereleaseSeesPrereleases(t *testing.T) {
	f := newFeed(t)
	f.releases(t, rel{"v1.0.0-rc.3", true, false, "u-rc3"}, rel{"v0.9.0", false, false, "u-090"})
	c := f.checker("1.0.0-rc.2")
	if err := c.poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r, ok := c.Latest(); !ok || r.Version != "1.0.0-rc.3" {
		t.Fatalf("Latest = %+v %v", r, ok)
	}
}

func TestNothingNewer(t *testing.T) {
	f := newFeed(t)
	f.releases(t, rel{"v1.0.1", false, false, "u"})
	c := f.checker("v1.0.1")
	if err := c.poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r, ok := c.Latest(); ok || r != (Release{}) {
		t.Fatalf("Latest = %+v %v", r, ok)
	}
}

func TestDevNeverPolls(t *testing.T) {
	f := newFeed(t)
	f.releases(t, rel{"v1.0.1", false, false, "u"})
	for _, v := range []string{"dev", "", "not-a-version"} {
		c := f.checker(v)
		ctx, cancel := context.WithCancel(context.Background())
		c.Start(ctx)
		time.Sleep(50 * time.Millisecond)
		cancel()
		if _, ok := c.Latest(); ok {
			t.Errorf("%q: Latest reported a release", v)
		}
	}
	if n := f.hits.Load(); n != 0 {
		t.Fatalf("feed hit %d times", n)
	}
}

func TestStartPolls(t *testing.T) {
	f := newFeed(t)
	f.releases(t, rel{"v1.0.1", false, false, "u"})
	c := f.checker("1.0.0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := c.Latest(); ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("Start never polled")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestKeepsLastGood(t *testing.T) {
	f := newFeed(t)
	f.releases(t, rel{"v1.0.1", false, false, "u-101"})
	c := f.checker("1.0.0")
	if err := c.poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	for name, set := range map[string]func(){
		"500":      func() { f.set(500, []byte("oops")) },
		"not json": func() { f.set(200, []byte(`{"not":"json"}`)) },
		"too big":  func() { f.set(200, []byte("["+strings.Repeat(" ", maxBody)+"]")) },
		"redirect": func() { f.set(http.StatusFound, nil) },
	} {
		set()
		if err := c.poll(context.Background()); err == nil {
			t.Errorf("%s: poll succeeded", name)
		}
		if r, ok := c.Latest(); !ok || r.Version != "1.0.1" {
			t.Errorf("%s: Latest = %+v %v", name, r, ok)
		}
	}
}

func TestIgnoresBadTags(t *testing.T) {
	f := newFeed(t)
	f.releases(t, rel{"latest", false, false, "u-x"}, rel{"v9." + strings.Repeat("9", 10<<10) + ".0", false, false, "u-long"}, rel{"v1.0.1", false, false, "u-101"})
	c := f.checker("1.0.0")
	if err := c.poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r, ok := c.Latest(); !ok || r.Version != "1.0.1" {
		t.Fatalf("Latest = %+v %v", r, ok)
	}
}

func TestSendsOnlyUserAgent(t *testing.T) {
	f := newFeed(t)
	f.releases(t)
	c := f.checker("1.0.0")
	if err := c.poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := f.last
	if ua := r.Header.Get("User-Agent"); ua != "zeroauthy/1.0.0" {
		t.Errorf("User-Agent = %q", ua)
	}
	for _, h := range []string{"Authorization", "Cookie", "Referer"} {
		if r.Header.Get(h) != "" {
			t.Errorf("sent %s", h)
		}
	}
	if r.URL.RawQuery != "per_page=20" {
		t.Errorf("query = %q", r.URL.RawQuery)
	}
}

// TestOnlyHTTPSReleasePages: the release page becomes a console link, so a
// hostile feed cannot smuggle javascript: or other schemes into it.
func TestOnlyHTTPSReleasePages(t *testing.T) {
	f := newFeed(t)
	for _, u := range []string{"javascript:alert(1)", "http://example.test/r", "data:text/html,x", "https://" + strings.Repeat("a", 3000)} {
		f.releases(t, rel{"v1.0.1", false, false, u})
		c := f.checker("1.0.0")
		if err := c.poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if r, ok := c.Latest(); !ok || r.URL != "" {
			t.Errorf("%.40q: Latest URL %.40q %v, want the release without its page", u, r.URL, ok)
		}
	}
}
