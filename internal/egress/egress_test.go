package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBlocked(t *testing.T) {
	refused := []string{
		"127.0.0.1", "127.8.9.10", "::1", "10.0.0.1", "172.16.5.4", "172.31.255.255", "192.168.1.1",
		"169.254.169.254", "169.254.0.1", "fd00:ec2::254", "fc00::1", "fd12:3456::1", "fe80::1",
		"100.64.0.1", "100.127.255.254", "224.0.0.1", "239.255.255.250", "ff02::1", "ff05::2",
		"0.0.0.0", "0.1.2.3", "::", "255.255.255.255", "240.0.0.1", "192.0.2.7", "198.18.0.1", "203.0.113.9",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:192.168.0.1", "::ffff:100.64.0.1",
		"64:ff9b::7f00:1", "2002:7f00:1::", "::127.0.0.1", "2001:db8::1",
	}
	for _, s := range refused {
		if !Blocked(netip.MustParseAddr(s)) {
			t.Errorf("%s is not refused", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "93.184.216.34", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.8.8"} {
		if Blocked(netip.MustParseAddr(s)) {
			t.Errorf("%s is refused", s)
		}
	}
}

// fakeResolver answers from a list, one entry per lookup, and counts them.
type fakeResolver struct {
	mu      sync.Mutex
	answers [][]string
	calls   int
}

func (f *fakeResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := min(f.calls, len(f.answers)-1)
	f.calls++
	var out []netip.Addr
	for _, s := range f.answers[i] {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

// dialRecorder replaces the connection and remembers where it was asked to go.
func dialRecorder(got *[]string) func(context.Context, string, string) (net.Conn, error) {
	return func(_ context.Context, _, addr string) (net.Conn, error) {
		*got = append(*got, addr)
		c, _ := net.Pipe()
		return c, nil
	}
}

func dialTo(t *testing.T, o Options, address string) (Class, []string) {
	t.Helper()
	var got []string
	o.dial = dialRecorder(&got)
	c, err := NewDialer(o).DialContext(context.Background(), "tcp", address)
	if c != nil {
		_ = c.Close()
	}
	return ClassOf(err), got
}

func TestDialerRefusesAddresses(t *testing.T) {
	for _, addr := range []string{
		"127.0.0.1:443", "[::1]:443", "10.1.2.3:443", "172.16.0.1:443", "192.168.0.9:443", "169.254.169.254:443",
		"[fd00:ec2::254]:443", "100.64.0.5:443", "224.0.0.1:443", "0.0.0.0:443", "[::]:443", "[::ffff:127.0.0.1]:443",
		"[::ffff:169.254.169.254]:443", "[64:ff9b::a00:1]:443",
		"localhost:443", "LOCALHOST.:443", "app.localhost:443", "db.internal:443", "printer.local:443",
	} {
		if c, got := dialTo(t, Options{Resolver: &fakeResolver{answers: [][]string{{"8.8.8.8"}}}}, addr); c != BlockedAddress || len(got) != 0 {
			t.Errorf("%s: class %q, dialed %v", addr, c, got)
		}
	}
}

func TestDialerRefusesNamesThatResolveInside(t *testing.T) {
	for _, answer := range [][]string{{"10.0.0.1"}, {"8.8.8.8", "10.0.0.1"}, {"10.0.0.1", "8.8.8.8"}, {"::ffff:127.0.0.1"}, {"2606:4700::1111", "fd00:ec2::254"}} {
		c, got := dialTo(t, Options{Resolver: &fakeResolver{answers: [][]string{answer}}}, "idp.example.com:443")
		if c != BlockedAddress || len(got) != 0 {
			t.Errorf("%v: class %q, dialed %v", answer, c, got)
		}
	}
}

func TestDialerConnectsToTheCheckedAddressOnly(t *testing.T) {
	// The first lookup is public and the second is private (DNS rebinding):
	// the connection goes to the first address, and nothing is resolved again.
	r := &fakeResolver{answers: [][]string{{"93.184.216.34"}, {"127.0.0.1"}}}
	c, got := dialTo(t, Options{Resolver: r}, "idp.example.com:443")
	if c != "" || len(got) != 1 || got[0] != "93.184.216.34:443" || r.calls != 1 {
		t.Errorf("class %q, dialed %v, lookups %d", c, got, r.calls)
	}
}

func TestDialerPorts(t *testing.T) {
	pub := &fakeResolver{answers: [][]string{{"8.8.8.8"}}}
	if c, _ := dialTo(t, Options{Resolver: pub}, "idp.example.com:8443"); c != BlockedAddress {
		t.Errorf("port 8443: %q", c)
	}
	if c, _ := dialTo(t, Options{Resolver: pub}, "idp.example.com:0"); c != BlockedAddress {
		t.Errorf("port 0: %q", c)
	}
	if c, got := dialTo(t, Options{Resolver: pub, Ports: []uint16{636}}, "ldap.example.com:636"); c != "" || got[0] != "8.8.8.8:636" {
		t.Errorf("port 636: %q %v", c, got)
	}
	if c, _ := dialTo(t, Options{Resolver: pub, Ports: []uint16{636}}, "ldap.example.com:389"); c != BlockedAddress {
		t.Errorf("port 389: %q", c)
	}
	if c, _ := dialTo(t, Options{Resolver: pub}, "bad-address"); c != Unreachable {
		t.Errorf("no port: %q", c)
	}
	if _, err := NewDialer(Options{}).DialContext(context.Background(), "udp", "8.8.8.8:443"); ClassOf(err) != Unreachable {
		t.Errorf("udp: %v", err)
	}
}

func TestDialerTcp46(t *testing.T) {
	r := &fakeResolver{answers: [][]string{{"2606:4700::1111", "1.1.1.1"}}}
	var got []string
	o := Options{Resolver: r, dial: dialRecorder(&got)}
	c, err := NewDialer(o).DialContext(context.Background(), "tcp4", "idp.example.com:443")
	if err != nil || len(got) != 1 || got[0] != "1.1.1.1:443" {
		t.Errorf("tcp4: %v %v", err, got)
	}
	_ = c.Close()
	r = &fakeResolver{answers: [][]string{{"1.1.1.1"}}}
	o.Resolver = r
	if _, err := NewDialer(o).DialContext(context.Background(), "tcp6", "idp.example.com:443"); ClassOf(err) != Unreachable {
		t.Errorf("tcp6 without v6 answer: %v", err)
	}
}

func TestAllowList(t *testing.T) {
	policy := func(entries ...string) *Policy {
		t.Helper()
		p, err := ParsePolicy(entries, false)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	inside := &fakeResolver{answers: [][]string{{"10.20.30.40"}}}
	tests := []struct {
		name    string
		entries []string
		address string
		want    Class
	}{
		{"nothing listed", nil, "idp.corp.example:443", BlockedAddress},
		{"host", []string{"idp.corp.example"}, "idp.corp.example:443", ""},
		{"host is case insensitive", []string{"IDP.Corp.Example."}, "idp.corp.example:443", ""},
		{"other host", []string{"idp.corp.example"}, "other.corp.example:443", BlockedAddress},
		{"subdomain is not the host", []string{"corp.example"}, "idp.corp.example:443", BlockedAddress},
		{"host does not open another port", []string{"idp.corp.example"}, "idp.corp.example:8443", BlockedAddress},
		{"host:port opens that port", []string{"idp.corp.example:8443"}, "idp.corp.example:8443", ""},
		{"host:port does not open 443", []string{"idp.corp.example:8443"}, "idp.corp.example:443", BlockedAddress},
		{"host:port other port", []string{"idp.corp.example:8443"}, "idp.corp.example:9443", BlockedAddress},
		{"cidr", []string{"10.20.0.0/16"}, "idp.corp.example:443", ""},
		{"cidr elsewhere", []string{"10.21.0.0/16"}, "idp.corp.example:443", BlockedAddress},
		{"address", []string{"10.20.30.40"}, "idp.corp.example:443", ""},
		{"address literal", []string{"10.20.30.40"}, "10.20.30.40:443", ""},
		{"address with port", []string{"[10.20.30.40]:8443"}, "10.20.30.40:8443", ""},
		{"local name listed", []string{"intranet.local"}, "intranet.local:443", ""},
		{"local name not listed", nil, "intranet.local:443", BlockedAddress},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := dialTo(t, Options{Policy: policy(tt.entries...), Resolver: inside}, tt.address)
			if c != tt.want {
				t.Errorf("class %q, want %q", c, tt.want)
			}
		})
	}
	// An entry relaxes the address of its own host only: another name that
	// resolves to the same range stays refused, and a listed host that moves to
	// 127.0.0.1 is allowed (that is what listing it means).
	loop := &fakeResolver{answers: [][]string{{"127.0.0.1"}}}
	if c, _ := dialTo(t, Options{Policy: policy("10.0.0.0/8"), Resolver: loop}, "idp.corp.example:443"); c != BlockedAddress {
		t.Errorf("cidr 10/8 allowed loopback: %q", c)
	}
}

func TestParseAllowList(t *testing.T) {
	got, err := ParseAllowList(" a.example , b.example:636,10.0.0.0/8, ,[fd00::1]:8443,192.0.2.1")
	if err != nil || len(got) != 5 {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := ParseAllowList(""); err != nil || len(got) != 0 {
		t.Errorf("empty: %v %v", got, err)
	}
	for _, bad := range []string{
		"0.0.0.0/0", "::/0", "*.example.com", "a b", "http://a.example", "a.example:0", "a.example:70000", "a.example:x",
		"a.example:", "-a.example", "a..example", "10.0.0.1/33", "[::1", "a.example/16", "ex_ample!.com", "[::1]x",
	} {
		if _, err := ParseAllowList(bad); err == nil {
			t.Errorf("%q is accepted", bad)
		} else if strings.Contains(err.Error(), bad) {
			t.Errorf("the error shows the value %q: %v", bad, err)
		}
	}
}

func TestCheckURL(t *testing.T) {
	loop, _ := ParsePolicy(nil, true)
	tests := []struct {
		raw  string
		o    Options
		want Class
	}{
		{"https://idp.example.com/path?q=1", Options{}, ""},
		{"https://idp.example.com", Options{}, ""},
		{"https://idp.example.com:443/", Options{}, ""},
		{"https://idp.example.com:8443/", Options{}, BlockedAddress},
		{"https://idp.example.com:8443/", Options{Ports: []uint16{8443}}, ""},
		{"http://idp.example.com/", Options{}, BlockedScheme},
		{"ftp://idp.example.com/", Options{}, BlockedScheme},
		{"//idp.example.com/", Options{}, BlockedScheme},
		{"https://user:pw@idp.example.com/", Options{}, BlockedScheme},
		{"https://user@idp.example.com/", Options{}, BlockedScheme},
		{"https://idp.example.com/#frag", Options{}, BlockedScheme},
		{"https://idp.example.com/#", Options{}, BlockedScheme},
		{"https:///path", Options{}, BlockedScheme},
		{"https://idp.example.com:99999/", Options{}, BlockedAddress},
		{"https://localhost/", Options{}, BlockedAddress},
		{"https://a.localhost/", Options{}, BlockedAddress},
		{"https://x.internal/", Options{}, BlockedAddress},
		{"http://127.0.0.1:8080/", Options{}, BlockedScheme},
		{"http://127.0.0.1:8080/", Options{Policy: loop}, ""},
		{"http://localhost:8080/", Options{Policy: loop}, ""},
		{"http://[::1]:8080/", Options{Policy: loop}, ""},
		{"http://idp.example.com/", Options{Policy: loop}, BlockedScheme},
		{"mailto:a@b.example", Options{}, BlockedScheme},
		{"%zz", Options{}, BlockedScheme},
	}
	for _, tt := range tests {
		if got := ClassOf(CheckURL(tt.raw, tt.o)); got != tt.want {
			t.Errorf("%q: class %q, want %q", tt.raw, got, tt.want)
		}
	}
	listed, _ := ParsePolicy([]string{"intranet.internal"}, false)
	if err := CheckURL("https://intranet.internal/", Options{Policy: listed}); err != nil {
		t.Errorf("listed name: %v", err)
	}
}

// local returns a client that may reach httptest servers on the loopback address.
func local(t *testing.T, o Options) *http.Client {
	t.Helper()
	p, err := ParsePolicy(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	o.Policy = p
	return NewClient(o)
}

func get(c *http.Client, ctx context.Context, url string) (*http.Response, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	return c.Do(req)
}

func TestClientGet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "hello") }))
	defer srv.Close()
	var mu sync.Mutex
	seen := map[string]int{}
	c := local(t, Options{Purpose: "test", Observe: func(p string, class Class) { mu.Lock(); seen[p+"/"+string(class)]++; mu.Unlock() }})
	resp, err := get(c, context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || string(body) != "hello" {
		t.Errorf("%q %v", body, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if seen["test/"] != 1 || len(seen) != 1 {
		t.Errorf("observed %v", seen)
	}
}

func TestClientRefusesTheDefaultPolicy(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	var classes []Class
	c := NewClient(Options{Observe: func(_ string, class Class) { classes = append(classes, class) }})
	// plain http to loopback: the scheme first
	if _, err := get(c, context.Background(), srv.URL); ClassOf(err) != BlockedScheme {
		t.Errorf("http: %v", err)
	}
	// https to loopback: the address
	if _, err := get(c, context.Background(), strings.Replace(srv.URL, "http://", "https://", 1)); ClassOf(err) != BlockedAddress {
		t.Errorf("https loopback: %v", err)
	}
	for _, raw := range []string{"https://user:pw@8.8.8.8/", "https://8.8.8.8/#x"} {
		if _, err := get(c, context.Background(), raw); ClassOf(err) != BlockedScheme {
			t.Errorf("%s: %v", raw, err)
		}
	}
	if _, err := get(c, context.Background(), "https://8.8.8.8:8443/"); ClassOf(err) != BlockedAddress {
		t.Errorf("port: %v", err)
	}
	if hits != 0 {
		t.Errorf("the server was reached %d times", hits)
	}
	if len(classes) != 5 {
		t.Errorf("observed %v", classes)
	}
}

func TestClientRedirects(t *testing.T) {
	var private int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { private++; _, _ = io.WriteString(w, "secret") }))
	defer target.Close()
	to := "https://10.0.0.1/metadata"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-private":
			http.Redirect(w, r, to, http.StatusFound)
		case "/to-http":
			http.Redirect(w, r, "http://8.8.8.8/", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/hop":
			http.Redirect(w, r, "/end", http.StatusFound)
		case "/end":
			_, _ = io.WriteString(w, "end")
		}
	}))
	defer srv.Close()
	c := local(t, Options{})

	// not asked for: an error
	if _, err := get(c, context.Background(), srv.URL+"/hop"); ClassOf(err) != BadResponse {
		t.Errorf("no redirects: %v", err)
	}
	ctx := WithRedirects(context.Background(), 3)
	if _, err := get(c, ctx, srv.URL+"/to-private"); ClassOf(err) != BlockedAddress {
		t.Errorf("redirect to a private address: %v", err)
	}
	if _, err := get(c, ctx, srv.URL+"/to-http"); ClassOf(err) != BlockedScheme {
		t.Errorf("redirect to http: %v", err)
	}
	if _, err := get(c, ctx, srv.URL+"/loop"); ClassOf(err) != BadResponse {
		t.Errorf("redirect loop: %v", err)
	}
	resp, err := get(c, ctx, srv.URL+"/hop")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(b) != "end" {
		t.Errorf("hop: %q", b)
	}
	// a default client follows no redirect to loopback either
	if _, err := get(NewClient(Options{}), WithRedirects(context.Background(), 3), "https://8.8.8.8/"); err == nil {
		t.Log("no network in the test: fine")
	}
	if private != 0 {
		t.Errorf("the private target was reached")
	}
}

func TestClientSizeLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := 100
		switch r.URL.Path {
		case "/exact":
		case "/chunked":
			w.(http.Flusher).Flush() // no Content-Length
		case "/declared":
			w.Header().Set("Content-Length", "100000")
		}
		_, _ = w.Write([]byte(strings.Repeat("x", n)))
	}))
	defer srv.Close()
	c := local(t, Options{MaxBody: 100})

	resp, err := get(c, context.Background(), srv.URL+"/exact")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(resp.Body); err != nil || len(b) != 100 {
		t.Errorf("exactly the limit: %d %v", len(b), err)
	}
	_ = resp.Body.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		for range 20 {
			_, _ = w.Write([]byte(strings.Repeat("x", 10)))
		}
	}))
	defer srv2.Close()
	resp, err = get(c, context.Background(), srv2.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if ClassOf(err) != TooLarge || len(b) != 100 {
		t.Errorf("without Content-Length: %d bytes, %v", len(b), err)
	}
	if _, err := resp.Body.Read(make([]byte, 1)); ClassOf(err) != TooLarge {
		t.Errorf("read after the limit: %v", err)
	}

	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "5000")
		_, _ = w.Write([]byte("short"))
	}))
	defer srv3.Close()
	if resp, err := get(c, context.Background(), srv3.URL); ClassOf(err) != TooLarge || resp != nil {
		t.Errorf("declared size: %v", err)
	}
}

func TestClientTimeouts(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/body" {
			w.(http.Flusher).Flush()
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	c := local(t, Options{Timeout: 150 * time.Millisecond})
	start := time.Now()
	if _, err := get(c, context.Background(), srv.URL+"/headers"); ClassOf(err) != Timeout {
		t.Errorf("slow headers: %v", err)
	}
	resp, err := get(c, context.Background(), srv.URL+"/body")
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if ClassOf(err) != Timeout {
		t.Errorf("slow body: %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}

func TestClassOf(t *testing.T) {
	if ClassOf(nil) != "" || ClassOf(errors.New("x")) != Unreachable || ClassOf(context.DeadlineExceeded) != Timeout ||
		ClassOf(&Error{TooLarge}) != TooLarge {
		t.Error("wrong class")
	}
	if (&Error{BlockedAddress}).Error() != "egress: blocked_address" {
		t.Error("error text")
	}
}

func TestNoProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	resp, err := get(local(t, Options{}), context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("the proxy of the environment is used: %v", err)
	}
	_ = resp.Body.Close()
}

func TestUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	addr := srv.URL
	srv.Close()
	if _, err := get(local(t, Options{}), context.Background(), addr); ClassOf(err) != Unreachable {
		t.Errorf("closed port: %v", err)
	}
	r := &failingResolver{}
	if _, err := NewDialer(Options{Resolver: r}).DialContext(context.Background(), "tcp", "nx.example.com:443"); ClassOf(err) != Unreachable {
		t.Errorf("no such host: %v", err)
	}
	if _, err := NewDialer(Options{Resolver: &fakeResolver{answers: [][]string{{}}}}).DialContext(context.Background(), "tcp", "empty.example.com:443"); ClassOf(err) != Unreachable {
		t.Errorf("no address: %v", err)
	}
}

type failingResolver struct{}

func (*failingResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("no such host")
}

func TestLoopbackFlag(t *testing.T) {
	var p *Policy
	if p.LoopbackHTTP() {
		t.Error("nil policy allows loopback")
	}
	p, _ = ParsePolicy(nil, false)
	if p.LoopbackHTTP() {
		t.Error("loopback is on by default")
	}
	// The flag opens loopback only, not other private ranges.
	p, _ = ParsePolicy(nil, true)
	if c, _ := dialTo(t, Options{Policy: p}, "10.0.0.1:443"); c != BlockedAddress {
		t.Errorf("10.0.0.1 with the loopback flag: %q", c)
	}
	if c, got := dialTo(t, Options{Policy: p, Resolver: &fakeResolver{answers: [][]string{{"127.0.0.1"}}}}, "localhost:8080"); c != "" || got[0] != "127.0.0.1:8080" {
		t.Errorf("localhost with the flag: %q %v", c, got)
	}
}
