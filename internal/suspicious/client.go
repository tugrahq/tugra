package suspicious

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/netip"
	"strings"

	"github.com/tugrahq/tugra/internal/clientip"
)

// Client is what is known about the browser or app of the person who signs in:
// the address that the request came from, and the User-Agent header. Both are
// untrusted text and may be empty.
type Client struct {
	IP        netip.Addr
	UserAgent string
}

type clientKey struct{}

// WithClient returns a context that carries c. The sign-in code of every method
// finds it there, so that no method has to pass it on.
func WithClient(ctx context.Context, c Client) context.Context {
	return context.WithValue(ctx, clientKey{}, c)
}

// ClientFrom returns the client of ctx, or an empty one.
func ClientFrom(ctx context.Context) Client {
	c, _ := ctx.Value(clientKey{}).(Client)
	return c
}

// ParseClient builds a Client from the text that a backend sends for an end
// user. An address that does not parse is left out.
func ParseClient(ip, userAgent string) Client {
	c := Client{UserAgent: userAgent}
	if a, err := netip.ParseAddr(ip); err == nil {
		c.IP = a.WithZone("").Unmap()
	}
	return c
}

// Middleware puts the client of each request into its context, with the address
// that resolver finds behind the proxies that the operator trusts. The direct
// API replaces it with what the backend says about its end user.
func Middleware(resolver *clientip.Resolver, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(WithClient(r.Context(), Client{IP: resolver.Addr(r), UserAgent: r.UserAgent()})))
	})
}

// Network is the network of an address: the /24 of an IPv4 address and the /48 of
// an IPv6 one, in CIDR form. It is empty for an address that is not known. A
// provider hands out a range, so the same person keeps the network when the
// last part of the address changes.
func Network(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	ip = ip.WithZone("").Unmap()
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	p, err := ip.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

// Browser names the family of the browser and the platform that a User-Agent
// header says, such as "Firefox on Linux". Only the words of a fixed list come
// out, so nothing of the header, which is the client's text, is stored or sent
// in an email. It is empty for an empty header and "an unknown browser" for one
// that no word matches.
func Browser(userAgent string) string {
	ua := strings.TrimSpace(userAgent)
	if ua == "" {
		return ""
	}
	if len(ua) > 1024 {
		ua = ua[:1024]
	}
	return first(ua, families, "an unknown browser") + " on " + first(ua, platforms, "an unknown system")
}

type word struct{ marker, name string }

// The order matters: Edge and Opera say Chrome too, Chrome says Safari, and
// Android and iOS say Linux and Mac OS X.
var families = []word{
	{"Edg/", "Edge"}, {"Edge/", "Edge"}, {"EdgA/", "Edge"}, {"EdgiOS/", "Edge"}, {"OPR/", "Opera"}, {"Opera", "Opera"},
	{"SamsungBrowser/", "Samsung Internet"}, {"Firefox/", "Firefox"}, {"FxiOS/", "Firefox"},
	{"CriOS/", "Chrome"}, {"Chrome/", "Chrome"}, {"Chromium/", "Chromium"}, {"Safari/", "Safari"},
	{"curl/", "curl"}, {"okhttp/", "OkHttp"}, {"python-requests/", "a Python script"}, {"Go-http-client/", "a Go program"},
}

var platforms = []word{
	{"Windows", "Windows"}, {"Android", "Android"}, {"iPhone", "iOS"}, {"iPad", "iOS"}, {"iPod", "iOS"},
	{"CrOS", "ChromeOS"}, {"Macintosh", "macOS"}, {"Mac OS X", "macOS"}, {"Linux", "Linux"}, {"X11", "Linux"},
}

func first(ua string, list []word, other string) string {
	for _, w := range list {
		if strings.Contains(ua, w.marker) {
			return w.name
		}
	}
	return other
}

// agentHash is what is stored for a browser family: not the text of the header,
// and not even the label.
func agentHash(label string) []byte {
	sum := sha256.Sum256([]byte("tugra sign-in context\x00" + label))
	return sum[:]
}
