package mail

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// The five kinds of message of Tugra, with the shape each one has. No template
// may lose its link, its token, its code or its words.
func kinds() map[string]Content {
	token := url.Values{"token": {"tok-123_abc"}}
	return map[string]Content{
		"invitation":     {Subject: "You are invited", Paragraphs: []string{"Choose a password."}, Action: "Accept invitation", Path: "/auth/t/acme/invite", Query: token, Footnote: "Ignore it."},
		"password reset": {Subject: "Reset your password", Paragraphs: []string{"A new password."}, Action: "Choose a new password", Path: "/auth/t/acme/reset", Query: token, Footnote: "Not you?"},
		"verification":   {Subject: "Verify your email address", Paragraphs: []string{"Confirm it."}, Action: "Verify email address", Path: "/auth/t/acme/verify", Query: token, Footnote: "Ignore it."},
		"enrolment code": {Subject: "Your code", Paragraphs: []string{"Type this code.", "123 456"}, Footnote: "Do not share it."},
		"notice":         {Subject: "A notice", Paragraphs: []string{"Your password changed.", "When: now."}, Footnote: "No link here."},
	}
}

func TestEveryKindKeepsItsWordsLinkAndToken(t *testing.T) {
	for name, c := range kinds() {
		t.Run(name, func(t *testing.T) {
			m, err := render("Acme", "https://id.example.com", c)
			if err != nil {
				t.Fatal(err)
			}
			if m.Subject != c.Subject || !strings.Contains(m.HTML, "<title>"+c.Subject+"</title>") {
				t.Error("the subject is lost")
			}
			for _, want := range append(append([]string{c.Footnote}, c.Paragraphs...), "Acme") {
				if !strings.Contains(m.HTML, want) || !strings.Contains(m.Text, want) {
					t.Errorf("%q is missing from a part", want)
				}
			}
			if c.Path == "" {
				if strings.Contains(m.HTML, "href") || strings.Contains(m.HTML, "http") || strings.Contains(m.Text, "http") {
					t.Error("a message without a link has one")
				}
				return
			}
			link := "https://id.example.com" + c.Path + "?token=tok-123_abc"
			if !strings.Contains(m.Text, c.Action+":\n"+link+"\n") {
				t.Errorf("text part: %q", m.Text)
			}
			// The button and the visible address both carry the whole link.
			if !strings.Contains(m.HTML, `href="`+link+`"`) || !strings.Contains(m.HTML, ">"+c.Action+"</a>") || strings.Count(m.HTML, link) != 2 {
				t.Errorf("html part: %s", m.HTML)
			}
		})
	}
}

func TestHTMLLayoutIsRobustAndLoadsNothing(t *testing.T) {
	m, err := render("", "https://id.example.com", kinds()["invitation"])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`<meta name="color-scheme" content="light dark">`, "prefers-color-scheme:dark", `role="presentation"`,
		">Tugra</div>", "system-ui", "#9b2c2f", // the plain wordmark, the system fonts and the seal red
	} {
		if !strings.Contains(m.HTML, want) {
			t.Errorf("html part without %q", want)
		}
	}
	// No image, no font, no script, no stylesheet and no address except the link.
	for _, bad := range []string{"<img", "<script", "<link", "@import", "@font-face", "url(", "src="} {
		if strings.Contains(m.HTML, bad) {
			t.Errorf("html part holds %q", bad)
		}
	}
	for _, u := range regexp.MustCompile(`https?://[^\s"<]*`).FindAllString(m.HTML, -1) {
		if !strings.HasPrefix(u, "https://id.example.com/auth/t/acme/invite?token=") {
			t.Errorf("html part holds the address %q", u)
		}
	}
	// A tenant's own title replaces the wordmark, and the HTML escapes it.
	m, err = render(`<i>Acme</i>`, "https://id.example.com", kinds()["notice"])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(m.HTML, "<i>") || strings.Contains(m.HTML, ">Tugra</div>") || !strings.Contains(m.HTML, "&lt;i&gt;Acme&lt;/i&gt;") {
		t.Errorf("brand: %s", m.HTML)
	}
}
