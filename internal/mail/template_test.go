package mail

import (
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/i18n"
)

// The five kinds of message of Tugra, with the shape each one has. No template
// may lose its link, its token, its code or its words.
func kinds() map[string]Content {
	token := url.Values{"token": {"tok-123_abc"}}
	msg := func(key string) i18n.Msg { return i18n.M(key) }
	return map[string]Content{
		"invitation":     {Subject: msg("mail.invitation.subject"), Paragraphs: []i18n.Msg{msg("mail.invitation.body")}, Action: msg("mail.invitation.action"), Path: "/auth/t/acme/invite", Query: token, Footnote: msg("mail.ignore_unexpected")},
		"password reset": {Subject: msg("mail.reset.subject"), Paragraphs: []i18n.Msg{msg("mail.reset.body")}, Action: msg("mail.reset.action"), Path: "/auth/t/acme/reset", Query: token, Footnote: msg("mail.reset.footnote")},
		"verification":   {Subject: msg("mail.verify.subject"), Paragraphs: []i18n.Msg{msg("mail.verify.body")}, Action: msg("mail.verify.action"), Path: "/auth/t/acme/verify", Query: token, Footnote: msg("mail.ignore_unexpected")},
		"enrolment code": {Subject: msg("mail.enrol.subject"), Paragraphs: []i18n.Msg{msg("mail.enrol.body"), i18n.M("mail.enrol.code", "code", "123 456")}, Footnote: msg("mail.enrol.warning")},
		"notice":         {Subject: msg("notice.email_changed.subject"), Paragraphs: []i18n.Msg{msg("notice.email_changed.text"), msg("notice.not_you")}, Footnote: msg("notice.footnote")},
	}
}

func TestEveryKindKeepsItsWordsLinkAndToken(t *testing.T) {
	for name, c := range kinds() {
		for _, locale := range i18n.Supported() {
			t.Run(name+" "+locale, func(t *testing.T) {
				m, err := render(locale, "Acme", "https://id.example.com", c)
				if err != nil {
					t.Fatal(err)
				}
				text := func(msg i18n.Msg) string { return i18n.Text(locale, msg) }
				if m.Subject != text(c.Subject) || !strings.Contains(m.HTML, "<title>"+html.EscapeString(text(c.Subject))+"</title>") {
					t.Error("the subject is lost")
				}
				if !strings.Contains(m.HTML, `<html lang="`+locale+`">`) {
					t.Error("the language is not named")
				}
				words := []string{"Acme", text(c.Footnote)}
				for _, p := range c.Paragraphs {
					words = append(words, text(p))
				}
				for _, want := range words {
					if want == "" || !strings.Contains(m.HTML, html.EscapeString(want)) || !strings.Contains(m.Text, want) {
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
				if !strings.Contains(m.Text, text(c.Action)+":\n"+link+"\n") {
					t.Errorf("text part: %q", m.Text)
				}
				// The button and the visible address both carry the whole link.
				if !strings.Contains(m.HTML, `href="`+link+`"`) || !strings.Contains(m.HTML, ">"+html.EscapeString(text(c.Action))+"</a>") || strings.Count(m.HTML, link) != 2 {
					t.Errorf("html part: %s", m.HTML)
				}
			})
		}
	}
}

func TestHTMLLayoutIsRobustAndLoadsNothing(t *testing.T) {
	m, err := render("en", "", "https://id.example.com", kinds()["invitation"])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`<meta name="color-scheme" content="light dark">`, "prefers-color-scheme:dark", `role="presentation"`,
		">Tugra</div>", "system-ui", "#00706c", // the plain wordmark, the system fonts and the brand teal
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
	m, err = render("en", `<i>Acme</i>`, "https://id.example.com", kinds()["notice"])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(m.HTML, "<i>") || strings.Contains(m.HTML, ">Tugra</div>") || !strings.Contains(m.HTML, "&lt;i&gt;Acme&lt;/i&gt;") {
		t.Errorf("brand: %s", m.HTML)
	}
}
