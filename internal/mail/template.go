package mail

import (
	"embed"
	htmltemplate "html/template"
	"io"
	"net/url"
	"strings"
	texttemplate "text/template"
)

// Content is what a message says. Every message has the same layout, as text
// and as HTML. The values are plain text: the HTML escapes all of them.
type Content struct {
	Subject    string
	Paragraphs []string
	// Action is the label of the link.
	Action string
	// Path and Query are the link below the public URL. The path starts with /.
	// A message without a Path has no link at all, such as a notice.
	Path  string
	Query url.Values
	// Footnote is below the link.
	Footnote string
}

//go:embed templates
var templates embed.FS

var (
	textLayout = texttemplate.Must(texttemplate.ParseFS(templates, "templates/email.txt"))
	htmlLayout = htmltemplate.Must(htmltemplate.ParseFS(templates, "templates/email.html"))
)

// render writes the message without its recipient. brand is the title of the
// tenant, which may be empty. The link never comes from a request.
func render(brand, publicURL string, c Content) (Message, error) {
	link := ""
	if c.Path != "" {
		link = publicURL + (&url.URL{Path: c.Path}).EscapedPath()
		if len(c.Query) > 0 {
			link += "?" + c.Query.Encode()
		}
	}
	data := struct {
		Content
		Brand, Link string
	}{c, brand, link}
	var text, html strings.Builder
	for _, t := range []struct {
		execute func(io.Writer, any) error
		out     *strings.Builder
	}{{textLayout.Execute, &text}, {htmlLayout.Execute, &html}} {
		if err := t.execute(t.out, data); err != nil {
			return Message{}, err
		}
	}
	return Message{Subject: c.Subject, Text: text.String(), HTML: html.String()}, nil
}
