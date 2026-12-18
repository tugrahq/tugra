package declarative

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v4"
)

const maxFile = 64 << 10 // a referenced file

// Env is where references are looked up. The zero value reads the process
// environment and the file system.
type Env struct {
	// Lookup returns an environment variable, and whether it is set.
	Lookup func(string) (string, bool)
	// ReadFile returns the content of a file, at most maxFile bytes.
	ReadFile func(string) ([]byte, error)
}

func (e Env) lookup(name string) (string, bool) {
	if e.Lookup != nil {
		return e.Lookup(name)
	}
	return os.LookupEnv(name)
}

func (e Env) read(path string) ([]byte, error) {
	if e.ReadFile != nil {
		return e.ReadFile(path)
	}
	f, err := os.Open(path) //nolint:gosec // the operator names the file in the configuration
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(data) > maxFile {
		err = fmt.Errorf("the file is larger than %d bytes", maxFile)
	}
	return data, err
}

// reference matches ${NAME}, ${file:path} and the escape $${ , which stands for
// a literal ${. Anything else that starts with ${ is a mistake.
var reference = regexp.MustCompile(`\$\$\{|\$\{([^}]*)\}|\$\{`)

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// expand replaces the references in every string of the document. It works on
// the parsed tree, so a value can never change the structure of the file. A
// reference that cannot be resolved is an error that names it, never its value.
func expand(root *yaml.Node, env Env) error {
	var errs []error
	var walk func(*yaml.Node)
	walk = func(n *yaml.Node) {
		if n.Kind == yaml.ScalarNode && n.Tag == "!!str" && strings.Contains(n.Value, "${") {
			value, err := expandString(n.Value, env)
			if err != nil {
				errs = append(errs, fmt.Errorf("line %d: %w", n.Line, err))
				return
			}
			n.Value = value
			// The value is text, whatever it looks like.
			n.Style = yaml.DoubleQuotedStyle
		}
		for _, child := range n.Content {
			walk(child)
		}
	}
	walk(root)
	return errors.Join(errs...)
}

func expandString(s string, env Env) (string, error) {
	var errs []error
	out := reference.ReplaceAllStringFunc(s, func(match string) string {
		if match == "$${" {
			return "${"
		}
		if match == "${" || !strings.HasSuffix(match, "}") {
			errs = append(errs, errors.New(`a "${" without a closing "}"; write "$${" for a literal "${"`))
			return ""
		}
		inner := match[2 : len(match)-1]
		if path, ok := strings.CutPrefix(inner, "file:"); ok {
			data, err := env.read(path)
			if err != nil {
				errs = append(errs, fmt.Errorf("cannot read the file %q: %s", path, reason(err)))
				return ""
			}
			value := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
			if value == "" || !validText(value) {
				errs = append(errs, fmt.Errorf("the file %q is empty or not text", path))
			}
			return value
		}
		if !envName.MatchString(inner) {
			errs = append(errs, fmt.Errorf("%q is not a reference: use ${NAME} or ${file:path}", match))
			return ""
		}
		value, ok := env.lookup(inner)
		if !ok || value == "" {
			errs = append(errs, fmt.Errorf("the environment variable %s is not set or empty", inner))
		}
		return value
	})
	return out, errors.Join(errs...)
}

// reason says why a file could not be read without echoing a path twice.
func reason(err error) string {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err.Error()
	}
	return err.Error()
}

// validText rejects binary content, which would be a wrong file.
func validText(s string) bool {
	return !strings.ContainsRune(s, 0) && bytes.Equal([]byte(s), []byte(strings.ToValidUTF8(s, "\ufffd")))
}
