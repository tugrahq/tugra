package directory

import (
	"errors"

	"github.com/tugrahq/tugra/internal/i18n"
)

// explained is a refusal whose reason can be said in the language of a page.
// Its Error stays the English one of err.
type explained struct {
	reason i18n.Msg
	err    error
}

func (e explained) Error() string { return e.err.Error() }
func (e explained) Unwrap() error { return e.err }

func explain(reason i18n.Msg, err error) error { return explained{reason: reason, err: err} }

// Explanation returns the reason of a refusal for a page, or the empty message
// if it has none.
func Explanation(err error) i18n.Msg {
	var e explained
	if errors.As(err, &e) {
		return e.reason
	}
	return nil
}
