// Package secheaders holds the headers that keep a browser from giving a
// page's features and memory to other origins: Permissions-Policy and the
// cross-origin policies (#263).
//
// Cross-Origin-Resource-Policy only affects loads that a page makes without
// CORS (an image, a script, an embed); a fetch with CORS is judged by the
// Access-Control-Allow-Origin header alone. So the default "same-origin" does
// not stop an application from reading the discovery document, the keys, the
// token endpoint or the userinfo endpoint, which are the answers that carry
// Access-Control-Allow-Origin. These say "cross-origin" in plain words, so that
// the headers do not contradict each other.
//
// Cross-Origin-Opener-Policy is not here for the built-in pages on purpose: an
// application opens its sign-in in a popup and waits for the window.opener
// message of its own callback page. Every value except unsafe-none makes the
// browser cut that link when the popup goes to Tugra, and it stays cut when the
// popup returns to the application (checked in Chromium for same-origin and
// same-origin-allow-popups). Only the panel, which no application opens, sends
// it.
package secheaders

import (
	"net/http"
	"strings"
)

// PermissionsPolicy turns off every browser feature that has a policy name and
// could be used by a page: none of the pages of Tugra needs one, and a feature
// that is off cannot be turned on by an injected script or a frame. There is no
// way to say "all" in this header, so a feature that browsers add later is not
// covered until it is listed. Clipboard writes stay as they are: the panel
// copies a new client secret.
const PermissionsPolicy = "accelerometer=(), autoplay=(), bluetooth=(), browsing-topics=(), camera=(), display-capture=(), " +
	"encrypted-media=(), fullscreen=(), gamepad=(), geolocation=(), gyroscope=(), hid=(), identity-credentials-get=(), " +
	"idle-detection=(), local-fonts=(), magnetometer=(), microphone=(), midi=(), otp-credentials=(), payment=(), " +
	"picture-in-picture=(), publickey-credentials-create=(), publickey-credentials-get=(), screen-wake-lock=(), serial=(), " +
	"speaker-selection=(), usb=(), web-share=(), xr-spatial-tracking=()"

// Default sets the headers of every answer: no feature, and no load by another
// origin without CORS.
func Default(h http.Header) {
	h.Set("Permissions-Policy", PermissionsPolicy)
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

// AllowPasskeys lets the page itself, and no frame, make and use passkeys. It is
// for the pages that run the script of a passkey ceremony, and for nothing else.
func AllowPasskeys(h http.Header) {
	h.Set("Permissions-Policy", strings.NewReplacer(
		"publickey-credentials-create=()", "publickey-credentials-create=(self)",
		"publickey-credentials-get=()", "publickey-credentials-get=(self)",
	).Replace(PermissionsPolicy))
}

// ReadableByOtherOrigins marks an answer that applications of other origins are
// meant to read (with CORS, for the origins that a tenant allows).
func ReadableByOtherOrigins(h http.Header) {
	h.Set("Cross-Origin-Resource-Policy", "cross-origin")
}

// IsolateWindow puts the page in a browsing context group of its own, so that
// no window of another origin keeps a reference to it. Not for a page that an
// application opens in a popup (see the package comment).
func IsolateWindow(h http.Header) {
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
}
