// Package panel serves the admin panel, a single-page app that is built from
// web/ and embedded in the binary. Nothing is read from disk at run time.
//
// The built files are not committed. A checkout that was not built holds only
// dist/.gitkeep, and then the handler answers with a page that says so.
package panel

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/tugrahq/tugra/internal/secheaders"
)

// Path is where the panel is served. It does not overlap /t/, /system,
// /api/v1/ or /metrics.
const Path = "/admin/"

//go:embed all:dist
var embedded embed.FS

// policy lets scripts, styles, images and requests come from Tugra itself and
// from nowhere else. There is no inline script or style and no eval. The panel
// is never framed, and its forms and base URL stay on its own origin. The one
// exception is `data:` for images: the settings screen shows the logo of a
// tenant, which the API stores as a data URI, and previews a file before it is
// saved. An image cannot run code, and `data:` is allowed for no other kind.
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; " +
	"manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// notBuiltStyle is the one style of the fallback page: the tokens of the panel
// (web/src/theme.css) and the layout of the built-in pages. The fallback
// response, and only it, adds the hash of this style to the policy.
const notBuiltStyle = `
:root{color-scheme:light dark;--bg:#f7f7f6;--card:#fff;--text:#1c1c1a;--muted:#55554f;--hair:rgba(24,24,22,.1);--code:#f0f0ee;--logo:#041b33}
@media (prefers-color-scheme:dark){:root{--bg:#121212;--card:#191919;--text:#ececea;--muted:#b0b0aa;--hair:rgba(240,240,236,.09);--code:#222;--logo:#e8eef5}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1rem;background:var(--bg);color:var(--text);font:.875rem/1.4286 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;-webkit-font-smoothing:antialiased}
main{width:100%;max-width:26rem;background:var(--card);padding:2rem;border:1px solid var(--hair);border-radius:.75rem}
.wordmark{margin:0 0 2rem}
.wordmark svg{display:block;height:2.5rem;width:auto}
.li{fill:var(--logo)}
.la{fill:#00d0c8}
h1{margin:0 0 .5rem;font-size:1.5rem;line-height:2rem;font-weight:500}
p{margin:0;overflow-wrap:anywhere;color:var(--muted)}
code{padding:.125rem .25rem;border-radius:.375rem;background:var(--code);color:var(--text);font:.8125rem ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
@media (max-width:30rem){main{padding:1.5rem}}
`

const notBuilt = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Tugra admin panel</title>
<style>` + notBuiltStyle + `</style>
</head>
<body>
<main>
<div class="wordmark"><svg viewBox="0 0 1757 603" role="img" aria-label="Tugra"><path class="li" fill-rule="evenodd" d="M748.5 2.0L140.0 1.3C134.7 1.3 129.3 1.8 124.0 2.5C118.9 3.2 113.9 4.2 109.0 5.7C100.8 8.3 92.7 11.2 85.0 15.0C79.0 17.9 73.4 21.7 68.0 25.7C62.4 29.8 57.1 34.2 52.1 39.0C46.7 44.3 41.6 50.0 36.8 56.0C32.7 61.1 29.1 66.5 25.6 72.0C22.1 77.5 18.8 83.1 15.9 89.0C12.8 95.5 10.2 102.2 7.8 109.0C6.1 113.9 4.7 118.9 3.8 124.0C2.8 129.8 2.6 135.7 2.0 141.5C8.3 132.0 13.9 122.0 20.8 113.0C25.7 106.8 31.2 101.1 37.2 96.0C42.0 91.9 47.5 88.8 53.0 85.8C57.8 83.1 62.8 80.5 68.0 78.8C76.2 76.2 84.4 72.9 93.0 72.7C211.3 70.1 329.7 71.0 448.0 70.5C452.6 70.5 457.2 70.5 461.8 71.0C467.6 71.6 473.3 72.8 479.0 73.7L378.0 140.9L58.0 141.8C66.3 151.5 74.0 161.7 82.8 171.0C87.7 176.2 93.2 181.0 99.0 185.3C105.3 189.8 112.0 194.0 119.0 197.2C125.7 200.4 132.8 202.6 140.0 204.4C145.2 205.7 150.6 206.3 156.0 206.4L323.0 207.5C316.4 216.4 309.5 225.0 303.3 234.0C299.7 239.1 296.3 244.4 293.6 250.0C290.1 257.1 287.0 264.4 284.8 272.0C281.6 282.8 279.5 293.9 277.4 305.0C276.4 310.6 275.3 316.3 275.3 322.0C274.6 378.3 274.6 434.7 275.2 491.0C275.3 497.7 276.1 504.4 277.3 511.0C278.5 517.1 280.0 523.2 282.3 529.0C285.7 537.3 289.8 545.4 294.5 553.0C297.7 558.1 301.8 562.6 306.0 566.8C311.6 572.3 317.6 577.5 324.0 582.1C329.0 585.6 334.4 588.5 340.0 591.0C345.8 593.5 351.9 595.5 358.0 597.0C364.6 598.6 371.3 599.7 378.0 600.1C386.3 600.7 394.7 600.7 403.0 600.2C413.3 599.6 423.5 598.1 433.8 597.0C424.7 589.7 415.2 582.7 406.5 575.0C400.2 569.4 394.1 563.5 388.6 557.0C383.0 550.4 377.7 543.5 373.5 536.0C368.7 527.4 365.1 518.3 361.8 509.0C359.7 503.2 358.7 497.1 357.6 491.0C356.8 486.7 356.4 482.4 356.4 478.0L356.7 317.0C373.5 304.1 390.7 291.8 407.0 278.4C410.2 275.8 412.8 272.4 415.3 269.0C417.2 266.5 418.4 263.6 420.0 260.9L421.0 516.3C441.0 497.5 461.7 479.4 481.0 459.8C487.2 453.6 492.3 446.3 497.1 439.0C501.0 433.2 504.4 427.0 507.0 420.5C510.0 413.1 512.2 405.4 514.0 397.7C515.3 392.2 516.2 386.6 516.3 381.0C517.1 352.0 517.2 323.0 516.9 294.0C516.8 287.3 516.3 280.6 515.3 274.0C514.4 268.6 513.1 263.2 511.3 258.0C509.8 253.2 507.7 248.5 505.3 244.0C503.0 239.5 500.2 235.1 497.2 231.0C495.1 228.0 492.7 225.2 490.0 222.7C484.9 217.7 479.7 212.8 474.0 208.6C459.1 197.6 443.5 187.5 428.2 177.0C441.8 167.6 454.7 157.0 469.0 148.7C477.7 143.6 487.3 140.1 497.0 137.2C504.8 134.9 512.9 133.5 521.0 133.1C542.6 132.0 564.3 133.3 586.0 132.7C593.4 132.6 600.7 132.2 608.0 131.0C617.1 129.5 626.2 127.4 635.0 124.5C643.3 121.8 651.2 118.1 659.0 114.3C663.8 112.0 668.5 109.3 673.0 106.3C679.6 101.9 686.1 97.4 692.0 92.1C700.2 84.6 707.9 76.5 715.2 68.0C720.0 62.4 724.1 56.2 728.0 50.0C731.5 44.5 734.5 38.8 737.3 33.0C739.9 27.8 742.2 22.5 744.2 17.0C745.9 12.1 747.0 7.0 748.5 2.0Z"/><path class="la" d="M276.0 396.6C278.5 390.4 280.1 383.8 283.6 378.0C286.7 372.7 290.7 367.8 295.4 364.0C329.9 336.2 366.3 310.9 401.0 283.4C406.3 279.2 411.4 274.6 415.2 269.0C418.1 264.9 420.3 260.0 420.6 255.0C421.9 230.6 420.2 206.1 420.0 181.7L319.0 243.6C313.9 246.9 309.3 250.8 305.0 255.0C300.6 259.3 296.2 263.8 292.8 269.0C288.1 276.2 284.0 283.9 280.8 292.0C278.5 298.1 277.3 304.6 276.4 311.0C275.4 318.9 275.1 327.0 275.1 335.0C275.0 355.5 275.7 376.1 276.0 396.6Z"/><path class="li" fill-rule="evenodd" transform="translate(841 180.9) scale(1.1402)" d="M131.5 209.0L131.8 169.0C121.5 169.1 111.3 169.6 101.0 169.2C97.9 169.1 94.9 168.4 92.0 167.4C90.2 166.8 88.5 165.6 87.0 164.3C85.3 162.8 83.6 161.1 82.6 159.0C81.1 155.9 79.7 152.5 79.5 149.0C78.6 131.0 79.3 113.0 79.2 95.0C79.8 94.6 80.3 94.0 81.0 93.9C94.3 93.4 107.7 93.5 121.0 93.3L121.2 55.0L79.6 54.0L79.0 2.8L78.0 1.9C66.7 1.8 55.3 1.8 44.0 1.8C40.7 1.8 37.3 1.9 34.0 1.9L32.4 3.0L31.8 54.0L2.0 54.5C1.7 55.0 1.3 55.4 1.2 56.0C1.0 68.3 1.3 80.7 1.3 93.0L32.1 95.0C32.3 116.3 32.0 137.7 32.7 159.0C32.8 163.1 33.6 167.1 34.6 171.0C35.6 174.8 37.2 178.4 38.7 182.0C39.6 184.1 40.5 186.2 41.8 188.0C44.3 191.3 47.0 194.4 50.0 197.2C52.8 199.8 55.9 202.1 59.2 204.0C62.6 205.9 66.3 207.2 70.0 208.3C74.6 209.6 79.3 210.6 84.0 211.2C88.3 211.8 92.7 212.0 97.0 211.8C108.5 211.3 120.0 209.9 131.5 209.0ZM479.7 55.0L436.0 54.7L434.0 67.4C429.7 64.2 425.7 60.4 421.0 58.0C415.6 55.2 409.9 53.2 404.0 51.8C399.4 50.8 394.7 50.5 390.0 50.9C383.9 51.3 377.8 52.3 372.0 54.0C366.4 55.6 361.1 58.0 356.0 60.8C351.9 63.0 348.0 65.8 344.5 69.0C339.9 73.3 335.5 77.9 331.7 83.0C328.6 87.3 326.0 92.1 323.8 97.0C321.9 101.2 320.7 105.6 319.6 110.0C318.6 113.9 317.7 117.9 317.6 122.0C317.4 130.3 317.9 138.7 318.9 147.0C319.3 150.8 320.4 154.5 321.8 158.0C323.7 163.2 325.7 168.4 328.8 173.0C333.0 179.2 338.0 184.8 343.5 190.0C346.5 192.9 350.3 195.0 354.0 197.0C357.8 199.2 361.9 201.0 366.0 202.4C369.9 203.7 373.9 204.7 378.0 205.3C381.3 205.8 384.7 205.7 388.0 205.7C391.3 205.7 394.7 205.8 398.0 205.3C402.4 204.6 406.8 203.6 411.0 202.1C414.5 200.9 417.8 199.2 421.0 197.3C424.5 195.2 427.7 192.4 431.0 190.0C430.7 195.0 431.6 200.2 430.3 205.0C428.9 210.1 426.6 215.1 423.1 219.0C419.3 223.2 414.2 226.3 409.0 228.5C404.1 230.7 398.6 231.5 393.2 232.0C387.8 232.5 382.4 232.1 377.0 231.4C373.2 230.9 369.5 229.7 366.0 228.2C360.8 226.1 355.7 223.6 351.0 220.4C346.3 217.2 342.3 212.9 338.0 209.1L311.1 246.0C312.8 247.8 314.1 249.9 316.0 251.5C319.1 254.1 322.4 256.5 326.0 258.3C332.5 261.7 339.0 265.1 346.0 267.3C353.8 269.7 361.9 271.3 370.0 272.2C377.6 273.0 385.4 273.1 393.0 272.5C401.7 271.9 410.5 270.7 419.0 268.5C426.3 266.6 433.4 263.9 440.0 260.2C446.6 256.6 452.5 251.8 458.2 247.0C461.0 244.7 463.2 241.9 465.3 239.0C467.9 235.5 470.5 231.9 472.4 228.0C474.6 223.5 476.3 218.8 477.5 214.0C478.8 208.4 479.7 202.7 479.8 197.0L479.7 55.0ZM509.0 212.2L553.2 212.0C553.4 187.0 553.0 162.0 553.9 137.0C554.1 131.9 555.2 126.9 556.5 122.0C557.4 118.8 558.6 115.6 560.5 113.0C563.8 108.5 567.6 104.3 572.0 100.8C574.9 98.6 578.5 97.2 582.0 96.1C586.2 94.9 590.6 94.1 595.0 93.8C601.9 93.4 608.9 93.9 615.8 94.0L616.1 53.0L615.0 51.8C610.3 51.5 605.7 50.7 601.0 50.8C596.6 50.8 592.2 51.0 588.0 52.0C583.2 53.0 578.5 54.7 574.0 56.7C570.7 58.3 567.8 60.4 565.0 62.7C561.7 65.5 559.0 68.8 556.0 71.9C555.4 66.6 555.1 61.3 554.2 56.0C554.1 55.4 553.4 55.0 553.0 54.5L508.8 55.0L509.0 212.2ZM799.6 55.0L756.0 54.5L754.5 56.0L753.0 69.0C749.0 66.3 745.3 63.1 741.0 60.8C735.9 58.0 730.5 55.6 725.0 53.8C720.1 52.3 715.1 51.3 710.0 50.8C704.7 50.3 699.3 50.0 694.0 50.8C686.5 52.0 679.2 54.2 672.0 56.7C668.5 57.9 665.2 59.7 662.0 61.7C658.2 64.0 654.4 66.6 651.0 69.6C646.6 73.4 642.4 77.5 638.7 82.0C634.9 86.7 631.5 91.7 628.7 97.0C625.9 102.4 623.5 108.1 621.9 114.0C620.2 120.2 619.2 126.6 618.8 133.0C618.5 139.0 618.8 145.1 619.6 151.0C620.4 156.4 621.7 161.8 623.6 167.0C625.6 172.2 628.0 177.3 631.0 182.0C633.8 186.4 637.2 190.5 641.0 194.1C646.2 199.0 651.9 203.5 658.0 207.3C662.3 210.0 667.2 211.7 672.0 213.3C676.2 214.7 680.6 215.8 685.0 216.4C690.6 217.1 696.3 217.5 702.0 217.1C708.1 216.8 714.2 216.0 720.0 214.3C726.3 212.4 732.4 209.7 738.0 206.4C743.4 203.2 748.0 198.7 753.0 194.8L755.0 212.2L799.8 212.0L799.6 55.0ZM302.0 54.7L256.1 55.0C256.0 83.0 256.3 111.0 255.9 139.0C255.8 142.4 255.3 145.7 254.7 149.0C254.2 151.4 253.7 153.8 252.7 156.0C251.1 159.1 249.3 162.1 247.0 164.7C245.0 166.9 242.6 168.8 240.0 170.3C237.8 171.6 235.5 172.7 233.0 173.2C229.4 173.9 225.6 174.5 222.0 174.0C217.8 173.5 213.8 172.0 210.1 170.0C207.3 168.5 204.8 166.3 203.0 163.7C200.7 160.5 199.1 156.8 197.9 153.0C196.7 149.1 195.9 145.1 195.8 141.0C195.0 112.2 195.3 83.3 195.0 54.5L149.4 55.0C149.2 69.3 148.7 83.7 148.8 98.0C148.9 117.7 148.2 137.4 149.8 157.0C150.3 163.9 152.7 170.5 154.9 177.0C156.1 180.5 157.8 183.9 159.8 187.0C161.8 190.2 164.1 193.4 166.9 196.0C171.2 200.2 175.7 204.4 181.0 207.3C187.6 210.9 194.7 213.6 202.0 215.1C210.2 216.9 218.6 217.4 227.0 217.1C234.8 216.9 242.5 215.4 250.0 213.4C255.9 211.8 261.6 209.2 267.0 206.4C271.5 204.1 275.9 201.4 279.6 198.0C284.4 193.5 288.8 188.5 292.5 183.0C295.1 179.1 297.1 174.6 298.3 170.0C300.4 162.5 302.0 154.8 302.3 147.0C303.3 116.2 302.1 85.5 302.0 54.7ZM670.0 155.9C671.2 158.9 673.4 161.5 675.5 164.0C677.4 166.3 679.5 168.6 682.0 170.1C686.7 173.0 691.6 175.9 697.0 177.3C702.8 178.7 709.0 179.0 715.0 178.3C720.2 177.7 725.4 175.9 730.0 173.4C735.0 170.7 739.6 167.2 743.4 163.0C746.9 159.0 749.3 153.9 751.4 149.0C752.7 146.2 753.2 143.1 753.5 140.0C753.9 136.0 754.2 131.9 753.5 128.0C752.7 123.4 751.3 118.8 749.0 114.7C746.4 110.0 743.1 105.5 739.0 101.9C734.9 98.4 730.1 95.5 725.0 93.9C719.2 92.2 713.0 91.5 707.0 92.0C701.1 92.4 695.2 94.0 690.0 96.7C684.4 99.8 679.4 104.1 675.3 109.0C671.9 113.0 669.8 118.1 667.7 123.0C666.7 125.2 666.2 127.6 665.9 130.0C665.5 133.3 665.1 136.7 665.6 140.0C666.5 145.4 667.9 150.8 670.0 155.9ZM383.0 95.9C377.8 98.5 373.3 102.6 369.6 107.0C366.7 110.4 364.6 114.6 363.5 119.0C362.1 124.5 361.8 130.4 362.4 136.0C362.9 140.5 364.6 145.0 366.8 149.0C368.8 152.8 371.6 156.3 375.0 159.1C378.5 161.9 382.7 164.2 387.0 165.6C391.2 166.9 395.6 167.5 400.0 167.2C404.9 167.0 409.7 165.9 414.2 164.0C418.0 162.4 421.5 160.0 424.3 157.0C427.6 153.5 430.5 149.5 432.4 145.0C434.3 140.3 435.3 135.1 435.3 130.0C435.3 124.9 434.4 119.7 432.4 115.0C430.5 110.4 427.4 106.3 424.0 102.7C421.2 99.7 417.8 97.1 414.0 95.6C408.9 93.7 403.4 92.7 398.0 92.8C392.9 92.8 387.6 93.6 383.0 95.9Z"/></svg></div>
<h1>The admin panel was not built</h1>
<p>This binary was built without the panel. Use the container image, or build the panel with <code>npm ci --ignore-scripts &amp;&amp; npm run build</code> in <code>web/</code> and then build the binary again.</p>
</main>
</body>
</html>
`

var notBuiltPolicy = func() string {
	sum := sha256.Sum256([]byte(notBuiltStyle))
	return strings.Replace(policy, "style-src 'self'", "style-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'", 1)
}()

// Built reports whether the binary holds the built panel.
func Built() bool {
	return built(dist())
}

func dist() fs.FS {
	files, err := fs.Sub(embedded, "dist")
	if err != nil { // only if the name is wrong, which every test would show
		panic(err)
	}
	return files
}

func built(files fs.FS) bool {
	info, err := fs.Stat(files, "index.html")
	return err == nil && info.Mode().IsRegular()
}

// Handler serves the panel at Path. A file that the build made is answered as it
// is. A path without a file extension that is not a file belongs to the app,
// which does its own routing, and gets the start page. Any other path is 404,
// and so is everything outside the build. Methods other than GET and HEAD are
// refused.
func Handler() http.Handler {
	return handler(dist())
}

func handler(files fs.FS) http.Handler {
	isBuilt := built(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setHeaders(w)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !isBuilt {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", notBuiltPolicy)
			_, _ = io.WriteString(w, notBuilt)
			return
		}
		name, found := lookup(files, r.URL.Path)
		if !found {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		f, err := files.Open(name)
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		defer func() { _ = f.Close() }()
		content, ok := f.(io.ReadSeeker)
		if !ok {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		if name != "index.html" {
			// Vite puts a hash of the content in the name of every file below
			// assets/, so a changed file gets a new name. Files of public/ would
			// not, and there are none.
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			w.Header().Del("Pragma")
		}
		w.Header().Set("Content-Type", contentType(name))
		http.ServeContent(w, r, "", time.Time{}, content)
	})
}

// setHeaders sets what every answer has: the same protections as the built-in
// pages, except that scripts and styles from the panel itself are allowed, and
// that the cache rules follow the kind of file. No application opens the panel
// in a popup, so its window is isolated from other origins. The start page is never
// cached; files with a hash in the name replace this value.
func setHeaders(w http.ResponseWriter) {
	h := w.Header()
	secheaders.Default(h)
	// The sign-in of the panel asks for a passkey as the second factor.
	secheaders.AllowPasskeys(h)
	secheaders.IsolateWindow(h)
	h.Set("Content-Security-Policy", policy)
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
}

func contentType(name string) string {
	if t := mime.TypeByExtension(path.Ext(name)); t != "" {
		return t
	}
	return "application/octet-stream"
}

// lookup maps a request path to a file of the build.
func lookup(files fs.FS, p string) (string, bool) {
	rel, ok := strings.CutPrefix(p, Path)
	if !ok {
		return "", false
	}
	rel = strings.TrimSuffix(rel, "/")
	if rel == "" {
		return "index.html", true
	}
	if rel != strings.TrimPrefix(path.Clean("/"+rel), "/") || strings.Contains(rel, "\\") {
		return "", false
	}
	if info, err := fs.Stat(files, rel); err == nil && info.Mode().IsRegular() && !strings.HasPrefix(path.Base(rel), ".") {
		return rel, true
	}
	if path.Ext(rel) == "" {
		return "index.html", true
	}
	return "", false
}
