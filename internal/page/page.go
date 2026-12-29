// Package page is the base of the built-in pages: the layout, the security
// headers, the error page, and the checks that every form needs. The pages are
// server-rendered, need no JavaScript and load nothing from other hosts.
package page

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"

	"github.com/tugrahq/tugra/internal/i18n"
	"github.com/tugrahq/tugra/internal/secheaders"
)

// style is the only style of the pages. The policy names its hash, so inline
// style is allowed for it and for nothing else. Sizes are relative, so the pages
// read well at 320 px and when the text is enlarged. The colors are the tokens
// of the panel (web/src/theme.css): a graphite ramp and one accent, the seal
// red. Text keeps a contrast of at least 4.5 to 1 and the edge of a field 3 to 1,
// in the light and the dark scheme. Only colors change on hover, in 120 ms.
const style = `
:root{color-scheme:light dark;--bg:#f7f7f6;--card:#fff;--hover:#f0f0ee;--text:#1c1c1a;--muted:#55554f;--hair:rgba(24,24,22,.1);--line:#8a8a86;--logo:#041b33;--accent:#00706c;--accent-text:#fff;--error-bg:#fdf0e6;--error-text:#8a3705;--error-edge:#b54708}
@media (prefers-color-scheme:dark){:root{--bg:#121212;--card:#191919;--hover:#222;--text:#ececea;--muted:#b0b0aa;--hair:rgba(240,240,236,.09);--line:#7b7b76;--logo:#e8eef5;--accent:#00d0c8;--accent-text:#041b33;--error-bg:#3a2417;--error-text:#f6b184;--error-edge:#f08a4b}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1rem;background:var(--bg);color:var(--text);font:.875rem/1.4286 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;-webkit-font-smoothing:antialiased}
main{width:100%;max-width:26rem;background:var(--card);padding:2rem;border:1px solid var(--hair);border-radius:.75rem}
h1{margin:0 0 .5rem;font-size:1.5rem;line-height:2rem;font-weight:500}
h2{margin:1.5rem 0 .75rem;padding-top:1.5rem;border-top:1px solid var(--hair);font-size:.875rem;line-height:1.25rem;font-weight:500}
h1+h2{margin-top:1.5rem;padding-top:0;border-top:0}
form{margin:0 0 1rem}
p{margin:0 0 1rem;overflow-wrap:anywhere}
label{display:block;margin-bottom:.25rem;font-size:.8125rem;color:var(--muted)}
input[type=text],input[type=password],input[type=email]{display:block;width:100%;height:2.5rem;margin-bottom:1rem;padding:0 .75rem;border:1px solid var(--line);border-radius:.5rem;background:var(--card);color:var(--text);font:inherit}
button{display:block;width:100%;height:2.5rem;padding:0 1rem;border:1px solid var(--accent);border-radius:.5rem;background:var(--accent);color:var(--accent-text);font:inherit;font-weight:500;cursor:pointer;transition:filter .12s,background-color .12s,border-color .12s}
button:hover{filter:brightness(1.06)}
button.secondary{width:auto;height:2rem;border-color:var(--line);background:var(--card);color:var(--text);font-weight:400}
button.secondary:hover{background:var(--hover);filter:none}
form>button.secondary{width:100%;height:2.5rem}
input:focus-visible,button:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.social{display:block;width:100%;height:2.5rem;margin:0 0 .5rem;border:1px solid var(--line);border-radius:.5rem;background:var(--card);color:var(--text);line-height:calc(2.5rem - 2px);text-align:center;text-decoration:none;transition:background-color .12s}
.social:hover{background:var(--hover)}
.after-form{margin:0 0 .5rem;text-align:center}
.alert{margin:0 0 1rem;padding:.75rem;border-radius:.5rem;border-left:3px solid var(--error-edge);background:var(--error-bg);color:var(--error-text)}
.muted{color:var(--muted)}
a{color:var(--accent)}
ul{margin:0 0 1rem;padding:0;list-style:none}
li{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.5rem;padding:.75rem 0;border-bottom:1px solid var(--hair)}
li:last-child{border-bottom:0}
.after{margin:1rem 0 0;text-align:center}
.qr{text-align:center}
.qr img{width:100%;max-width:14rem;height:auto;border:1px solid var(--line);border-radius:.5rem}
.codes{list-style:none;padding:0;margin:1rem 0;display:grid;grid-template-columns:repeat(auto-fit,minmax(9rem,1fr));gap:.5rem}
.codes li{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.9375rem;letter-spacing:.05em;padding:.4rem .6rem;border:1px solid var(--line);border-radius:.5rem}
.secret{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.9375rem;letter-spacing:.05em}
.wordmark{margin:0 0 2rem}
.wordmark svg{display:block;height:2.5rem;width:auto}
.li{fill:var(--logo)}
.la{fill:#00d0c8}
.brand{margin:0 0 2rem;font-weight:500}
.brand img{max-width:100%;max-height:4rem}
.brand p{margin:.5rem 0 0}
@media (max-width:30rem){main{padding:1.5rem}}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
`

// wordmark is the one place where the logo of the product is drawn. It is
// part of the page, so the policy needs no image source.
const wordmark = `{{define "wordmark"}}<div class="wordmark"><svg viewBox="0 0 1757 603" role="img" aria-label="Tugra"><path class="li" fill-rule="evenodd" d="M748.5 2.0L140.0 1.3C134.7 1.3 129.3 1.8 124.0 2.5C118.9 3.2 113.9 4.2 109.0 5.7C100.8 8.3 92.7 11.2 85.0 15.0C79.0 17.9 73.4 21.7 68.0 25.7C62.4 29.8 57.1 34.2 52.1 39.0C46.7 44.3 41.6 50.0 36.8 56.0C32.7 61.1 29.1 66.5 25.6 72.0C22.1 77.5 18.8 83.1 15.9 89.0C12.8 95.5 10.2 102.2 7.8 109.0C6.1 113.9 4.7 118.9 3.8 124.0C2.8 129.8 2.6 135.7 2.0 141.5C8.3 132.0 13.9 122.0 20.8 113.0C25.7 106.8 31.2 101.1 37.2 96.0C42.0 91.9 47.5 88.8 53.0 85.8C57.8 83.1 62.8 80.5 68.0 78.8C76.2 76.2 84.4 72.9 93.0 72.7C211.3 70.1 329.7 71.0 448.0 70.5C452.6 70.5 457.2 70.5 461.8 71.0C467.6 71.6 473.3 72.8 479.0 73.7L378.0 140.9L58.0 141.8C66.3 151.5 74.0 161.7 82.8 171.0C87.7 176.2 93.2 181.0 99.0 185.3C105.3 189.8 112.0 194.0 119.0 197.2C125.7 200.4 132.8 202.6 140.0 204.4C145.2 205.7 150.6 206.3 156.0 206.4L323.0 207.5C316.4 216.4 309.5 225.0 303.3 234.0C299.7 239.1 296.3 244.4 293.6 250.0C290.1 257.1 287.0 264.4 284.8 272.0C281.6 282.8 279.5 293.9 277.4 305.0C276.4 310.6 275.3 316.3 275.3 322.0C274.6 378.3 274.6 434.7 275.2 491.0C275.3 497.7 276.1 504.4 277.3 511.0C278.5 517.1 280.0 523.2 282.3 529.0C285.7 537.3 289.8 545.4 294.5 553.0C297.7 558.1 301.8 562.6 306.0 566.8C311.6 572.3 317.6 577.5 324.0 582.1C329.0 585.6 334.4 588.5 340.0 591.0C345.8 593.5 351.9 595.5 358.0 597.0C364.6 598.6 371.3 599.7 378.0 600.1C386.3 600.7 394.7 600.7 403.0 600.2C413.3 599.6 423.5 598.1 433.8 597.0C424.7 589.7 415.2 582.7 406.5 575.0C400.2 569.4 394.1 563.5 388.6 557.0C383.0 550.4 377.7 543.5 373.5 536.0C368.7 527.4 365.1 518.3 361.8 509.0C359.7 503.2 358.7 497.1 357.6 491.0C356.8 486.7 356.4 482.4 356.4 478.0L356.7 317.0C373.5 304.1 390.7 291.8 407.0 278.4C410.2 275.8 412.8 272.4 415.3 269.0C417.2 266.5 418.4 263.6 420.0 260.9L421.0 516.3C441.0 497.5 461.7 479.4 481.0 459.8C487.2 453.6 492.3 446.3 497.1 439.0C501.0 433.2 504.4 427.0 507.0 420.5C510.0 413.1 512.2 405.4 514.0 397.7C515.3 392.2 516.2 386.6 516.3 381.0C517.1 352.0 517.2 323.0 516.9 294.0C516.8 287.3 516.3 280.6 515.3 274.0C514.4 268.6 513.1 263.2 511.3 258.0C509.8 253.2 507.7 248.5 505.3 244.0C503.0 239.5 500.2 235.1 497.2 231.0C495.1 228.0 492.7 225.2 490.0 222.7C484.9 217.7 479.7 212.8 474.0 208.6C459.1 197.6 443.5 187.5 428.2 177.0C441.8 167.6 454.7 157.0 469.0 148.7C477.7 143.6 487.3 140.1 497.0 137.2C504.8 134.9 512.9 133.5 521.0 133.1C542.6 132.0 564.3 133.3 586.0 132.7C593.4 132.6 600.7 132.2 608.0 131.0C617.1 129.5 626.2 127.4 635.0 124.5C643.3 121.8 651.2 118.1 659.0 114.3C663.8 112.0 668.5 109.3 673.0 106.3C679.6 101.9 686.1 97.4 692.0 92.1C700.2 84.6 707.9 76.5 715.2 68.0C720.0 62.4 724.1 56.2 728.0 50.0C731.5 44.5 734.5 38.8 737.3 33.0C739.9 27.8 742.2 22.5 744.2 17.0C745.9 12.1 747.0 7.0 748.5 2.0Z"/><path class="la" d="M276.0 396.6C278.5 390.4 280.1 383.8 283.6 378.0C286.7 372.7 290.7 367.8 295.4 364.0C329.9 336.2 366.3 310.9 401.0 283.4C406.3 279.2 411.4 274.6 415.2 269.0C418.1 264.9 420.3 260.0 420.6 255.0C421.9 230.6 420.2 206.1 420.0 181.7L319.0 243.6C313.9 246.9 309.3 250.8 305.0 255.0C300.6 259.3 296.2 263.8 292.8 269.0C288.1 276.2 284.0 283.9 280.8 292.0C278.5 298.1 277.3 304.6 276.4 311.0C275.4 318.9 275.1 327.0 275.1 335.0C275.0 355.5 275.7 376.1 276.0 396.6Z"/><path class="li" fill-rule="evenodd" transform="translate(841 180.9) scale(1.1402)" d="M131.5 209.0L131.8 169.0C121.5 169.1 111.3 169.6 101.0 169.2C97.9 169.1 94.9 168.4 92.0 167.4C90.2 166.8 88.5 165.6 87.0 164.3C85.3 162.8 83.6 161.1 82.6 159.0C81.1 155.9 79.7 152.5 79.5 149.0C78.6 131.0 79.3 113.0 79.2 95.0C79.8 94.6 80.3 94.0 81.0 93.9C94.3 93.4 107.7 93.5 121.0 93.3L121.2 55.0L79.6 54.0L79.0 2.8L78.0 1.9C66.7 1.8 55.3 1.8 44.0 1.8C40.7 1.8 37.3 1.9 34.0 1.9L32.4 3.0L31.8 54.0L2.0 54.5C1.7 55.0 1.3 55.4 1.2 56.0C1.0 68.3 1.3 80.7 1.3 93.0L32.1 95.0C32.3 116.3 32.0 137.7 32.7 159.0C32.8 163.1 33.6 167.1 34.6 171.0C35.6 174.8 37.2 178.4 38.7 182.0C39.6 184.1 40.5 186.2 41.8 188.0C44.3 191.3 47.0 194.4 50.0 197.2C52.8 199.8 55.9 202.1 59.2 204.0C62.6 205.9 66.3 207.2 70.0 208.3C74.6 209.6 79.3 210.6 84.0 211.2C88.3 211.8 92.7 212.0 97.0 211.8C108.5 211.3 120.0 209.9 131.5 209.0ZM479.7 55.0L436.0 54.7L434.0 67.4C429.7 64.2 425.7 60.4 421.0 58.0C415.6 55.2 409.9 53.2 404.0 51.8C399.4 50.8 394.7 50.5 390.0 50.9C383.9 51.3 377.8 52.3 372.0 54.0C366.4 55.6 361.1 58.0 356.0 60.8C351.9 63.0 348.0 65.8 344.5 69.0C339.9 73.3 335.5 77.9 331.7 83.0C328.6 87.3 326.0 92.1 323.8 97.0C321.9 101.2 320.7 105.6 319.6 110.0C318.6 113.9 317.7 117.9 317.6 122.0C317.4 130.3 317.9 138.7 318.9 147.0C319.3 150.8 320.4 154.5 321.8 158.0C323.7 163.2 325.7 168.4 328.8 173.0C333.0 179.2 338.0 184.8 343.5 190.0C346.5 192.9 350.3 195.0 354.0 197.0C357.8 199.2 361.9 201.0 366.0 202.4C369.9 203.7 373.9 204.7 378.0 205.3C381.3 205.8 384.7 205.7 388.0 205.7C391.3 205.7 394.7 205.8 398.0 205.3C402.4 204.6 406.8 203.6 411.0 202.1C414.5 200.9 417.8 199.2 421.0 197.3C424.5 195.2 427.7 192.4 431.0 190.0C430.7 195.0 431.6 200.2 430.3 205.0C428.9 210.1 426.6 215.1 423.1 219.0C419.3 223.2 414.2 226.3 409.0 228.5C404.1 230.7 398.6 231.5 393.2 232.0C387.8 232.5 382.4 232.1 377.0 231.4C373.2 230.9 369.5 229.7 366.0 228.2C360.8 226.1 355.7 223.6 351.0 220.4C346.3 217.2 342.3 212.9 338.0 209.1L311.1 246.0C312.8 247.8 314.1 249.9 316.0 251.5C319.1 254.1 322.4 256.5 326.0 258.3C332.5 261.7 339.0 265.1 346.0 267.3C353.8 269.7 361.9 271.3 370.0 272.2C377.6 273.0 385.4 273.1 393.0 272.5C401.7 271.9 410.5 270.7 419.0 268.5C426.3 266.6 433.4 263.9 440.0 260.2C446.6 256.6 452.5 251.8 458.2 247.0C461.0 244.7 463.2 241.9 465.3 239.0C467.9 235.5 470.5 231.9 472.4 228.0C474.6 223.5 476.3 218.8 477.5 214.0C478.8 208.4 479.7 202.7 479.8 197.0L479.7 55.0ZM509.0 212.2L553.2 212.0C553.4 187.0 553.0 162.0 553.9 137.0C554.1 131.9 555.2 126.9 556.5 122.0C557.4 118.8 558.6 115.6 560.5 113.0C563.8 108.5 567.6 104.3 572.0 100.8C574.9 98.6 578.5 97.2 582.0 96.1C586.2 94.9 590.6 94.1 595.0 93.8C601.9 93.4 608.9 93.9 615.8 94.0L616.1 53.0L615.0 51.8C610.3 51.5 605.7 50.7 601.0 50.8C596.6 50.8 592.2 51.0 588.0 52.0C583.2 53.0 578.5 54.7 574.0 56.7C570.7 58.3 567.8 60.4 565.0 62.7C561.7 65.5 559.0 68.8 556.0 71.9C555.4 66.6 555.1 61.3 554.2 56.0C554.1 55.4 553.4 55.0 553.0 54.5L508.8 55.0L509.0 212.2ZM799.6 55.0L756.0 54.5L754.5 56.0L753.0 69.0C749.0 66.3 745.3 63.1 741.0 60.8C735.9 58.0 730.5 55.6 725.0 53.8C720.1 52.3 715.1 51.3 710.0 50.8C704.7 50.3 699.3 50.0 694.0 50.8C686.5 52.0 679.2 54.2 672.0 56.7C668.5 57.9 665.2 59.7 662.0 61.7C658.2 64.0 654.4 66.6 651.0 69.6C646.6 73.4 642.4 77.5 638.7 82.0C634.9 86.7 631.5 91.7 628.7 97.0C625.9 102.4 623.5 108.1 621.9 114.0C620.2 120.2 619.2 126.6 618.8 133.0C618.5 139.0 618.8 145.1 619.6 151.0C620.4 156.4 621.7 161.8 623.6 167.0C625.6 172.2 628.0 177.3 631.0 182.0C633.8 186.4 637.2 190.5 641.0 194.1C646.2 199.0 651.9 203.5 658.0 207.3C662.3 210.0 667.2 211.7 672.0 213.3C676.2 214.7 680.6 215.8 685.0 216.4C690.6 217.1 696.3 217.5 702.0 217.1C708.1 216.8 714.2 216.0 720.0 214.3C726.3 212.4 732.4 209.7 738.0 206.4C743.4 203.2 748.0 198.7 753.0 194.8L755.0 212.2L799.8 212.0L799.6 55.0ZM302.0 54.7L256.1 55.0C256.0 83.0 256.3 111.0 255.9 139.0C255.8 142.4 255.3 145.7 254.7 149.0C254.2 151.4 253.7 153.8 252.7 156.0C251.1 159.1 249.3 162.1 247.0 164.7C245.0 166.9 242.6 168.8 240.0 170.3C237.8 171.6 235.5 172.7 233.0 173.2C229.4 173.9 225.6 174.5 222.0 174.0C217.8 173.5 213.8 172.0 210.1 170.0C207.3 168.5 204.8 166.3 203.0 163.7C200.7 160.5 199.1 156.8 197.9 153.0C196.7 149.1 195.9 145.1 195.8 141.0C195.0 112.2 195.3 83.3 195.0 54.5L149.4 55.0C149.2 69.3 148.7 83.7 148.8 98.0C148.9 117.7 148.2 137.4 149.8 157.0C150.3 163.9 152.7 170.5 154.9 177.0C156.1 180.5 157.8 183.9 159.8 187.0C161.8 190.2 164.1 193.4 166.9 196.0C171.2 200.2 175.7 204.4 181.0 207.3C187.6 210.9 194.7 213.6 202.0 215.1C210.2 216.9 218.6 217.4 227.0 217.1C234.8 216.9 242.5 215.4 250.0 213.4C255.9 211.8 261.6 209.2 267.0 206.4C271.5 204.1 275.9 201.4 279.6 198.0C284.4 193.5 288.8 188.5 292.5 183.0C295.1 179.1 297.1 174.6 298.3 170.0C300.4 162.5 302.0 154.8 302.3 147.0C303.3 116.2 302.1 85.5 302.0 54.7ZM670.0 155.9C671.2 158.9 673.4 161.5 675.5 164.0C677.4 166.3 679.5 168.6 682.0 170.1C686.7 173.0 691.6 175.9 697.0 177.3C702.8 178.7 709.0 179.0 715.0 178.3C720.2 177.7 725.4 175.9 730.0 173.4C735.0 170.7 739.6 167.2 743.4 163.0C746.9 159.0 749.3 153.9 751.4 149.0C752.7 146.2 753.2 143.1 753.5 140.0C753.9 136.0 754.2 131.9 753.5 128.0C752.7 123.4 751.3 118.8 749.0 114.7C746.4 110.0 743.1 105.5 739.0 101.9C734.9 98.4 730.1 95.5 725.0 93.9C719.2 92.2 713.0 91.5 707.0 92.0C701.1 92.4 695.2 94.0 690.0 96.7C684.4 99.8 679.4 104.1 675.3 109.0C671.9 113.0 669.8 118.1 667.7 123.0C666.7 125.2 666.2 127.6 665.9 130.0C665.5 133.3 665.1 136.7 665.6 140.0C666.5 145.4 667.9 150.8 670.0 155.9ZM383.0 95.9C377.8 98.5 373.3 102.6 369.6 107.0C366.7 110.4 364.6 114.6 363.5 119.0C362.1 124.5 361.8 130.4 362.4 136.0C362.9 140.5 364.6 145.0 366.8 149.0C368.8 152.8 371.6 156.3 375.0 159.1C378.5 161.9 382.7 164.2 387.0 165.6C391.2 166.9 395.6 167.5 400.0 167.2C404.9 167.0 409.7 165.9 414.2 164.0C418.0 162.4 421.5 160.0 424.3 157.0C427.6 153.5 430.5 149.5 432.4 145.0C434.3 140.3 435.3 135.1 435.3 130.0C435.3 124.9 434.4 119.7 432.4 115.0C430.5 110.4 427.4 106.3 424.0 102.7C421.2 99.7 417.8 97.1 414.0 95.6C408.9 93.7 403.4 92.7 398.0 92.8C392.9 92.8 387.6 93.6 383.0 95.9Z"/></svg></div>{{end}}`

const layout = wordmark + `<!doctype html>
<html lang="{{lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{{.Title}}{{with .Name}} - {{.}}{{end}}</title>
<style>{{.Style}}</style>
</head>
<body>
<main>
{{if or .Name .Logo}}<header class="brand">{{with .Logo}}<img src="{{.}}" alt="{{if not $.Name}}{{t "page.logo_alt"}}{{end}}">{{end}}{{with .Name}}<p>{{.}}</p>{{end}}</header>
{{else}}{{template "wordmark"}}
{{end}}{{template "content" .Data}}
</main>{{.Script}}
</body>
</html>
`

// policy is the Content-Security-Policy of every page. There is no
// form-action: browsers apply it also to the redirect that follows a form, and
// signing in ends with a redirect to the application.
var policy = func() string {
	sum := sha256.Sum256([]byte(style))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; frame-ancestors 'none'; base-uri 'none'"
}()

// Template is a page whose content the caller writes.
type Template struct {
	// t holds the page once per language: the functions t and lang of a
	// template are those of its language.
	t map[string]*template.Template
}

// Parse returns a page. content defines the template "content", which gets the
// data that is passed to Render. It is parsed as html/template, so values are
// escaped for the place where they stand. The text of a page comes from the
// catalogs of the package i18n: {{t "common.continue"}}, {{t "account.linked_on" "date" .Linked}} or
// {{t .Message}} for an i18n.Msg.
func Parse(content string) (*Template, error) {
	out := &Template{t: map[string]*template.Template{}}
	for _, locale := range i18n.Supported() {
		t, err := template.New("layout").Funcs(funcs(locale)).Parse(layout)
		if err != nil {
			return nil, err
		}
		if _, err := t.Parse(content); err != nil {
			return nil, err
		}
		if t.Lookup("content") == nil {
			return nil, errors.New("page: the template defines no content")
		}
		out.t[locale] = t
	}
	return out, nil
}

func funcs(locale string) template.FuncMap {
	return template.FuncMap{
		"lang": func() string { return locale },
		"t": func(message any, args ...any) string {
			switch m := message.(type) {
			case string:
				return i18n.Text(locale, i18n.M(m, args...))
			case i18n.Msg:
				return i18n.Text(locale, append(slices.Clip(m), args...))
			}
			return ""
		},
	}
}

// MustParse is Parse for templates in the source code.
func MustParse(content string) *Template {
	t, err := Parse(content)
	if err != nil {
		panic(err)
	}
	return t
}

type frame struct {
	Title string
	// Name and Logo are the branding of the tenant, empty without one.
	Name  string
	Logo  template.URL
	Style template.CSS
	// Script is the script of a passkey page, empty for any other.
	Script template.HTML
	Data   any
}

// Render sends the page with the status. The page is rendered before anything
// is written, so an error in the template never sends half a page.
func (t *Template) Render(w http.ResponseWriter, status int, title i18n.Msg, data any) {
	t.render(w, status, title, data, false, false)
}

// RenderWithImages is Render for a page that shows images that are part of the
// page itself, as data URIs, such as a QR code.
func (t *Template) RenderWithImages(w http.ResponseWriter, status int, title i18n.Msg, data any) {
	t.render(w, status, title, data, true, false)
}

// RenderWithPasskeyScript is Render for a page that makes or uses a passkey.
// The page has the script of PasskeyScript, and only it may run: the policy
// names its hash. The browser feature is turned on for this page alone.
func (t *Template) RenderWithPasskeyScript(w http.ResponseWriter, status int, title i18n.Msg, data any) {
	t.render(w, status, title, data, false, true)
}

func (t *Template) render(w http.ResponseWriter, status int, title i18n.Msg, data any, images, passkeys bool) {
	brand := brandOf(w)
	logo := logoURL(brand.Logo)
	locale := localeOf(w, brand)
	var buf bytes.Buffer
	var script template.HTML
	if passkeys {
		script = passkeyScriptTag
	}
	if err := t.t[locale].Execute(&buf, frame{Title: i18n.Text(locale, title), Name: brand.Title, Logo: logo, Style: template.CSS(style), Script: script, Data: data}); err != nil {
		Headers(w)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	Headers(w)
	csp := policy
	if logo != "" || images {
		// The images are part of the page itself; nothing loads from elsewhere.
		csp += "; img-src data:"
	}
	if passkeys {
		csp += "; script-src '" + passkeyScriptHash + "'"
		secheaders.AllowPasskeys(w.Header())
	}
	w.Header().Set("Content-Security-Policy", csp)
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// Headers sets the headers of a page: nothing is cached, framed, sniffed or
// passed on in a Referer, only the style of the page may load, no browser
// feature is on, and no other origin may load it without CORS. There is no
// Cross-Origin-Opener-Policy: an application opens the sign-in pages in a popup
// and must keep its window.opener (see the package secheaders).
func Headers(w http.ResponseWriter) {
	h := w.Header()
	secheaders.Default(h)
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", policy)
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
}

var errorPage = MustParse(`{{define "content"}}<h1>{{t .Title}}</h1>
<p>{{t .Message}}</p>{{end}}`)

// Error shows a page that says what went wrong. It never redirects, so it is
// what to show when a URL of the request cannot be trusted. The message must
// not repeat what the request sent.
func Error(w http.ResponseWriter, status int, title, message i18n.Msg) {
	errorPage.Render(w, status, title, struct{ Title, Message i18n.Msg }{title, message})
}

// SameOrigin reports whether a POST request comes from a page of Tugra. Browsers
// tell where a request comes from in Sec-Fetch-Site and Origin; a request that
// shows neither is refused. Because the pages send no Referer, browsers write
// "Origin: null" on a form of the same site, so Sec-Fetch-Site decides when it
// is there, and Origin only for browsers that do not send it. publicURL is
// TUGRA_PUBLIC_URL: the origin that users see, never read from the request.
func SameOrigin(r *http.Request, publicURL string) bool {
	site, origin := r.Header.Get("Sec-Fetch-Site"), r.Header.Get("Origin")
	if site != "" && site != "same-origin" {
		return false
	}
	if origin == "" || origin == "null" {
		return site == "same-origin"
	}
	want, ok := originOf(publicURL)
	return ok && origin == want
}

// originOf returns scheme and host of an absolute http or https URL.
func originOf(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	return u.Scheme + "://" + u.Host, true
}

// CSRF makes the token of a form. A token is a keyed hash of what the form is
// bound to, such as the pending sign-in request, so it needs no storage and
// works on every replica.
type CSRF struct {
	keys [][]byte
}

// NewCSRF returns a CSRF that signs with the first key and also accepts the
// tokens of the others, so that a form survives the rotation of the encryption
// key. Without a key it accepts nothing.
func NewCSRF(keys ...[]byte) CSRF { return CSRF{keys: keys} }

// Token returns the token for what a form of tenant is bound to.
func (c CSRF) Token(tenant, bound string) string {
	if len(c.keys) == 0 {
		return ""
	}
	return csrfToken(c.keys[0], tenant, bound)
}

// Valid reports whether token is the token of Token(tenant, bound) under any
// of the keys.
func (c CSRF) Valid(tenant, bound, token string) bool {
	// Compare the text, not the decoded bytes: the base64 decoder skips line
	// breaks, so a token with one in it would decode to the same bytes.
	for _, key := range c.keys {
		if hmac.Equal([]byte(token), []byte(csrfToken(key, tenant, bound))) {
			return true
		}
	}
	return false
}

func csrfToken(key []byte, tenant, bound string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("csrf\x00"))
	// A tenant id has no NUL, so ("a", "bc") stays apart from ("ab", "c").
	m.Write([]byte(tenant))
	m.Write([]byte{0})
	m.Write([]byte(bound))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
