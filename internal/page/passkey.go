package page

import (
	"crypto/sha256"
	"encoding/base64"
	"html/template"
)

// PasskeyScript is the one script of the built-in pages. It runs the browser
// side of a passkey ceremony and nothing else: it reads the options that the
// server put in the page, asks the browser for a passkey, writes the answer into
// a field of the form and submits it. There is no request of its own, so the
// policy needs no connect-src. The page names its hash, so no other script runs.
//
// The page holds:
//   - a script of type application/json with id passkey-options: the options of
//     navigator.credentials.create() or .get() as the library writes them;
//   - a form with id passkey-form and the attribute data-mode, create or get,
//     that has a hidden field named response;
//   - a button with id passkey-go, and an element with id passkey-error that
//     shows what went wrong.
//
// With data-auto the ceremony starts when the page is shown, for a sign-in with
// conditional mediation; the button then does it again.
const PasskeyScript = `(function(){
var form=document.getElementById("passkey-form"),go=document.getElementById("passkey-go"),box=document.getElementById("passkey-error");
if(!form||!go||!window.PublicKeyCredential||!navigator.credentials){if(box){box.hidden=false;}return;}
function dec(s){s=s.replace(/-/g,"+").replace(/_/g,"/");while(s.length%4){s+="=";}var b=atob(s),a=new Uint8Array(b.length);for(var i=0;i<b.length;i++){a[i]=b.charCodeAt(i);}return a.buffer;}
function enc(b){var a=new Uint8Array(b),s="";for(var i=0;i<a.length;i++){s+=String.fromCharCode(a[i]);}return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}
function list(l){return (l||[]).map(function(c){c.id=dec(c.id);return c;});}
var mode=form.getAttribute("data-mode"),busy=false;
function run(){
if(busy){return;}busy=true;if(box){box.hidden=true;}
var o=JSON.parse(document.getElementById("passkey-options").textContent),pk=o.publicKey;
pk.challenge=dec(pk.challenge);
var p;
if(mode==="create"){
pk.user.id=dec(pk.user.id);pk.excludeCredentials=list(pk.excludeCredentials);
p=navigator.credentials.create({publicKey:pk}).then(function(c){var r=c.response;return{id:c.id,rawId:enc(c.rawId),type:c.type,response:{attestationObject:enc(r.attestationObject),clientDataJSON:enc(r.clientDataJSON),transports:r.getTransports?r.getTransports():[]},clientExtensionResults:c.getClientExtensionResults()};});
}else{
pk.allowCredentials=list(pk.allowCredentials);
p=navigator.credentials.get({publicKey:pk}).then(function(c){var r=c.response;return{id:c.id,rawId:enc(c.rawId),type:c.type,response:{authenticatorData:enc(r.authenticatorData),clientDataJSON:enc(r.clientDataJSON),signature:enc(r.signature),userHandle:r.userHandle?enc(r.userHandle):null},clientExtensionResults:c.getClientExtensionResults()};});
}
p.then(function(j){form.elements.response.value=JSON.stringify(j);form.submit();}).catch(function(){busy=false;if(box){box.hidden=false;}});
}
go.addEventListener("click",run);
if(form.hasAttribute("data-auto")){run();}
})();`

// passkeyScriptHash is how the policy names the script.
var passkeyScriptHash = func() string {
	sum := sha256.Sum256([]byte(PasskeyScript))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}()

// passkeyScriptTag is the script, for the layout of a page that has it.
var passkeyScriptTag = template.HTML("<script>" + PasskeyScript + "</script>")
