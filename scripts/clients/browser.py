"""A scripted browser and the calls to Tugra that the client tests share.

Standard library only. The browser keeps cookies, follows redirects and sends the
sign-in form of Tugra; it runs no JavaScript. Every page that it loads is kept,
so a failed run can write the last pages to the artifacts directory.

Names under the top-level domain `.test` (`tugra.test`) point at the loopback
address for this process only, so a test can use the same URL as the containers
that reach Tugra by a network alias of that name.
"""

import html.parser
import http.cookiejar
import json
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request

_getaddrinfo = socket.getaddrinfo


def _resolve(host, *args, **kwargs):
    if isinstance(host, str) and host.endswith(".test"):
        host = "127.0.0.1"
    return _getaddrinfo(host, *args, **kwargs)


socket.getaddrinfo = _resolve


class Form(html.parser.HTMLParser):
    """The fields and the action of the first form of a page. A browser sends the
    fields of one form only, so the fields of later forms (the sign-in page has
    one for "Sign in with a passkey") do not count."""

    def __init__(self):
        super().__init__()
        self.fields = {}
        self.action = None
        self.first = False  # inside the first form

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form" and self.action is None:
            self.action = attrs.get("action") or ""
            self.first = True
        if tag == "input" and self.first and attrs.get("name"):
            self.fields[attrs["name"]] = attrs.get("value") or ""

    def handle_endtag(self, tag):
        if tag == "form":
            self.first = False


class Stopped(Exception):
    """The browser was about to follow a redirect to an address it was told to stop at."""

    def __init__(self, url):
        super().__init__(url)
        self.url = url


class _Redirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, stop):
        self.stop = stop

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if self.stop and newurl.startswith(self.stop):
            raise Stopped(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Browser:
    def __init__(self, pages=None):
        self.jar = http.cookiejar.CookieJar()
        self.pages = pages if pages is not None else []

    def open(self, url, data=None, headers=None, stop=None):
        """Loads a page. With `stop`, a redirect to an address that starts with it
        is not followed but returned as the URL, with an empty body."""
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), _Redirects(stop))
        request = urllib.request.Request(url, data=data, headers=headers or {})
        try:
            with opener.open(request, timeout=30) as response:
                body = response.read().decode(errors="replace")
                self.pages.append((response.url, body))
                return response.url, body
        except Stopped as stopped:
            self.pages.append((stopped.url, ""))
            return stopped.url, ""
        except urllib.error.HTTPError as e:
            self.pages.append((url, "HTTP %d\n%s" % (e.code, e.read().decode(errors="replace"))))
            raise

    def post_form(self, url, fields, origin, stop=None):
        data = urllib.parse.urlencode(fields).encode()
        return self.open(url, data, {"Origin": origin}, stop=stop)

    def sign_in(self, url, login, password, tugra, stop=None):
        """Opens `url`, which has to end at the sign-in page of Tugra, signs in
        and returns where the browser ends."""
        url, page = self.open(url, stop=stop)
        assert url.startswith(tugra + "/t/") and "/login?" in url, "no sign-in page: " + url
        form = Form()
        form.feed(page)
        fields = dict(form.fields, login=login, password=password)
        return self.post_form(url.split("?")[0], fields, tugra, stop=stop)

    def json(self, url, headers=None):
        return json.loads(self.open(url, headers=headers)[1])

    def dump(self, directory, name):
        """Writes the pages of the run, for the artifacts of a failed job."""
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, name + ".txt"), "w") as f:
            for url, body in self.pages:
                f.write("=== %s\n%s\n\n" % (url, body[:4000]))


def call(method, url, headers, body=None):
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    with urllib.request.urlopen(request, timeout=30) as response:
        raw = response.read()
    return json.loads(raw) if raw else None


def wait_for(url, seconds=240):
    deadline = time.monotonic() + seconds
    while True:
        try:
            urllib.request.urlopen(url, timeout=5).close()
            return
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(2)


def provisioner(tugra, secret):
    """Headers of the management API for the client `provisioner`."""
    manager = urllib.request.HTTPPasswordMgrWithPriorAuth()
    manager.add_password(None, tugra, "provisioner", secret, is_authenticated=True)
    opener = urllib.request.build_opener(urllib.request.HTTPBasicAuthHandler(manager))
    with opener.open(tugra + "/system/oauth/token", b"grant_type=client_credentials&audience=tugra", timeout=30) as response:
        token = json.load(response)["access_token"]
    return {"Authorization": "Bearer " + token, "Content-Type": "application/json"}


def create_user(tugra, headers, tenant, username, password, role=None, name=None, verified=False):
    body = {"username": username, "email": username + "@example.com", "name": name or username.title(), "password": password}
    user = call("POST", "%s/api/v1/tenants/%s/users" % (tugra, tenant), headers, json.dumps(body).encode())
    if role:
        call("PUT", "%s/api/v1/tenants/%s/users/%s/roles/%s" % (tugra, tenant, user["id"], role), headers)
    if verified:  # the address was verified elsewhere
        call("PUT", "%s/api/v1/tenants/%s/users/%s/email-verified" % (tugra, tenant, user["id"]), headers)
    return user
