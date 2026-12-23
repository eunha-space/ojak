"""Drive GoToSocial, Misskey and Lemmy against examples/group; see run.sh.

Each is asked, through its own API, to find the group, join it, post to it and
leave it, and then what it has. Delivery is queued everywhere, so every check
polls.
"""
import http.client
import json
import re
import secrets
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse

WORK = sys.argv[1]
GROUP = "https://group.test/groups/group"
FAILED = []


def compose(*args):
    done = subprocess.run(["docker", "compose", "-f", f"{WORK}/compose.yml", *args],
                          capture_output=True, text=True)
    return done.stdout + done.stderr


class Server:
    """One server, reached through the proxy under its own name."""

    def __init__(self, host):
        self.host = host
        self.token = None
        self.cookies = {}
        self.tls = ssl.create_default_context(cafile=f"{WORK}/certs/ca.pem")

    def request(self, method, path, body=None, form=False, headers=None):
        raw = socket.create_connection(("127.0.0.1", 3443), timeout=60)
        connection = http.client.HTTPConnection(self.host)
        connection.sock = self.tls.wrap_socket(raw, server_hostname=self.host)
        headers = {"Accept": "application/json", "User-Agent": "ojak-interop", **(headers or {})}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        data = None
        if body is not None:
            data = urllib.parse.urlencode(body) if form else json.dumps(body)
            headers["Content-Type"] = ("application/x-www-form-urlencoded" if form
                                       else "application/json")
        connection.request(method, path, data, headers)
        response = connection.getresponse()
        text = response.read().decode("utf-8", "replace")
        for cookie in response.headers.get_all("Set-Cookie") or []:
            name, _, value = cookie.split(";")[0].partition("=")
            self.cookies[name] = value
        connection.close()
        return response, text

    def call(self, method, path, body=None, **kw):
        response, text = self.request(method, path, body, **kw)
        if response.status >= 400:
            raise RuntimeError(f"{self.host}: {method} {path}: {response.status} {text[:300]}")
        return json.loads(text) if text else None


def until(predicate, seconds=40):
    deadline = time.time() + seconds
    while True:
        try:
            got = predicate()
        except (RuntimeError, OSError, http.client.HTTPException) as error:
            got, last = None, error
        else:
            last = got
        if got or time.time() > deadline:
            return got, last
        time.sleep(1)


def check(name, predicate, seconds=40):
    got, last = until(predicate, seconds)
    print(f"  [{'ok  ' if got else 'FAIL'}] {name}" + ("" if got else f"    {last}"), flush=True)
    if not got:
        FAILED.append(name)
    return got


class GoToSocial(Server):
    name = "GoToSocial"

    def start(self):
        password = secrets.token_urlsafe(18) + "aA1!"
        until(lambda: self.call("GET", "/api/v1/instance"), 90)
        compose("exec", "-T", "gts", "/gotosocial/gotosocial", "admin", "account", "create",
                "--username", "ann", "--email", "ann@gts.test", "--password", password)
        app = self.call("POST", "/api/v1/apps", {
            "client_name": "interop", "redirect_uris": "urn:ietf:wg:oauth:2.0:oob",
            "scopes": "read write"})
        ask = "/oauth/authorize?" + urllib.parse.urlencode({
            "client_id": app["client_id"], "redirect_uri": "urn:ietf:wg:oauth:2.0:oob",
            "response_type": "code", "scope": "read write"})
        self.request("GET", ask, headers={"Accept": "text/html"})
        self.request("POST", "/auth/sign_in", {"username": "ann@gts.test", "password": password},
                     form=True, headers={"Accept": "text/html"})
        self.request("GET", ask, headers={"Accept": "text/html"})
        response, text = self.request("POST", "/oauth/authorize", {}, form=True,
                                      headers={"Accept": "text/html"})
        where = response.headers.get("Location") or text
        code = re.search(r"code=([\w-]+)", where)
        if not code:
            raise RuntimeError(f"no code: {response.status} {where[:300]}")
        self.token = self.call("POST", "/oauth/token", {
            "client_id": app["client_id"], "client_secret": app["client_secret"],
            "redirect_uri": "urn:ietf:wg:oauth:2.0:oob", "grant_type": "authorization_code",
            "code": code.group(1)})["access_token"]
        self.cookies = {}

    def find(self):
        found = self.call("GET", "/api/v2/search?resolve=true&type=accounts&q=@group@group.test")
        self.group = found["accounts"][0]["id"] if found["accounts"] else None
        return self.group

    def join(self):
        self.call("POST", f"/api/v1/accounts/{self.group}/follow")

    def joined(self):
        [relation] = self.call("GET", f"/api/v1/accounts/relationships?id[]={self.group}")
        return relation["following"]

    def leave(self):
        self.call("POST", f"/api/v1/accounts/{self.group}/unfollow")

    def post(self, text):
        return self.call("POST", "/api/v1/statuses", {
            "status": f"@group@group.test {text}", "visibility": "public"})["uri"]

    def has(self, text):
        # What the group boosted, and not the home timeline: that is cached, and
        # one with next to nothing in it misses what arrives after it is read.
        boosts = self.call("GET", f"/api/v1/accounts/{self.group}/statuses?limit=40")
        return any(text in ((s.get("reblog") or {}).get("content") or "") for s in boosts)


class Misskey(Server):
    name = "Misskey"

    def api(self, endpoint, **body):
        return self.call("POST", f"/api/{endpoint}", body)

    def start(self):
        until(lambda: self.api("meta", detail=False), 120)
        self.token = self.api("admin/accounts/create", username="mia",
                              password=secrets.token_urlsafe(18))["token"]
        # A new one federates with nobody until it is told to.
        self.api("admin/update-meta", federation="all")

    def find(self):
        self.group = self.api("ap/show", uri=GROUP)["object"]["id"]
        return self.group

    def join(self):
        self.api("following/create", userId=self.group)

    def joined(self):
        return self.api("users/show", userId=self.group)["isFollowing"]

    def leave(self):
        self.api("following/delete", userId=self.group)

    def post(self, text):
        note = self.api("notes/create", text=f"@group@group.test {text}", visibility="public")
        return f"https://misskey.test/notes/{note['createdNote']['id']}"

    def has(self, text):
        return any(text in ((n.get("renote") or {}).get("text") or "")
                   for n in self.api("notes/timeline", limit=40))


class Lemmy(Server):
    name = "Lemmy"

    def start(self):
        until(lambda: self.call("GET", "/api/v3/site"), 90)
        self.token = self.call("POST", "/api/v3/user/login", {
            "username_or_email": "lem", "password": "interop-password"})["jwt"]
        # Met now, for `join`.
        until(self.find, 15)

    def find(self):
        found = self.call("GET", "/api/v3/resolve_object?q="
                          + urllib.parse.quote("!group@group.test"))
        self.group = found["community"]["community"]["id"]
        return self.group

    def join(self):
        # What sends to a server Lemmy has only just met starts within a
        # minute, from after what there was for it by then, so the follow that
        # introduced them is never sent. A later one is.
        def ask():
            for follow in (False, True):
                self.call("POST", "/api/v3/community/follow",
                          {"community_id": self.group, "follow": follow})
            return until(self.joined, 6)[0]

        until(ask, 100)

    def joined(self):
        view = self.call("GET", f"/api/v3/community?id={self.group}")["community_view"]
        return view["subscribed"] == "Subscribed"

    def leave(self):
        self.call("POST", "/api/v3/community/follow",
                  {"community_id": self.group, "follow": False})

    def post(self, text):
        return self.call("POST", "/api/v3/post", {
            "name": text, "body": text, "community_id": self.group})["post_view"]["post"]["ap_id"]

    def has(self, text):
        posts = self.call("GET", "/api/v3/post/list?type_=All&sort=New&limit=50")["posts"]
        return any(text in p["post"]["name"] + (p["post"].get("body") or "") for p in posts)


def main():
    servers = []
    for server in (GoToSocial("gts.test"), Misskey("misskey.test"), Lemmy("lemmy.test")):
        def ready(server=server):
            server.start()
            return True
        if check(f"{server.name} is up", ready, 20):
            servers.append(server)

    members = []
    for server in servers:
        print(server.name)
        if not check("finds the group", server.find, 15):
            continue
        server.join()
        if check("joins it, and is accepted", server.joined, 30):
            members.append(server)

    for server in members:
        text = f"from-{server.name.lower()}-{secrets.token_hex(4)}"
        print(f"{server.name} posts {server.post(text)}")
        for other in members:
            # Lemmy takes an `Announce` of an activity (FEP-1b12) and not of
            # the post itself, which is what the group sends, as other
            # servers' groups do. It is asked only to join, post and leave.
            if other is not server and not isinstance(other, Lemmy):
                check(f"{other.name} has it, passed on by the group",
                      lambda: other.has(text), 30)

    if len(members) > 1:
        gone, stays = members[0], members[1:]
        print(f"{gone.name} leaves")
        gone.leave()
        check("and no longer follows it", lambda: not gone.joined(), 10)
        time.sleep(3)
        text = f"after-{secrets.token_hex(4)}"
        stays[0].post(text)
        time.sleep(8)
        check("and is sent nothing more", lambda: not gone.has(text), 1)

    print("\nWhat the group reported:")
    print("  " + "\n  ".join(compose("logs", "--no-log-prefix", "group").splitlines()[-30:]))
    print(f"\n{len(FAILED)} failed")
    return 1 if FAILED else 0


sys.exit(main())
