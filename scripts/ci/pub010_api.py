"""Injected request contracts only. No HTTP client, authentication or live entry."""
import json as codec
import re
from copy import deepcopy

from pub010 import (GATE, REFS, REPO, RULES, TARGET, Stop, require, rule,
                    writable)

BASE = "https://api.github.com/repos/" + REPO
POLICY = "/rulesets/" + GATE


class Failure(Stop):
    def __init__(self, status):
        self.status = status if type(status) is int and 100 <= status <= 599 else None
        super().__init__("request failed", self.status)


LIST = "/rulesets?includes_parents=true"
COLLECTIONS = (LIST, "/git/matching-refs/heads/", "/git/matching-refs/tags/")
READS = {"", "/git/commits/" + TARGET,
         "/contents/docs/distribution/public-module-bom.simulation.json?ref=" + TARGET,
         *("/rulesets/" + k for k in RULES), *("/git/ref/" + r[5:] for r in REFS[2:])}


def page_path(path, page):
    return path if page == 1 else path + ("&" if "?" in path else "?") + "page=" + str(page)


class HTTP:
    """One raw exchange via an injected byte stream. No socket factory or auth."""
    def __init__(self, role, exchange):
        require(role in ("read", "admin", "contents"))
        self.role, self.exchange = role, exchange

    def __call__(self, method, url, *, json, timeout, redirects, retries):
        require((timeout, redirects, retries) == (10, False, 0))
        identity = url == "https://api.github.com/user"
        require(identity or url.startswith(BASE))
        path = url[len(BASE):] if not identity else "/user"
        require(not identity or self.role == "read")
        if self.role == "admin":
            require(path == POLICY and method in ("GET", "PUT"))
            if method == "PUT":
                require(any(json == writable(rule(r)) for r in (None, *REFS[2:])))
        elif self.role == "contents":
            require(method == "POST" and path == "/git/refs")
            require(any(json == dict(ref=r, sha=TARGET) for r in REFS[2:]))
        else:
            require(method == "GET" and (identity or path in READS or any(
                path == page_path(p, n) for p in COLLECTIONS for n in range(1, 11))))
        require(method != "GET" or json is None)
        body = b"" if json is None else codec.dumps(json).encode()
        # exchange is one bounded HTTP round trip, with no redirect machinery.
        headers = {"Accept": "application/vnd.github+json", "Content-Type": "application/json"}
        try:
            route = "/user" if identity else "/repos/" + REPO + path
            status, fields, raw = self.exchange("api.github.com", 443, method, route,
                                                headers, body, timeout)
            require(type(status) is int and len(raw) <= 2_000_000)
            if status not in (200, 201):
                return status, None, False
            fields = {k.lower(): v for k, v in fields.items()}
            require("location" not in fields)
            links = fields.get("link", "")
            more = False
            if links:
                for part in links.split(","):
                    match = re.fullmatch(r'<([^>]+)>; rel="(next|prev|first|last)"', part.strip())
                    require(match is not None)
                    if match[2] == "next":
                        require(not more)
                        more = match[1]
            return status, codec.loads(raw), more
        except Exception:
            raise Failure(None) from None


def _call(send, method, suffix, body=None, *, missing=False):
    collection = suffix in COLLECTIONS and method == "GET"
    rows = []
    for page in range(1, 11):
        url = BASE + page_path(suffix, page)
        try:
            status, data, more = send(method, url, json=deepcopy(body),
                                      timeout=10, redirects=False, retries=0)
        except Exception:
            raise Failure(None) from None
        if missing and status == 404:
            return None
        if status != (201 if method == "POST" else 200):
            raise Failure(status)
        if not collection:
            require(more is False and isinstance(data, dict))
            return data
        require(isinstance(data, list) and (page == 1 or data))
        rows.extend(data)
        if more is False:
            return rows
        require(data and more == BASE + page_path(suffix, page + 1))
    raise Failure(None)


def _policy(key, value):
    require(isinstance(value, dict) and value.get("id") == int(key))
    require(value.get("source_type") == "Repository" and value.get("source") == REPO)
    metadata = {"id", "source_type", "source", "node_id", "_links", "created_at", "updated_at"}
    result = {k: v for k, v in value.items() if k not in metadata}
    require(result.keys() == RULES[key].keys())
    return result


class Admin:
    def __init__(self, send):
        self._send = send

    def get(self, key):
        require(key == GATE)
        return _policy(key, _call(self._send, "GET", POLICY))

    def put(self, key, body):
        require(key == GATE and any(body == writable(rule(ref)) for ref in (None, *REFS[2:])))
        response = _call(self._send, "PUT", POLICY, body)
        require(isinstance(response, dict) and response.get("id") == int(key))


class Contents:
    def __init__(self, send):
        self._send = send

    def post(self, endpoint, body):
        require(endpoint == "git/refs" and body in [
            {"ref": ref, "sha": TARGET} for ref in REFS[2:]])
        result = _call(self._send, "POST", "/git/refs", body)
        require(isinstance(result, dict) and result.get("ref") == body["ref"])
        require(_object(result) == ("commit", TARGET))


def _object(item):
    obj = item.get("object")
    require(isinstance(obj, dict))
    return obj.get("type"), obj.get("sha")


class Reader:
    """Read identity and effective repository permission with the read port."""
    def __init__(self, send, exclusive, approved):
        self.approved = approved
        self._send = send
        self._exclusive = exclusive

    def admin_identity(self):
        try:
            status, user, more = self._send("GET", "https://api.github.com/user",
                                            json=None, timeout=10, redirects=False, retries=0)
            require(status == 200 and more is False)
            repo = _call(self._send, "GET", "")
            require(repo["full_name"] == REPO and repo["permissions"]["admin"] is True)
            return user["id"], repo["id"], True
        except Exception:
            raise Failure(None) from None

    def ref(self, ref):
        require(ref in REFS[2:])
        data = _call(self._send, "GET", "/git/ref/" + ref.removeprefix("refs/"), missing=True)
        if data is None:
            return None
        require(data["ref"] == ref)
        return _object(data)

    def _inventory(self, kind):
        prefix = "refs/" + kind + "/"
        rows = _call(self._send, "GET", "/git/matching-refs/" + kind + "/")
        require(isinstance(rows, list))
        result = {}
        for item in rows:
            ref = item["ref"]
            require(ref.startswith(prefix) and ref not in result)
            result[ref] = _object(item)
        return result

    def snapshot(self):
        def read(path):
            return _call(self._send, "GET", path)

        repo = read("")
        require(repo["private"] is False and repo["archived"] is False and repo["default_branch"] == "main")
        commit = read("/git/commits/" + TARGET)
        bom = read("/contents/docs/distribution/public-module-bom.simulation.json?ref=" + TARGET)
        heads = self._inventory("heads")
        require(all(kind == "commit" for kind, _ in heads.values()))
        branches = {ref.removeprefix("refs/heads/"): sha for ref, (_, sha) in heads.items()}
        tags = self._inventory("tags")
        ids = [str(item["id"]) for item in read(LIST)]
        require(sorted(ids) == sorted(RULES))
        rules = {k: _policy(k, read("/rulesets/" + k)) for k in RULES}
        require(self._exclusive() is True)
        return dict(repository=repo["full_name"], id=repo["id"], exclusive=True,
                    historical=(commit["sha"], commit["tree"]["sha"], bom["sha"]),
                    main=branches["main"], branches=branches, tags=tags, rules=rules)
