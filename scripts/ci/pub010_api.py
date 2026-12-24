"""Injected request contracts only. No HTTP client, authentication or live entry."""
from copy import deepcopy

from pub010 import (GATE, REFS, REPO, RULES, TARGET, Stop, require, rule,
                    writable)

BASE = "https://api.github.com/repos/" + REPO
POLICY = "/rulesets/" + GATE


class Failure(Stop):
    def __init__(self, status):
        self.status = status if type(status) is int and 100 <= status <= 599 else None
        super().__init__("request failed", self.status)


def _call(send, method, suffix, body=None, *, missing=False):
    """send returns status, decoded JSON and whether more pages exist."""
    try:
        status, data, more = send(method, BASE + suffix, json=deepcopy(body),
                                  timeout=10, redirects=False, retries=0)
    except Exception:
        raise Failure(None) from None
    if missing and status == 404:
        return None
    if status != (201 if method == "POST" else 200) or more is not False:
        raise Failure(status)
    return data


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
    """Read-only identity and exclusivity attestations come from the trusted caller."""
    def __init__(self, send, identity, exclusive):
        self._send = send
        self.admin_identity = identity
        self._exclusive = exclusive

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
        rules = {k: _policy(k, read("/rulesets/" + k)) for k in RULES}
        require(self._exclusive() is True)
        return dict(repository=repo["full_name"], id=repo["id"], exclusive=True,
                    historical=(commit["sha"], commit["tree"]["sha"], bom["sha"]),
                    main=branches["main"], branches=branches, tags=tags, rules=rules)
