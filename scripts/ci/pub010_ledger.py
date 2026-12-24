"""SIMULATED private POSIX store. No cross-runner durability or trusted signer."""
import hashlib
from copy import deepcopy
import json
import os
from contextlib import contextmanager
from pathlib import Path

from pub010 import REFS, TARGET, evidence, require, validate_receipt

# Every in-flight phase survives interruption. No timeout advances the state.
NEXT = {
    "idle": {"intent"},
    "intent": {"opening"},
    "opening": {"opened", "open-uncertain"},
    "opened": {"posting", "closing"},
    "posting": {"posted", "post-uncertain", "closing"},
    "posted": {"closing"},
    "post-uncertain": {"closing"},
    "closing": {"closed", "close-uncertain"},
    "closed": {"receipt"},
    "open-uncertain": set(),
    "close-uncertain": set(),
    "recovery-closing": set(),
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Ledger:
    """Reference port. Production requires external conditional append and fencing."""
    def __init__(self, path, prior, attest):
        self.path = Path(path)
        self.attest = attest
        require(prior == [evidence(0), evidence(1)] and attest("prior", prior) is True)
        self.prior = deepcopy(prior)
        self.seed = digest(prior)
        self.owner = None
        self._read()

    def _read(self):
        rows = deepcopy(self.prior)
        state, tip, binding = "idle", self.seed, None
        runs = set()
        require(not self.path.is_symlink())
        if self.path.exists():
            with self.path.open("rb") as stream:
                for line in stream:
                    require(line.endswith(b"\n"))
                    item = json.loads(line)
                    checksum = item.pop("checksum")
                    require(item["previous"] == tip and checksum == digest(item))
                    tip = checksum
                    event, data = item["event"], item["data"]
                    if event == "lease":
                        require(self.attest("lease", item["owner"]) is True)
                        require(item["owner"]["run"] not in runs)
                        runs.add(item["owner"]["run"])
                        binding = item["owner"]
                        continue
                    require(binding == item["owner"] and binding is not None)
                    require(len(rows) < len(REFS) and item["ref"] == REFS[len(rows)])
                    if event in ("resolved-absent", "resolved-present", "recovery-closing"):
                        require(state != "idle" and binding["purpose"] == "recovery")
                        proof = (binding, item["previous"], item["ref"], event, data)
                        require(self.attest("settled", proof) is True)
                        state = {"resolved-absent": "idle", "resolved-present": "closed",
                                 "recovery-closing": "recovery-closing"}[event]
                    else:
                        require(event in NEXT[state])
                        if event == "receipt":
                            validate_receipt(len(rows), data)
                            require(self.attest("receipt", (binding, data)) is True)
                            rows.append(data)
                            state = "idle"
                        else:
                            state = event
        return rows, state, tip, runs, binding

    def _write(self, event, data=None):
        rows, phase, tip, runs, binding = self._read()
        require(self.owner is not None)
        if event == "lease":
            require(self.owner["run"] not in runs)
        else:
            require(binding == self.owner and len(rows) < len(REFS))
        item = dict(previous=tip, event=event, data=data, owner=self.owner,
                    ref=REFS[len(rows)] if len(rows) < len(REFS) else None)
        item["checksum"] = digest(item)
        flags = os.O_CREAT | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW
        with os.fdopen(os.open(self.path, flags, 0o600), "ab") as stream:
            stream.write(json.dumps(item, sort_keys=True).encode() + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        directory = os.open(self.path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        require(self.tip() == item["checksum"], "unconfirmed append")

    @contextmanager
    def lease(self, owner):
        import fcntl
        require(self.owner is None and owner["attempt"] == 1 and owner["target"] == TARGET)
        require(owner["purpose"] in ("serial", "recovery"))
        require(owner["actor"] == 186415100 and owner["repository"] == 1508241262)
        require(self.attest("lease", owner) is True)
        with self.path.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.owner = dict(owner)
            try:
                self._write("lease")
                yield
            finally:
                self.owner = None

    def load(self):
        return self._read()[0]

    def phase(self):
        return self._read()[1]

    def tip(self):
        return self._read()[2]

    def pending(self):
        rows, state, *_ = self._read()
        return None if state == "idle" else REFS[len(rows)]

    def intent(self, ref):
        require(ref == REFS[len(self.load())])
        self.mark("intent")

    def mark(self, phase):
        require(phase in NEXT[self.phase()] and phase != "receipt")
        self._write(phase)

    def append(self, receipt):
        require(self.phase() == "closed")
        validate_receipt(len(self.load()), receipt)
        require(self.attest("receipt", (self.owner, receipt)) is True)
        self._write("receipt", receipt)

    def resolve(self, action, decision):
        require(self.owner and self.owner["purpose"] == "recovery")
        require(self.pending() and action in ("resolved-present", "resolved-absent", "recovery-closing"))
        proof = (self.owner, self.tip(), self.pending(), action, digest(decision))
        require(self.attest("settled", proof) is True)
        self._write(action, proof[-1])
