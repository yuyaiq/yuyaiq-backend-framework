"""Local single-writer journal. The caller supplies trusted prior receipts."""
import json
import os
from pathlib import Path

from pub010 import REFS, evidence, require


class Ledger:
    def __init__(self, path, prior):
        self.path = Path(path)
        require(prior == [evidence(0), evidence(1)])
        self._prior = list(prior)
        self._read()

    def _read(self):
        rows, pending = list(self._prior), None
        if self.path.exists():
            with self.path.open("rb") as stream:
                for line in stream:
                    require(line.endswith(b"\n") and len(rows) < len(REFS))
                    event = json.loads(line)
                    if pending is None:
                        pending = REFS[len(rows)]
                        require(event == {"intent": pending})
                    else:
                        require(event == evidence(len(rows)))
                        rows.append(event)
                        pending = None
        return rows, pending

    def _write(self, event):
        flags = os.O_CREAT | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW
        with os.fdopen(os.open(self.path, flags, 0o600), "ab") as stream:
            stream.write(json.dumps(event, sort_keys=True).encode() + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        directory = os.open(self.path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def load(self):
        return self._read()[0]

    def pending(self):
        return self._read()[1]

    def intent(self, ref):
        rows, pending = self._read()
        require(pending is None and len(rows) < len(REFS) and ref == REFS[len(rows)])
        self._write({"intent": ref})

    def append(self, receipt):
        rows, pending = self._read()
        require(pending is not None and receipt == evidence(len(rows)))
        self._write(receipt)
