"""A ledger witness: holds one of the three keys, checks every rule itself, releases shares.

Runs on a Coucal clock (witness 1 or 2), or on any separate computer until the clocks
exist. It trusts the server for nothing it can check:

  * it re-verifies the whole public chain (heads and fingerprints) and keeps its own copy
    of where the chain stood, so a rewritten history is caught;
  * a dated prediction is released only once that date has come by THIS machine's clock;
  * an open request is honoured only if the code's hash matches the prediction's header,
    and the "every older one too" set is computed from its own verified chain copy.

  python witness.py keygen SEEDFILE          make a key; prints the public key to publish
  python witness.py run URL INDEX SEEDFILE   one pass (cron it); token in LEDGER_TOKEN
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

HEADER_LEN = 126
UA = {"user-agent": "harpo555-witness/1"}  # Cloudflare refuses Python's default (error 1010)
WRAP_LEN = 1088 + 48
ZERO64 = bytes(64)


def head_of(prev: bytes, n: int, sealed_at: str, fp: bytes) -> bytes:
    return hashlib.sha3_512(b"vl1-head" + prev + n.to_bytes(8, "big") + sealed_at.encode() + fp).digest()


def parse_header(h: bytes) -> dict:
    kind = chr(h[3])
    writer = h[46:78]
    return {
        "kind": kind,
        "date": h[4:14].decode() if kind == "d" else None,
        "writer": None if writer == bytes(32) else writer,
        "code_hash": h[94:126],
    }


def unwrap(blob: bytes, index: int, seed: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    o = HEADER_LEN + index * WRAP_LEN
    ss = MLKEM768PrivateKey.from_seed_bytes(seed).decapsulate(blob[o : o + 1088])
    h = hashlib.sha3_256(blob[:HEADER_LEN]).digest()
    return AESGCM(ss).decrypt(bytes(12), blob[o + 1088 : o + WRAP_LEN], h)


class Witness:
    def __init__(self, url: str, index: int, seed: bytes, state: Path, token: str = ""):
        self.url, self.index, self.seed, self.token = url.rstrip("/"), index, seed, token
        self.state = state
        s = json.loads(state.read_text()) if state.exists() else {}
        self.n = s.get("n", 0)
        self.head = bytes.fromhex(s.get("head", ZERO64.hex()))
        self.opens_seen = s.get("opens_seen", 0)
        self.released = set(s.get("released", []))
        self.headers: dict[int, dict] = {}

    # -- http --
    def get(self, path: str):
        with urllib.request.urlopen(urllib.request.Request(self.url + path, headers=UA), timeout=30) as r:
            body = r.read()
            return json.loads(body) if r.headers.get("content-type", "").startswith("application/json") else body

    def post(self, path: str, obj: dict):
        req = urllib.request.Request(
            self.url + path, data=json.dumps(obj).encode(), method="POST",
            headers={**UA, "content-type": "application/json", "authorization": f"Bearer {self.token}"},
        )
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read())

    def save(self):
        tmp = self.state.with_suffix(".tmp")
        tmp.write_text(json.dumps({"n": self.n, "head": self.head.hex(), "opens_seen": self.opens_seen,
                                   "released": sorted(self.released)}))
        os.replace(tmp, self.state)

    # -- the chain, verified from entry 1 every pass (headers are small) --
    def sync(self):
        prev, n = ZERO64, 0
        while True:
            rows = self.get(f"/api/chain?from={n + 1}&limit=500")
            if not rows:
                break
            for r in rows:
                n += 1
                header, rest = bytes.fromhex(r["header"]), bytes.fromhex(r["rest_hash"])
                fp = hashlib.sha3_512(header + rest).digest()
                if r["n"] != n or fp.hex() != r["fp"]:
                    raise SystemExit(f"chain entry {n}: fingerprint does not match its header")
                h = head_of(prev, n, r["sealed_at"], fp)
                if h.hex() != r["head"]:
                    raise SystemExit(f"chain entry {n}: head does not follow")
                if n == self.n and h != self.head:
                    raise SystemExit(f"chain entry {n} differs from what this witness saw before: history was rewritten")
                self.headers[n] = {**parse_header(header), "fp": fp, "opened": bool(r["opened_at"])}
                prev = h
        if n < self.n:
            raise SystemExit(f"the chain is shorter than before ({n} < {self.n}): entries were removed")
        self.n, self.head = n, prev

    def release(self, n: int) -> None:
        if n in self.released:
            return
        blob = self.get(f"/api/entry/{n}")
        rest = hashlib.sha3_512(blob[HEADER_LEN:]).digest()
        if hashlib.sha3_512(blob[:HEADER_LEN] + rest).digest() != self.headers[n]["fp"]:
            raise SystemExit(f"entry {n}: blob does not match the chain")
        share = unwrap(blob, self.index, self.seed)
        self.post("/api/share", {"n": n, "share": share.hex()})
        self.released.add(n)

    def run(self) -> list[int]:
        self.sync()
        done = []
        today = datetime.now(UTC).date().isoformat()  # this machine's clock; on a Coucal clock, GPS
        for n, h in self.headers.items():
            if h["kind"] == "d" and h["date"] <= today and n not in self.released:
                self.release(n)
                done.append(n)
        for req in self.get(f"/api/opens?since={self.opens_seen}"):
            self.opens_seen = req["id"]
            n, code = req["n"], bytes.fromhex(req["code"])
            h = self.headers.get(n)
            if not h or hashlib.sha3_256(code).digest() != h["code_hash"]:
                continue  # not a valid request; ignore it
            ns = [n]
            if h["writer"]:
                ns = [k for k, x in self.headers.items() if x["writer"] == h["writer"] and k <= n]
            for k in ns:
                if k not in self.released:
                    self.release(k)
                    done.append(k)
        self.save()
        return done


def main(argv: list[str]) -> int:
    if argv[:1] == ["keygen"] and len(argv) == 2:
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

        path = Path(argv[1])
        seed = os.urandom(64)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(seed)
        pk = MLKEM768PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
        print(pk.hex())
        return 0
    if argv[:1] == ["run"] and len(argv) == 4:
        url, index, seed_path = argv[1], int(argv[2]), Path(argv[3])
        w = Witness(url, index, seed_path.read_bytes(), seed_path.with_suffix(".state.json"),
                    os.environ.get("LEDGER_TOKEN", ""))
        released = w.run()
        print(f"chain {w.n} entries, head {w.head.hex()[:16]}…; released {released or 'none'}")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
