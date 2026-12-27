"""Tamper-evident provenance for inspected content; no implicit trust transfer."""
import hashlib
import hmac
import json
import time
import uuid

def digest(content):
    return hashlib.sha256(content.encode("utf-8")).hexdigest()

def canonical(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

class TrustChain:
    def __init__(self, key):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("A server-side key of at least 32 bytes is required")
        self.key = key

    def _sign(self, record):
        return hmac.new(self.key, canonical(record), hashlib.sha256).hexdigest()

    def append(self, chain, *, content, source, stage, verdict, risk):
        if chain and not self.verify(chain):
            raise ValueError("Invalid provenance chain")
        if verdict not in ("allow", "block", "unknown") or not 0 <= risk <= 1:
            raise ValueError("Invalid security decision")
        record = {
            "trace_id": chain[0]["trace_id"] if chain else uuid.uuid4().hex,
            "sequence": len(chain),
            "previous": chain[-1]["signature"] if chain else "",
            "content_hash": digest(content),
            "source": source, "stage": stage, "verdict": verdict,
            "risk": risk, "timestamp": time.time()
        }
        record["signature"] = self._sign(record)
        return [*chain, record]

    def verify(self, chain):
        if not isinstance(chain, list) or not chain:
            return False
        previous = ""
        try:
            trace = chain[0]["trace_id"]
            for i, item in enumerate(chain):
                record = dict(item)
                signature = record.pop("signature")
                if record["trace_id"] != trace or record["sequence"] != i or record["previous"] != previous:
                    return False
                if not hmac.compare_digest(signature, self._sign(record)):
                    return False
                previous = signature
            return True
        except (KeyError, TypeError, ValueError):
            return False

    def authorize(self, chain, content, expected_stage, threshold=0.40):
        if not self.verify(chain):
            return False
        last = chain[-1]
        return (last["content_hash"] == digest(content)
                and last["stage"] == expected_stage
                and all(r["verdict"] == "allow" and r["risk"] < threshold for r in chain))
