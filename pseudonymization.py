import hmac
import hashlib
import base64

class Pseudonymizer:
    def __init__(self, key):
        self.key = key
        self.mapping = {}

    def alias(self, label, raw):
        pair = (label, raw)

        if pair not in self.mapping:
            digest = hmac.new(
                self.key,
                f"{label}:{raw}".encode("utf-8"),
                hashlib.sha256
            ).digest()

            code = base64.b32encode(
                digest
            ).decode("ascii")[:10]

            self.mapping[pair] = f"{label}_{code}"

        return self.mapping[pair]

def apply_pseudo(text, spans, pseudo):
    output = []
    cursor = 0

    for s in sorted(spans, key=lambda s: s.start):
        output.append(text[cursor:s.start])
        output.append(
            pseudo.alias(s.label, text[s.start:s.end])
        )
        cursor = s.end

    output.append(text[cursor:])
    return "".join(output)
