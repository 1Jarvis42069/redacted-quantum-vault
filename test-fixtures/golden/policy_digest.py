"""Golden vectors for the v5 policy digest (ONE-PUSH-DESIGN-v4.md section 1.5), computed independently of the
program: straight from field values in the order 1.5 lists them, never from config bytes.

    python3 -I test-fixtures/golden/policy_digest.py

The tests (src/tests_v5.rs) hard-code the printed hex. Change this file only together with the design.
"""
import hashlib, struct

DOMAIN = b"redacted-pq-vault:policy:v6"
SYSTEM = bytes(32)
TOKEN = bytes([6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
               95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169])


def digest(M, occupied, flags, time_lock, schemes, proposers, limits, device_mask, allowlist, V, H, agent_mask,
           agent_veto_mask, shared_mask, extras, seats):
    """proposers/allowlist/extras: used entries only (zero-filled to 8/16/16 here). seats: 8 tuples
    (kinds, extras_mask, n_assets, period_secs, [(asset, max, budget)] up to 4)."""
    b = DOMAIN
    b += bytes([M, occupied, flags]) + struct.pack("<I", time_lock) + bytes(schemes)
    b += bytes([len(proposers)]) + b"".join(proposers) + bytes(32 * (8 - len(proposers)))
    b += bytes(limits) + bytes([device_mask])
    b += bytes([len(allowlist)]) + b"".join(allowlist) + bytes(32 * (16 - len(allowlist)))
    b += bytes([V, H, agent_mask, agent_veto_mask, shared_mask])
    b += bytes([len(extras)]) + b"".join(extras) + bytes(96 * (16 - len(extras)))
    for kinds, extras_mask, n_assets, period, assets in seats:
        b += bytes([kinds]) + struct.pack("<H", extras_mask) + bytes([n_assets]) + struct.pack("<I", period)
        for a in range(4):
            asset, mx, bud = assets[a] if a < len(assets) else (bytes(32), 0, 0)
            b += asset + struct.pack("<QQ", mx, bud)
    assert len(b) == 27 + 3 + 4 + 8 + 1 + 256 + 8 + 1 + 1 + 512 + 5 + 1 + 1536 + 8 * 200 == 3963, len(b)
    return hashlib.sha256(b).hexdigest()


# Vector A: the humans-only vault the create test makes (tests_v5.rs, golden_policy): seats 0..2 human, seat 1 shared,
# M 2, H 1, lock 3,600, V 0; proposers [0xA1]*32 member device limit 1, [0xB2]*32 proposer-only limit 2; allowlist
# System, Token.
A = digest(2, 0b111, 0, 3600, [2, 2, 2, 0, 0, 0, 0, 0], [bytes([0xA1]) * 32, bytes([0xB2]) * 32],
           [1, 2, 0, 0, 0, 0, 0, 0], 0b01, [SYSTEM, TOKEN], 0, 1, 0, 0, 0b010, [], [(0, 0, 0, 0, [])] * 8)

# Vector B: every input non-zero (synthetic, not a valid vault): catches order and offset mistakes in the scope part.
seats = []
for s in range(8):
    n = s % 4 + 1
    seats.append((s + 1, 0x0100 + s, n, 3600 + s,
                  [(bytes([0x80 + 4 * s + e]) * 32, 1000 * s + e + 1, 2000 * s + e + 1) for e in range(n)]))
B = digest(3, 0b00101111, 1, 0x01020304, [2, 2, 2, 2, 0, 2, 0, 0], [bytes([0x10 + j]) * 32 for j in range(8)],
           [j + 1 for j in range(8)], 0xA5, [bytes([0x40 + i]) * 32 for i in range(16)], 2, 2, 0x05, 0x01, 0x02,
           [bytes([(96 * i + k) % 251 for k in range(96)]) for i in range(3)], seats)

print("A", A)
print("B", B)
