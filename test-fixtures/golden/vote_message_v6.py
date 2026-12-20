"""Golden vector for the v6 signed message (ONE-PUSH-DESIGN-v4.md section 1.7), 245 bytes, built from the 1.7 table
independently of the program.

    python3 -I test-fixtures/golden/vote_message_v6.py

The tests (src/tests_v5.rs, GOLDEN_V6) hard-code the printed hex.
"""
import hashlib, struct

PROGRAM_ID = bytes([0x59, 0x4b, 0x17, 0x00, 0x36, 0xb5, 0xe9, 0xb0, 0x5b, 0x94, 0xdf, 0xc6, 0xa0, 0xe1, 0xc0, 0x0b,
                    0x3f, 0x9c, 0x66, 0x60, 0xc2, 0x40, 0xcd, 0x6b, 0x3f, 0x56, 0x4a, 0x69, 0x9e, 0x78, 0x15, 0xe2])


def message(action, program, config, vault, cluster, epoch, digest, idx, kind, payload_hash, valid_until, seat,
            seat_epoch, nxt):
    m = b"redacted-pq-vault:vote:v6"
    assert len(m) == 25
    m += bytes([action]) + program + config + vault + bytes([cluster]) + struct.pack("<I", epoch) + digest
    m += struct.pack("<Q", idx) + bytes([kind]) + payload_hash + struct.pack("<q", valid_until) + bytes([seat])
    m += struct.pack("<I", seat_epoch) + nxt
    assert len(m) == 245, len(m)
    return m


# APPROVE (1) of lane index 5 on the devnet (test) build, every field distinct.
m = message(1, PROGRAM_ID, bytes([0x11]) * 32, bytes([0x22]) * 32, 0, 0x01020304, bytes([0x33]) * 32,
            (1 << 63) | 5, 0, bytes([0x44]) * 32, 1_700_000_000, 6, 0x0A0B0C0D, bytes([0x55]) * 32)
print(m.hex())
print("sha256", hashlib.sha256(m).hexdigest())
