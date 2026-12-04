"""A toy X448 style key agreement over a tiny Montgomery curve.

The curve is y^2 = x^3 + 4 x^2 + x over the field 1019, of order
1008 = 4 * 252.  The base u coordinate belongs to a point of order 252, so a
peer that sends a low order u coordinate collapses the ladder to zero.

Private scalars are eight bytes, clamped before use.  A session walks five
ordered stages -- parse, clamp, subgroup, ladder, verdict -- and the peer book is
written only when the shared coordinate is not zero.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid x448 exchange"

P = 1019
A = 4
COFACTOR = 4
ORDER = 252
BASE_U = 441
BITS = 8
PRIVATE_LEN = 8
PUBLIC_LEN = 2
STAGES = ["parse", "clamp", "subgroup", "ladder", "verdict"]
MAX_CONTEXT = 32
A24 = (A + 2) * pow(4, -1, P) % P
LOW_ORDER_U = (0, 107, 200, 283, 373, 642, 1001)


def parameters():
    """Curve, sizes and stage names."""
    return {
        "p": P,
        "a": A,
        "cofactor": COFACTOR,
        "order": ORDER,
        "base_u": BASE_U,
        "bits": BITS,
        "private_len": PRIVATE_LEN,
        "public_len": PUBLIC_LEN,
        "a24": A24,
        "max_context": MAX_CONTEXT,
        "stages": list(STAGES),
    }


def clamp(private):
    """Eight byte scalar with the standard toy pruning."""
    if not isinstance(private, (bytes, bytearray)) or len(private) < PRIVATE_LEN:
        raise ValueError(ERROR)
    raw = bytearray(bytes(private).ljust(PRIVATE_LEN, b"\x00"))
    raw[0] &= 0xF8
    raw[7] &= 0x7F
    return bytes(raw)


def decode_u(blob):
    """Canonical little endian u coordinate."""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) != PUBLIC_LEN:
        raise ValueError(ERROR)
    value = int.from_bytes(bytes(blob), "little")
    return value


def encode_u(value):
    """Two byte little endian u coordinate."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not 0 <= value < P:
        raise ValueError(ERROR)
    return value.to_bytes(PUBLIC_LEN, "big")


def _ladder(scalar, u):
    """Montgomery ladder on x only; returns None for the identity."""
    if scalar <= 0 or scalar >= ORDER:
        raise ValueError(ERROR)
    if not 0 <= u < P:
        raise ValueError(ERROR)
    x1 = u
    x2, z2 = 1, 0
    x3, z3 = u, 1
    swap = 0
    for bit in range(BITS):
        current = (scalar >> bit) & 1
        swap ^= current
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = current
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = (da + cb) % P
        x3 = x3 * x3 % P
        z3 = (da - cb) % P
        z3 = x1 * (z3 * z3 % P) % P
        x2 = aa * bb % P
        z2 = e * ((aa + A24 * e) % P) % P
    if z2 % P == 0:
        return None
    return x2 * pow(z2, -1, P) % P


def x448(private, peer_blob):
    """Shared u coordinate for one private scalar and one peer encoding."""
    scalar = int.from_bytes(clamp(private), "little") % ORDER
    if scalar == 0:
        raise ValueError(ERROR)
    peer = decode_u(peer_blob)
    if peer in LOW_ORDER_U:
        raise ValueError(ERROR)
    shared = _ladder(scalar, peer)
    if shared is None:
        raise ValueError(ERROR)
    return shared


def public_key(private):
    """Public u coordinate for a private scalar."""
    return encode_u(x448(private, encode_u(BASE_U)))


def new_state():
    """Peers already used."""
    return {"peers": [], "count": 0}


def establish(state, peer_blob, private, context):
    """Staged session; the peer book moves only at the verdict."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "bad_encoding",
        "stages": ["parse"],
        "peer": None,
        "shared": None,
        "session": None,
        "digest": None,
    }
    if not isinstance(state, dict) or not isinstance(state.get("peers"), list):
        raise ValueError(ERROR)
    try:
        peer = decode_u(peer_blob)
    except ValueError:
        return result

    result["stage"] = "clamp"
    if not isinstance(private, (bytes, bytearray)) or len(private) != PRIVATE_LEN:
        result["stages"] = STAGES[:2]
        result["reason"] = "bad_private"
        return result
    scalar = int.from_bytes(clamp(private), "little") % ORDER
    if scalar == 0:
        result["stages"] = STAGES[:2]
        result["reason"] = "bad_private"
        return result
    result["stage"] = "subgroup"
    if peer == 0:
        result["stages"] = STAGES[:3]
        result["reason"] = "low_order_peer"
        return result
    result["peer"] = peer

    result["stage"] = "ladder"
    shared = _ladder(scalar, peer)
    if shared is None or shared % P == 0:
        result["stages"] = STAGES[:4]
        result["reason"] = "low_order_peer"
        return result
    shared_bytes = encode_u(shared)
    state["peers"].append(hashlib.sha256(bytes(peer_blob)).digest()[:8])

    result["stage"] = "verdict"
    if not isinstance(context, (bytes, bytearray)) or not 1 <= len(context) <= MAX_CONTEXT:
        result["stages"] = STAGES[:5]
        result["reason"] = "bad_context"
        return result
    peer_digest = hashlib.sha256(bytes(peer_blob)).digest()[:8]
    if peer_digest in state["peers"]:
        result["stages"] = STAGES[:5]
        result["reason"] = "replay_peer"
        return result
    session = hashlib.sha256(b"x448|" + shared_bytes).digest()
    state["peers"].append(peer_digest)
    state["count"] = state.get("count", 0) + 1
    result["state"] = "accepted"
    result["stage"] = "verdict"
    result["reason"] = ""
    result["stages"] = list(STAGES)
    result["shared"] = shared
    result["session"] = session
    result["digest"] = hashlib.sha256(session + bytes(context) + bytes(peer_blob)).digest()
    return result