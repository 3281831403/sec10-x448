"""Public smoke tests for the toy X448 exchange."""

from __future__ import annotations

import pytest

from x448toy import (
    A,
    A24,
    BASE_U,
    BITS,
    COFACTOR,
    LOW_ORDER_U,
    ORDER,
    P,
    PRIVATE_LEN,
    PUBLIC_LEN,
    STAGES,
    clamp,
    decode_u,
    encode_u,
    establish,
    new_state,
    parameters,
    public_key,
    x448,
)

ONE = b"\x01" * 8
TWO = b"\x02" * 8
THREE = b"\x03" * 8
CONTEXT = b"context-one"


def test_curve_parameters_and_clamp() -> None:
    assert parameters()["p"] == P == 1019
    assert parameters()["a"] == A == 4
    assert parameters()["order"] == ORDER == 252
    assert parameters()["cofactor"] == COFACTOR == 4
    assert parameters()["base_u"] == BASE_U == 441
    assert parameters()["bits"] == BITS == 8
    assert parameters()["a24"] == A24 == 511
    assert clamp(ONE) == bytes.fromhex("0001010101010141")
    assert clamp(TWO) == bytes.fromhex("0002020202020242")
    assert clamp(b"\xff" * 8) == b"\xfc" + b"\xff" * 6 + b"\x7f"
    assert clamp(b"\x00" * 8) == b"\x00" + b"\x00" * 6 + b"\x40"
    for bad in (b"", b"\x00" * 7, b"\x00" * 9, "text", None):
        with pytest.raises(ValueError):
            clamp(bad)


def test_encoding_and_public_keys() -> None:
    assert PUBLIC_LEN == 2 and PRIVATE_LEN == 8
    assert encode_u(BASE_U) == b"\xb9\x01"
    assert encode_u(596) == b"\x54\x02"
    assert decode_u(b"\xb9\x01") == 441
    with pytest.raises(ValueError):
        decode_u(P.to_bytes(2, "little"))
    with pytest.raises(ValueError):
        decode_u(b"\x01")
    with pytest.raises(ValueError):
        encode_u(P)
    assert public_key(ONE) == b"\x77\x01"
    assert public_key(TWO) == b"\x8d\x03"
    assert public_key(THREE) == b"\xfd\x00"


def test_ladder_vectors_and_agreement() -> None:
    assert x448(ONE, encode_u(BASE_U)) == 375
    assert x448(ONE, public_key(TWO)) == 596
    assert x448(TWO, public_key(ONE)) == 596
    assert public_key(ONE) == encode_u(375)
    left = establish(new_state(), public_key(TWO), ONE, CONTEXT)
    right = establish(new_state(), public_key(ONE), TWO, CONTEXT)
    assert left["state"] == right["state"] == "accepted"
    assert left["shared"] == right["shared"] == 596
    assert left["session"] == right["session"] and len(left["session"]) == 32
    other = establish(new_state(), public_key(TWO), ONE, b"context-two")
    assert other["session"] != left["session"]


def test_low_order_peers() -> None:
    for value in LOW_ORDER_U:
        refused = establish(new_state(), encode_u(value), ONE, CONTEXT)
        assert (refused["stage"], refused["reason"]) == ("subgroup", "low_order_peer")
        assert refused["stages"] == STAGES[:3] and refused["session"] is None
    refused = establish(new_state(), b"\xfb\x03", ONE, CONTEXT)
    assert (refused["stage"], refused["reason"]) == ("parse", "bad_encoding")
    accepted = establish(new_state(), encode_u(444), ONE, CONTEXT)
    assert accepted["state"] == "accepted" and accepted["stages"] == STAGES


def test_replay_and_rollback() -> None:
    state = new_state()
    peer = public_key(TWO)
    accepted = establish(state, peer, ONE, CONTEXT)
    assert accepted["state"] == "accepted" and state["count"] == 1
    replay = establish(state, peer, ONE, CONTEXT)
    assert (replay["stage"], replay["reason"]) == ("verdict", "replay_peer")
    assert replay["session"] is None and state["count"] == 1

    fresh = new_state()
    refused = establish(fresh, peer, ONE, b"")
    assert (refused["stage"], refused["reason"]) == ("verdict", "bad_context")
    assert fresh == {"peers": [], "count": 0}
    assert establish(fresh, peer, ONE, CONTEXT)["state"] == "accepted"
    assert establish(fresh, public_key(THREE), ONE, CONTEXT)["state"] == "accepted"
    assert fresh["count"] == 2
    assert establish(fresh, peer, ONE, CONTEXT)["reason"] == "replay_peer"