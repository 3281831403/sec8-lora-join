"""Public smoke tests for over the air activation."""

from __future__ import annotations

import pytest

from lorajoin import (
    build_join_accept,
    check_join_policy,
    cmac,
    derive_session_keys,
    parse_join_accept,
    parse_join_request,
    verify_join_request,
)

APP_KEY = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
JOIN_EUI = "70B3D57ED0000001"
DEV_EUI = "AABBCCDDEEFF0011"
NONCE = 7
REQUEST = bytes.fromhex("00010000D07ED5B3701100FFEEDDCCBBAA07006CEA0720")


def request_bytes(join_eui=JOIN_EUI, dev_eui=DEV_EUI, dev_nonce=NONCE, key=APP_KEY):
    body = (
        b"\x00"
        + bytes.fromhex(join_eui)[::-1]
        + bytes.fromhex(dev_eui)[::-1]
        + dev_nonce.to_bytes(2, "little")
    )
    return body + cmac(key, body)[:4]


def policy(**overrides):
    value = {
        "join_euis": [JOIN_EUI],
        "dev_prefixes": ["AABBCC"],
        "net_id": "000013",
        "dev_addr_base": 0x01000000,
        "dl_settings": 0x12,
        "rx_delay": 1,
    }
    value.update(overrides)
    return value


def test_request_fields_use_little_endian_wire_order():
    parsed = parse_join_request(REQUEST)
    assert parsed["join_eui"] == JOIN_EUI
    assert parsed["dev_eui"] == DEV_EUI
    assert parsed["dev_nonce"] == NONCE
    assert parsed["mhdr"] == 0
    assert parsed["mic"] == REQUEST[-4:]
    assert request_bytes() == REQUEST
    with pytest.raises(ValueError):
        parse_join_request(REQUEST[:-1])
    with pytest.raises(ValueError):
        parse_join_request(b"\x20" + REQUEST[1:])


def test_policy_needs_an_exact_join_eui_and_a_real_prefix():
    parsed = parse_join_request(REQUEST)
    assert check_join_policy(parsed, policy())["ok"] is True
    assert check_join_policy(parsed, policy(join_euis=["D0000001"]))["reason"] == "join_eui"
    assert check_join_policy(parsed, policy(join_euis=["70B3D57ED0000002"]))["reason"] == "join_eui"
    assert check_join_policy(parsed, policy(dev_prefixes=["BBCC"]))["reason"] == "device"
    assert check_join_policy(parsed, policy(dev_prefixes=["AABB"]))["ok"] is True
    assert check_join_policy(parsed, policy(dev_prefixes=["EEFF0011"]))["reason"] == "device"


def test_integrity_code_and_replay_window():
    parsed = parse_join_request(REQUEST)
    assert verify_join_request(parsed, APP_KEY, 6)["ok"] is True
    assert verify_join_request(parsed, APP_KEY, 7)["reason"] == "nonce"
    assert verify_join_request(parsed, APP_KEY, 8)["reason"] == "nonce"
    tampered = REQUEST[:-5] + bytes([REQUEST[-5] ^ 0x01]) + REQUEST[-4:]
    assert verify_join_request(parse_join_request(tampered), APP_KEY, -1)["reason"] == "mic"
    assert verify_join_request(parsed, b"\x00" * 16, 6)["reason"] == "mic"


def test_session_keys_are_derived_from_the_join_exchange():
    keys = derive_session_keys(APP_KEY, 1, 0x000013, NONCE)
    assert keys["nwk_skey"] == "01244A0065C906DF5CE79940EA6D0BB2"
    assert keys["app_skey"] == "59A5050C47F24DF4137C3D97B705BD8C"
    other = derive_session_keys(APP_KEY, 2, 0x000013, NONCE)
    assert other["nwk_skey"] != keys["nwk_skey"]
    assert other["app_skey"] != keys["app_skey"]
    assert keys["nwk_skey"] != keys["app_skey"]


def test_join_accept_round_trip():
    accept = build_join_accept(1, 0x000013, 0x01000000, 0x12, 1, APP_KEY, JOIN_EUI, NONCE)
    assert accept == bytes.fromhex("11BB2C734BBDFB8118964FB3E15EA65ACC")
    parsed = parse_join_accept(accept, APP_KEY, JOIN_EUI, NONCE)
    assert parsed["mic_ok"] is True
    assert parsed["join_nonce"] == 1
    assert parsed["net_id"] == "000013"
    assert parsed["dev_addr"] == "01000000"
    assert parsed["dl_settings"] == 0x12
    assert parsed["rx_delay"] == 1
    assert parsed["channel_frequencies"] == b""
    broken = accept[:-1] + bytes([accept[-1] ^ 0x01])
    assert parse_join_accept(broken, APP_KEY, JOIN_EUI, NONCE)["mic_ok"] is False