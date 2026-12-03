"""Over the air activation on a LoRaWAN network server.

A device sends a join request that carries its join EUI, its device EUI, a two
byte device nonce and a message integrity code.  The server checks the EUI
policy, recomputes the integrity code over the exact request bytes, refuses a
device nonce that has already been used, derives the two session keys and
answers with an encrypted join accept.  Every accept consumes one join nonce
from the network counter, and no failure may change the device table.
"""

from __future__ import annotations

# --- a small AES-128 core, encryption direction only -----------------------


def _gmul(left, right):
    result = 0
    for _ in range(8):
        if right & 1:
            result ^= left
        high = left & 0x80
        left = (left << 1) & 0xFF
        if high:
            left ^= 0x1B
        right >>= 1
    return result


def _build_sbox():
    sbox = [0] * 256
    for value in range(256):
        inverse = 0
        if value:
            for candidate in range(1, 256):
                if _gmul(value, candidate) == 1:
                    inverse = candidate
                    break
        mixed = inverse
        for shift in (1, 2, 3, 4):
            mixed ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
        sbox[value] = mixed ^ 0x63
    return tuple(sbox)


_SBOX = _build_sbox()
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _expand_key(key):
    if len(key) not in (16, 24, 32):
        raise ValueError("aes key must be 16, 24 or 32 bytes")
    words = [list(key[4 * index:4 * index + 4]) for index in range(len(key) // 4)]
    rounds = len(key) // 4 + 6
    for index in range(len(words), 4 * (rounds + 1)):
        temp = list(words[index - 1])
        if index % (len(key) // 4) == 0:
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[byte] for byte in temp]
            temp[0] ^= _RCON[index // (len(key) // 4) - 1]
        elif len(key) // 4 > 6 and index % (len(key) // 4) == 4:
            temp = [_SBOX[byte] for byte in temp]
        words.append([words[index - len(key) // 4][position] ^ temp[position] for position in range(4)])
    return [sum(words[4 * rnd:4 * rnd + 4], []) for rnd in range(rounds + 1)]


def _encrypt_block(schedule, block):
    state = list(block)
    for index in range(16):
        state[index] ^= schedule[0][index]
    for rnd in range(1, len(schedule) - 1):
        state = [_SBOX[byte] for byte in state]
        original = list(state)
        for row in range(1, 4):
            for column in range(4):
                state[row + 4 * column] = original[row + 4 * ((column + row) % 4)]
        for column in range(4):
            base = 4 * column
            a0, a1, a2, a3 = state[base:base + 4]
            state[base] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
            state[base + 1] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
            state[base + 2] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
            state[base + 3] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)
        for index in range(16):
            state[index] ^= schedule[rnd][index]
    state = [_SBOX[byte] for byte in state]
    original = list(state)
    for row in range(1, 4):
        for column in range(4):
            state[row + 4 * column] = original[row + 4 * ((column + row) % 4)]
    for index in range(16):
        state[index] ^= schedule[-1][index]
    return bytes(state)


def _xor(left, right):
    return bytes(a ^ b for a, b in zip(left, right))


def _double(block):
    value = int.from_bytes(block, "big") << 1
    if value >> 128:
        value = (value ^ 0x87) & ((1 << 128) - 1)
    return value.to_bytes(16, "big")


def cmac(key, message):
    """AES-CMAC over the message, sixteen byte result."""
    if not isinstance(message, (bytes, bytearray)):
        raise ValueError("message must be bytes")
    message = bytes(message)
    schedule = _expand_key(bytes(key))
    subkey1 = _double(_encrypt_block(schedule, bytes(16)))
    subkey2 = _double(subkey1)
    if message and len(message) % 16 == 0:
        head, tail = message[:-16], message[-16:]
        tail = _xor(tail, subkey1)
    else:
        head = message[: len(message) - len(message) % 16]
        tail = message[len(head):]
        tail = tail + b"\x80" + bytes(15 - len(tail))
        tail = _xor(tail, subkey2)
    state = bytes(16)
    for index in range(0, len(head), 16):
        state = _encrypt_block(schedule, _xor(state, head[index:index + 16]))
    return _encrypt_block(schedule, _xor(state, tail))


def counter_stream(key, initial_block, length):
    """AES counter mode keystream of the requested length."""
    if len(initial_block) != 16:
        raise ValueError("counter block must be 16 bytes")
    schedule = _expand_key(bytes(key))
    prefix = bytes(initial_block[:12])
    counter = int.from_bytes(initial_block[12:], "big")
    blocks = []
    for _ in range((length + 15) // 16):
        block = prefix + counter.to_bytes(4, "big")
        blocks.append(_encrypt_block(schedule, block))
        counter = (counter + 1) & 0xFFFFFFFF
    return b"".join(blocks)[:length]


# --- join handling ---------------------------------------------------------

MHDR_JOIN_REQUEST = 0x00
MHDR_JOIN_ACCEPT = 0x20
REQUEST_LENGTH = 23
ACCEPT_LENGTH = 17
CHANNEL_FREQUENCIES = 16


def _bad(reason):
    return {"ok": False, "reason": reason}


def _no(reason):
    return {"ok": False, "reason": reason, "dev_addr": None, "accept": None,
            "nwk_skey": None, "app_skey": None}


def _hex(raw):
    return raw.hex().upper()


def parse_join_request(payload):
    """Read the join request off the wire."""
    if not isinstance(payload, (bytes, bytearray)):
        raise ValueError("join request must be bytes")
    payload = bytes(payload)
    if len(payload) != REQUEST_LENGTH:
        raise ValueError("join request has the wrong length")
    if payload[0] != MHDR_JOIN_REQUEST:
        raise ValueError("join request has the wrong message type")
    return {
        "mhdr": payload[0],
        "join_eui": _hex(payload[1:9][::-1]),
        "dev_eui": _hex(payload[9:17][::-1]),
        "dev_nonce": int.from_bytes(payload[17:19], "little"),
        "mic": payload[19:23],
        "raw": payload,
    }


def check_join_policy(request, policy):
    """Join EUI must be listed and the device EUI must carry a listed prefix."""
    if not isinstance(request, dict):
        raise ValueError("request must be a mapping")
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    allowed = policy.get("join_euis", ())
    if not isinstance(allowed, (list, tuple)) or not allowed:
        raise ValueError("policy needs join euis")
    if not any(request["join_eui"] == item for item in allowed):
        return _bad("join_eui")
    prefixes = policy.get("dev_prefixes", ())
    if not isinstance(prefixes, (list, tuple)) or not prefixes:
        raise ValueError("policy needs device prefixes")
    if not any(request["dev_eui"].startswith(prefix) for prefix in prefixes):
        return _bad("device")
    return {"ok": True, "reason": None}


def verify_join_request(request, app_key, last_nonce):
    """Recompute the integrity code and refuse a reused device nonce."""
    if not isinstance(request, dict):
        raise ValueError("request must be a mapping")
    if not isinstance(app_key, (bytes, bytearray)) or len(app_key) != 16:
        raise ValueError("application key must be 16 bytes")
    if isinstance(last_nonce, bool) or not isinstance(last_nonce, int):
        raise ValueError("last nonce must be an integer")
    expected = cmac(bytes(app_key), request["raw"][:-4])[:4]
    if not _constant_equal(expected, request["mic"]):
        return _bad("mic")
    if request["dev_nonce"] <= last_nonce:
        return _bad("nonce")
    return {"ok": True, "reason": None}


def _constant_equal(left, right):
    if len(left) != len(right):
        return False
    difference = 0
    for a, b in zip(left, right):
        difference |= a ^ b
    return difference == 0


def derive_session_keys(app_key, join_nonce, net_id, dev_nonce):
    """Derive the network and application session keys."""
    if not isinstance(app_key, (bytes, bytearray)) or len(app_key) != 16:
        raise ValueError("application key must be 16 bytes")
    if not 0 <= join_nonce <= 0xFFFFFF:
        raise ValueError("join nonce is out of range")
    if not 0 <= net_id <= 0xFFFFFF:
        raise ValueError("network identifier is out of range")
    if not 0 <= dev_nonce <= 0xFFFF:
        raise ValueError("device nonce is out of range")
    tail = join_nonce.to_bytes(3, "big") + net_id.to_bytes(3, "big") + dev_nonce.to_bytes(
        2, "little"
    ) + bytes(7)
    network = _encrypt_block(_expand_key(bytes(app_key)), b"\x01" + tail)
    application = _encrypt_block(_expand_key(bytes(app_key)), b"\x02" + tail)
    return {"nwk_skey": _hex(network), "app_skey": _hex(application)}


def _stream_block(join_eui, dev_nonce):
    """The counter block both sides derive from the join exchange."""
    return bytes.fromhex(join_eui)[::-1] + int(dev_nonce).to_bytes(2, "little") + bytes(6)


def build_join_accept(join_nonce, net_id, dev_addr, dl_settings, rx_delay, app_key,
                      join_eui, dev_nonce, channel_frequencies=b""):
    """Assemble and encrypt one join accept."""
    if len(channel_frequencies) not in (0, CHANNEL_FREQUENCIES):
        raise ValueError("channel frequency list must be empty or sixteen bytes")
    if not 0 <= join_nonce <= 0xFFFFFF:
        raise ValueError("join nonce is out of range")
    if not 0 <= net_id <= 0xFFFFFF:
        raise ValueError("network identifier is out of range")
    if not 0 <= dev_addr <= 0xFFFFFFFF:
        raise ValueError("device address is out of range")
    plain = (
        bytes([MHDR_JOIN_ACCEPT])
        + join_nonce.to_bytes(3, "big")
        + net_id.to_bytes(3, "big")
        + dev_addr.to_bytes(4, "little")
        + bytes([dl_settings & 0xFF, rx_delay & 0xFF])
        + bytes(channel_frequencies)
    )
    mic = cmac(bytes(app_key), plain)[:4]
    stream = counter_stream(app_key, _stream_block(join_eui, dev_nonce), len(plain) + 4)
    return _xor(plain + mic, stream)


def parse_join_accept(payload, app_key, join_eui, dev_nonce):
    """Decrypt and inspect one join accept."""
    if not isinstance(payload, (bytes, bytearray)):
        raise ValueError("join accept must be bytes")
    payload = bytes(payload)
    if len(payload) not in (ACCEPT_LENGTH, ACCEPT_LENGTH + CHANNEL_FREQUENCIES):
        raise ValueError("join accept has the wrong length")
    stream = counter_stream(app_key, _stream_block(join_eui, dev_nonce), len(payload))
    plain = _xor(payload, stream)
    if plain[0] != MHDR_JOIN_ACCEPT:
        raise ValueError("join accept has the wrong message type")
    expected = cmac(bytes(app_key), plain[:-4])[:4]
    return {
        "mhdr": plain[0],
        "join_nonce": int.from_bytes(plain[1:4], "big"),
        "net_id": _hex(plain[4:7]),
        "dev_addr": _hex(plain[7:11][::-1]),
        "dl_settings": plain[11],
        "rx_delay": plain[12],
        "channel_frequencies": plain[13:-4],
        "mic_ok": _constant_equal(expected, plain[-4:]),
    }


def join(payload, app_key, policy, state):
    """Run the join pipeline and commit one device session."""
    if not isinstance(policy, dict) or not isinstance(state, dict):
        raise ValueError("policy and state must be mappings")
    stats = state.setdefault("stats", {"joins": 0, "refused": 0, "replays": 0})
    if not isinstance(stats, dict):
        raise ValueError("registry tables are malformed")
    devices = state.get("devices")
    if devices is not None and not isinstance(devices, dict):
        raise ValueError("registry tables are malformed")
    # 1. parse: a malformed frame is a plain shape refusal
    try:
        request = parse_join_request(payload)
    except ValueError:
        stats["refused"] += 1
        return _no("shape")
    # 2. policy
    verdict = check_join_policy(request, policy)
    if not verdict["ok"]:
        stats["refused"] += 1
        return _no(verdict["reason"])
    # 3-4. integrity first, then the replay window; a replay has its own counter
    previous = (devices or {}).get(request["dev_eui"], {})
    last_nonce = int(previous.get("dev_nonce", -1))
    verdict = verify_join_request(request, app_key, last_nonce)
    if not verdict["ok"]:
        if verdict["reason"] == "nonce":
            stats["replays"] += 1
        else:
            stats["refused"] += 1
        return _no(verdict["reason"])
    # 5. derive
    join_nonce = int(state.get("join_nonce", 0)) + 1
    if join_nonce > 0xFFFFFF:
        stats["refused"] += 1
        return _no("exhausted")
    keys = derive_session_keys(app_key, join_nonce, int(policy["net_id"], 16),
                               request["dev_nonce"])
    dev_addr = int(policy["dev_addr_base"]) + len(devices or {})
    if dev_addr > 0xFFFFFFFF:
        stats["refused"] += 1
        return _no("exhausted")
    # 6. answer
    accept = build_join_accept(
        join_nonce,
        int(policy["net_id"], 16),
        dev_addr,
        int(policy.get("dl_settings", 0)),
        int(policy.get("rx_delay", 1)),
        app_key,
        request["join_eui"],
        request["dev_nonce"],
        bytes(policy.get("channel_frequencies", b"")),
    )
    # 7. commit: only a fully successful join touches the device table and counters
    if devices is None:
        devices = {}
        state["devices"] = devices
    devices[request["dev_eui"]] = {
        "dev_addr": _hex(dev_addr.to_bytes(4, "little")[::-1]),
        "dev_nonce": request["dev_nonce"],
        "join_nonce": join_nonce,
        "nwk_skey": keys["nwk_skey"],
        "app_skey": keys["app_skey"],
    }
    state["join_nonce"] = join_nonce
    stats["joins"] += 1
    return {
        "ok": True,
        "reason": None,
        "dev_addr": devices[request["dev_eui"]]["dev_addr"],
        "accept": accept,
        "nwk_skey": keys["nwk_skey"],
        "app_skey": keys["app_skey"],
    }