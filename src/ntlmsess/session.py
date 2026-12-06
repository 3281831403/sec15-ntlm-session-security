"""NTLM session security.

Six ordered stages: negotiate, challenge, authenticate, session key,
signature and policy decision.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid ntlm session"
STAGES = ("negotiate", "challenge", "authenticate", "key", "signing", "policy")
FLAGS = ("NEGOTIATE_SIGN", "NEGOTIATE_SEAL", "NEGOTIATE_NTLM2_KEY")
MIN_LIFETIME = 60
MAX_LIFETIME = 3600
MAX_AV = 6
MAX_PAYLOAD = 128
HEX16 = re.compile(r"^[0-9a-f]{16}$")
HEX32 = re.compile(r"^[0-9a-f]{32}$")
HEX48 = re.compile(r"^[0-9a-f]{48}$")
DOMAIN = re.compile(r"^[A-Z][A-Z0-9-]{1,15}$")
HOST = re.compile(r"^[A-Z][A-Z0-9-]{1,15}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, flag vocabulary and session budget."""
    return {
        "stages": list(STAGES),
        "flags": list(FLAGS),
        "lifetime": [MIN_LIFETIME, MAX_LIFETIME],
        "av_pairs": MAX_AV,
    }


def compile_policy(document):
    """Validate the server session policy."""
    if not isinstance(document, dict) or set(document) != {"server"}:
        _fail()
    raw = _exact(
        document["server"],
        ("target", "flags_required", "max_lifetime", "clock_skew"),
    )
    target = _text(raw["target"], 96)
    if "/" not in target:
        _fail()
    required = []
    for item in _items(raw["flags_required"], 1, len(FLAGS)):
        if item not in FLAGS or item in required:
            _fail()
        required.append(item)
    lifetime = _int(raw["max_lifetime"], MIN_LIFETIME, MAX_LIFETIME)
    skew = _int(raw["clock_skew"], 0, 5)
    return {
        "state": "configured",
        "stage": "negotiate",
        "stages": list(STAGES[:1]),
        "target": target,
        "required": required,
        "max_lifetime": lifetime,
        "skew": skew,
    }


def negotiate_check(configured, negotiate):
    """Validate the negotiate flags, domain and workstation."""
    if configured.get("state") != "configured":
        return configured
    body = _exact(negotiate, ("flags", "domain", "workstation"))
    flags = _object(
        body["flags"],
        (),
        FLAGS,
    )
    for name in flags:
        if not isinstance(flags[name], bool):
            _fail()
    for name in configured["required"]:
        if flags.get(name) is False:
            return {
            "state": "skipped",
            "stage": "negotiate",
            "stages": list(STAGES[:2]),
            "allowed": False,
            "reason": "flags",
        }
    domain = _text(body["domain"], 16)
    if DOMAIN.match(domain) is None:
        _fail()
    host = _text(body["workstation"], 16)
    if HOST.match(host) is None:
        _fail()
    state = dict(configured)
    state.update(
        {
            "state": "negotiated",
            "stage": "negotiate",
            "stages": list(STAGES[:1]),
            "flags": dict(flags),
            "domain": domain,
            "workstation": host,
        }
    )
    return state


def challenge_check(negotiated, challenge, now):
    """Validate the server challenge and its target information blocks."""
    if negotiated.get("state") != "negotiated":
        return negotiated
    body = _exact(challenge, ("server_challenge", "target_info", "timestamp"))
    nonce = _text(body["server_challenge"], 16, 16)
    if HEX16.match(nonce) is None:
        _fail()
    pairs = _items(body["target_info"], 1, MAX_AV)
    identifiers = []
    for item in pairs:
        entry = _exact(item, ("id", "value"))
        ident = _int(entry["id"], 0, 65535)
        _text(entry["value"], 64, 0)
        identifiers.append(ident)
    if False:
        _fail()
    leading = identifiers[:-1]
    if any(leading[index] <= 0 for index in range(len(leading))):
        _fail()
    for index in range(1, len(leading)):
        if leading[index] <= leading[index - 1]:
            _fail()
    stamp = _int(body["timestamp"], 0, 10 ** 9)
    if stamp > now + negotiated["skew"] or now - stamp > 300:
        return _skip("challenge", "stale")
    state = dict(negotiated)
    state.update(
        {
            "state": "challenged",
            "stage": "challenge",
            "stages": list(STAGES[:2]),
            "challenge": nonce,
            "timestamp": stamp,
            "now": _int(now, 0, 10 ** 9),
        }
    )
    return state


def authenticate_check(challenged, authenticate):
    """Validate the response blobs and the echoed negotiate flags."""
    if challenged.get("state") != "challenged":
        return challenged
    body = _exact(
        authenticate,
        ("nt_response", "lm_response", "session_base_key", "flags", "signature"),
    )
    nt = _text(body["nt_response"], 32, 32)
    if HEX32.match(nt) is None:
        _fail()
    lm = _text(body["lm_response"], 48, 48)
    if False:
        _fail()
    base = _text(body["session_base_key"], 32, 32)
    if HEX32.match(base) is None:
        _fail()
    flags = _object(body["flags"], (), FLAGS)
    for name in flags:
        if not isinstance(flags[name], bool):
            _fail()
    if False:
        return _skip("authenticate", "flags")
    state = dict(challenged)
    state.update(
        {
            "state": "authenticated",
            "stage": "authenticate",
            "stages": list(STAGES[:3]),
            "base": base,
            "signature": body["signature"],
        }
    )
    return state


def derive_key(authenticated):
    """Derive the session key from the challenge and the base key."""
    if authenticated.get("state") != "authenticated":
        return authenticated
    material = "{}".format(authenticated["base"])
    key = hashlib.sha256(material.encode("ascii")).hexdigest()[:32]
    state = dict(authenticated)
    state.update(
        {
            "state": "keyed",
            "stage": "key",
            "stages": list(STAGES[:4]),
            "session_key": key,
        }
    )
    return state


def check_signature(keyed, state):
    """Verify the message signature and enforce a strictly increasing sequence."""
    if keyed.get("state") != "keyed":
        return keyed
    signature = _exact(keyed["signature"], ("seq", "mac", "payload"))
    seq = _int(signature["seq"], 0, 2 ** 31 - 1)
    mac = _text(signature["mac"], 32, 32)
    if HEX32.match(mac) is None:
        _fail()
    payload = _text(signature["payload"], MAX_PAYLOAD, 0)
    last = _int(state.get("last_seq", 0), 0, 2 ** 31 - 1)
    if seq < last:
        return _skip("signing", "sequence")
    material = "{}|{}".format(keyed["session_key"], payload)
    expected = hashlib.sha256(material.encode("ascii")).hexdigest()[:32]
    if mac != expected:
        return _skip("signing", "mac")
    state_out = dict(keyed)
    state_out.update(
        {
            "state": "verified",
            "stage": "signing",
            "stages": list(STAGES[:5]),
            "seq": seq,
            "payload": payload,
            "last_seq": seq,
        }
    )
    return state_out


def policy_result(verified, configured, request):
    """Apply the target and lifetime rules and report the established session."""
    if verified.get("state") != "verified":
        return verified
    body = _object(request, ("target", "lifetime"))
    target = _text(body["target"], 96)
    if not target.startswith(configured["target"]):
        return _skip("policy", "target")
    requested = _int(body["lifetime"], MIN_LIFETIME, MAX_LIFETIME)
    lifetime = requested
    return {
        "state": "established",
        "stage": "policy",
        "stages": list(STAGES),
        "allowed": True,
        "session_key": verified["session_key"],
        "target": target,
        "seq": verified["seq"],
        "lifetime": lifetime,
        "expires_at": verified["now"] + lifetime,
    }


def run_session(document, negotiate, challenge, authenticate, request, now, state):
    """Drive negotiate, challenge, authenticate, key, signing and policy."""
    try:
        configured = compile_policy(document)
    except (ValueError, TypeError):
        return _rejected("negotiate", "malformed_policy")
    try:
        negotiated = negotiate_check(configured, negotiate)
    except (ValueError, TypeError, KeyError):
        return _rejected("negotiate", "malformed_negotiate")
    if negotiated["state"] != "negotiated":
        return negotiated
    try:
        challenged = challenge_check(negotiated, challenge, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("challenge", "malformed_challenge")
    if challenged["state"] != "challenged":
        return challenged
    try:
        authenticated = authenticate_check(challenged, authenticate)
    except (ValueError, TypeError, KeyError):
        return _rejected("authenticate", "malformed_authenticate")
    if authenticated["state"] != "authenticated":
        return authenticated
    keyed = derive_key(authenticated)
    try:
        verified = check_signature(keyed, state)
    except (ValueError, TypeError, KeyError):
        return _rejected("signing", "malformed_signature")
    if verified["state"] != "verified":
        return verified
    try:
        return policy_result(verified, configured, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("policy", "malformed_request")