"""Public acceptance tests for NTLM session security."""

from __future__ import annotations

import hashlib

import pytest

from ntlmsess import (
    STAGES,
    authenticate_check,
    challenge_check,
    check_signature,
    compile_policy,
    derive_key,
    negotiate_check,
    policy_result,
    profile,
    run_session,
)

TARGET = "HTTP/server.example.com"
NONCE = "0011223344556677"
BASE = "0123456789abcdef0123456789abcdef"
NT = "b" * 32
LM = "c" * 48
PAYLOAD = "GET /resource"


def key_for(nonce=NONCE, base=BASE):
    return hashlib.sha256("{}|{}".format(nonce, base).encode("ascii")).hexdigest()[:32]


KEY = key_for()


def mac_for(key=KEY, seq=5, payload=PAYLOAD):
    return hashlib.sha256("{}|{}|{}".format(key, seq, payload).encode("ascii")).hexdigest()[:32]


def policy(**over):
    raw = {
        "target": TARGET,
        "flags_required": ["NEGOTIATE_SIGN"],
        "max_lifetime": 600,
        "clock_skew": 2,
    }
    raw.update(over)
    return {"server": raw}


def flags(**over):
    raw = {"NEGOTIATE_SIGN": True, "NEGOTIATE_NTLM2_KEY": True}
    raw.update(over)
    return raw


def negotiate(**over):
    raw = {"flags": flags(), "domain": "EXAMPLE", "workstation": "WS01"}
    raw.update(over)
    return raw


def challenge(**over):
    raw = {
        "server_challenge": NONCE,
        "target_info": [{"id": 2, "value": "EXAMPLE"}, {"id": 0, "value": ""}],
        "timestamp": 1100,
    }
    raw.update(over)
    return raw


def authenticate(**over):
    raw = {
        "nt_response": NT,
        "lm_response": LM,
        "session_base_key": BASE,
        "flags": flags(),
        "signature": {"seq": 5, "mac": mac_for(), "payload": PAYLOAD},
    }
    raw.update(over)
    return raw


def request(**over):
    raw = {"target": TARGET, "lifetime": 1200}
    raw.update(over)
    return raw


def state(**over):
    raw = {"last_seq": 0}
    raw.update(over)
    return raw


def configured(**over):
    return compile_policy(policy(**over))


def negotiated(**over):
    return negotiate_check(configured(), negotiate(**over))


def challenged(now=1100, **over):
    return challenge_check(negotiated(), challenge(**over), now)


def authenticated(now=1100, **over):
    return authenticate_check(challenged(now), authenticate(**over))


def keyed(now=1100, **over):
    return derive_key(authenticated(now, **over))


def verified(now=1100, st=None, **over):
    return check_signature(keyed(now, **over), st or state())


def test_policy_and_required_flags():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["flags"] == ["NEGOTIATE_SIGN", "NEGOTIATE_SEAL", "NEGOTIATE_NTLM2_KEY"]
    assert front["lifetime"] == [60, 3600]
    assert compile_policy(policy())["state"] == "configured"

    missing = negotiate_check(configured(), negotiate(flags={"NEGOTIATE_NTLM2_KEY": True}))
    assert missing["state"] == "skipped" and missing["reason"] == "flags"


def test_target_info_needs_a_terminator():
    with pytest.raises(ValueError):
        challenged(target_info=[{"id": 2, "value": "EXAMPLE"}])
    assert challenged()["state"] == "challenged"


def test_lm_response_must_be_hex():
    with pytest.raises(ValueError):
        authenticated(lm_response="z" * 48)
    with pytest.raises(ValueError):
        authenticated(nt_response="b" * 31)
    assert authenticated()["state"] == "authenticated"


def test_sequence_must_strictly_increase():
    replay = check_signature(keyed(), {"last_seq": 5})
    assert replay["state"] == "skipped" and replay["reason"] == "sequence"
    assert check_signature(keyed(), {"last_seq": 4})["state"] == "verified"


def test_session_lifetime_is_capped():
    established = policy_result(verified(), configured(), request())
    assert established["state"] == "established" and established["stages"] == list(STAGES)
    assert established["lifetime"] == 600 and established["expires_at"] == 1700
    assert policy_result(verified(), configured(), request()) == established