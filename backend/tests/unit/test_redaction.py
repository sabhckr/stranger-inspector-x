from strangerx.core.redact import is_sensitive_key, redact_mapping, redact_url


def test_sensitive_key_words():
    for k in ("password", "accessToken", "x-api-key", "api_key", "session_id", "sid", "csrfToken",
              "client_secret", "ice-ufrag", "Authorization"):
        assert is_sensitive_key(k), k
    for k in ("authorized_by", "finding_id", "considered", "description", "tokenizer_version_x",
              "outside", "sessionsCount"):
        assert not is_sensitive_key(k), k


def test_redact_mapping_keeps_six_ids_and_nested():
    out = redact_mapping({"session_id": "bs_0193abcdef0123456789abcd", "token": "abc",
                          "nested": [{"password": "hunter2", "authorized_by": "owner"}]})
    assert out["session_id"] == "bs_0193abcdef0123456789abcd"
    assert out["token"].startswith("[REDACTED")
    assert out["nested"][0] == {"password": "[REDACTED:len=7]", "authorized_by": "owner"}


def test_redact_url():
    u = redact_url("https://user:pw@app.example/join?room=42&token=abc&jwt=x#frag")
    assert u == "https://app.example/join?room=42&token=[REDACTED]&jwt=[REDACTED]"
    assert redact_url("wss://sig.example/ws") == "wss://sig.example/ws"
