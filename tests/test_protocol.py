import app

def test_encode_like():
    data = app.encode_like(123, "BR")
    # field1 varint 123, field2 "BR"
    assert data == b"\x08\x7b\x12\x02BR"

def test_encode_uid_query():
    assert app.encode_uid_query(123) == b"\x08\x7b\x10\x01"

def test_decode_info():
    basic = b"\x08\x7b\x1a\x04Test\xa8\x01\x05"
    info = b"\x0a" + bytes([len(basic)]) + basic
    assert app.decode_info(info) == {"UID": 123, "PlayerNickname": "Test", "Likes": 5}

def test_encrypt_decrypt_roundtrip():
    plain = app.encode_like(3197059560, "BR")
    enc = app.encrypt_message(plain)
    assert app.try_decrypt(bytes.fromhex(enc)) == plain

def test_no_tokens_by_default():
    assert app.load_tokens("BR") == []


def test_release_version_ob55():
    assert app.RELEASE_VERSION == "OB55"
    assert app.UNITY_VERSION == "2018.4.12f1"
    client = app.app.test_client()
    data = client.get("/health").get_json()
    assert data["release_version"] == "OB55"
    assert data["status"] == "ok"


def test_encode_login_req_roundtrip():
    plain = app.encode_login_req("123456", "tok_abc")
    assert app.try_decrypt(bytes.fromhex(app.encrypt_message(plain))) == plain


def test_token_requires_client_secret(monkeypatch):
    monkeypatch.delenv("FF_CLIENT_SECRET", raising=False)
    client = app.app.test_client()
    resp = client.get("/token?uid=123&password=abc")
    assert resp.status_code == 503
    assert "FF_CLIENT_SECRET" in resp.get_json()["hint"]


def test_token_invalid_params(monkeypatch):
    monkeypatch.setenv("FF_CLIENT_SECRET", "dummy")
    client = app.app.test_client()
    assert client.get("/token").status_code == 400
    assert client.get("/token?uid=abc&password=x").status_code == 400
    assert client.get("/token?uid=123").status_code == 400
