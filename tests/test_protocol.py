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
