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
    assert app.RELEASE_VERSION == "OB56"
    assert app.UNITY_VERSION == "2018.4.12f1"
    client = app.app.test_client()
    data = client.get("/health").get_json()
    assert data["release_version"] == "OB56"
    assert data["status"] == "ok"


def _varint(value):
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)

def _int_field(number, value):
    return _varint((number << 3) | 0) + _varint(value)

def _str_field(number, text):
    raw = text.encode("utf-8")
    return _varint((number << 3) | 2) + _varint(len(raw)) + raw

def _msg_field(number, payload):
    return _varint((number << 3) | 2) + _varint(len(payload)) + payload

def test_decode_info_expanded_fields():
    create_at = 1641537056       # 2022-01-07T06:30:56Z
    last_login = 1736104939      # 2025-01-05T19:22:19Z
    basic = b"".join([
        _int_field(1, 4899748638),        # account_id
        _str_field(3, "Test"),            # nickname
        _str_field(5, "BR"),              # region
        _int_field(6, 60),                # level
        _int_field(7, 964636),            # exp
        _str_field(13, "GuildaX"),        # clan_name
        _int_field(14, 211),              # rank BR
        _int_field(15, 2541),             # ranking_points BR
        _int_field(21, 5817),             # liked
        _int_field(24, last_login),       # last_login_at
        _int_field(30, 213),              # cs_rank
        _int_field(31, 261),              # cs_ranking_points
        _int_field(35, 320),              # max_rank
        _int_field(36, 317),              # cs_max_rank
        _int_field(44, create_at),        # create_at
        _int_field(54, 123456789),        # clan_id
    ])
    clan = b"".join([
        _int_field(1, 123456789),         # clan_id
        _str_field(2, "GuildaX"),         # clan_name
        _int_field(3, 111),               # captain_id
        _int_field(4, 6),                 # clan_level
        _int_field(6, 40),                # member_num
    ])
    info = _msg_field(1, basic) + _msg_field(6, clan)
    assert app.decode_info(info) == {
        "UID": 4899748638,
        "PlayerNickname": "Test",
        "Likes": 5817,
        "Level": 60,
        "EXP": 964636,
        "Rank": 211,
        "RankingPoints": 2541,
        "CSRank": 213,
        "CSRankingPoints": 261,
        "MaxRank": 320,
        "CSMaxRank": 317,
        "ClanID": 123456789,
        "Region": "BR",
        "ClanName": "GuildaX",
        "LastLoginAt": last_login,
        "LastLoginAtISO": "2025-01-05T19:22:19Z",
        "CreateAt": create_at,
        "CreateAtISO": "2022-01-07T06:30:56Z",
        "Guild": {
            "ClanID": 123456789,
            "CaptainID": 111,
            "ClanLevel": 6,
            "MemberNum": 40,
            "ClanName": "GuildaX",
        },
    }

def test_decode_info_missing_optional_fields_omitted():
    basic = _int_field(1, 123) + _str_field(3, "Solo") + _int_field(21, 5)
    result = app.decode_info(_msg_field(1, basic))
    assert result == {"UID": 123, "PlayerNickname": "Solo", "Likes": 5}

def test_decode_info_guild_fallback_from_basic():
    basic = b"".join([
        _int_field(1, 123),
        _str_field(3, "Solo"),
        _str_field(13, "GuildaY"),
        _int_field(54, 999),
    ])
    result = app.decode_info(_msg_field(1, basic))
    assert result["Guild"] == {"ClanID": 999, "ClanName": "GuildaY"}

def test_decode_info_implausible_timestamp_has_no_iso():
    basic = b"".join([
        _int_field(1, 123),
        _str_field(3, "Solo"),
        _int_field(24, 42),               # epoch absurdo
        _int_field(44, 1641537056000),    # create_at em ms
    ])
    result = app.decode_info(_msg_field(1, basic))
    assert result["LastLoginAt"] == 42
    assert "LastLoginAtISO" not in result
    assert result["CreateAtISO"] == "2022-01-07T06:30:56Z"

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
