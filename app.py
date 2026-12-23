"""
Free Fire Like API — implementação limpa, feita do zero.

O que ela faz (igual à ideia do projeto de referência):
  GET /player?uid=<UID>&server_name=BR
      Consulta o perfil no Garena (GetPlayerPersonalShow) e devolve
      apelido, UID, likes e os campos públicos que vierem na
      resposta: criação da conta, último login, nível, EXP, região,
      rank/pontos BR e CS e guilda.

  GET /like?uid=<UID>&server_name=BR[&count=1000]
      Consulta os likes antes, envia likes para o UID
      (LikeProfile) e consulta de novo, devolvendo a diferença real.

  GET /token?uid=<UID>&password=<SENHA>
      Converte um par UID+senha de conta guest que JÁ EXISTE em
      um JWT válido (token/grant da Garena + MajorLogin).
      Não cria contas novas — a Garena não permite criar conta
      guest por HTTP (o registro exige assinatura HMAC da MSDK,
      que não é pública). Precisa da variável FF_CLIENT_SECRET
      configurada (segredo compartilhado público do cliente do
      jogo, presente em vários repositórios públicos).

Como funciona por baixo:
  - As mensagens para a Garena são protobuf no formato binário
    (like: uid=1/int64, region=2/string;
     consulta: saturn_=1/int64, garena=2/int64;
     resposta: Info{ AccountInfo=1/BasicInfo{ UID=1, PlayerNickname=3, Likes=21 } })
  - O payload é cifrado em AES-CBC com a chave/IV públicas do
    protocolo do cliente Free Fire e enviado como hexadecimal.
  - A autenticação é um JWT Bearer de uma conta Free Fire válida.

PONTO IMPORTANTE — sem mágica:
  Likes reais só acontecem com tokens JWT válidos da Garena.
  Um token = uma conta que pode curtir o alvo. Tokens expiram e
  precisam ser renovados. Sem token válido, a Garena responde
  erro e a API devolve isso de forma explícita — ela não inventa
  likes. Coloque os SEUS tokens em tokens/token_br.json (ou nas
  variáveis de ambiente FF_TOKENS_BR / FF_TOKENS_IND / FF_TOKENS_BD).
  Nunca commite tokens reais: veja tokens/*.example.json e .gitignore.
"""

import asyncio
import binascii
import json
import os
from datetime import datetime, timezone

import aiohttp
import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from flask import Flask, jsonify, request

# ---------------------------------------------------------------------------
# Protocolo (constantes públicas do cliente Free Fire)
# ---------------------------------------------------------------------------
MAIN_KEY = b"Yg&tc%DEuh6%Zc^8"
MAIN_IV = b"6oyZDr22E3ychjM%"

RELEASE_VERSION = os.environ.get("FF_RELEASE_VERSION", "OB56")
UNITY_VERSION = os.environ.get("FF_UNITY_VERSION", "2018.4.12f1")
CLIENT_VERSION = os.environ.get("FF_CLIENT_VERSION", "1.135.1")
USER_AGENT = os.environ.get(
    "FF_USER_AGENT",
    "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
)

# Conversão guest UID+senha -> JWT (contas que já existem)
GUEST_CLIENT_ID = "100067"
TOKEN_GRANT_HOSTS = [
    "https://100067.connect.garena.com",
    "https://ffmconnect.live.gop.garenanow.com",
]
# MajorLogin: hosts usados pelo código público atual (OB55). São
# proxies de terceiros, não domínios da Garena — a Garena não
# publica um host MajorLogin direto. Tentamos em ordem.
MAJOR_LOGIN_HOSTS = [
    "https://loginbp.ppmainecoonghj.com",
    "https://loginbp.ggblueshark.com",
    "https://loginbp.ggpolarbear.com",
]

SERVERS = {
    "IND": "https://client.ind.freefiremobile.com",
    "BR": "https://client.us.freefiremobile.com",
    "US": "https://client.us.freefiremobile.com",
    "SAC": "https://client.us.freefiremobile.com",
    "NA": "https://client.us.freefiremobile.com",
}
DEFAULT_SERVER = "https://clientbp.ggblueshark.com"

TOKEN_FILES = {
    "IND": "token_ind.json",
    "BR": "token_br.json",
    "US": "token_br.json",
    "SAC": "token_br.json",
    "NA": "token_br.json",
}
DEFAULT_TOKEN_FILE = "token_bd.json"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TOKENS_DIR = os.path.join(BASE_DIR, "tokens")

app = Flask(__name__)


# ---------------------------------------------------------------------------
# Protobuf — codificação/decodificação manual (sem arquivos gerados)
# ---------------------------------------------------------------------------
def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _tag(field_number: int, wire_type: int) -> bytes:
    return _varint((field_number << 3) | wire_type)


def encode_like(uid: int, region: str) -> bytes:
    """like { int64 uid = 1; string region = 2; }"""
    region_bytes = region.encode("utf-8")
    return (
        _tag(1, 0) + _varint(uid)
        + _tag(2, 2) + _varint(len(region_bytes)) + region_bytes
    )


def encode_uid_query(uid: int) -> bytes:
    """uid_generator { int64 saturn_ = 1; int64 garena = 2; }"""
    return _tag(1, 0) + _varint(uid) + _tag(2, 0) + _varint(1)


def _read_varint(data: bytes, pos: int):
    result = 0
    shift = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
    raise ValueError("varint incompleto")


def parse_protobuf(data: bytes) -> dict:
    """Parser genérico: {nº do campo: [(wire_type, valor), ...]}."""
    fields = {}
    pos = 0
    while pos < len(data):
        tag, pos = _read_varint(data, pos)
        field_number, wire_type = tag >> 3, tag & 0x07
        if wire_type == 0:
            value, pos = _read_varint(data, pos)
        elif wire_type == 2:
            length, pos = _read_varint(data, pos)
            value = data[pos:pos + length]
            pos += length
        elif wire_type == 5:
            value = data[pos:pos + 4]
            pos += 4
        elif wire_type == 1:
            value = data[pos:pos + 8]
            pos += 8
        else:
            raise ValueError(f"wire_type {wire_type} não suportado")
        fields.setdefault(field_number, []).append((wire_type, value))
    return fields


def _int_field(fields: dict, number: int):
    """Primeiro valor varint do campo, ou None se ausente/tipo errado."""
    for wire_type, value in fields.get(number, []):
        if wire_type == 0 and isinstance(value, int):
            return value
    return None


def _str_field(fields: dict, number: int):
    """Primeiro valor string UTF-8 do campo, ou None se ausente/inválido."""
    for wire_type, value in fields.get(number, []):
        if wire_type == 2 and isinstance(value, (bytes, bytearray)):
            try:
                return bytes(value).decode("utf-8")
            except UnicodeDecodeError:
                return None
    return None


def _epoch_iso(value):
    """ISO-8601 UTC para epoch plausível (segundos ou ms), senão None.

    Janela generosa (2010–2100) só para não formatar lixo como data;
    o valor bruto continua sendo devolvido no campo *_at.
    """
    if not isinstance(value, int) or value <= 0:
        return None
    seconds = value / 1000 if value >= 10**12 else value
    if not (1_262_304_000 <= seconds <= 4_102_444_800):  # 2010-01-01 .. 2100-01-01 UTC
        return None
    return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat().replace("+00:00", "Z")


# Números de campo do AccountInfoBasic (schema público
# AccountPersonalShow.proto) e do ClanInfoBasic no nível superior.
# Só fatos do protocolo; a decodificação é a nossa, genérica.
_BASIC_INT_FIELDS = {
    6: "Level",
    7: "EXP",
    14: "Rank",               # rank BR
    15: "RankingPoints",      # pontos BR
    30: "CSRank",
    31: "CSRankingPoints",
    35: "MaxRank",
    36: "CSMaxRank",
    54: "ClanID",
}
_BASIC_STR_FIELDS = {
    5: "Region",
    13: "ClanName",
}
_BASIC_TIME_FIELDS = {
    24: "LastLoginAt",        # last_login_at (epoch)
    44: "CreateAt",           # create_at (epoch)
}
_CLAN_INT_FIELDS = {
    1: "ClanID",
    3: "CaptainID",
    4: "ClanLevel",
    5: "Capacity",
    6: "MemberNum",
    7: "HonorPoint",
}


def decode_info(data: bytes):
    """AccountPersonalShowInfo { AccountInfoBasic basic_info = 1;
                                 ClanInfoBasic clan_basic_info = 6; }

    AccountInfoBasic: account_id=1, nickname=3, region=5, level=6,
    exp=7, clan_name=13, rank=14, ranking_points=15, liked=21,
    last_login_at=24, cs_rank=30, cs_ranking_points=31, max_rank=35,
    cs_max_rank=36, create_at=44, clan_id=54.

    UID/PlayerNickname/Likes sempre presentes (compatibilidade).
    Campos opcionais só entram se vierem na resposta — nada é inventado.
    Timestamps ganham um irmão *_iso quando o epoch é plausível.
    """
    try:
        top = parse_protobuf(data)
        account_raw = top.get(1, [(None, None)])[0][1]
        if not isinstance(account_raw, (bytes, bytearray)):
            return None
        info = parse_protobuf(bytes(account_raw))
        uid = _int_field(info, 1)
        if not uid:
            return None
        result = {
            "UID": int(uid),
            "PlayerNickname": _str_field(info, 3) or "",
            "Likes": int(_int_field(info, 21) or 0),
        }
        for number, name in _BASIC_INT_FIELDS.items():
            value = _int_field(info, number)
            if value is not None:
                result[name] = int(value)
        for number, name in _BASIC_STR_FIELDS.items():
            value = _str_field(info, number)
            if value:
                result[name] = value
        for number, name in _BASIC_TIME_FIELDS.items():
            value = _int_field(info, number)
            if value:
                result[name] = int(value)
                iso = _epoch_iso(value)
                if iso:
                    result[name + "ISO"] = iso

        guild = {}
        clan_raw = top.get(6, [(None, None)])[0][1]
        if isinstance(clan_raw, (bytes, bytearray)) and clan_raw:
            try:
                clan = parse_protobuf(bytes(clan_raw))
            except Exception:
                clan = {}
            for number, name in _CLAN_INT_FIELDS.items():
                value = _int_field(clan, number)
                if value is not None:
                    guild[name] = int(value)
            clan_name = _str_field(clan, 2)
            if clan_name:
                guild["ClanName"] = clan_name
        # Sem clan_basic_info, aproveita clan_id/clan_name do basic_info.
        if not guild:
            if result.get("ClanID"):
                guild["ClanID"] = result["ClanID"]
            if result.get("ClanName"):
                guild["ClanName"] = result["ClanName"]
        if guild:
            result["Guild"] = guild
        return result
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Criptografia AES-CBC (payload de ida; resposta pode vir cifrada ou não)
# ---------------------------------------------------------------------------
def encrypt_message(plaintext: bytes) -> str:
    cipher = AES.new(MAIN_KEY, AES.MODE_CBC, MAIN_IV)
    return binascii.hexlify(cipher.encrypt(pad(plaintext, AES.block_size))).decode()


def try_decrypt(data: bytes):
    try:
        cipher = AES.new(MAIN_KEY, AES.MODE_CBC, MAIN_IV)
        return unpad(cipher.decrypt(data), AES.block_size)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Tokens
# ---------------------------------------------------------------------------
def _tokens_from_value(value):
    tokens = []
    if isinstance(value, str):
        value = value.strip()
        if not value:
            return tokens
        if value.startswith("["):
            try:
                value = json.loads(value)
            except Exception:
                value = [value]
        else:
            value = [v.strip() for v in value.split(",") if v.strip()]
    if isinstance(value, dict):
        value = value.get("tokens") or value.get("token") or []
        if isinstance(value, str):
            value = [value]
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                token = item.get("token") or item.get("jwt") or item.get("access_token")
            else:
                token = item
            if token and isinstance(token, str):
                token = token.strip()
                if token.lower().startswith("bearer "):
                    token = token[7:].strip()
                # ignora placeholders de exemplo
                if token and "SEU_TOKEN" not in token and "EXEMPLO" not in token:
                    tokens.append(token)
    return tokens


def load_tokens(region: str):
    """Carrega tokens da região: 1º variável de ambiente, depois arquivo."""
    region = (region or "").upper()
    tokens = []

    for env_name in (f"FF_TOKENS_{region}", f"FF_TOKEN_{region}", "FF_TOKENS"):
        if os.environ.get(env_name):
            tokens.extend(_tokens_from_value(os.environ[env_name]))

    filename = TOKEN_FILES.get(region, DEFAULT_TOKEN_FILE)
    path = os.path.join(TOKENS_DIR, filename)
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                tokens.extend(_tokens_from_value(json.load(f)))
        except Exception:
            pass

    seen, unique = set(), []
    for t in tokens:
        if t not in seen:
            seen.add(t)
            unique.append(t)
    return unique


def server_for(region: str) -> str:
    return SERVERS.get((region or "").upper(), DEFAULT_SERVER)


def headers_for(token: str) -> dict:
    return {
        "User-Agent": USER_AGENT,
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/x-www-form-urlencoded",
        "Expect": "100-continue",
        "X-Unity-Version": UNITY_VERSION,
        "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
    }


def _major_login_headers() -> dict:
    return {
        "User-Agent": USER_AGENT,
        "Content-Type": "application/octet-stream",
        "Expect": "100-continue",
        "X-Unity-Version": UNITY_VERSION,
        "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
    }


def _collect_strings(fields: dict, out: list):
    """Coleta recursivamente todos os valores string de um protobuf."""
    for values in fields.values():
        for wire_type, value in values:
            if wire_type == 2 and isinstance(value, (bytes, bytearray)):
                try:
                    text = bytes(value).decode("utf-8")
                except Exception:
                    continue
                if text:
                    out.append(text)
                try:
                    _collect_strings(parse_protobuf(bytes(value)), out)
                except Exception:
                    pass


def extract_jwt_from_login_res(data: bytes):
    """Extrai (token, lock_region, server_url) de uma resposta MajorLogin.

    A resposta pode vir cifrada (AES) ou não, e em protobuf ou JSON.
    O JWT é o valor que começa com 'eyJ'; procuramos em todos os
    campos string do protobuf, sem depender do número do campo.
    """
    candidates = [data]
    decrypted = try_decrypt(data)
    if decrypted:
        candidates.append(decrypted)
    for blob in candidates:
        try:
            parsed = json.loads(blob.decode("utf-8"))
            if isinstance(parsed, dict):
                token = parsed.get("token") or parsed.get("jwt")
                if token:
                    return token, parsed.get("lockRegion"), parsed.get("serverUrl")
        except Exception:
            pass
        try:
            fields = parse_protobuf(blob)
        except Exception:
            continue
        strings = []
        _collect_strings(fields, strings)
        token = next((s for s in strings if s.startswith("eyJ")), None)
        if token:
            server_url = next((s for s in strings if s.startswith("http")), None)
            lock_region = next(
                (s for s in strings if s != token and s != server_url and len(s) <= 4 and s.isalpha()),
                None,
            )
            return token, lock_region, server_url
    return None, None, None


def guest_access_token(uid: int, password: str, client_secret: str):
    """token/grant da Garena: UID+senha guest -> (access_token, open_id).

    Devolve (access_token, open_id, erro_ou_None).
    """
    payload = {
        "uid": str(uid),
        "password": password,
        "response_type": "token",
        "client_type": "2",
        "client_secret": client_secret,
        "client_id": GUEST_CLIENT_ID,
    }
    headers = {
        "User-Agent": USER_AGENT,
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    last_error = "sem resposta da Garena"
    for host in TOKEN_GRANT_HOSTS:
        try:
            resp = requests.post(
                f"{host}/oauth/guest/token/grant",
                data=payload,
                headers=headers,
                timeout=20,
            )
        except Exception as exc:
            last_error = f"falha de rede em token/grant ({host}): {exc}"
            continue
        if resp.status_code != 200:
            last_error = f"Garena retornou HTTP {resp.status_code} em token/grant"
            continue
        try:
            data = resp.json()
        except Exception:
            last_error = "resposta da Garena em token/grant não é JSON"
            continue
        if isinstance(data, dict) and data.get("access_token") and data.get("open_id"):
            return data["access_token"], data["open_id"], None
        err = (data.get("error") if isinstance(data, dict) else None) or "credenciais guest inválidas"
        last_error = f"token/grant recusado pela Garena: {err}"
    return None, None, last_error


def encode_login_req(open_id: str, access_token: str) -> bytes:
    """LoginReq { open_id, open_id_type='4', login_token, orign_platform_type='4' }.

    Payload de 4 campos usado pelo código público (kaifcodec/OB50).
    Na OB55 o MajorLogin completo tem ~100 campos, então este
    payload simples pode ser recusado — o erro da Garena é devolvido
    sem inventar token.
    """
    return json.dumps({
        "open_id": open_id,
        "open_id_type": "4",
        "login_token": access_token,
        "orign_platform_type": "4",
    }).encode("utf-8")


def major_login(open_id: str, access_token: str):
    """MajorLogin: (access_token, open_id) -> JWT do jogo.

    Devolve (token, lock_region, server_url, erro_ou_None).
    """
    payload = bytes.fromhex(encrypt_message(encode_login_req(open_id, access_token)))
    last_error = "sem resposta do MajorLogin"
    for host in MAJOR_LOGIN_HOSTS:
        try:
            resp = requests.post(
                f"{host}/MajorLogin",
                data=payload,
                headers=_major_login_headers(),
                timeout=20,
            )
        except Exception as exc:
            last_error = f"falha de rede em MajorLogin ({host}): {exc}"
            continue
        if resp.status_code != 200:
            last_error = f"MajorLogin retornou HTTP {resp.status_code} ({host})"
            continue
        token, lock_region, server_url = extract_jwt_from_login_res(resp.content)
        if token and token != "0":
            return token, lock_region, server_url, None
        last_error = f"MajorLogin ({host}) não devolveu JWT (payload recusado ou protocolo mudou)"
    return None, None, None, last_error


def guest_to_jwt(uid: int, password: str, client_secret: str):
    """Converte UID+senha guest existente em JWT. Devolve (dict, erro)."""
    access_token, open_id, error = guest_access_token(uid, password, client_secret)
    if error:
        return None, {"step": "token_grant", "error": error}
    token, lock_region, server_url, error = major_login(open_id, access_token)
    if error:
        return None, {"step": "major_login", "error": error}
    return {
        "token": token,
        "open_id": open_id,
        "lock_region": lock_region,
        "server_url": server_url,
    }, None


# ---------------------------------------------------------------------------
# Comunicação com a Garena
# ---------------------------------------------------------------------------
def get_player_info(uid: int, region: str, token: str):
    """Consulta GetPlayerPersonalShow. Devolve (info_dict, erro_ou_None)."""
    url = f"{server_for(region)}/GetPlayerPersonalShow"
    payload = bytes.fromhex(encrypt_message(encode_uid_query(uid)))
    try:
        resp = requests.post(url, data=payload, headers=headers_for(token), timeout=20)
    except Exception as exc:
        return None, f"falha de rede ao falar com a Garena: {exc}"
    if resp.status_code != 200:
        return None, f"Garena retornou HTTP {resp.status_code} em GetPlayerPersonalShow"
    info = decode_info(resp.content)
    if info is None:
        decrypted = try_decrypt(resp.content)
        if decrypted:
            info = decode_info(decrypted)
    if info is None:
        return None, "não consegui decodificar a resposta da Garena (token inválido/expirado ou protocolo mudou)"
    return info, None


async def _send_one(session, url, payload, token):
    try:
        async with session.post(url, data=payload, headers=headers_for(token), timeout=aiohttp.ClientTimeout(total=20)) as resp:
            return resp.status
    except Exception:
        return 0


async def send_likes(uid: int, region: str, tokens, count: int):
    url = f"{server_for(region)}/LikeProfile"
    payload = bytes.fromhex(encrypt_message(encode_like(uid, region)))
    semaphore = asyncio.Semaphore(25)
    async with aiohttp.ClientSession() as session:
        async def one(i):
            async with semaphore:
                return await _send_one(session, url, payload, tokens[i % len(tokens)])
        statuses = await asyncio.gather(*[one(i) for i in range(count)])
    ok = sum(1 for s in statuses if s == 200)
    return {"requests_sent": count, "http_200": ok, "tokens_used": len(tokens)}


# ---------------------------------------------------------------------------
# Rotas
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return jsonify({
        "name": "free-fire-like-api",
        "status": "ok",
        "endpoints": {
            "player": "/player?uid=<UID>&server_name=BR",
            "like": "/like?uid=<UID>&server_name=BR&count=1000",
            "token": "/token?uid=<UID>&password=<SENHA>",
            "health": "/health",
        },
        "regions": ["IND", "BR", "US", "SAC", "NA", "BD"],
    })


@app.route("/health")
def health():
    return jsonify({
        "status": "ok",
        "release_version": RELEASE_VERSION,
        "client_version": CLIENT_VERSION,
        "unity_version": UNITY_VERSION,
        "token_endpoint": "configurado" if os.environ.get("FF_CLIENT_SECRET") else "sem FF_CLIENT_SECRET",
        "tokens_loaded": {
            region: len(load_tokens(region))
            for region in ["IND", "BR", "US", "SAC", "NA", "BD"]
        },
    })


def _parse_params():
    uid_raw = request.args.get("uid", "").strip()
    region = (request.args.get("server_name") or request.args.get("region") or "BR").strip().upper()
    if not uid_raw or not uid_raw.isdigit():
        return None, None, (jsonify({"error": "parâmetro 'uid' é obrigatório e deve ser numérico"}), 400)
    return int(uid_raw), region, None


@app.route("/token", methods=["GET", "POST"])
def token():
    """Converte UID+senha de conta guest EXISTENTE em JWT.

    Não cria contas novas. A senha nunca é devolvida na resposta
    nem guardada. O segredo do cliente vem só da variável de
    ambiente FF_CLIENT_SECRET.
    """
    uid_raw = (
        request.args.get("uid", "")
        or request.form.get("uid", "")
        or (request.get_json(silent=True) or {}).get("uid", "")
    )
    password = (
        request.args.get("password", "")
        or request.form.get("password", "")
        or (request.get_json(silent=True) or {}).get("password", "")
    )
    uid_raw = str(uid_raw).strip()
    password = str(password).strip()
    if not uid_raw or not uid_raw.isdigit():
        return jsonify({"error": "parâmetro 'uid' é obrigatório e deve ser numérico"}), 400
    if not password:
        return jsonify({"error": "parâmetro 'password' é obrigatório"}), 400
    client_secret = os.environ.get("FF_CLIENT_SECRET", "").strip()
    if not client_secret:
        return jsonify({
            "error": "conversão de guest em JWT não configurada",
            "hint": "configure a variável FF_CLIENT_SECRET na Vercel (segredo compartilhado do cliente do jogo)",
        }), 503
    result, error = guest_to_jwt(int(uid_raw), password, client_secret)
    if error:
        return jsonify(error), 502
    result = dict(result)
    result["uid"] = int(uid_raw)
    return jsonify(result)


@app.route("/player")
def player():
    uid, region, err = _parse_params()
    if err:
        return err
    tokens = load_tokens(region)
    if not tokens:
        return jsonify({
            "error": "nenhum token válido para essa região",
            "hint": f"adicione seus tokens em tokens/{TOKEN_FILES.get(region, DEFAULT_TOKEN_FILE)} ou na variável FF_TOKENS_{region}",
        }), 503
    info, error = get_player_info(uid, region, tokens[0])
    if info is None:
        return jsonify({"error": error or "falha ao consultar o jogador"}), 502
    return jsonify(info)


@app.route("/like")
def like():
    uid, region, err = _parse_params()
    if err:
        return err
    try:
        count = int(request.args.get("count", "1000"))
    except ValueError:
        return jsonify({"error": "parâmetro 'count' deve ser numérico"}), 400
    count = max(1, min(count, 1000))

    tokens = load_tokens(region)
    if not tokens:
        return jsonify({
            "error": "nenhum token válido para essa região",
            "hint": f"adicione seus tokens em tokens/{TOKEN_FILES.get(region, DEFAULT_TOKEN_FILE)} ou na variável FF_TOKENS_{region}",
        }), 503

    before, error = get_player_info(uid, region, tokens[0])
    if before is None:
        return jsonify({"error": error or "falha ao consultar o jogador antes dos likes"}), 502

    sent = asyncio.run(send_likes(uid, region, tokens, count))

    after, error = get_player_info(uid, region, tokens[0])
    if after is None:
        return jsonify({
            "error": error or "falha ao consultar o jogador depois dos likes",
            "LikesbeforeCommand": before["Likes"],
            "PlayerNickname": before["PlayerNickname"],
            "UID": before["UID"],
        }), 502

    given = after["Likes"] - before["Likes"]
    return jsonify({
        "LikesGivenByAPI": given,
        "LikesbeforeCommand": before["Likes"],
        "LikesafterCommand": after["Likes"],
        "PlayerNickname": after["PlayerNickname"],
        "UID": after["UID"],
        "status": 1 if given != 0 else 2,
        "requests_sent": sent["requests_sent"],
        "http_200": sent["http_200"],
        "tokens_used": sent["tokens_used"],
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))

