# freefirelike — API de Likes do Free Fire

## O que é?

É uma API que dá **like (curtida) no perfil de um jogador de Free Fire** usando só o UID dele.

Você manda o UID do jogador, a API procura o perfil dele e envia likes. Simples assim.

> Exemplo: você quer dar 100 likes no seu ID. Você chama a API com o seu UID, e ela usa 100 contas diferentes para curtir o seu perfil — 1 conta = 1 like.

## Para que serve?

- Dar likes no seu próprio perfil ou no de um amigo, sem precisar entrar no jogo com várias contas.
- Ver quantos likes um jogador tem agora, pelo UID.
- Usar em um site, bot ou painel: é só chamar a URL da API, não precisa instalar nada.

A API está no ar em: **https://likesdomarcus.vercel.app**

Versão atual do protocolo: **OB56** (cliente 1.135.1). O jogo está na OB56 desde 16 de dezembro de 2026.

## Como usar?

### 1. Ver se um jogador existe e quantos likes ele tem

```
GET https://likesdomarcus.vercel.app/player?uid=3197059560&server_name=BR
```

Resposta (os campos além de UID/nick/likes só aparecem se a Garena
devolver na consulta):

```json
{
  "PlayerNickname": "NICK",
  "UID": 3197059560,
  "Likes": 5432,
  "Level": 60,
  "EXP": 964636,
  "Region": "BR",
  "Rank": 211,
  "RankingPoints": 2541,
  "CSRank": 213,
  "CSRankingPoints": 261,
  "CreateAt": 1641537056,
  "CreateAtISO": "2022-01-07T06:30:56Z",
  "LastLoginAt": 1736104939,
  "LastLoginAtISO": "2025-01-05T19:22:19Z",
  "Guild": { "ClanID": 123456789, "ClanName": "GuildaX", "ClanLevel": 6, "MemberNum": 40 }
}
```

### 2. Enviar likes para um jogador

```
GET https://likesdomarcus.vercel.app/like?uid=3197059560&server_name=BR
```

Resposta:

```json
{
  "LikesGivenByAPI": 3,
  "LikesbeforeCommand": 5432,
  "LikesafterCommand": 5435,
  "PlayerNickname": "NICK",
  "UID": 3197059560,
  "status": 1
}
```

`status: 1` = algum like entrou. `status: 2` = nenhum like entrou.

### 3. Converter uma conta guest em token JWT

Se você tem uma conta guest do Free Fire (UID + senha criados no jogo), a API converte em token JWT válido para usar nos likes:

```
GET https://likesdomarcus.vercel.app/token?uid=123456789&password=SENHA_DA_CONTA
```

Resposta:

```json
{
  "token": "eyJhbGciOi...",
  "open_id": "123456",
  "lock_region": "BR",
  "server_url": "https://client.us.freefiremobile.com",
  "uid": 123456789
}
```

> **Limitação importante:** o `/token` só converte contas guest que **já existem**. Ele **não cria contas novas** — a Garena não permite criar conta guest por HTTP (o registro exige uma assinatura HMAC da MSDK, que não é pública). Para ter 100 tokens, é preciso 100 contas guest criadas no jogo (ou em emulador) e converter cada uma aqui.

### 4. Ver se a API está no ar

```
GET https://likesdomarcus.vercel.app/health
```

## Todos os endpoints

| Endpoint | O que faz |
| --- | --- |
| `GET /` | Mostra as informações da API |
| `GET /health` | Mostra se está no ar e quantos tokens há por região |
| `GET /player?uid=<UID>&server_name=BR` | Mostra apelido, UID e likes do jogador |
| `GET /like?uid=<UID>&server_name=BR` | Envia likes para o jogador |
| `GET /like?uid=<UID>&server_name=BR&count=100` | Envia likes, limitando a quantidade de tentativas |
| `GET /token?uid=<UID>&password=<SENHA>` | Converte UID+senha guest existente em JWT (não cria conta) |

Regiões (`server_name`): `BR`, `US`, `SAC`, `NA`, `IND`, `BD`.

## O que são os tokens? (importante)

Like de verdade só entra com **token JWT válido da Garena**.

- **1 token = 1 conta curtindo.** Com 3 tokens, no máximo 3 likes entram por vez. Com 100 tokens, até 100 likes.
- Mandar 1000 requisições com os mesmos tokens **não** cria 1000 likes.
- Tokens expiram. Token de tutorial ou de outro repositório quase certamente já expirou.
- Sem token válido, a API responde erro claro (HTTP 503), em vez de inventar um número.

### Como colocar os tokens

**Na Vercel (recomendado):** variável de ambiente

```
FF_TOKENS_BR=eyJhbGciOi...,eyJhbGciOi...
FF_TOKENS_IND=eyJhbGciOi...
FF_TOKENS_BD=eyJhbGciOi...
```

Para o endpoint `/token` funcionar, configure também:

```
FF_CLIENT_SECRET=<segredo compartilhado do cliente do jogo>
```

Ele não vai no código nem no repositório — só como variável de ambiente na Vercel. Sem ele, o `/token` responde 503.

**Local:** copie o exemplo e preencha com os seus tokens

```bash
cp tokens/token_br.json.example tokens/token_br.json
```

Formato — uma lista, um token por conta:

```json
[
  {"token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...", "uid": "1234567890"}
]
```

Arquivos por região:

| Região | Arquivo |
| --- | --- |
| IND | `tokens/token_ind.json` |
| BR, US, SAC, NA | `tokens/token_br.json` |
| BD e outras | `tokens/token_bd.json` |

> Nunca commite `tokens/token_*.json` com tokens reais. O `.gitignore` já bloqueia esses arquivos. Use só os **seus** tokens — nunca use tokens de terceiros.

## Estrutura do repositório

```
freefirelike/
├── app.py              # A API em si (Flask): /player, /like, /health
├── main.py             # Entrada da API na Vercel
├── api/index.py        # Entrada alternativa da API na Vercel
├── vercel.json         # Configuração do deploy na Vercel
├── requirements.txt    # Bibliotecas Python usadas
├── README.md           # Este arquivo — o que é e como usar
├── LICENSE             # Licença MIT
├── tokens/             # Exemplos de arquivos de token (sem token real)
│   ├── token_br.json.example
│   ├── token_ind.json.example
│   └── token_bd.json.example
└── tests/              # Testes do protocolo (sem precisar da Garena)
    ├── test_protocol.py
    └── conftest.py
```

## Rodar localmente

```bash
cd freefirelike
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
# http://127.0.0.1:5000/health
```

Testes (sem Garena, só o protocolo):

```bash
python -m pytest tests/ -q
```

## Deploy na Vercel

O `vercel.json` já está configurado. É só conectar este repositório no painel da Vercel e configurar as variáveis `FF_TOKENS_BR` / `FF_TOKENS_IND` / `FF_TOKENS_BD` em Settings > Environment Variables.

## Como funciona por dentro

- `player`: pede os dados do jogador (`GetPlayerPersonalShow`) e devolve apelido, UID e likes.
- `like`: envia o like (`LikeProfile`) e mede os likes **antes e depois** de verdade — não assume que deu certo.
- Os dados vão cifrados em AES-CBC, com os headers do cliente do jogo, como o jogo faria.

## Aviso

Projeto não oficial, sem relação com a Garena / Free Fire. Usar automação contra os servidores do jogo pode violar os termos do jogo e levar a bloqueio da conta usada nos tokens. Use por sua conta e risco, de preferência com contas descartáveis.

## Licença

MIT — veja o arquivo [LICENSE](LICENSE). Pode usar, copiar e modificar, mantendo o aviso da licença.
