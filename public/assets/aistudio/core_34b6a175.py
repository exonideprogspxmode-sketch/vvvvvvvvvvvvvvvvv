import os, time, random, json, socket, asyncio, threading, binascii, re, uuid
import httpx
from datetime import datetime
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from protobuf_decoder.protobuf_decoder import Parser

BRAND = "EXONIDE PRO"
BRAND_TAG = "[i][b][c][FF4500]E[FF6600]X[FF8800]O[FFAA00]N[FFCC00]I[FFEE00]D[FFFF00]E [FF0000]P[FF2200]R[FF4400]O[c]"
TELEGRAM = "@XiZYELFI"

AES_KEY_STATIC = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
AES_IV_STATIC = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

REGION_LANG = {
    'BD': 'bn', 'IND': 'hi', 'PK': 'ur', 'SG': 'en', 'ID': 'id',
    'ME': 'ar', 'VN': 'vi', 'TW': 'zh', 'CIS': 'ru', 'TH': 'th',
    'EU': 'en', 'US': 'en', 'SAC': 'es', 'LK': 'en', 'BR': 'pt'
}

DEFAULT_HEADERS = {
    'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
    'Connection': 'Keep-Alive',
    'Accept-Encoding': 'gzip',
    'Content-Type': 'application/x-www-form-urlencoded',
    'Expect': '100-continue',
    'X-Unity-Version': '2018.4.12f1',
    'X-GA-SV': '1789535859',
    'X-GA': 'v1 1',
    'ReleaseVersion': 'OB55'
}

BUNDLE_MAP = {
    "1": 914000002, "2": 914000003, "3": 914038001, "4": 914039001,
    "5": 914042001, "6": 914044001, "7": 914047001, "8": 914047002,
    "9": 914048001, "10": 914050001, "11": 914051001,
}

COLORS = [
    "[00FF00][b][c]", "[FFDD00][b][c]", "[FF4500][b][c]", "[FF0000][b][c]",
    "[0000FF][b][c]", "[FFA500][b][c]", "[DF07F8][b][c]", "[11EAFD][b][c]",
    "[FFD700][b][c]", "[9370DB][b][c]", "[FF69B4][b][c]", "[00BFFF][b][c]",
    "[32CD32][b][c]", "[8A2BE2][b][c]", "[1E90FF][b][c]", "[00FA9A][b][c]",
]

BANNERS = [
    902000306, 902000305, 902000017, 902000011, 902000091,
    902000207, 902050001, 902050002, 902050003, 902050004,
]

def rnd_color():
    return random.choice(COLORS)

def rnd_banner():
    return random.choice(BANNERS)

def enc_aes(hx, k, v):
    return AES.new(k, AES.MODE_CBC, v).encrypt(pad(bytes.fromhex(hx), 16)).hex()

def dec_aes(hx, k, v):
    return unpad(AES.new(k, AES.MODE_CBC, v).decrypt(bytes.fromhex(hx)), 16).hex()

def enc_varint(n):
    if n < 0:
        return b''
    h = []
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            b |= 0x80
        h.append(b)
        if not n:
            break
    return bytes(h)

def enc_uid(n):
    e = []
    n = int(n)
    while n:
        e.append(n & 0x7F | (0x80 if n > 0x7F else 0))
        n >>= 7
    return bytes(e).hex()

def dec_uid(hex_str):
    try:
        n = s = 0
        for b in bytes.fromhex(hex_str):
            n |= (b & 0x7F) << s
            if not (b & 0x80):
                break
            s += 7
        return n
    except:
        return None

def field_varint(fn, val):
    return enc_varint((fn << 3) | 0) + enc_varint(val)

def field_bytes(fn, val):
    enc = val.encode('utf-8') if isinstance(val, str) else val
    return enc_varint((fn << 3) | 2) + enc_varint(len(enc)) + enc

def build_proto(fields):
    pkt = bytearray()
    for f, v in fields.items():
        if isinstance(v, dict):
            nested = build_proto(v)
            pkt.extend(field_bytes(f, nested))
        elif isinstance(v, int):
            pkt.extend(field_varint(f, v))
        elif isinstance(v, (str, bytes)):
            pkt.extend(field_bytes(f, v))
    return bytes(pkt)

def build_hex(fields):
    return binascii.hexlify(build_proto(fields)).decode()

def pad_header(ptype, payload_len):
    h = hex(payload_len)[2:]
    if len(h) == 1:
        h = "0" + h
    zeros = "0" * max(0, 6 - len(h))
    return ptype + zeros + h

def make_packet(fields_hex, ptype, k, v):
    enc = enc_aes(fields_hex, k, v)
    plen = len(enc) // 2
    header = pad_header(ptype, plen)
    return bytes.fromhex(header + enc)

def format_uid(n):
    s = str(n)
    return '🗿'.join(s[i:i+3] for i in range(0, len(s), 3))

def parse_proto_raw(data):
    f = {}
    i = 0
    while i < len(data):
        try:
            s = k = 0
            while True:
                b = data[i]
                k |= (b & 0x7F) << s
                i += 1
                if not (b & 0x80):
                    break
                s += 7
            fn, wt = k >> 3, k & 7
            if wt == 0:
                s = v = 0
                while True:
                    b = data[i]
                    v |= (b & 0x7F) << s
                    i += 1
                    if not (b & 0x80):
                        break
                    s += 7
                f[fn] = v
            elif wt == 2:
                s = vl = 0
                while True:
                    bb = data[i]
                    vl |= (bb & 0x7F) << s
                    i += 1
                    if not (bb & 0x80):
                        break
                    s += 7
                vb = data[i:i+vl]
                i += vl
                if fn in [5, 38]:
                    f[fn] = parse_proto_raw(vb)
                else:
                    try:
                        f[fn] = vb.decode('utf-8')
                    except:
                        f[fn] = vb
            else:
                if wt == 1:
                    i += 8
                elif wt == 5:
                    i += 4
                else:
                    break
        except:
            break
    return f

def fix_packet(parsed_results):
    result_dict = {}
    for result in parsed_results:
        field_data = {'wire_type': result.wire_type}
        if result.wire_type in ("varint", "string", "bytes"):
            field_data['data'] = result.data
        elif result.wire_type == 'length_delimited':
            field_data["data"] = fix_packet(result.data.results)
        result_dict[result.field] = field_data
    return result_dict

def decode_packet(input_hex):
    try:
        parsed = Parser().parse(input_hex)
        return json.dumps(fix_packet(parsed))
    except:
        return None

def build_auth_token(account_id, jwt_token, timestamp, key, iv):
    try:
        K = bytes.fromhex(key) if isinstance(key, str) else key
        V = bytes.fromhex(iv) if isinstance(iv, str) else iv
        ct = AES.new(K, AES.MODE_CBC, V).encrypt(pad(jwt_token.encode('utf-8'), AES.block_size))
        return (
            bytes.fromhex('6d19') +
            int(account_id).to_bytes(8, 'big') +
            int(timestamp).to_bytes(4, 'big') +
            len(ct).to_bytes(4, 'big') +
            ct
        ).hex()
    except:
        return None

def build_final_token(account_uid, token, kts, key, iv):
    token_bytes = token.encode('utf-8')
    ct = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(token_bytes, 16))
    opcode = bytes.fromhex('830c')
    uid_b = int(account_uid).to_bytes(8, 'big')
    kts_b = int(kts).to_bytes(4, 'big')
    len_b = len(ct).to_bytes(8, 'big')
    return opcode + uid_b + kts_b + len_b + ct

def pkt_heartbeat(k, v):
    return make_packet(build_hex({1: 17, 2: {1: 14783394432, 2: 1, 3: 1, 4: 43, 5: {}, 8: 1}}), '0515', k, v)

def pkt_lag(k, v):
    return make_packet(build_hex({1: 15, 2: {1: 804266360, 2: 1}}), '0515', k, v)

def pkt_start(k, v):
    return make_packet(build_hex({1: 9, 2: {1: 804266360, 7: {1: 'IDC4', 2: 210, 3: 'ME'}}}), '0515', k, v)

def pkt_exit(uid, k, v):
    return make_packet(build_hex({1: 7, 2: {1: int(uid)}}), '0515', k, v)

def pkt_squad_open(k, v):
    fields = {
        1: 1, 2: {
            2: '011d', 3: 1, 4: 3, 5: 'ar',
            8: {1: 'IDC4', 2: 145, 3: 'ME'},
            9: 1, 10: '01030407090a0b12191a201d2729', 11: 1, 13: 1,
            14: {
                1: {6: 56}, 2: 731,
                3: '745d59541601024c01015f02020d0905030304570608570d57060d53540402025f5707545301060613050645775945454c18021c051e1a0306491a4760785c53477d735a53486073421b5d5841075642426f5c63610914084e1f005e721f6001467e0c51634263771f5f554642434556660104040f13050445636e74634379505365047256665e405459657766510f615a5250420d11084858416a0d7a470c720065655c5f5a0370584559584a457f43675f460c16024e477a4258430c6050417a45545c47786456597a7a7163545907714109160849667377607d0b4a07657c5c45045f5d784f5b5665096464065875620411050d4d7f7444766661406a6205545d5b5f74507e0b0b535c67580877607d0a1a0148761e795678487f7871465874697177534971666d5a7574677075550d17034503781a675e60787f4d406d7a625d57797d441b47057b026d1a685a0d1102044b0d60040d706067756547767d66777b7f46007346667e43065e5c780813074c5606764057727546596364037054674d590161467f73416209077108',
                4: 'w]ZP', 6: 11, 7: '140b7d71715b751011', 8: '1.126.8', 9: 3, 10: 2,
                11: '0362625351363559382b505637416456324b796f566c6364724541566d46795954394b384445494d7a4b646d4b4231562f2b5a727577754a307847426c36712b38683863796b56447967524f4e3676493259347a646974684371364b73464d33724e534a4c4274594f3256565a5465786235484c324c39544a7652514c55374a525663696154544d46776e594e4b4c35353150336c5831475150635668615a77396251674b4d30395a4b6a2f4d675a38656d66757a6e4b356f5a6734367841626a7761363273366235636469637867386a6d4e4944594c383638686e756c3044316a4e445636444a4a69614758456154782b5450696c6f69476f58333638497234563266697a63783934436f5562735039765855683438356a626233356a717a5577504365554c55776374534574456d68426c3957453943524873422b76504a39704863323479517a70446c74644779536f6a6a4f573166433343413733374e617255546d734a70355431686b35635853307134557a6f7a6b75684b6d42423067354f4563634b627a68506c585943712f666a59767531624174504d766437486f4e6e39696e53767679796c6156386e315837636b7978384575626b5868414734565069425961556a75667a2b75675a474164356872324c3156615434613143485745702f6b446142364849434b756f705770706c703151373265463252744f62544957487775305a6753474659514266396f6e48744e7a5035336e72457072366f6c5349455354393839414f494858313471384d4a5763546d514267486d6c3456454c617354426d6f2b36764149525752783664617256692f345147566f4c785944593359477a366e513d3d'
            },
            19: 329, 21: '374f5219', 24: {1: 21}
        }
    }
    return make_packet(build_hex(fields), '0515', k, v)

def pkt_squad_type(squad_type, uid, k, v):
    return make_packet(build_hex({1: 17, 2: {1: int(uid), 2: 1, 3: int(squad_type - 1), 4: 62, 5: "\u001a", 8: 5, 13: 329}}), '0515', k, v)

def pkt_ghost(player_id, name, code, k, v, lang="en"):
    clean = re.sub(r'[^\w\s]', '', name)
    fields = {1: 61, 2: {1: int(player_id), 2: {1: int(player_id), 2: 1159, 3: f"[b][c][ff0000]{clean}", 5: 12, 6: 999, 7: 1, 8: {2: 1, 3: 1}, 9: 3, 10: lang}, 3: code}}
    return make_packet(build_hex(fields), '0515', k, v)

def pkt_spam_squad(uid, k, v):
    sv = random.choice([4096, 16384, 8192])
    fields = {
        1: 33,
        2: {
            1: int(uid), 2: "ME", 3: 1, 4: 1,
            5: bytes([1, 7, 9, 10, 11, 18, 25, 26, 32]),
            6: "zIx", 7: 330, 8: 1000, 10: "ME",
            11: bytes([49,97,99,52,98,56,48,101,99,102,48,52,55,56,97,52,52,50,48,51,98,102,56,102,97,99,54,49,50,48,102,53]),
            12: 1, 13: int(uid),
            14: {1: 2203434355, 2: 8, 3: "\u0010\u0015\b\n\u000b\u0013\f\u000f\u0011\u0004\u0007\u0002\u0003\r\u000e\u0012\u0001\u0005\u0006"},
            16: 1, 17: 1, 18: 312, 19: 46,
            23: bytes([16, 1, 24, 1]), 24: 902000306, 26: "", 28: "",
            31: {1: 1, 2: sv}, 32: sv,
            34: {1: int(uid), 2: 8, 3: bytes([15,6,21,8,10,11,19,12,17,4,14,20,7,2,1,5,16,3,13,18])}
        },
        10: "en", 13: {2: 1, 3: 1}
    }
    return make_packet(build_hex(fields), '0515', k, v)

def pkt_spam_home(uid, k, v):
    fields = {
        1: 2,
        2: {
            1: int(uid), 2: 'ME', 4: 16,
            5: 'freefire://process?action=group_invite&group_id=9CDC4F20F2859F5E96B154BFBEA29F27&region=ME&secret_code=1784058402391435393_9xcxhezskn&version=OB55',
            6: 1
        }
    }
    return make_packet(build_hex(fields), '0515', k, v)

def pkt_skin(skin_id, k, v):
    return make_packet(build_hex({1: 88, 2: {1: {1: int(skin_id), 2: 1}, 2: 2}}), '0515', k, v)

def pkt_emote(emote_id, player_id, owner_id, k, v):
    return make_packet(build_hex({1: 21, 2: {1: int(owner_id), 2: 909000001, 5: {1: int(player_id), 3: int(emote_id)}}}), '0515', k, v)

def pkt_status(player_uid, k, v):
    uid_enc = enc_uid(player_uid)
    if len(uid_enc) == 8:
        pk = f'080112080a04{uid_enc}1005'
    else:
        pk = f"080112090a05{uid_enc}1005"
    return make_packet(pk, '0f15', k, v)

def pkt_chat_join(owner_id, code, k, v):
    return make_packet(build_hex({1: 3, 2: {1: int(owner_id), 3: 'ar', 4: int(code)}}), '1215', k, v)

def pkt_chat_msg(bot_uid, owner_id, msg, k, v):
    fields = {
        1: 1,
        2: {
            1: int(bot_uid), 2: int(owner_id),
            4: rnd_color() + msg,
            5: 1756580149, 7: 2, 8: 904990072,
            9: {
                1: BRAND, 2: rnd_banner(), 4: 330, 5: 827001005,
                8: BRAND, 10: 1, 11: 1,
                13: {1: 2},
                14: {1: 1158053040, 2: 8, 3: "\u0010\u0015\b\n\u000b\u0015\f\u000f\u0011\u0004\u0007\u0002\u0003\r\u000e\u0012\u0001\u0005\u0006"}
            },
            10: "en", 13: {2: 2, 3: 1}
        }
    }
    return make_packet(build_hex(fields), '1215', k, v)

def pkt_private_msg(target_id, msg, k, v):
    uid_enc = enc_uid(len(build_hex({1: target_id, 2: 2, 3: 2, 4: msg, 5: int(time.time()), 7: 2, 10: 'en', 13: {3: 1}}).replace('x', '')) // 2)
    pk = build_hex({1: target_id, 2: 2, 3: 2, 4: msg, 5: int(time.time()), 7: 2, 10: 'en', 13: {3: 1}})
    pk = '080112' + uid_enc + pk
    return make_packet(pk, '1201', k, v)

def pkt_kick(owner_id, target_id, k, v):
    return make_packet(build_hex({1: 18, 2: {1: int(owner_id), 2: int(target_id), 3: 1}}), '0515', k, v)

def pkt_rename_squad(code, name, k, v):
    return make_packet(build_hex({
        1: 13,
        2: {
            1: int(code), 2: rnd_color() + name, 4: 1, 5: 15, 6: 8, 7: 30,
            8: 1, 9: 1, 11: 35670336, 12: 10757192, 13: 1,
            18: {0: 1}, 28: 1104, 30: 1, 35: 1
        }
    }), '0E15', k, v)

def pkt_friend_req(target_id, k, v):
    return make_packet(build_hex({1: 2, 2: {1: int(target_id), 2: 'ME', 4: 1}}), '0515', k, v)

def pkt_ban_chat(room_id, k, v):
    return make_packet(build_hex({1: 3, 2: {1: int(room_id), 3: "fr", 4: "1750728024661459697_3qind8eeqs"}}), '1215', k, v)

def pkt_squad_msg(bot_id, msg, k, v):
    return make_packet(build_hex({
        1: int(bot_id), 2: int(bot_id),
        4: msg, 5: int(time.time()), 7: 2, 8: 904990072,
        9: {1: BRAND, 2: rnd_banner(), 4: 330, 5: 827001005, 8: BRAND, 10: 1, 11: 1, 13: {1: 2}, 14: {1: 1158053040, 2: 8, 3: "\u0010\u0015\b\n\u000b\u0015\f\u000f\u0011\u0004\u0007\u0002\u0003\r\u000e\u0012\u0001\u0005\u0006"}},
        10: "en", 13: {2: 2, 3: 1}
    }), '1215', k, v)

def pkt_join_team_code(team_code, k, v):
    inner = {1: bytes.fromhex("01090a0b121619201d2729"), 2: 40, 3: bytes.fromhex("01090a0b121619201d2729"), 4: "w\\Z]", 6: 12, 7: bytes.fromhex("01090a0b121619201d2729"), 8: "1.132.9", 9: 6, 10: 2, 11: bytes.fromhex("01090a0b121619201d2729")}
    fields = {1: 4, 2: {4: bytes.fromhex("01090a0b121619201d2729"), 5: str(team_code), 6: 6, 8: 1, 9: inner, 11: {1: "IDC1", 2: 99, 3: "ME"}, 13: "ar", 16: bytes.fromhex("374f521955"), 20: bytes.fromhex(""), 27: {1: 2, 2: 4}}}
    return make_packet(build_hex(fields), '0519', k, v)

HELP_BOXES = [
    ("EXONIDE PRO — Commands", f"[b][c][FF4500]{BRAND_TAG}\n[FFFFFF]Telegram: [FF69B4]{TELEGRAM}"),
    ("/sq3 /sq5 /sq6", "[b][c][FFD700]┌ SQUAD ───────────────┐\n[FFFFFF] /sq3  → Open 3-slot squad\n /sq5  → Open 5-slot squad\n /sq6  → Open 6-slot squad\n[FFD700]└──────────────────────┘"),
    ("/ghost <name>", "[b][c][9370DB]┌ GHOST ───────────────┐\n[FFFFFF] Create ghost player\n Usage: /ghost ProName\n[9370DB]└──────────────────────┘"),
    ("/spam <id> <count>", "[b][c][FF4500]┌ SPAM ────────────────┐\n[FFFFFF] Flood squad invites\n Usage: /spam 123456 50\n[FF4500]└──────────────────────┘"),
    ("/hom <id> 1", "[b][c][FF6600]┌ HOME INVITE ─────────┐\n[FFFFFF] Send home invite\n Usage: /hom 123456 1\n[FF6600]└──────────────────────┘"),
    ("/lag <seconds>", "[b][c][FF0000]┌ LAG ─────────────────┐\n[FFFFFF] Lag the squad\n Usage: /lag 10\n[FF0000]└──────────────────────┘"),
    ("/start <seconds>", "[b][c][00FF00]┌ FORCE START ─────────┐\n[FFFFFF] Force start lobby\n Usage: /start 5\n[00FF00]└──────────────────────┘"),
    ("/status <id>", "[b][c][00BFFF]┌ STATUS ──────────────┐\n[FFFFFF] Check player status\n Usage: /status 123456\n Returns: solo/squad/game\n[00BFFF]└──────────────────────┘"),
    ("/getid <id>", "[b][c][11EAFD]┌ GET ROOM ID ─────────┐\n[FFFFFF] Get player room ID\n Usage: /getid 123456\n[11EAFD]└──────────────────────┘"),
    ("/emote <id1~id4> <num>", "[b][c][DF07F8]┌ EMOTE ───────────────┐\n[FFFFFF] Force emote on players\n Usage: /emote 111 222 5\n Range: 1–1000\n[DF07F8]└──────────────────────┘"),
    ("/skin <1-11>", "[b][c][FFD700]┌ SKIN ────────────────┐\n[FFFFFF] Change lobby skin\n Usage: /skin 3\n Range: 1–11\n[FFD700]└──────────────────────┘"),
    ("/msg <text> <seconds>", "[b][c][FF69B4]┌ TEAM MSG ────────────┐\n[FFFFFF] Flood team chat\n Usage: /msg hello 10\n[FF69B4]└──────────────────────┘"),
    ("/dm", "[b][c][8A2BE2]┌ DM ──────────────────┐\n[FFFFFF] Send direct invite\n Usage: /dm\n[8A2BE2]└──────────────────────┘"),
    ("/kick <id>", "[b][c][FF0000]┌ KICK ────────────────┐\n[FFFFFF] Kick from squad\n Usage: /kick 123456\n[FF0000]└──────────────────────┘"),
    ("/rename <name>", "[b][c][00FA9A]┌ RENAME ──────────────┐\n[FFFFFF] Rename squad room\n Usage: /rename newname\n[00FA9A]└──────────────────────┘"),
    ("/friend <id>", "[b][c][32CD32]┌ FRIEND REQ ──────────┐\n[FFFFFF] Send friend request\n Usage: /friend 123456\n[32CD32]└──────────────────────┘"),
    ("/ban", "[b][c][FF4500]┌ BAN CHAT ────────────┐\n[FFFFFF] Ban from team chat\n Usage: /ban\n[FF4500]└──────────────────────┘"),
    ("/info", "[b][c][FFFF00]┌ BOT INFO ────────────┐\n[FFFFFF] Show bot status\n Keys / connections\n[FFFF00]└──────────────────────┘"),
]

async def garena_access(uid, password):
    url = 'https://100067.connect.garena.com/oauth/guest/token/grant'
    hdrs = {
        'Host': '100067.connect.garena.com',
        'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 12; SM-G998B Build/SP1A.210812.016)',
        'Content-Type': 'application/x-www-form-urlencoded',
        'Accept-Encoding': 'gzip, deflate, br',
        'Connection': 'close'
    }
    data = {
        'uid': str(uid), 'password': str(password),
        'response_type': 'token', 'client_type': '2',
        'client_secret': '2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3',
        'client_id': '100067'
    }
    async with httpx.AsyncClient(verify=False, timeout=15) as client:
        for _ in range(3):
            try:
                r = await client.post(url, headers=hdrs, data=data)
                if r.status_code == 200:
                    rd = r.json()
                    if rd.get('open_id') and rd.get('access_token'):
                        return rd['open_id'], rd['access_token'], rd.get('platform', 4)
            except:
                pass
            await asyncio.sleep(0.5)
    return None

async def get_version(region='ME'):
    lang = REGION_LANG.get(region, 'en')
    ver = '1.132.8'
    try:
        from google_play_scraper import app as ps
        loop = asyncio.get_event_loop()
        res = await loop.run_in_executor(None, lambda: ps('com.dts.freefireth', lang='hi', country='id'))
        ver = res.get('version', '1.132.8')
    except:
        pass
    async with httpx.AsyncClient(verify=False, timeout=10) as client:
        try:
            url = f'https://version.ggwhitehawk.com/live/ver.php?version={ver}&lang={lang}&device=android&channel=android&appstore=googleplay&region={region}'
            r = await client.get(url)
            d = r.json()
            rv = d.get('latest_release_version')
            cv = d.get('remote_version')
            su = d.get('server_url')
            if rv and cv and su:
                return rv, cv, su
        except:
            pass
    return None

async def build_login_payload(open_id, access_token, platform, client_version):
    try:
        from Pb2 import MajoRLoGinrEq_pb2 as ML
        proto = ML.MajorLogin()
        proto.event_time = str(datetime.now())[:-7]
        proto.game_name = 'free fire'
        proto.platform_id = 1
        proto.client_version = str(client_version)
        proto.client_version_code = '2019121229'
        proto.system_software = 'Android OS 15 / API-35 (AP3A.240905.015.A2/185014)'
        proto.system_hardware = 'Handheld'
        proto.device_type = 'Handheld'
        proto.screen_width = 1600
        proto.screen_height = 719
        proto.screen_dpi = '234'
        proto.processor_details = 'ARM64 FP ASIMD AES | 1820 | 8'
        proto.memory = 2798
        proto.gpu_renderer = 'Mali-G57'
        proto.gpu_version = 'OpenGL ES 3.2 v1.r49p1-04eac0.2848c17a2fd4e9340e06555168eaa3c9'
        proto.unique_device_id = f'Google|{str(uuid.uuid4())}'
        proto.client_ip = f'{random.randint(103,223)}.{random.randint(10,250)}.{random.randint(10,250)}.{random.randint(10,250)}'
        proto.language = 'hi'
        proto.open_id = str(open_id)
        proto.open_id_type = '4'
        proto.login_open_id_type = 4
        proto.access_token = str(access_token)
        proto.login_by = 2
        proto.platform_sdk_id = 1
        proto.origin_platform_type = '4'
        proto.primary_platform_type = '4'
        proto.reg_avatar = 1
        proto.channel_type = 3
        proto.telecom_operator = 'JIO'
        proto.network_operator_a = 'JIO'
        proto.network_type = 'WIFI'
        proto.network_type_a = 'WIFI'
        proto.cpu_type = 2
        proto.cpu_architecture = '64'
        proto.graphics_api = 'OpenGLES2'
        proto.supported_astc_bitset = 8191
        proto.client_using_version = '7428b253defc164018c604a1ebbfebdf'
        proto.loading_time = 15078
        proto.release_channel = 'android'
        proto.extra_info = 'KqsHTx3+QOmBRR1WKvaWewlcpqJBfjki+PPHQoQG8+0yV+Uos7gUFFjHMQ/e7u6han6Fl77r7c3vMN3p8UbKgN+nfycQCgwBmWgBzomx2gj84c+p'
        proto.android_engine_init_flag = 111207
        proto.if_push = 1
        proto.is_vpn = 0
        base_payload = proto.SerializeToString()
        cipher = AES.new(AES_KEY_STATIC, AES.MODE_CBC, AES_IV_STATIC)
        return cipher.encrypt(pad(base_payload, AES.block_size))
    except Exception as e:
        return None

async def do_login(uid, password, region='ME'):
    vc = await get_version(region)
    if not vc:
        return None
    release_version, client_version, server_url = vc
    tg = await garena_access(uid, password)
    if not tg:
        return None
    open_id, access_token, platform = tg
    payload = await build_login_payload(open_id, access_token, platform, client_version)
    if not payload:
        return None
    async with httpx.AsyncClient(verify=False, timeout=20) as client:
        try:
            from Pb2 import MajoRLoGinrEs_pb2, PorTs_pb2
            hdrs = DEFAULT_HEADERS.copy()
            hdrs['ReleaseVersion'] = str(release_version)
            url = f"{server_url.rstrip('/')}/MajorLogin"
            r = await client.post(url, headers=hdrs, data=payload)
            if r.status_code != 200:
                return None
            major_res = MajoRLoGinrEs_pb2.MajorLoginRes()
            major_res.ParseFromString(r.content)
            if not (major_res.account_uid and major_res.token):
                return None
            key = major_res.key or AES_KEY_STATIC
            iv = major_res.iv or AES_IV_STATIC
            if len(key) not in (16, 24, 32) or len(iv) != 16:
                key, iv = AES_KEY_STATIC, AES_IV_STATIC
            gl_url = f"{(major_res.url or server_url).rstrip('/')}/GetLoginData"
            hdrs['Authorization'] = f'Bearer {major_res.token}'
            r2 = await client.post(gl_url, headers=hdrs, data=payload)
            gl_proto = PorTs_pb2.GetLoginData()
            gl_proto.ParseFromString(r2.content)
            online_addr = gl_proto.Online_IP_Port or '0.0.0.0:0'
            chat_addr = gl_proto.AccountIP_Port or online_addr
            online_ip, online_port = online_addr.rsplit(':', 1) if ':' in online_addr else ('0.0.0.0', '0')
            chat_ip, chat_port = chat_addr.rsplit(':', 1) if ':' in chat_addr else (online_ip, online_port)
            return {
                'bot_uid': str(major_res.account_uid),
                'token': major_res.token,
                'region': major_res.region or region,
                'key': key, 'iv': iv,
                'timestamp': major_res.timestamp or int(time.time()),
                'online_ip': online_ip, 'online_port': online_port,
                'chat_ip': chat_ip, 'chat_port': chat_port,
                'account_name': gl_proto.AccountName or 'Unknown',
                'server_url': major_res.url or server_url
            }
        except:
            return None

async def ghost_via_login(teamcode, ghost_name, login_data):
    try:
        key = login_data['key']
        iv = login_data['iv']
        uid = login_data['bot_uid']
        auth = build_auth_token(int(uid), login_data['token'], int(login_data['timestamp']), key, iv)
        reader, writer = await asyncio.open_connection(login_data['chat_ip'], int(login_data['chat_port']))
        writer.write(bytes.fromhex(auth))
        await writer.drain()
        writer.write(pkt_join_team_code(teamcode, key, iv))
        await writer.drain()
        await asyncio.sleep(2)
        ghost_pkt = pkt_ghost(uid, ghost_name, 9999, key, iv)
        for _ in range(3):
            writer.write(ghost_pkt)
            await writer.drain()
            await asyncio.sleep(0.1)
        writer.write(pkt_exit(0, key, iv))
        await writer.drain()
        writer.close()
        return True
    except:
        return False