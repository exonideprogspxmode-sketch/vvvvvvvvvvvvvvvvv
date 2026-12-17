import socket, threading, time, select, json, re, os, shutil, queue, sys
from datetime import datetime
from core import (
    BRAND, BRAND_TAG, TELEGRAM, HELP_BOXES, BUNDLE_MAP,
    AES_KEY_STATIC, AES_IV_STATIC,
    dec_uid, format_uid, decode_packet, parse_proto_raw,
    pkt_heartbeat, pkt_lag, pkt_start, pkt_exit, pkt_squad_open,
    pkt_squad_type, pkt_ghost, pkt_spam_squad, pkt_spam_home,
    pkt_skin, pkt_emote, pkt_status, pkt_chat_join, pkt_chat_msg,
    pkt_kick, pkt_rename_squad, pkt_friend_req, pkt_ban_chat,
    build_auth_token, do_login
)

LOG_PATH = "/storage/emulated/0/Android/data/com.dts.freefireth/files/BackendJsonLog/"
CONFIG_PATH = "/storage/emulated/0/Android/data/com.dts.freefireth/files/localconfig.json"
GAME_CONFIG = {"resetGuest": True, "checkHacker": False, "gmsdkEnableDebugLog": True, "debugInfoOverride": True, "debugInfoDisplay": True, "showDebugLog": True, "debugHack": True, "enableBackendJsonLog": True}
GAME_PORTS = set(range(39800, 39900)) | set(range(39600, 39700)) | {500, 40001}

SOCKS_VERSION = 5

class KeyState:
    def __init__(self):
        self._lock = threading.RLock()
        self.K = bytearray(AES_KEY_STATIC)
        self.IV = bytearray(AES_IV_STATIC)
        self.loaded = False
        self.token = ""
        self._mtime = 0
        self._cbs = []

    def on_load(self, fn):
        self._cbs.append(fn)

    def _notify(self):
        for fn in self._cbs:
            try:
                fn(bytes(self.K), bytes(self.IV), self.token)
            except:
                pass

    def update(self, k, iv, token=""):
        with self._lock:
            self.K = bytearray(k)
            self.IV = bytearray(iv)
            self.token = token
            self.loaded = True
        self._notify()

    def get(self):
        with self._lock:
            return bytes(self.K), bytes(self.IV)

key_state = KeyState()

def term_print(text, color_code="\033[92m"):
    reset = "\033[0m"
    try:
        print(f"{color_code}{text}{reset}", flush=True)
    except:
        pass

def term_banner():
    banner = f"""
\033[91m╔══════════════════════════════════════════╗
║          EXONIDE PRO — TCP PROXY          ║
║            Telegram: {TELEGRAM}           ║
╚══════════════════════════════════════════╝\033[0m"""
    print(banner, flush=True)

def create_game_config():
    try:
        os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
        with open(CONFIG_PATH, "w") as f:
            json.dump(GAME_CONFIG, f, indent=2)
    except:
        pass

def cleanup_logs():
    try:
        if os.path.exists(CONFIG_PATH):
            os.remove(CONFIG_PATH)
        if os.path.exists(LOG_PATH):
            shutil.rmtree(LOG_PATH)
    except:
        pass

def extract_keys_loop():
    import re as _re
    mtime = 0
    while True:
        try:
            if os.path.exists(LOG_PATH):
                files = [f for f in os.listdir(LOG_PATH) if f.startswith("BackendLog") and f.endswith(".log")]
                if files:
                    latest = max(files, key=lambda x: os.path.getmtime(os.path.join(LOG_PATH, x)))
                    path = os.path.join(LOG_PATH, latest)
                    cur_mtime = os.path.getmtime(path)
                    if cur_mtime != mtime:
                        mtime = cur_mtime
                        with open(path, "r", encoding="utf-8", errors="ignore") as f:
                            content = f.read()
                        match = _re.search(r'http:MajorLogin\s*(\{.*?\n\})', content, _re.DOTALL)
                        if match:
                            data = json.loads(match.group(1))
                            ak = data.get("ak", [])
                            aiv = data.get("aiv", [])
                            if len(ak) == 16 and len(aiv) == 16:
                                key_state.update(ak, aiv, data.get("token", ""))
                                cleanup_logs()
                                create_game_config()
                                term_print(f"[EXONIDE] Keys extracted from log", "\033[92m")
                        else:
                            ak_m = _re.search(r'"ak"\s*:\s*\[([^\]]+)\]', content)
                            aiv_m = _re.search(r'"aiv"\s*:\s*\[([^\]]+)\]', content)
                            if ak_m and aiv_m:
                                ak = [int(x.strip()) for x in ak_m.group(1).split(',')]
                                aiv = [int(x.strip()) for x in aiv_m.group(1).split(',')]
                                if len(ak) == 16 and len(aiv) == 16:
                                    key_state.update(ak, aiv)
                                    cleanup_logs()
                                    create_game_config()
                                    term_print(f"[EXONIDE] Keys extracted (fallback)", "\033[93m")
        except:
            pass
        time.sleep(3)

def extract_chat_msg(hex_data):
    try:
        if not hex_data.startswith('1200'):
            return None
        data = hex_data[10:]
        from protobuf_decoder.protobuf_decoder import Parser
        parsed = Parser().parse(data)
        def walk(pr):
            r = {}
            for x in pr:
                if x.field not in r:
                    r[x.field] = []
                if x.wire_type in ["varint", "string", "bytes"]:
                    r[x.field].append(x.data)
                elif x.wire_type == "length_delimited":
                    r[x.field].append(walk(x.data.results))
            return {k: v[0] if len(v) == 1 else v for k, v in r.items()}
        decoded = walk(parsed)
        if 4 in decoded and isinstance(decoded[4], str):
            return decoded[4]
        if 5 in decoded and isinstance(decoded[5], dict):
            if 4 in decoded[5] and isinstance(decoded[5][4], str):
                return decoded[5][4]
        if 5 in decoded and isinstance(decoded[5], list):
            for item in decoded[5]:
                if isinstance(item, dict) and 4 in item and isinstance(item[4], str):
                    return item[4]
        return None
    except:
        return None

def extract_squad_data(hex_data):
    try:
        if not hex_data.startswith('0500'):
            return None
        data = hex_data[10:]
        from protobuf_decoder.protobuf_decoder import Parser
        parsed = Parser().parse(data)
        def walk(pr):
            r = {}
            for x in pr:
                if x.field not in r:
                    r[x.field] = []
                if x.wire_type in ["varint", "string", "bytes"]:
                    r[x.field].append(x.data)
                elif x.wire_type == "length_delimited":
                    r[x.field].append(walk(x.data.results))
            return {k: v[0] if len(v) == 1 else v for k, v in r.items()}
        decoded = walk(parsed)
        player_id = code = owner_id = chat_code = None
        if 5 in decoded and isinstance(decoded[5], dict):
            if 1 in decoded[5]:
                player_id = decoded[5][1]
                owner_id = decoded[5][1]
            if 31 in decoded[5]:
                code = decoded[5][31]
            if 17 in decoded[5]:
                chat_code = decoded[5][17]
        if not player_id and 1 in decoded:
            player_id = decoded[1]
        if not code and 31 in decoded:
            code = decoded[31]
        if player_id and code:
            return {"player_id": player_id, "code": code, "owner_id": owner_id or player_id, "chat_code": chat_code}
        return None
    except:
        return None

def extract_jwt_from_0300(data):
    try:
        st = 0
        for i in range(len(data)):
            if data[i] == 0x08:
                st = i
                break
        res = parse_proto_raw(data[st:])
        if not res:
            return None
        f5 = res.get(5, {})
        if isinstance(f5, dict):
            jw = f5.get(4, None)
            if jw and isinstance(jw, str) and jw.startswith("ey"):
                return jw
        return None
    except:
        return None

def parse_status_resp(hex_data):
    try:
        if not hex_data.startswith('0f00'):
            return None
        packet = hex_data[10:]
        decoded = json.loads(decode_packet(packet))
        tid = st = ll = lid = gc = gm = None
        try:
            pd = decoded["5"]["data"]["1"]["data"]
            tid = pd["1"]["data"]
            st = pd["3"]["data"]
            ll = pd["4"]["data"]
            if "8" in pd:
                lid = pd["8"]["data"]
            if "9" in pd:
                gc = pd["9"]["data"]
            if "10" in pd:
                gm = pd["10"]["data"]
        except:
            pass
        if tid is None:
            try:
                tid = decoded["1"]["data"]
                st = decoded["2"]["data"]
                ll = decoded["4"]["data"]
            except:
                pass
        if tid is None:
            def _find(obj):
                ids, stats, logs, leads, cnts, mxs = [], [], [], [], [], []
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        if k == "data" and isinstance(v, dict):
                            if "1" in v and "data" in v["1"]:
                                ids.append(v["1"]["data"])
                            if "3" in v and "data" in v["3"]:
                                stats.append(v["3"]["data"])
                            if "4" in v and "data" in v["4"]:
                                logs.append(v["4"]["data"])
                            if "8" in v and "data" in v["8"]:
                                leads.append(v["8"]["data"])
                            if "9" in v and "data" in v["9"]:
                                cnts.append(v["9"]["data"])
                            if "10" in v and "data" in v["10"]:
                                mxs.append(v["10"]["data"])
                        r2 = _find(v)
                        for i2, lst in enumerate([ids, stats, logs, leads, cnts, mxs]):
                            lst.extend(r2[i2])
                elif isinstance(obj, list):
                    for item in obj:
                        r3 = _find(item)
                        for i3, lst in enumerate([ids, stats, logs, leads, cnts, mxs]):
                            lst.extend(r3[i3])
                return ids, stats, logs, leads, cnts, mxs
            ids, stats, logs, leads, cnts, mxs = _find(decoded)
            if ids and stats:
                tid = ids[0]
                st = stats[0]
            if logs:
                ll = logs[0]
            if leads:
                lid = leads[0]
            if cnts:
                gc = cnts[0]
            if mxs:
                gm = mxs[0]
        if tid is None or st is None:
            return None
        return {"id": tid, "status": st, "last_login": ll, "leader_id": lid, "group_count": gc, "group_max": gm}
    except:
        return None

CMD_BYTES = {
    b'/help', b'/dm', b'/sq3', b'/sq5', b'/sq6',
    b'/ghost', b'/emote', b'/skin', b'/start', b'/lag',
    b'/spam', b'/hom', b'/msg', b'/status', b'/getid',
    b'/info', b'/kick', b'/rename', b'/friend', b'/ban',
}

def has_command(raw):
    for cmd in CMD_BYTES:
        if cmd in raw:
            return True
    return False

class BotSession:
    def __init__(self, sid):
        self.sid = sid
        self.uid_enc = None
        self.uid = None
        self.chat_sock = None
        self.server_conns = {}
        self.squad_player_id = None
        self.squad_code = None
        self.squad_owner_id = None
        self.chat_code = None
        self.chat_owner_id = None
        self.pkt_team = None
        self.pkt_team_short = None
        self.jwt_token = None
        self.active = True
        self._lock = threading.RLock()
        self._cmdq = queue.Queue(maxsize=200)
        self._pending = {}
        self._emotes = self._load_emotes()

    def _load_emotes(self):
        try:
            with open('emote.json') as f:
                data = json.load(f)
                return {str(item['Number']): item['Id'] for item in data}
        except:
            return {}

    def get_game_sock(self):
        with self._lock:
            for key, sock in self.server_conns.items():
                parts = key.split(":")
                if len(parts) == 2:
                    try:
                        if int(parts[1]) in GAME_PORTS:
                            return sock
                    except:
                        pass
        return None

    def send_msg(self, uid, msg):
        try:
            if not self.chat_sock or uid is None:
                return
            K, V = key_state.get()
            pkt = pkt_chat_msg(uid, uid, msg, K, V)
            self.chat_sock.send(pkt)
        except:
            pass

    def enqueue(self, ctype, data):
        try:
            self._cmdq.put_nowait({"type": ctype, "data": data})
        except:
            pass

    def set_pending(self, ctype, uid):
        with self._lock:
            self._pending[uid] = ctype

    def pop_pending(self, uid):
        with self._lock:
            return self._pending.pop(uid, None)

    def dispatch(self, raw_cmd, uid_enc):
        uid = dec_uid(uid_enc)
        if not raw_cmd:
            return
        parts = raw_cmd.strip().split()
        cmd = parts[0].lower()
        if cmd == "/help":
            self.enqueue("help", {"uid": uid})
        elif cmd in ("/sq3", "/sq5", "/sq6"):
            n = int(cmd[-1])
            self.enqueue("squad", {"type": n, "uid_enc": uid_enc, "uid": uid})
        elif cmd == "/dm":
            self.enqueue("dm", {"uid_enc": uid_enc, "uid": uid})
        elif cmd == "/ghost" and len(parts) >= 2:
            self.enqueue("ghost", {"name": " ".join(parts[1:]), "uid": uid})
        elif cmd == "/skin" and len(parts) >= 2:
            self.enqueue("skin", {"num": parts[1], "uid": uid})
        elif cmd == "/lag" and len(parts) >= 2:
            try:
                self.enqueue("lag", {"seconds": int(parts[1]), "uid": uid})
            except:
                pass
        elif cmd == "/start" and len(parts) >= 2:
            try:
                self.enqueue("start", {"seconds": int(parts[1]), "uid": uid})
            except:
                pass
        elif cmd == "/spam" and len(parts) >= 3:
            try:
                self.enqueue("spam", {"target": parts[1], "count": int(parts[2]), "uid": uid})
            except:
                pass
        elif cmd == "/hom" and len(parts) >= 3:
            try:
                self.enqueue("hom", {"target": parts[1], "count": int(parts[2]), "uid": uid})
            except:
                pass
        elif cmd == "/status" and len(parts) >= 2:
            self.set_pending("status", uid)
            self.enqueue("status", {"target": parts[1], "uid": uid})
        elif cmd == "/getid" and len(parts) >= 2:
            self.set_pending("getid", uid)
            self.enqueue("getid", {"target": parts[1], "uid": uid})
        elif cmd == "/msg" and len(parts) >= 3:
            try:
                self.enqueue("msg", {"text": " ".join(parts[1:-1]), "seconds": int(parts[-1]), "uid": uid})
            except:
                pass
        elif cmd == "/emote" and len(parts) >= 3:
            self.enqueue("emote", {"pids": parts[1:-1], "num": parts[-1], "uid": uid})
        elif cmd == "/kick" and len(parts) >= 2:
            self.enqueue("kick", {"target": parts[1], "uid": uid})
        elif cmd == "/rename" and len(parts) >= 2:
            self.enqueue("rename", {"name": " ".join(parts[1:]), "uid": uid})
        elif cmd == "/friend" and len(parts) >= 2:
            self.enqueue("friend", {"target": parts[1], "uid": uid})
        elif cmd == "/ban":
            self.enqueue("ban", {"uid": uid})
        elif cmd == "/info":
            self.enqueue("info", {"uid": uid})

    def run_commands(self):
        while self.active:
            try:
                cmd = self._cmdq.get(timeout=0.05)
            except:
                continue
            if not key_state.loaded:
                continue
            K, V = key_state.get()
            ctype = cmd["type"]
            d = cmd["data"]
            uid = d.get("uid")
            try:
                gs = self.get_game_sock()
                if ctype == "help":
                    threading.Thread(target=self._do_help, args=(uid,), daemon=True).start()
                elif ctype == "squad":
                    if gs:
                        gs.send(pkt_squad_open(K, V))
                        time.sleep(0.5)
                        decoded = dec_uid(d["uid_enc"])
                        if decoded:
                            gs.send(pkt_squad_type(d["type"], decoded, K, V))
                    self.send_msg(uid, f"[C][B][00FF00]Squad {d['type']} Done")
                elif ctype == "dm":
                    ep = f"080000001708{d['uid_enc']}100820022a0b089f8d06109f8d0618c801"
                    if self.chat_sock:
                        self.chat_sock.send(bytes.fromhex(ep))
                    self.send_msg(uid, "[C][B][00FF00]DM Done")
                elif ctype == "ghost":
                    if gs and self.squad_player_id and self.squad_code:
                        gs.send(pkt_exit(11037044965, K, V))
                        time.sleep(0.1)
                        gs.send(pkt_ghost(self.squad_player_id, d["name"], self.squad_code, K, V))
                        self.send_msg(uid, f"[C][B][00FF00]Ghost {d['name']} Sent")
                    else:
                        self.send_msg(uid, "[C][B][FF0000]No squad data")
                elif ctype == "skin":
                    num = d["num"]
                    if num in BUNDLE_MAP and gs:
                        gs.send(pkt_skin(BUNDLE_MAP[num], K, V))
                        self.send_msg(uid, f"[C][B][00FF00]Skin {num} Done")
                    else:
                        self.send_msg(uid, "[C][B][FF0000]Invalid skin 1-11")
                elif ctype == "lag":
                    threading.Thread(target=self._do_lag, args=(d["seconds"], uid, K, V), daemon=True).start()
                elif ctype == "start":
                    threading.Thread(target=self._do_start, args=(d["seconds"], uid, K, V), daemon=True).start()
                elif ctype == "spam":
                    threading.Thread(target=self._do_spam, args=(d["target"], d["count"], uid, K, V), daemon=True).start()
                elif ctype == "hom":
                    threading.Thread(target=self._do_hom, args=(d["target"], d["count"], uid, K, V), daemon=True).start()
                elif ctype == "status":
                    if gs:
                        gs.send(pkt_status(d["target"], K, V))
                elif ctype == "getid":
                    if gs:
                        gs.send(pkt_status(d["target"], K, V))
                elif ctype == "msg":
                    threading.Thread(target=self._do_msg, args=(d["text"], d["seconds"], uid, K, V), daemon=True).start()
                elif ctype == "emote":
                    self._do_emote(d["pids"], d["num"], uid, K, V)
                elif ctype == "kick":
                    if gs and self.uid:
                        gs.send(pkt_kick(self.uid, d["target"], K, V))
                        self.send_msg(uid, "[C][B][00FF00]Kick Sent")
                elif ctype == "rename":
                    if gs and self.squad_code:
                        gs.send(pkt_rename_squad(self.squad_code, d["name"], K, V))
                        self.send_msg(uid, f"[C][B][00FF00]Renamed")
                elif ctype == "friend":
                    if gs:
                        gs.send(pkt_friend_req(d["target"], K, V))
                        self.send_msg(uid, "[C][B][00FF00]Friend Request Sent")
                elif ctype == "ban":
                    if self.chat_sock and self.squad_code:
                        self.chat_sock.send(pkt_ban_chat(self.squad_code, K, V))
                        self.send_msg(uid, "[C][B][00FF00]Ban Sent")
                elif ctype == "info":
                    bot_id = format_uid(self.uid) if self.uid else "N/A"
                    conns = len(self.server_conns)
                    jwt = "YES" if self.jwt_token else "NO"
                    self.send_msg(uid, f"[C][B][FFFF00]{BRAND}\n[00FF00]UID: {bot_id}\nConns: {conns}\nJWT: {jwt}\nKeys: {'YES' if key_state.loaded else 'NO'}")
            except:
                pass

    def _do_help(self, uid):
        for _, msg in HELP_BOXES:
            self.send_msg(uid, msg)
            time.sleep(0.4)

    def _do_lag(self, seconds, uid, K, V):
        gs = self.get_game_sock()
        if not gs:
            return
        end = time.time() + seconds
        while time.time() < end and self.active:
            try:
                gs.send(pkt_lag(K, V))
                time.sleep(0.01)
            except:
                break
        self.send_msg(uid, f"[C][B][00FF00]Lag {seconds}s Done")

    def _do_start(self, seconds, uid, K, V):
        gs = self.get_game_sock()
        if not gs:
            return
        end = time.time() + seconds
        while time.time() < end and self.active:
            try:
                gs.send(pkt_start(K, V))
                time.sleep(0.3)
            except:
                break
        self.send_msg(uid, f"[C][B][00FF00]Start Done")

    def _do_spam(self, target, count, uid, K, V):
        gs = self.get_game_sock()
        if not gs:
            return
        pkt = pkt_spam_squad(target, K, V)
        for _ in range(count):
            try:
                gs.send(pkt)
                time.sleep(0.05)
            except:
                break
        self.send_msg(uid, f"[C][B][00FF00]Spam {count} Done")

    def _do_hom(self, target, count, uid, K, V):
        gs = self.get_game_sock()
        if not gs:
            return
        pkt = pkt_spam_home(target, K, V)
        for _ in range(count):
            try:
                gs.send(pkt)
                time.sleep(0.1)
            except:
                break
        self.send_msg(uid, f"[C][B][00FF00]Done")

    def _do_msg(self, text, seconds, uid, K, V):
        gs = self.get_game_sock()
        if not gs or not self.chat_code or not self.chat_owner_id:
            self.send_msg(uid, "[C][B][FF0000]No chat data")
            return
        gs.send(pkt_chat_join(self.chat_owner_id, self.chat_code, K, V))
        time.sleep(0.5)
        end = time.time() + seconds
        count = 0
        while time.time() < end and self.active:
            try:
                gs.send(pkt_chat_msg(self.uid, self.chat_owner_id, text, K, V))
                count += 1
                time.sleep(0.8)
            except:
                break
        self.send_msg(uid, f"[C][B][00FF00]Sent {count}x")

    def _do_emote(self, pids, emote_num, uid, K, V):
        gs = self.get_game_sock()
        if not gs:
            return
        if emote_num not in self._emotes:
            self.send_msg(uid, "[C][B][FF0000]Invalid emote")
            return
        if not self.squad_owner_id:
            self.send_msg(uid, "[C][B][FF0000]No squad owner")
            return
        emote_id = int(self._emotes[emote_num])
        for pid in pids[:4]:
            try:
                gs.send(pkt_emote(emote_id, int(pid), self.squad_owner_id, K, V))
                time.sleep(0.15)
            except:
                pass
        self.send_msg(uid, f"[C][B][00FF00]Emote Done x{len(pids)}")

class SessionPool:
    def __init__(self):
        self._sessions = {}
        self._lock = threading.RLock()
        self._counter = 0

    def new(self):
        with self._lock:
            self._counter += 1
            sid = f"s{self._counter}"
            s = BotSession(sid)
            self._sessions[sid] = s
            return s

    def remove(self, sid):
        with self._lock:
            s = self._sessions.pop(sid, None)
            if s:
                s.active = False

    def all(self):
        with self._lock:
            return list(self._sessions.values())

    def count(self):
        with self._lock:
            return len(self._sessions)

pool = SessionPool()

def socks5_handshake(conn):
    try:
        ver, n_m = conn.recv(2)
        methods = list(conn.recv(n_m))
        if 2 in methods:
            conn.sendall(bytes([SOCKS_VERSION, 2]))
            auth_ver = conn.recv(1)[0]
            ulen = conn.recv(1)[0]
            conn.recv(ulen)
            plen = conn.recv(1)[0]
            conn.recv(plen)
            conn.sendall(bytes([auth_ver, 0]))
        elif 0 in methods:
            conn.sendall(bytes([SOCKS_VERSION, 0]))
        else:
            conn.sendall(bytes([SOCKS_VERSION, 0xFF]))
            return None
        ver2, cmd, _, atyp = conn.recv(4)
        if atyp == 1:
            addr = socket.inet_ntoa(conn.recv(4))
        elif atyp == 3:
            dlen = conn.recv(1)[0]
            raw = conn.recv(dlen)
            try:
                addr = socket.gethostbyname(raw)
            except:
                addr = "127.0.0.1"
        else:
            return None
        port = int.from_bytes(conn.recv(2), 'big')
        return cmd, addr, port
    except:
        return None

def handle_client(conn):
    result = socks5_handshake(conn)
    if result is None:
        conn.close()
        return
    cmd, addr, port = result
    if cmd != 1:
        conn.close()
        return
    try:
        remote = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        remote.connect((addr, port))
        bind_addr = remote.getsockname()
        bind_int = int.from_bytes(socket.inet_aton(bind_addr[0]), 'big')
        reply = bytes([SOCKS_VERSION, 0, 0, 1, *bind_int.to_bytes(4, 'big'), *bind_addr[1].to_bytes(2, 'big')])
    except:
        conn.sendall(bytes([SOCKS_VERSION, 5, 0, 1, 0, 0, 0, 0, 0, 0]))
        conn.close()
        return
    conn.sendall(reply)
    session = pool.new()
    threading.Thread(target=session.run_commands, daemon=True).start()
    threading.Thread(target=tunnel, args=(conn, remote, addr, port, session), daemon=True).start()

def tunnel(client, remote, addr, port, session):
    skey = f"{addr}:{port}"
    session.server_conns[skey] = remote
    client.settimeout(0.1)
    remote.settimeout(0.1)
    try:
        while session.active:
            try:
                rlist, _, _ = select.select([client, remote], [], [], 0.1)
            except:
                break
            if client in rlist:
                try:
                    data = client.recv(65536)
                    if not data:
                        break
                    hd = data.hex()
                    ptype = hd[:4]
                    if ptype == '0515' and len(hd) < 50:
                        session.pkt_team_short = data
                    if ptype == '0515' and len(hd) >= 141:
                        session.pkt_team = data
                    if remote.send(data) <= 0:
                        break
                except:
                    break
            if remote in rlist:
                try:
                    data = remote.recv(65536)
                    if not data:
                        break
                    hd = data.hex()
                    ptype = hd[:4]
                    plen = len(hd) // 2
                    if ptype == '0500':
                        session.chat_sock = client
                    if ptype == '1200':
                        session.chat_sock = client
                    if ptype == '0300':
                        jwt = extract_jwt_from_0300(data)
                        if jwt:
                            session.jwt_token = jwt
                    if ptype == '0500' and plen >= 500:
                        sq = extract_squad_data(hd)
                        if sq:
                            session.squad_player_id = sq["player_id"]
                            session.squad_code = sq["code"]
                            session.squad_owner_id = sq["owner_id"]
                            if sq["chat_code"]:
                                session.chat_code = sq["chat_code"]
                                session.chat_owner_id = sq["owner_id"]
                    if ptype == '0f00':
                        uid_enc = hd[12:22]
                        uid = dec_uid(uid_enc)
                        pending = session.pop_pending(uid)
                        if pending == 'status':
                            result = parse_status_resp(hd)
                            if result:
                                msgs = _fmt_status(result)
                                for m in msgs:
                                    session.send_msg(uid, m)
                                    time.sleep(0.15)
                            else:
                                session.send_msg(uid, "[b][c]No data found")
                        elif pending == 'getid':
                            try:
                                decoded = json.loads(decode_packet(hd[10:]))
                                room_id = None
                                try:
                                    room_id = decoded["5"]["data"]["1"]["data"]["15"]["data"]
                                except:
                                    pass
                                if room_id:
                                    session.send_msg(uid, f"{format_uid(room_id)}")
                                else:
                                    session.send_msg(uid, "Not in room")
                            except:
                                pass
                    if hd.startswith("0500000") and plen >= 600:
                        uid_enc = hd[12:22]
                        uid = dec_uid(uid_enc)
                        session.uid_enc = uid_enc
                        session.uid = uid
                        threading.Timer(0.3, session.send_msg, args=(uid, f"""{BRAND_TAG}
[e6df22][B] Telegram: [FF69B4]{TELEGRAM}
[9370DB]Commands → /help
[0dfff7]Enjoy {BRAND}""")).start()
                    if ptype == '1200' and has_command(data):
                        uid_enc = hd[12:22]
                        msg_text = extract_chat_msg(hd)
                        if msg_text:
                            session.dispatch(msg_text, uid_enc)
                    if client.send(data) <= 0:
                        break
                except socket.timeout:
                    pass
                except:
                    break
    except:
        pass
    finally:
        pool.remove(session.sid)
        try:
            client.close()
        except:
            pass
        try:
            remote.close()
        except:
            pass
        session.server_conns.pop(skey, None)

def _fmt_status(result):
    msgs = []
    tid = format_uid(result["id"])
    s = result["status"]
    if s == 1:
        msgs.append(f"[b][c][00FF00]Solo\nUID: {tid}")
    elif s == 2:
        msgs.append(f"[b][c][FFFF00]In Squad\nUID: {tid}")
        if result["leader_id"]:
            msgs.append(f"Leader: {format_uid(result['leader_id'])}")
        if result["group_count"] is not None and result["group_max"] is not None:
            msgs.append(f"Members: {result['group_count']}/{result['group_max']+1}")
    elif result["status"] in [3, 5]:
        msgs.append(f"[b][c][FF4500]In Game\nUID: {tid}")
    else:
        msgs.append(f"[b][c]Status: {s}\nUID: {tid}")
    if result["last_login"]:
        ts = datetime.fromtimestamp(result["last_login"]).strftime('%I:%M %p %d/%m/%y')
        msgs.append(f"Last Login: {ts}")
    return msgs

def start_proxy(host="127.0.0.1", port=3000):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(20)
    term_print(f"Proxy → {host}:{port}", "\033[94m")
    while True:
        try:
            conn, _ = srv.accept()
            threading.Thread(target=handle_client, args=(conn,), daemon=True).start()
        except:
            pass

def main():
    term_banner()
    create_game_config()
    threading.Thread(target=extract_keys_loop, daemon=True).start()
    term_print(f"Key monitor started", "\033[93m")
    start_proxy("127.0.0.1", 3000)

if __name__ == "__main__":
    main()