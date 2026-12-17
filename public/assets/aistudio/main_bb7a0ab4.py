"""
EXONIDE PRO - PCAP ANALYZER V2.8

USAGE
  python app.py                      interactive: pick a capture from PCAPdroid/Download
  python app.py capture.pcap [out]   analyze one capture
  python app.py -s "key:0x6b00" OUT  search existing output
  python app.py -i OUT               interactive search prompt

EXPORT
  out/tcp.json             all TCP / TLS / FF-TCP packets (with structured body)
  out/udp.json             all UDP / RUDP / in-game packets (with structured body)
  out/http.json            all HTTP requests & API calls (method, host, full url, body)
  out/window.json          all packets in --window START END (when --window is used)
  out/actions/             per-action exports (movement, skill, team, match, ...)
  out/mack_glory/          numbered category packs + GLORY_INDEX.json

  Each json file:
    { version, capture, generated_at, stats, packets: [ ... ] }

  Packet fields (searchable): pkt, time, dir, proto, src, dst, host, url,
    key, name, cmd, cmd_name, schema, tags, confidence, size, digest, hex, body, decoded, ...

CONFIDENCE
  high    schema matched, or known key + valid frame
  medium  known key, partial header
  low     keyword guess / weak_key
  none    no evidence

SEARCH FIELDS
  key: magic: proto: dir: name: cmd: tag: ip: port: host: url: hex: body: text: pkt: src: dst: conf: digest: schema:
"""

import sys
import os
import re
import json
import time
import gzip
import math
import shlex
import base64
import socket
import struct
import shutil
import hashlib
import logging
import argparse
import ipaddress
import traceback
from datetime import datetime, timezone
from dataclasses import dataclass, field as dc_field
from typing import List, Dict, Any, Optional, Tuple
from collections import OrderedDict, Counter, deque

logging.basicConfig(level=logging.ERROR, format="%(levelname)s: %(message)s")

HAS_AES = False
try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad
    HAS_AES = True
except Exception:
    try:
        from Cryptodome.Cipher import AES
        from Cryptodome.Util.Padding import unpad
        HAS_AES = True
    except Exception:
        pass

HAS_THUNDERFF_PB2 = False
try:
    import thunderFF_pb2
    HAS_THUNDERFF_PB2 = True
except Exception:
    pass

VERSION = "V2.8-PRO-FULL"


class Colors:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    MAGENTA = "\033[95m"
    WHITE = "\033[97m"
    DIM = "\033[2m"
    BOLD = "\033[1m"
    END = "\033[0m"

    @classmethod
    def disable(cls):
        for k in list(vars(cls)):
            if k.isupper():
                setattr(cls, k, "")


_enc = (getattr(sys.stdout, "encoding", "") or "").lower().replace("-", "")
UNICODE = _enc == "utf8"
if UNICODE:
    H, V, TL, TR, BL, BR = "─", "│", "╭", "╮", "╰", "╯"
    BAR_ON, BAR_OFF, DOT, ARROW = "█", "░", "•", "→"
else:
    H, V, TL, TR, BL, BR = "-", "|", "+", "+", "+", "+"
    BAR_ON, BAR_OFF, DOT, ARROW = "#", ".", "*", "->"


def term_width() -> int:
    try:
        return max(60, min(shutil.get_terminal_size((80, 24)).columns, 110))
    except Exception:
        return 80


def ok(msg): print(f"{Colors.GREEN}[+]{Colors.END} {msg}")
def err(msg): print(f"{Colors.RED}[-]{Colors.END} {msg}")
def warn(msg): print(f"{Colors.YELLOW}[!]{Colors.END} {msg}")
def info(msg): print(f"{Colors.CYAN}[i]{Colors.END} {msg}")


def section(title: str):
    w = term_width()
    line = H * max(w - len(title) - 5, 3)
    print()
    print(f"{Colors.CYAN}{Colors.BOLD}{H}{H} {title} {line}{Colors.END}")


def kv(label: str, value, width: int = 24, color: str = ""):
    print(f"  {Colors.DIM}{label:<{width}}{Colors.END} {color}{value}{Colors.END}")


def bar(frac: float, width: int = 24) -> str:
    frac = 0.0 if frac < 0 else (1.0 if frac > 1 else frac)
    n = int(round(width * frac))
    return BAR_ON * n + BAR_OFF * (width - n)


def banner():
    w = min(term_width(), 68)
    inner = w - 2
    lines = [
        (f"EXONIDE PRO  {DOT}  PCAP ANALYZER  {VERSION}", Colors.WHITE + Colors.BOLD),
        ("TCP  UDP  HTTP  DNS  TLS  Protobuf  Search  Export", Colors.DIM),
    ]
    print()
    print(f"{Colors.CYAN}{TL}{H * inner}{TR}{Colors.END}")
    for text, col in lines:
        print(f"{Colors.CYAN}{V}{Colors.END}{col}{text.center(inner)}{Colors.END}{Colors.CYAN}{V}{Colors.END}")
    print(f"{Colors.CYAN}{BL}{H * inner}{BR}{Colors.END}")


STATIC_KEY = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
STATIC_IV = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

HEX_PATTERN = re.compile(r"^[0-9a-fA-F\s]+$")

MAX_PENDING_SEGMENTS = 128
MAX_PENDING_BYTES = 2 * 1024 * 1024
OPAQUE_DISCARD_LIMIT = 256 * 1024
MAX_TLS_RECORD = 18432
MAX_META_EVENTS = 500000
MAX_CAPLEN = 64 * 1024 * 1024
MAX_BLOCK_LEN = 128 * 1024 * 1024
MAX_PB_DEPTH = 10
MAX_FF_UNKNOWN_LEN = 20480        # tcp.proto EProtocol.ProtoSize_MAXPACKETSIZE = 20480
MAX_RAW_ENTRIES = 2000000
MAX_FLOWS = 500000
MAX_KEY_PACKETS_PER_TAG = 20000
MAX_PLAUSIBLE_FIELD = 4096
MAX_ACTION_RECORDS = 500000
MAX_ACTION_DIGESTS = 300000
MIN_SCHEMA_KNOWN_RATIO = 0.6

TLS_PORTS = {443, 8443}

# -----------------------------------------------------------------------------
# MAGIC BYTES & MESSAGE KEYS (Existing + EProtocol from tcp.proto)
# -----------------------------------------------------------------------------
MSG_KEY_NAMES = {
    # 0x01: INIT / Auth
    0x0100: "Auth_Request", 0x0101: "Auth_Response", 0x0102: "Init_Handshake",
    0x0103: "Init_Confirm", 0x011D: "Auth_Token_Related",
    # 0x02: HEARTBEAT / Login / Startup
    0x0200: "Login_Start", 0x0201: "Login_Result", 0x0202: "Heartbeat_Ping",
    0x0203: "Heartbeat_Pong", 0x0214: "TCP_Startup_IND", 0x0215: "TCP_Startup_ME",
    0x0219: "TCP_Startup_BD",
    # 0x03: MATCHMAKING (EProtocol=3, EMatchmaking.Proto)
    0x0300: "Match_Found_Response", 0x0301: "Match_Found_Ack", 0x0302: "Matchmaking_Cancel",
    0x0303: "Matchmaking_GroupStart", 0x0304: "Matchmaking_GroupCancel",
    0x0305: "Matchmaking_Success_Ntf", 0x0306: "Matchmaking_DropMatch",
    0x0307: "Matchmaking_GameOpeningInfo", 0x0308: "Matchmaking_CheckIngamePlayer",
    0x0309: "Matchmaking_ClearIngamePlayer", 0x030A: "Matchmaking_AntiAddiction_Ntf",
    0x030B: "Matchmaking_Start_Ntf", 0x030C: "Matchmaking_MassGroupStart",
    0x030D: "Matchmaking_MassGroupCancel", 0x030E: "Matchmaking_Stop_Ntf",
    0x0314: "Match_Search_IND", 0x0315: "Match_Search_ME", 0x0319: "Match_Search_BD",
    # 0x04: STATS (EProtocol=4)
    0x0401: "Stats_MatchStats_Ntf",
    # 0x05: GROUP / Team (EProtocol=5, EGroup.Proto)
    0x0500: "Team_Invite", 0x0501: "Team_Info", 0x0502: "Group_Invite",
    0x0503: "Group_Invite_Ntf", 0x0504: "Group_Accept", 0x0505: "Group_Refuse",
    0x0506: "Group_Join_Ntf", 0x0507: "Group_Leave", 0x0508: "Group_Leave_Ntf",
    0x0509: "Group_Start", 0x050A: "Group_Start_Ntf", 0x050B: "Group_Stop",
    0x050C: "Group_Stop_Ntf", 0x050D: "Group_Dismiss_Ntf", 0x050E: "Group_Info",
    0x050F: "Group_Ready", 0x0510: "Group_Ready_Ntf", 0x0511: "Group_Change",
    0x0512: "Group_Change_Ntf", 0x0513: "Group_JoinRoom", 0x0514: "Team_IND",
    0x0515: "Team_Global", 0x0516: "Team_Create", 0x0517: "Team_Join_Code",
    0x0518: "Team_Leave", 0x0519: "Team_BD", 0x051A: "Group_AntiAddiction_Ntf",
    0x051B: "Group_TeammateCheating_Ntf", 0x051C: "Group_ChangeMap_Ntf",
    0x051D: "Group_ChangeAvailableMaps", 0x051E: "Group_ChangeAvailableMaps_Ntf",
    0x051F: "Group_GetGroupCode", 0x0520: "Team_Ready", 0x0521: "Team_Start_Match",
    0x0522: "Group_JoinRequest_Ntf", 0x0523: "Group_KickOut", 0x0524: "Group_ChangePubPvt",
    0x0525: "Group_ChangePubPvt_Ntf", 0x0526: "Group_AcceptJoin", 0x0527: "Group_CSRankingBan_Ntf",
    # 0x06: FRIEND (EProtocol=6)
    0x0600: "Social_Action", 0x0601: "Friend_Request_Ntf", 0x0602: "Friend_Confirm_Ntf",
    0x0603: "Friend_Remove_Ntf", 0x0604: "Friend_RelatedOnline_Ntf",
    0x0605: "Friend_RelatedRequest_Ntf", 0x0606: "Friend_RelatedConfirm_Ntf",
    0x0607: "Friend_RelatedDecline_Ntf", 0x0608: "Friend_RelatedExpire_Ntf",
    0x0609: "Friend_IntimacyChange_Ntf",
    # 0x07: MAIL
    0x0701: "Mail_Push_Ntf",
    # 0x08: INVENTORY
    0x0801: "Inventory_Topup_Ntf", 0x0802: "Inventory_MoneyUpdate_Ntf",
    0x0803: "Inventory_NewItems_Ntf", 0x0804: "Inventory_RebateCard_Ntf",
    0x0805: "Inventory_RebateCardRedeem_Ntf", 0x0806: "Inventory_ItemChange_Ntf",
    0x0807: "Inventory_SelectedItemsChange_Ntf", 0x0808: "Inventory_EpCard_Ntf",
    0x0809: "Inventory_InstallmentNew_Ntf", 0x080A: "Inventory_InstallmentChange_Ntf",
    0x080B: "Inventory_InstallmentDelete_Ntf", 0x080C: "Inventory_InstallmentPay_Ntf",
    0x080D: "Inventory_LimitedAvatarExpire_Ntf",
    # 0x09..0x0D
    0x0901: "Backpack_Update", 0x0A01: "Activity_Update_Ntf",
    0x0B01: "Account_MultiLogin_Ntf", 0x0B02: "Account_InvalidVersion_Ntf",
    0x0B03: "Account_Blacklist_Ntf", 0x0B04: "Account_LevelUp_Ntf",
    0x0B05: "Account_RoleChanged_Ntf", 0x0B06: "Account_Deleted_Ntf",
    0x0C01: "Clan_RequestJoin_Ntf", 0x0C02: "Clan_ConfirmAdd_Ntf",
    0x0C03: "Clan_RemoveMember_Ntf", 0x0C04: "Clan_Invite_Ntf",
    0x0C05: "Clan_ApproveInvitation_Ntf", 0x0C06: "Clan_Dismiss_Ntf",
    0x0C07: "Clan_AutoJoin_Ntf", 0x0C08: "Clan_NewLuckyBag_Ntf",
    0x0C09: "Clan_ApplyForDeputy_Ntf", 0x0C0A: "Clan_DeputyCaptain_Ntf",
    0x0C0B: "Clan_JoinClanWar_Ntf", 0x0C0C: "Clan_QuitClanWar_Ntf",
    0x0C0D: "Clan_RemoveClanWarMember_Ntf", 0x0C0E: "Clan_AppointClanWarCaptain_Ntf",
    0x0C0F: "Clan_PrepareClanWar_Ntf", 0x0C10: "Clan_InviteClanWar_Ntf",
    0x0C11: "Clan_MemberPrepareClanWar_Ntf",
    0x0D01: "Profile_NewProfile_Ntf", 0x0D02: "Profile_NewSkill_Ntf",
    0x0D03: "Profile_Change_Ntf", 0x0D04: "Profile_AwakenTaskChange_Ntf",
    # 0x0E: ROOM
    0x0E01: "Room_List", 0x0E02: "Room_Create", 0x0E03: "Room_Join",
    0x0E04: "Room_Spectate", 0x0E05: "Room_Join_Ntf", 0x0E06: "Room_Leave",
    0x0E07: "Room_Leave_Ntf", 0x0E08: "Room_Dismiss_Ntf", 0x0E09: "Room_Kick",
    0x0E0A: "Room_Kick_Ntf", 0x0E0B: "Room_Start", 0x0E0C: "Room_Info",
    0x0E0D: "Room_Change", 0x0E0E: "Room_Change_Ntf", 0x0E0F: "Room_DropMatch",
    0x0E10: "Room_MatchmakingSuss_Ntf", 0x0E11: "Room_State_Ntf",
    0x0E12: "Room_CheckIngamePlayer", 0x0E13: "Room_ClearIngamePlayer",
    0x0E14: "Room_SwitchSeat", 0x0E15: "Room_Spam", 0x0E16: "Room_Invite",
    0x0E17: "Room_Invite_Ntf", 0x0E18: "Room_SetReady", 0x0E19: "Room_SetReady_Ntf",
    0x0E1A: "Room_RealCreate", 0x0E1B: "Room_AdminSetIcon", 0x0E1C: "Room_AdminDismiss",
    0x0E1D: "Room_AntiAddiction_Ntf", 0x0E1E: "Room_TeammateCheating_Ntf",
    0x0E1F: "Room_AdminGetMatchStats", 0x0E20: "Room_CreateRule",
    0x0E21: "Room_ChangeAvailableMaps", 0x0E22: "Room_ChangeAvailableMaps_Ntf",
    0x0E23: "Room_EmulatorCheck_Ntf", 0x0E24: "Room_OwnerSwitchGroup",
    0x0E25: "Room_OwnerSwitchGroup_Ntf", 0x0E26: "Room_RoleCheck_Ntf",
    0x0E27: "Room_CountDown", 0x0E28: "Room_CountDown_Ntf",
    # 0x0F..0x21
    0x0F01: "Presence_List", 0x0F15: "Player_Status",
    0x1001: "ElitePass_ChallengeComplete_Ntf", 0x1002: "ElitePass_AccountLevelUp_Ntf",
    0x1003: "ElitePass_QuestComplete_Ntf",
    0x1101: "Reconnection_Check", 0x1102: "Reconnection_Clear",
    0x1103: "Reconnection_GameInfo", 0x1104: "Reconnection_RoomInfo",
    0x1201: "Squad_Chat", 0x1202: "Channel_TextMsg_Ntf", 0x1203: "Channel_Join",
    0x1204: "Channel_Leave", 0x1205: "Channel_JoinWorld_Ntf", 0x1215: "Room_Chat",
    0x1301: "Store_IAPPurchaseDone", 0x1302: "Store_PBWPurchaseDone", 0x1303: "Store_IAPInfoChange",
    0x1501: "Pet_LevelUp_Ntf",
    0x1601: "Manual_WeaponReward_Ntf", 0x1602: "Manual_MapReward_Ntf",
    0x1701: "Championship_RequestJoin_Ntf", 0x1702: "Championship_ConfirmAdd_Ntf",
    0x1703: "Championship_RemoveMember_Ntf", 0x1704: "Championship_Invite_Ntf",
    0x1705: "Championship_ApproveInvite_Ntf", 0x1706: "Championship_Dismiss_Ntf",
    0x1707: "Championship_MatchEnd_Ntf", 0x1708: "Championship_FakeSubmit_Ntf",
    0x1709: "Championship_DeclineInvite_Ntf",
    0x1801: "AntiAddiction_Hint_Ntf", 0x1901: "Fresh_Update_Ntf",
    0x1A01: "Linkage_Update_Ntf", 0x1B01: "Attendance_Update_Ntf",
    0x1C01: "LimitedEvent_RampagePoints_Ntf", 0x1C02: "LimitedEvent_MoneyHeistHelp_Ntf",
    0x1C03: "LimitedEvent_SpeedTaskChange_Ntf", 0x1C04: "LimitedEvent_GoliathAFKGroup_Ntf",
    0x1C07: "LimitedEvent_SupercarHelp_Ntf", 0x1C08: "LimitedEvent_JumpsuitHelp_Ntf",
    0x1D01: "MTP_RecvAntiData", 0x1D02: "MTP_SendDataToClient_Ntf",
    0x1D03: "MTP_LightFeature_Ntf", 0x1D04: "MTP_TickUser", 0x1D05: "MTP_SecReportFlow",
    0x1E01: "Chat_Report", 0x1E02: "Chat_LikeMsg",
    0x1F01: "Cup_RequestJoin_Ntf", 0x1F02: "Cup_ConfirmAdd_Ntf",
    0x1F03: "Cup_RemoveMember_Ntf", 0x1F04: "Cup_Invite_Ntf",
    0x1F05: "Cup_ApproveInvite_Ntf", 0x1F06: "Cup_Dismiss_Ntf",
    0x1F07: "Cup_TeamMatchEnd_Ntf", 0x1F08: "Cup_LockTeam",
    0x2001: "VipCard_Purchase_Ntf",
    0x2101: "Chummy_Request_Ntf", 0x2102: "Chummy_ConfirmAdding_Ntf",
    0x2103: "Chummy_StateChange_Ntf", 0x2104: "Chummy_Dismissed_Ntf",
    0x2105: "Chummy_IntimacyChange_Ntf",
    # Profile / Region / Auth Prefixes
    0x5C5D: "Profile_RAFIN",
    0x7114: "Auth_Prefix_IND", 0x7115: "Auth_Prefix_ME", 0x7119: "Auth_Prefix_BD",
    0x9214: "Token_Prefix_IND", 0x9215: "Token_Prefix_ME", 0x9219: "Token_Prefix_BD",
    # UDP / RUDP two-byte style
    0x5A00: "UDP_Sharma_Control", 0x5B00: "UDP_Hello_Key", 0x5E00: "UDP_Thunder_Data",
    0x6300: "UDP_Hello_Join", 0x6600: "UDP_State_Ping_A", 0x6800: "UDP_Anti_AFK",
    0x6900: "UDP_Ping_Host", 0x6B00: "UDP_Movement_Position", 0x6C00: "UDP_Shoot_Action",
    0x6D00: "UDP_Item_Pickup", 0x6E00: "UDP_Vehicle_Enter", 0x6F00: "UDP_Gun_Switch",
    0x7000: "UDP_Ping_Ext",
    # Single-byte RUDP msg keys
    0x005A: "UDP_Sharma_Control", 0x005B: "UDP_Hello_Server", 0x005C: "UDP_Hello_Server",
    0x005E: "UDP_Thunder_Data", 0x0062: "RUDP_Join_Match", 0x0063: "UDP_Hello",
    0x0064: "UDP_ACK", 0x0065: "UDP_State_A", 0x0066: "UDP_State_B", 0x0067: "UDP_State_C",
    0x0068: "UDP_Anti_AFK", 0x0069: "UDP_Ping_Host", 0x006A: "UDP_State_D",
    0x006B: "UDP_Movement", 0x006C: "UDP_Shoot", 0x006D: "UDP_Ping",
    0x006E: "UDP_Skill_Key_A", 0x006F: "UDP_Skill_Key_B", 0x0070: "UDP_Skill_Key_C",
    0x0071: "UDP_Skill_Key_D", 0x0072: "UDP_Skill_Key_E", 0x0073: "UDP_Skill_Key_F",
    0x0074: "UDP_Skill_Key_G", 0x0075: "UDP_Skill_Key_H",
    # Guild Glory / bot automation magic keys
    0x00F8: "Skill_Use_Homor", 0x00F9: "Skill_Use_Generic",
    0x07D0: "Echo_Tick", 0x07D1: "Player_State_Upload",
    0x07DB: "UDP_PET_STATE_SYNC", 0x07DC: "UDP_PLAYER_STATE_SYNC_V2",
    0x00F0: "Character_Select", 0x00F1: "Character_Equip", 0x00F2: "Newbie_Role_Equip",
}

KEY_SCHEMA_HINTS = {
    0x0301: ["MatchmakingStartReq", "StartMatch"], 0x0303: ["MatchmakingGroupStartReq"],
    0x0305: ["MatchmakingSussNtf"], 0x0306: ["MatchmakingDropMatchReq"],
    0x0307: ["GameOpeningInfoReq"], 0x0308: ["MatchmakingCheckIngamePlayerReq"],
    0x030B: ["MatchmakingStartNtf"], 0x030C: ["MatchmakingMassGroupStartReq"],
    0x030D: ["MatchmakingMassGroupCancelReq"],
    0x0314: ["MatchmakingStartReq", "StartMatch"], 0x0315: ["MatchmakingStartReq", "StartMatch"],
    0x0319: ["MatchmakingStartReq", "StartMatch"], 0x0401: ["MatchStatsRes"],
    0x0501: ["GroupCreateReq", "GroupInfo"], 0x0502: ["GroupInviteReq"],
    0x0503: ["GroupInviteNtf"], 0x0504: ["GroupAcceptReq"], 0x0505: ["GroupRefuseReq"],
    0x0506: ["GroupInfo"], 0x0507: ["GroupLeaveReq"], 0x0508: ["GroupLeaveNtf"],
    0x0509: ["GroupStartReq"], 0x050A: ["GroupStartNtf"], 0x050B: ["GroupStopReq"],
    0x050C: ["GroupStopNtf"], 0x050D: ["GroupDismissNtf"], 0x050E: ["GroupInfoReq", "GroupInfo"],
    0x050F: ["GroupReadyReq"], 0x0511: ["GroupChangeReq"], 0x0512: ["GroupInfo"],
    0x0513: ["GroupJoinRoomReq"], 0x0514: ["GroupCreateReq", "GroupInfo"],
    0x0515: ["GroupCreateReq", "GroupInfo"], 0x0516: ["GroupCreateReq"],
    0x0517: ["GroupJoinReq"], 0x0518: ["GroupLeaveReq"], 0x0519: ["GroupCreateReq", "GroupInfo"],
    0x051B: ["TeammateCheatingNtf"], 0x051C: ["ChangeMapNtf"],
    0x051D: ["GroupChangeAvailableMapsReq"], 0x051E: ["GroupChangeAvailableMapsNtf"],
    0x051F: ["GetGroupCodeReq"], 0x0520: ["GroupReadyReq", "GetGroupCodeNtf"],
    0x0521: ["GroupStartReq", "GroupJoinReq"], 0x0522: ["GroupJoinRequestNtf"],
    0x0523: ["KickOutReq"], 0x0524: ["ChangePubPvtReq"], 0x0525: ["ChangePubPvtNtf"],
    0x0526: ["GroupAcceptJoinReq"], 0x0527: ["CSRankingBanNtf"],
    0x0601: ["FriendReq"], 0x0602: ["FriendReq"], 0x0603: ["FriendReq"],
    0x0604: ["RelatedFriendOnlineNtf"], 0x0605: ["RelatedFriendRequestNtf"],
    0x0609: ["IntimacyChangeNtf"], 0x0701: ["PushMailNtf"],
    0x0801: ["InventoryTopupNtf"], 0x0802: ["InventoryWalletUpdateNtf"],
    0x0803: ["AwardDataTCP"], 0x0804: ["InventoryRebateCardNtf"], 0x0808: ["InventoryEpCardNtf"],
    0x0A01: ["ActivityUpdateNtf"], 0x0B04: ["AccountLevelUpInfo"], 0x0B05: ["AccountRoleInfo"],
    0x0C02: ["ConfirmAddReq"], 0x0C03: ["RemoveMemberReq"], 0x0C04: ["InviteToClanReq"],
    0x0C05: ["ApproveInvitationReq"], 0x0C06: ["DismissReq"], 0x0C07: ["AutoJoinReq"],
    0x0C08: ["NewLuckyBagList", "NewLuckyBagReq"], 0x0C09: ["ApplyForDeputyReq"],
    0x0C0A: ["DeputyCaptainReq"], 0x0C0B: ["JoinClanWarReq"], 0x0C0C: ["QuitClanWarReq"],
    0x0C0D: ["RemoveClanWarMemberReq"], 0x0C0E: ["AppointClanWarNewCaptainReq"],
    0x0C0F: ["PrepareClanWarReq"], 0x0C10: ["InviteToClanWarReq"], 0x0C11: ["MemberPrepareReq"],
    0x0D02: ["ProfileNewSkillNtf"], 0x0D04: ["AwakenTaskChangeNtf"],
    0x0E01: ["RoomListReq", "RoomListRes"], 0x0E02: ["RoomCreateReq"], 0x0E03: ["RoomJoinReq"],
    0x0E04: ["RoomSpectateReq"], 0x0E05: ["RoomJoinNtf"], 0x0E06: ["RoomLeaveReq"],
    0x0E07: ["RoomLeaveNtf"], 0x0E08: ["RoomDismissNtf"], 0x0E09: ["RoomKickReq"],
    0x0E0A: ["RoomKickNtf"], 0x0E0B: ["RoomStartReq"], 0x0E0C: ["RoomInfoReq", "RoomInfo"],
    0x0E0D: ["RoomChangeReq"], 0x0E0E: ["RoomInfo"], 0x0E10: ["MatchmakingSussNtf"],
    0x0E11: ["RoomStateNtf"], 0x0E14: ["RoomSwitchSeatReq"], 0x0E16: ["RoomInviteReq"],
    0x0E17: ["RoomInviteNtf"], 0x0E18: ["RoomSetReadyReq"], 0x0E19: ["RoomSetReadyNtf"],
    0x0E21: ["RoomChangeAvailableMapsReq"], 0x0E22: ["RoomChangeAvailableMapsNtf"],
    0x0E23: ["EmulatorCheckPlayersNtf"], 0x0E24: ["RoomOwnerSwitchGroupReq"],
    0x0E26: ["RoleCheckPlayersNtf"], 0x0E27: ["RoomCountDownReq"], 0x0E28: ["RoomCountDownNtf"],
    0x0F01: ["PresenceListReq", "PresenceListRes"], 0x0F15: ["PresenceListRes", "PresenceListReq"],
    0x1002: ["AccountEPLevelUpInfo"],
    0x1201: ["TextMsgReq"], 0x1202: ["TextMsgReq"], 0x1203: ["ChannelIDReq"],
    0x1204: ["ChannelIDReq"], 0x1205: ["JoinWorldChanNtf"], 0x1215: ["TextMsgReq"],
    0x1501: ["PetLevelUpNtf"], 0x1601: ["ManualWeaponRewardUpdateNtf"],
    0x1602: ["ManualMapRewardUpdateNtf"], 0x1701: ["RequestJoinChampionshipTeamReq"],
    0x1702: ["ConfirmAddChampionshipTeamReq"], 0x1703: ["RemoveChampionshipTeamMemberReq"],
    0x1704: ["InviteToChampionshipTeamReq"], 0x1705: ["ApproveChampionshipTeamInvitationReq"],
    0x1706: ["DismissChampionshipTeamReq"], 0x1707: ["MatchEndInfo"],
    0x1709: ["DeclineChampionshipTeamInvitationReq"], 0x1801: ["AntiAddictionHint"],
    0x1901: ["FreshActivityUpdateNtf"], 0x1A01: ["LinkageActivityUpdateNtf"],
    0x1C01: ["RampagePointsUpdateNtf"], 0x1C02: ["AddMoneyHeistHelpNtf"],
    0x1C03: ["SpeedFromTaskChangeNtf"], 0x1C04: ["GoliathAFKGroupUpdateNtf"],
    0x1C08: ["JumpsuitReceiveHelpNtf"], 0x1D01: ["RecvAntiDataReq"],
    0x1D02: ["SendDataToClientNtf"], 0x1D03: ["LightFeatureNtf"], 0x1D05: ["SecReportFlowReq"],
    0x1E01: ["ReportChatReq"], 0x1E02: ["LikeMsgReq"],
    0x1F01: ["RequestJoinCupTeamReq"], 0x1F02: ["ConfirmAddCupTeamReq"],
    0x1F03: ["RemoveCupTeamMemberReq"], 0x1F04: ["InviteToCupTeamReq"],
    0x1F05: ["ApproveCupTeamInvitationReq"], 0x1F06: ["DismissCupTeamReq"],
    0x1F07: ["TeamMatchEndInfo"], 0x1F08: ["LockCupTeamReq"],
    0x2001: ["VipCardPurchaseNtf"], 0x2101: ["ChummyRequestNtf"],
    0x2102: ["ConfirmAddingChummyNtf"], 0x2103: ["ChummyStateChangeNtf"],
    0x2104: ["ChummyDismissedNtf"], 0x2105: ["ChummyIntimacyChangeNtf"],
}

# Complete RUDP/UDP command IDs (live capture IDs)
CMD_NAMES = {
    0: "INVALID_MESSAGE_ID", 1: "UDP_HELLO", 2: "UDP_ACK", 3: "UDP_PING",
    4: "UDP_BYEBYE", 5: "UDP_LONGTIMENOSEE", 6: "MUDP_CONNECT_ACK",
    99: "RUDP_SPLITTED_DATAGRAM",
    100: "RUDP_JOIN_MATCH", 101: "RUDP_PLAYER_JOIN", 102: "RUDP_PLAYER_QUIT",
    103: "RUDP_MATCH_END", 104: "RUDP_START_FIRE", 105: "RUDP_STOP_FIRE",
    106: "RUDP_TAKE_DAMAGE", 107: "RUDP_DEAD", 108: "RUDP_CHANGE_INVENTORY_ON_HAND",
    109: "RUDP_OPEN_DOOR", 110: "RUDP_BATTLE_START", 111: "RUDP_PICKUP_INVENTORY",
    112: "RUDP_DROP_INVENTORY", 113: "RUDP_USE_INVENTORY", 114: "RUDP_ADD_PICKUP",
    115: "RUDP_DEL_PICKUP", 116: "RUDP_SYNC_SCENE_INFO", 117: "RUDP_SAFE_ZONE_CHANGE",
    118: "RUDP_BIND_PRI", 119: "RUDP_EQUIP", 120: "RUDP_UNEQUIP",
    121: "RUDP_EQUIPMENT_CHANGED", 122: "RUDP_EQUIP_ATTACHMENT",
    123: "RUDP_UNEQUIP_ATTACHMENT", 124: "RUDP_ATTACHMENT_CHANGED",
    125: "RUDP_GETON_VEHICLE", 126: "RUDP_GETOFF_VEHICLE",
    127: "RUDP_VEHICLE_TAKE_DAMAGE", 128: "RUDP_VEHICLE_DEAD",
    129: "RUDP_FORCE_SYNC_VEHICLE_STATE", 130: "RUDP_JOIN_MATCH_FINISHED",
    131: "RUDP_TRYUSE_INVENTORY", 132: "RUDP_CANCELUSE_INVENTORY",
    133: "RUDP_START_RELOAD", 134: "RUDP_STOP_RELOAD",
    135: "RUDP_SYNC_PLAYERS_VISIBILITY", 136: "RUDP_SYNC_VEHICLES_VISIBILITY",
    137: "RUDP_START_SNIPER", 138: "RUDP_STOP_SNIPER", 139: "RUDP_KNOCK_DOWN",
    140: "RUDP_KNOCK_REVIVE", 141: "RUDP_KNOCK_REVIVE_SELFRESCURE",
    142: "RUDP_START_RESCURE", 143: "RUDP_STOP_RESCURE",
    144: "RUDP_FORCE_SYNC_PLAYER_STATE", 145: "RUDP_TELEPORT_PLAYER",
    146: "RUDP_CONFIRM_SERVERFORCE_SYNC_PLAYER_STATE", 147: "RUDP_INIT_VEHICLE_STATE",
    148: "RUDP_MAPMARK_CHANGED", 149: "RUDP_SWITCH_OBSERVE", 150: "RUDP_NOTIFY_AI_INFO",
    151: "RUDP_PLANTBOMB", 152: "RUDP_TRY_REMOVEBOMB", 153: "RUDP_REMOVEBOMB",
    154: "RUDP_AIRDROP_START", 155: "RUDP_AIRDRAGON_START", 156: "RUDP_BOMB",
    157: "RUDP_CUSTOM_BOMBEVENT", 158: "RUDP_HITPROTECTION",
    159: "RUDP_PROJECTILE_STATE_SYNC", 160: "RUDP_PROJECTILE_THROW",
    161: "RUDP_PROJECTILE_EXPLODE", 162: "RUDP_START_GRENADE", 163: "RUDP_STOP_GRENADE",
    164: "RUDP_CUSTOM_ANIMATION", 165: "RUDP_UAV_REVEAL_PLAYERS",
    166: "RUDP_UAV_TAKE_DAMAGE", 167: "RUDP_UAV_DEAD", 168: "RUDP_SHOW_DAMAGE",
    169: "RUDP_SHOW_SHOW_SHILED_ATTACKED", 170: "RUDP_UPDATE_BUFFBEHAVIOR",
    171: "RUDP_VEHICLE_EXPLODE", 172: "RUDP_AIRDROP_INWATER",
    173: "RUDP_SWITCH_ATTACHMENT", 174: "RUDP_SYNC_INVENTORY_INFO",
    175: "RUDP_SYNC_OTHER_ATTACHMENT_INFO", 176: "RUDP_SYNC_REGION_ACTIVITIES",
    177: "RUDP_VEHICLE_CHANGE_SHAPE", 178: "RUDP_VEHICLE_INIT_INVENTORY",
    179: "RUDP_VEHICLE_SYNC_INVENTORY", 180: "RUDP_VEHICLE_PICKUP_INVENTORY",
    181: "RUDP_VEHICLE_DROP_INVENTORY", 182: "RUDP_VEHICLE_EQUIPMENT_CHANGED",
    183: "RUDP_VEHICLE_USE_INVENTORY", 184: "RUDP_VEHICLE_TRYUSE_INVENTORY",
    185: "RUDP_VEHICLE_CANCELUSE_INVENTORY", 186: "RUDP_VEHICLE_CHANGE_AUTH",
    187: "RUDP_VEHICLE_CHANGE_SEAT", 188: "RUDP_SPECTATOR_JOIN",
    189: "RUDP_VEHICLE_ASK_CHANGE_SEAT", 190: "RUDP_VEHICLE_CONFIRM_CHANGE_SEAT",
    191: "RUDP_PLAYER_QUIT_REQ", 192: "RUDP_PLAYER_QUIT_RES", 193: "RUDP_START_CLIMB",
    194: "RUDP_VEHICLE_CHANGE_ParachuteState", 195: "RUDP_TEAM_INFO",
    196: "RUDP_AIRDROP_REENTER", 197: "RUDP_SPECTATOR_PLAYERTAKEDAMAGE",
    198: "RUDP_GETON_STROP", 199: "RUDP_GETOFF_STROP", 200: "RUDP_SYNC_STROP_STATUS",
    201: "RUDP_SYNC_REMOVE_STROPS", 202: "RUDP_SYNC_TIMING_TREASURE_BOX",
    203: "RUDP_DOOR_TAKE_DAMAGE", 204: "RUDP_PLAYER_DO_ACTION",
    205: "RUDP_OILDRUMS_TAKE_DAMAGE", 206: "RUDP_OILDRUMS_USE", 207: "RUDP_OILDRUMS_BROKEN",
    208: "RUDP_VEHICLE_PICKUP_SOUND", 209: "RUDP_LOADOUT_CAMPFIRE_SYNCSTATE",
    210: "RUDP_LOADOUT_CAMPFIRE_REENTERSYNC", 211: "RUDP_LOADOUT_TREASURE_SYNCSTATE",
    212: "RUDP_LOADOUT_TREASURE_REENTERSYNC", 213: "RUDP_DIGOUTTREASURE_REQ",
    214: "RUDP_Dynamic_ADD_VEHICLE", 215: "RUDP_SPECTATOR_REJOIN_DEADPLAYERINFO",
    216: "RUDP_WEAPON_AMMO_IN_CLIP_SYNC", 217: "RUDP_PICKUP_INVENTORY_CHECK_TIME",
    218: "RUDP_MISSILE_FIRE", 219: "RUDP_MISSILE_STATE_SYNC", 220: "RUDP_MISSILE_EXPLODE",
    221: "RUDP_ADD_ICEWALL", 222: "RUDP_ICEWALL_TAKE_DAMAGE", 223: "RUDP_RESYNC_ICEWALL",
    224: "RUDP_REMOVE_ICEWALL", 225: "RUDP_UGCREMOVE_ICEWALL",
    226: "RUDP_LOADOUT_SYNCRUNTIMEVALUE", 227: "RUDP_SPECTATOR_ITEM_COUNT_SYNC",
    228: "RUDP_SPECTATOR_JOIN_ITEM_COUNT_SYNC", 229: "RUDP_ADD_PICKUPLIST",
    230: "RUDP_UPDATE_PICKUPLIST", 231: "RUDP_ADD_CONTAINER", 232: "RUDP_DEL_CONTAINER",
    233: "RUDP_VEHICLE_MACHINEGUN_AMMO", 234: "RUDP_OBSERVER_JOIN",
    235: "RUDP_SWITCH_CERTAIN_OBSERVE", 236: "RUDP_TEAM_RANK_SCORE",
    237: "RUDP_LANDMINE_ADD", 238: "RUDP_LANDMINE_DEL", 239: "RUDP_LANDMINE_RESYNC",
    240: "RUDP_LANDMINE_TAKE_DAMAGE", 241: "RUDP_USE_BOUNTY_SCANNER",
    242: "RUDP_SYNC_AI_SKILL", 243: "RUDP_SYNC_AI_DEATHEXPLOSION",
    244: "RUDP_PET_CREATE_BATCH", 245: "RUDP_PET_DELETE", 246: "RUDP_PET_ACTION",
    247: "RUDP_PET_ACTION_RES", 248: "RUDP_USE_ACTIVE_SKILL", 249: "RUDP_STOP_ACTIVE_SKILL",
    250: "RUDP_SYNC_ACTIVE_SKILL_STATE", 251: "RUDP_SPAWN_DAMAGE_ZONE",
    252: "RUDP_ZOMBIE_BOMB_SPAWN", 253: "RUDP_ZOMBIE_BOMB_EXPLODE",
    254: "RUDP_SYNC_MARKED_ENERMIES", 255: "RUDP_NOTIFY_BE_HINTTED",
    256: "RUDP_PLAYER_Notify_Enter_PENDING_REVIVE", 257: "RUDP_SYNC_ACTSKILL",
    258: "RUDP_SYNC_GOD", 259: "RUDP_FULL_AMMO", 260: "RUDP_DEL_CONTAINER_LIST",
    261: "RUDP_DEL_LEVELOBJECT_LIST", 262: "RUDP_SYNC_CHAIRS", 263: "RUDP_SYNC_ITEMPLANTS",
    264: "RUDP_SYNC_WAREHOUSES", 265: "RUDP_SYNC_DETAIL_ITEM_GENERATORS",
    266: "RUDP_SYNC_TREASURIES", 267: "RUDP_SYNC_HAYRICK_ORIRIONS", 268: "RUDP_SYNC_HAYRICK_ENDS",
    269: "RUDP_GETON_CHAIR", 270: "RUDP_GETOFF_CHAIR", 271: "RUDP_FLASHBOMB_TIME",
    272: "RUDP_PVE_TAKE_DAMAGE", 273: "RUDP_SYNC_ESCORT_BOSS", 274: "RUDP_ZombieSurprised",
    275: "RUDP_INFOBOX", 276: "RUDP_NOTIFY_EXTRALIFE_OBSOLETED",
    277: "RUDP_INFOBOX_SPECTATOR", 278: "RUDP_AIM_TARGET_CHANGE",
    279: "RUDP_BATTLEFLAG_SYNCSTATE", 280: "RUDP_BATTLEFLAG_USE",
    281: "RUDP_BATTLEFLAG_REENTER", 282: "RUDP_SPAWN_OBJECT", 283: "RUDP_DESTROY_OBJECT",
    284: "RUDP_MANUAL_CHALLENGE", 285: "RUDP_MINISENTRY_FIRE",
    286: "RUDP_GRAPPLINGHOOK_SPAWN", 287: "RUDP_GRAPPLINGHOOK_HOOKED",
    288: "RUDP_GRAPPLINGHOOK_DESTROY", 289: "RUDP_SP_ROOMGAMEACHIEVEMENT",
    290: "RUDP_GETON_STROP_BATCH", 291: "RUDP_GRAPPLINGHOOK_REENTER_SYNC",
    292: "RUDP_PAUSE_GAME", 293: "RUDP_PAINTSPRAYER_USE",
    294: "RUDP_PAINTSPRAYER_SYNC_STATE", 295: "RUDP_PAINTSPRAYER_REENTER",
    296: "RUDP_PAINTSPRAYER_REMOVE", 297: "RUDP_SpawnLevelEmote",
    298: "RUDP_BatchCreateControlModeBuffBox", 299: "RUDP_TriggerControlModeBuffBox",
    300: "RUDP_SyncRevengeInfo", 301: "RUDP_SyncRevengersInfo", 302: "RUDP_QuitRevive",
    303: "RUDP_TriggerLevelEmote", 304: "RUDP_SPECTATOR_TEAMSCORE",
    305: "RUDP_SPECTATOR_PLAYER_RANK", 306: "RUDP_SPECTATOR_INIT_TEAMSCORE",
    307: "RUDP_LANDMINE_WARNING", 308: "RUDP_CLIENT_CLOTHES", 309: "RUDP_LINK_ACTIVITY_INIT",
    310: "RUDP_MEDKITHP_SYNC_UPDATE", 311: "RUDP_LINK_ACTIVITY_UPDATE",
    312: "RUDP_BEGIN_FOOTBALL", 313: "RUDP_FOOTBALL_REVIVE", 314: "RUDP_LINK_ACTIVITY_FINISH",
    315: "RUDP_SYNC_PUMPKIN_POSLIST", 316: "RUDP_DEL_PUMPKIN_POSLIST",
    317: "RUDP_SYNC_PUMPKIN_POS", 318: "RUDP_DEL_PUMPKIN_POS",
    319: "RUDP_THROWINGKNIFE_PICKUPSPAWN", 320: "RUDP_SYNC_PLAYER_PUMPKIN_POSLIST",
    321: "RUDP_DUMMY_FAKEFIRE", 322: "RUDP_MANUAL_ZONE_ENTEROREXIT",
    323: "RUDP_TRAINING_QUITZONE", 324: "RUDP_TRAINING_EXCHANGESHOPLIST",
    325: "RUDP_TRAINING_SHOWSHOPLIST", 326: "RUDP_TRAINING_SHOPITEMBUYSUCESS",
    327: "RUDP_TRAINING_EXCHANGEITEMSUCESS", 328: "RUDP_TRAINING_REQUESTADDINVENTORY",
    329: "RUDP_REMOVE_INVENTORYLIST", 330: "RUDP_SAFE_ZONE_RECT_CHANGE",
    331: "RUDP_SELECT_EQUIP_SET", 332: "RUDP_TRAINING_INTOPROTAl",
    333: "RUDP_SYNC_ICEWALL", 334: "RUDP_TRAINING_ENDCOUNTDOWN", 335: "RUDP_ICEWALL_FIRE",
    336: "RUDP_TRAINING_ENTERINVERTORYSHOP", 337: "RUDP_AIRDROP_DESTROY",
    338: "RUDP_UAVDROP_REENTER", 339: "RUDP_RESYNC_WEAPONSHIELD",
    340: "RUDP_WEAPONSHIELD_TAKE_DAMAGE", 341: "RUDP_WEAPONSHIELD_STATECHANGE",
    342: "RUDP_PET_CHANGE_SKIN", 343: "RUDP_REAPER_EQUIPSETGROUPINFO",
    344: "RUDP_EQUIPSETGROUPINFO", 345: "RUDP_REAPER_TRANSFORM",
    346: "RUDP_TOKEN_LASTPOINT", 347: "RUDP_TOKEN_SCORE_CHANGED", 348: "RUDP_ENTERBORNSHOP",
    349: "RUDP_S2C_GIANTTEAMMODE", 350: "RUDP_S2C_GIANTEQUIP",
    351: "RUDP_DETECTIVE_MARK_ENEMIES", 352: "RUDP_DETECTIVE_BEMARKED_NOTIFY",
    353: "RUDP_Add_FakeTimes_Req", 354: "RUDP_S2C_EQUIPSHOW",
    355: "RUDP_Sync_PlayerSelectedEquipIndex", 356: "RUDP_S2C_EquipListInfo",
    357: "RUDP_S2C_UpdateEquipLevelUnlockInfo", 358: "RUDP_FULL_EQUIP",
    359: "RUDP_NOTIFY_TEAMKILL", 360: "RUDP_SYNC_TDMLIKESHOP",
    361: "RUDP_PURCHASE_TDMLIKESHOPITEM", 362: "RUDP_SYNC_TDMLIKE_LIMITED_PURCHASE_ITEMS",
    363: "RUDP_SYNC_ITEMFEEDZONES", 364: "RUDP_SYNC_BRIEFITEMFEEDZONES",
    365: "RUDP_VEHICLE_BRAKE", 366: "RUDP_PLAYER_GOALS", 367: "RUDP_OBSERVER_LIKE",
    368: "RUDP_AI_Create_Batch", 369: "RUDP_AI_Culling_Batch", 370: "RUDP_AI_DEAD",
    371: "RUDP_EMOTION_ANIMATION", 372: "RUDP_STOP_PLANT_EMOTION",
    373: "RUDP_PLAY_PLANT_EMOTION", 374: "RUDP_START_COLLECTION_AVATAR_TRANSFORMER",
    375: "RUDP_AVATAR_TRANSFORMER", 376: "RUDP_STORE_WAREHOUSE",
    377: "RUDP_OPEN_TREASURY_GATE", 378: "RUDP_OPEN_TIMING_TREASURE_BOX",
    379: "RUDP_REQUEST_FAITH_JUMPING", 380: "RUDP_PLANT_GROWN", 381: "RUDP_SYNC_ESCOR_BOSS",
    382: "RUDP_TAKE_HEALING", 383: "RUDP_ADD_REDENVELOPE", 384: "RUDP_SYNC_REDENVELOPE",
    385: "RUDP_RECEIVE_REDENVELOPE", 386: "RUDP_SYNC_MovePlatform_VISIBILITY",
    387: "RUDP_PLAYER_INROOM", 388: "RUDP_PLAYER_UPDATE_JKPBUFF",
    389: "RUDP_PVE_ROUND_NOTIFY", 390: "RUDP_PVE_PLAYER_DAMAGE", 391: "RUDP_REQUESTREVIVE",
    392: "RUDP_REQUESTREVIVEWITHLOCATION", 393: "RUDP_NOTIFYREVIVE",
    394: "RUDP_LEVELOBJECT_TAKE_DAMAGE", 395: "RUDP_GETIN_CATAPULT",
    396: "RUDP_GETOUT_CATAPULT", 397: "RUDP_START_CATAPULT_FALLING",
    398: "RUDP_NotifyPlayCutscene", 399: "RUDP_SPECTATOR_COMBAT_LEVEL",
    400: "RUDP_TeamParachuteInfo", 401: "RUDP_C2S_TransferParachuteLeader",
    402: "RUDP_C2S_ParachuteBecomeFree", 403: "RUDP_S2C_TransferParachuteLeaderFail",
    404: "RUDP_CATAPULTS_SYNC", 405: "RUDP_SYNC_HOTZONE_INFO", 406: "RUDP_DISMISS_HOTZONES",
    407: "RUDP_SHOW_MATCH_RESULT", 408: "RUDP_PET_FINDMUSHROOM_MARK",
    409: "RUDP_PET_FINDMUSHROOM_REMOVE", 410: "RUDP_PETSKILL_RECOVERARMORDURABILITY",
    411: "RUDP_SYNC_CSGAMEZONE_INFO", 412: "RUDP_SYNC_CSSHOPITEMS_LIST",
    413: "RUDP_PURCHASE_CSITEMS", 414: "RUDP_PURCHASE_CSBUFF", 415: "RUDP_CS_CURROUND_RESULT",
    416: "RUDP_CS_CURROUND_SPECTATOR_RESULT", 417: "RUDP_SYNC_CandyHOTZONE_INFO",
    418: "RUDP_SYNC_ChangeWeather", 419: "RUDP_C2S_ActiveReviveTower",
    420: "RUDP_SYNC_BigToyBallInfo", 421: "RUDP_AISkillUpdateTargetPostion",
    422: "RUDP_SYNC_ReviveTowerLinkInfo", 423: "RUDP_Assistant_MarkItem",
    424: "RUDP_Assistant_RemoveMarkItem", 425: "RUDP_Assistant_TriggerEvent",
    426: "RUDP_ArmsRace_KillLeader", 427: "RUDP_ArmsRace_ArmsInfoList",
    428: "RUDP_SYNC_DECREASEDAMAGE_INFO", 429: "RUDP_S2C_BombZone_Info",
    430: "RUDP_CONTROL_SYNC_LEADERBOARD", 431: "RUDP_SEND_FFANTIHACKINFO",
    432: "RUDP_S2C_PET_SKILL_START", 433: "RUDP_S2C_PET_SKILL_END",
    434: "RUDP_S2C_PET_SKILL_AUTOADD_ICEWALL", 435: "RUDP_S2C_PET_SKILL_AUTOADD_MEDKIT",
    436: "RUDP_S2C_PET_SKILL_MARK_CURING_ENEMY",
    437: "RUDP_S2C_SYNC_ESCORT_MATCH_BOSS_STATE", 438: "RUDP_S2C_PET_SKILL_MARKED_CURING",
    439: "RUDP_NOTIFY_BANKNOTE_PICK_AMOUNT", 440: "RUDP_S2C_ARMSRACE_BONUSCARD_GIVE",
    441: "RUDP_C2S_ARMSRACE_BONUSCARD_USE", 442: "RUDP_ZEPPELIN_DEAD",
    443: "RUDP_ZEPPELIN_DROP_DESTROY", 444: "RUDP_ZEPPELIN_NEXT_POSITION",
    445: "RUDP_ZEPPELIN_REENTER", 446: "RUDP_SAFEZONE_KILL_PENALTY",
    447: "RUDP_JOIN_MATCH_PREPARE", 448: "RUDP_JOIN_MATCH_POST",
    449: "RUDP_COMBINE_WEAPON", 450: "RUDP_COMBINE_WEAPON_LOCKED",
    451: "RUDP_SYNC_VEHICLE_ACTIVE_SKILL_STATE", 452: "RUDP_ESCORT_BOSS_RUIN",
    453: "RUDP_SEND_FFANTIHACKINFOEXT", 454: "RUDP_SYNC_CSSTRIKEOUT_MINIGAME_PHASEINFO",
    455: "RUDP_CSSO_TEAMELIMINATE", 456: "RUDP_NOPARAM_NOTIFY",
    457: "RUDP_C2S_BountyIsland_SwitchSceneReq", 458: "RUDP_S2C_BountyIsland_SwitchSceneRes",
    459: "RUDP_C2S_BountyIsland_SwitchSceneFinish", 460: "RUDP_S2C_BountyIsland_SwitchSceneFail",
    461: "RUDP_C2S_BountyIsland_RepairTeleportMachine", 462: "RUDP_C2S_ActiveHitFlyPunch",
    463: "RUDP_SYNC_CSSO_ROUND_RESULT", 464: "RUDP_SYNC_CSSO_BATTLE_RESULT",
    465: "RUDP_S2C_CSSO_PLAYER_INFO", 466: "RUDP_S2C_CSSO_PLAYERKILLINFO",
    467: "RUDP_C2S_VEHICLE_RESET", 468: "RUDP_SYNC_CSSO_TEAMELIMINATEINFO",
    469: "RUDP_S2C_SET_COLLECTION_SKIN",
    470: "RUDP_CONFIRM_SERVERFORCE_SYNC_VEHICLE_STATE", 471: "RUDP_C2S_VEHICLE_HORN",
    472: "RUDP_S2C_ADS_1V1PLAYERWIN", 473: "RUDP_SYNC_TELEPORTDOOR_INFO",
    474: "RUDP_C2S_USE_TELEPORTDOOR", 475: "RUDP_S2C_INGAME_SHOP_ITEMS",
    476: "RUDP_S2C_AIRDROPINGAME_SHOP_ITEMS", 477: "RUDP_S2C_INGAME_SHOP_LOCATIONS",
    478: "RUDP_S2C_INGAME_AIRSHOP_EFFECTIMES", 479: "RUDP_S2C_INGAME_AIRSHOP_AVAIABLES",
    480: "RUDP_S2C_INGAME_AIRSHOP_BOUGHTTIMES", 481: "RUDP_INGAME_SHOP_BUY",
    482: "RUDP_S2C_INGAME_SHOP_AVAILABLE_SYNC", 483: "RUDP_GETON_SKATEBOARD",
    484: "RUDP_GETOFF_SKATEBOARD", 485: "RUDP_FIREWORK_SYNCSTATE",
    486: "RUDP_FIREWORK_REENTERSYNC", 487: "RUDP_S2C_REMOVE_PHYXSHIELD",
    488: "RUDP_S2C_ADD_PHYXSHIELD", 489: "RUDP_S2C_PHYXSHIELD_TAKEEFFECT",
    490: "RUDP_S2C_BAN_SKILLACTIVE", 491: "RUDP_S2C_RECOVER_SKILLACTIVE",
    492: "RUDP_TRIGGER_MUSIC_ELEMENT", 493: "RUDP_TRIGGER_MUSIC_ELEMENT_SYNC",
    494: "RUDP_SYNC_TELEPORTDOOR_CDENDTIME", 495: "RUDP_RESYNC_PHYXSHIELD",
    496: "RUDP_C2S_FollowParachuteLeader", 497: "RUDP_S2C_FollowParachuteLeaderFail",
    498: "RUDP_MINIGAME_REQUESTUPLOADSCORE", 499: "RUDP_SYNC_ALLMINIGAMERANKING",
    500: "RUDP_SYNC_SINGLEMINIGAMERANKING", 501: "RUDP_STOP_EMOTION",
    502: "RUDP_SYNC_BLACKMASK", 503: "RUDP_SYNC_ADS_BOUNUS_COUNTDOWN",
    504: "RUDP_SYNC_SHOWINITIAL_TDMLIKESHOP", 505: "RUDP_SYNC_SHOW_TDMLIKESHOP",
    506: "RUDP_GETON_FERRISWHEEL", 507: "RUDP_GETOFF_FERRISWHEEL",
    508: "RUDP_RESYNC_PLAYERSFERRISWHEELINFO", 509: "RUDP_SYNC_DEL_BIG_TOY_BALL",
    510: "RUDP_SYNC_AMUSE_LEVEL", 511: "RUDP_MYSTORY_BOX_OPEN",
    512: "RUDP_MYSTORY_BOX_CHOOSE_ITEM", 513: "RUDP_SYNC_DELIVERYMARKENEMYSKILL_STATE",
    514: "RUDP_S2C_Sync_WereWolvesMatchEndInfo", 515: "RUDP_S2C_NotifyPlayerCampInfo",
    516: "RUDP_C2S_WolfKillHuman", 517: "RUDP_S2C_NotifyHumanKilled",
    518: "RUDP_S2C_CreateWereWolvesBody", 519: "RUDP_S2C_DeleWereWolvesBody",
    520: "RUDP_SYNC_StartVoteInfo", 521: "RUDP_SYNC_VOTE", 522: "RUDP_SYNC_TASK",
    523: "RUDP_START_VOTE", 524: "RUDP_SYNC_VOTERESULT", 525: "RUDP_SYNC_HistroyVoteResult",
    526: "RUDP_S2C_HumanCompleteAllTask", 527: "RUDP_S2C_CreateWolfTraps",
    528: "RUDP_S2C_DelWolfTrap", 529: "RUDP_S2C_SyncWolfTrapCatchInfo",
    530: "RUDP_C2S_UseTrap", 531: "RUDP_C2S_TrapRescure",
    532: "RUDP_Sync_PredictWereWolvesRole", 533: "RUDP_S2C_SYNC_REJOIN_COMBINE_STATUS",
    534: "RUDP_WARNING_ZONE_NTF", 535: "RUDP_SYNC_BLOWUPICEWALLBALL_CREATE",
    536: "RUDP_SYNC_BLOWUPICEWALLBALL_REENTER", 537: "RUDP_SYNC_BLOWUPICEWALLBALL_DESTROY",
    538: "RUDP_SYNC_AUTOFLIGHTBOMB_CREATE", 539: "RUDP_SYNC_AUTOFLIGHTBOMB_REENTER",
    540: "RUDP_SYNC_AUTOFLIGHTBOMB_DESTROY", 541: "RUDP_SYNC_AUTOFLIGHTBOMB_PUSHPOS",
    542: "RUDP_SYNC_AUTOFLIGHTBOMB_PUSHSTATE", 543: "RUDP_C2S_PUSH_AUTOFLIGHT_ENEMRY",
    544: "RUDP_SYNC_PVEENERGYBALL_CREATE", 545: "RUDP_SYNC_PVEENERGYBALL_REENTER",
    546: "RUDP_SYNC_PVEENERGYBALL_DESTROY", 547: "RUDP_SYNC_PVEENERGYBALL_PUSHPOS",
    548: "RUDP_SYNC_PVEENERGYBALL_PUSHSTATE", 549: "RUDP_C2S_PUSH_PVEENERGYBALL_START_TRACING",
    550: "RUDP_C2S_PVEENERGYBALL_HIT_ENEMY", 551: "RUDP_SYNC_QUICK_CHAT",
    552: "RUDP_REVIVEPOINT_STATE_NOTIFY", 553: "RUDP_REVIVEPOINT_STATE_SYNC",
    554: "RUDP_SYNC_LIMITED_PURCHASE_ITEMS", 555: "RUDP_S2C_SYNC_THROWINGKNIFE_COUNT",
    556: "RUDP_S2C_SYNC_WEAPONBOX_INFO", 557: "RUDP_C2S_OPEN_WEAPONBOX",
    558: "RUDP_C2S_INTO_BUNKER", 559: "RUDP_S2C_WEREWOLF_VOICE",
    560: "RUDP_SYNC_WEREWOLVES_CHAT", 561: "RUDP_SYNC_WEREWOLVES_QUICKCHAT",
    562: "RUDP_SpawnLevelDriftBottle", 563: "RUDP_TriggerLevelDriftBottle",
    564: "RUDP_Del_DriftBottle", 565: "RUDP_Sync_PlayerUseDriftBottleState",
    566: "RUDP_SYNC_WEREWOLVES_TASK_ALERT", 567: "RUDP_ENTER_SERVER_MINI_GAME",
    568: "RUDP_INVITE_SERVER_MINI_GAME", 569: "RUDP_EXIT_SERVER_MINI_GAME",
    570: "RUDP_SYNC_SERVER_MINI_GAME_PHASE", 571: "RUDP_USEMEDKIT_SUCCESS",
    572: "RUDP_REPLAY_EVENT", 573: "RUDP_S2C_SYNC_CONTAINER_KILLER_INFOS",
    574: "RUDP_S2C_SYNC_BOXING_MACHINE_DATA", 575: "RUDP_SYNC_SECOND_WEAPON_DATA",
    576: "RUDP_SYNC_SPAWM_WAITINGROOMFOURSYMBOLS", 577: "RUDP_USE_WAITINGROOMFOURSYMBOLS",
    578: "RUDP_C2S_SELECT_FOURSYMBOL_ATTRIBUTE", 579: "RUDP_S2C_FOURSYMBOLSLEVELUPATTRIBUTES",
    580: "RUDP_SYNC_PLAYERFOURSYMBOLS_REENTER", 581: "RUDP_SCENEEDIT_SETTING_SYNC",
    582: "RUDP_ENTER_SKY_FALLING", 583: "RUDP_BEGIN_PLATFORM_FALLING",
    584: "RUDP_ADD_PICKUPLIST_AT_TUTORIAL", 585: "RUDP_TELEPORT_BOT_AT_TUTORIAL",
    586: "RUDP_TUTORIALBR_START_FIGHT", 587: "RUDP_SYNC_PLAYERFOURSYMBOLS_MATCHEND_INFO",
    588: "RUDP_INGAME_REWARD_INFO", 589: "RUDP_S2C_ADD_MUSICTARGET",
    590: "RUDP_S2C_REMOVE_MUSICTARGET", 591: "RUDP_RESYNC_MUSICTARGETLIST",
    592: "RUDP_PLAY_COMBO_EFFECT", 593: "RUDP_PLAY_MUSIC_SHOOTON",
    594: "RUDP_BREAK_MUSICTARGET", 595: "RUDP_ENTER_MUSICSHOOT", 596: "RUDP_EXIT_MUSICSHOOT",
    597: "RUDP_PETRACING_VOTE", 598: "RUDP_PETRACING_RESULT",
    599: "RUDP_SYNC_PARTY_DANCE_LEVEL", 600: "RUDP_SYNC_PARTY_DANCE_ANIM",
    601: "RUDP_SpawnFrozenZone", 602: "RUDP_Del_FrozenZone",
    603: "RUDP_SPECTATOR_PLAYER_BESTSTATS", 604: "RUDP_NotifyClientPlayerQuit",
    605: "RUDP_S2C_INGAME_SHOP_PERSONAL_AVAILABLE_SYNC",
    606: "RUDP_NotifyPickPlayer_PickContainer", 607: "RUDP_ASK_PURCHASE_CSITEMS",
    608: "RUDP_PURCHASE_CSITEMS_FOROTHERS", 609: "RUDP_AGREE_TRAININGGAME",
    610: "RUDP_TRAININGGAME_LINEUPENDRES", 611: "RUDP_CHANGE_CLOTH",
    612: "RUDP_PARTY_WHEELROLL_CTRL", 613: "RUDP_S2C_SYNC_FLIGHTROAMINFO",
    614: "RUDP_WHEELROLL_PLAYERSTATE", 615: "RUDP_C2S_PARTY_NPC_INTERACT",
    616: "RUDP_S2C_REPLACER", 617: "RUDP_Spawn_RescureZone", 618: "RUDP_Del_RescureZone",
    619: "RUDP_Use_RescureZone", 620: "RUDP_CancelUse_RescureZone",
    621: "RUDP_KNOCK_REVIVE_USERESCUREZONE", 622: "RUDP_SYNC_PARTYMUSICZONE",
    623: "RUDP_CREATE_DESTRUCTIBLEOBJ", 624: "RUDP_DESTROY_DESTRUCTIBLEPART",
    625: "RUDP_ENTER_SOLODANCE", 626: "RUDP_QUIT_SOLODANCE",
    627: "RUDP_INVITE_SOLODANCE_OPPONENT", 628: "RUDP_SOLODANCE_SETTLEMENT",
    629: "RUDP_SYNC_SOLODANCE_SCORE", 630: "RUDP_SOLODANCE_BATTLESTART",
    631: "RUDP_SOLODANCE_READY", 632: "RUDP_SYNC_CUSTOM_SPAWNAREA",
    633: "RUDP_LOG_PARTY_PLAYMUSICBEAT", 634: "RUDP_CHANGE_FLIGHTROAM",
    635: "RUDP_COIN_BONUS_REPORT", 636: "RUDP_SYNC_THROWSILENCEBALL_CREATE",
    637: "RUDP_SYNC_THROWSILENCEBALL_REENTER", 638: "RUDP_SYNC_THROWSILENCEBALL_DESTROY",
    639: "RUDP_Create_SilenceZone", 640: "RUDP_S2C_KNOCK_DOWNER_UPDATE",
    641: "RUDP_S2C_KILLER_UPDATE", 642: "RUDP_C2S_REPORT", 643: "RUDP_SWITCH_WEAPON",
    644: "RUDP_S2C_PREPARATION_CANCEL", 645: "RUDP_CHOOSE_PRESET",
    646: "RUDP_C2S_REFRESH_LUCKYDRAWBOX", 647: "RUDP_C2S_BUY_LUCKYDRAWBOX",
    648: "RUDP_S2C_REFRESH_LUCKYDRAWBOX", 649: "RUDP_C2S_FOOTBALLGAME_INVITE",
    650: "RUDP_S2C_FOOTBALLGAME_INVITE", 651: "RUDP_C2S_FOOTBALLGAME_ACCEPTINVITE",
    652: "RUDP_S2C_SYNC_ROUND_SHOP_BUFF",
    653: "RUDP_S2C_SYNC_LevelSkylerSkillBombArea_SyncInfo",
    654: "RUDP_SYNC_LevelSkylerSkillBombArea_SyncInfos", 655: "RUDP_SHOW_LEADERBOARD_TITLE",
    656: "RUDP_SimpleChangeFootballState", 657: "RUDP_C2S_ClientHitFlyPlayer",
    658: "RUDP_S2C_Sync_RushingPetsPlayerLevelShowWinOrOver",
    659: "RUDP_S2C_Sync_RushingPetsPlayerFirstFinishTarget",
    660: "RUDP_S2C_NotifyPlayerTriggerCheckPoint", 661: "RUDP_ADD_TRAMPLE",
    662: "RUDP_RESYNC_TRAMPLE", 663: "RUDP_REMOVE_TRAMPLE", 664: "RUDP_SYNC_TRAMPLE",
    665: "RUDP_ADD_DROP", 666: "RUDP_RESYNC_DROP", 667: "RUDP_REMOVE_DROP",
    668: "RUDP_SYNC_DROPP", 669: "RUDP_DETECTIVE_ENEMIES_FOR_DAMAGER",
    670: "RUDP_SYNC_VERTICLE_VIEW_PLAYER", 671: "RUDP_SELECT_VERTICLE_VIEW_PLAYER",
    672: "RUDP_S2C_LUDOGAME_CREATEPLAYER", 673: "RUDP_C2S_LUDOGAME_RANDOM",
    674: "RUDP_S2C_LUDOGAME_RANDOM", 675: "RUDP_C2S_LUDOGAME_SELECT",
    676: "RUDP_S2C_LUDOGAME_MOVE", 677: "RUDP_S2C_LUDOGAME_SETTLE",
    678: "RUDP_C2S_LUDOGAME_TRUST", 679: "RUDP_S2C_LUDOGAME_TRUST",
    680: "RUDP_S2C_LUDOGAME_PlayerState", 681: "RUDP_SYNC_AIRDROPINGAMEPOS",
    682: "RUDP_SYNC_METEORSPECIFICTIME", 683: "RUDP_S2C_SYNC_IsTrainingBGMON",
    684: "RUDP_S2C_Switch_Training_LevelPortal", 685: "RUDP_C2S_LOCAL_OBEVENT_REQ",
    686: "RUDP_C2S_GLOBAL_OBEVENT_REQ", 687: "RUDP_S2C_GLOBAL_OBEVENT_POLL_NTF",
    688: "RUDP_C2S_GLOBAL_OBEVENT_POLL_REQ", 689: "RUDP_S2C_GLOBAL_OBEVENT_ROOMSETTING_NTF",
    690: "RUDP_S2C_OBEVENT_CDEND_NTF", 691: "RUDP_DMM_SYNC_MorphObject",
    692: "RUDP_DMM_REQ_MORPH_OBJECT", 693: "RUDP_S2C_SPAWN_GAMEOBJECT",
    694: "RUDP_S2C_SYNC_TAKE_TURNS_SHOP_STATE", 695: "RUDP_S2C_SYNC_TAKE_TURNS_SHOP_OPTIONS",
    696: "RUDP_SYNC_OPTION_STATE", 697: "RUDP_SYNC_SKILL_STATE_REDUCEBEDAMAGEDBYGRENADE",
    698: "RUDP_SYNC_SKILL_AUTOADDMEDKIT", 699: "RUDP_C2S_INGAME_GIVE_SNOWBALL",
    700: "RUDP_S2C_SNOWBALLBOX_CREATE", 701: "RUDP_GETIN_CANNON", 702: "RUDP_GETOUT_CANNON",
    703: "RUDP_CANNONS_SYNC", 704: "RUDP_S2C_SYNC_ASSIST_KNOCK_DOWN",
    705: "RUDP_CANNON_FIRE", 706: "RUDP_TELEPORTDOOR_USE", 707: "RUDP_GAMEMISSION_START",
    708: "RUDP_GAMEMISSION_ERROR", 709: "RUDP_GAMEMISSION_END",
    710: "RUDP_GAMEMISSION_SUPPLY_TRIGGER", 711: "RUDP_GAMEMISSION_SUPPLY_DELETE",
    712: "RUDP_SPAWN_LEVEL_SUPPLY", 713: "RUDP_SYNC_PLAYER_USE_SUPPLY_STATE",
    714: "RUDP_GAMEMISSION_TREASURE_DELETE", 715: "RUDP_S2C_LWSO_PLAYERKILLINFO",
    716: "RUDP_S2C_LWSO_MINIGAME_PHASEINFO", 717: "RUDP_S2C_LWSO_TEAMINFO",
    718: "RUDP_S2C_LWSO_LASTROUNDRESULT", 719: "RUDP_S2C_LWSO_CURROUND_RESULT",
    720: "RUDP_S2C_UGC_ScoreModule_SyncScore", 721: "RUDP_S2C_UGC_HudModule_SyncHUDState",
    722: "RUDP_S2C_UGC_AddLevelObject", 723: "RUDP_S2C_UGC_EnableLevelObject",
    724: "RUDP_S2C_GLOBAL_OBEVENT_ACTIVE_NTF", 725: "RUDP_SYNC_SKILL_STATE_REDUCEBACKDAMAGE",
    726: "RUDP_S2C_UGC_RepDataSyncDirtyDataset", 727: "RUDP_S2C_REPLACE_SAMOINFO_NTF",
    728: "RUDP_S2C_UGC_MsgNotify", 729: "RUDP_S2C_GRAFFITIMONITOR_CREATE",
    730: "RUDP_S2C_GRAFFITIMONITOR_DEL", 731: "RUDP_S2C_BROKEN_BEHAVIOR",
    732: "RUDP_S2C_SKILL_CANDIDATES", 733: "RUDP_S2C_SKILLS_CHANGED",
    734: "RUDP_C2S_CHOOSE_SKILL", 735: "RUDP_S2C_SHOWSKILLEFFECT",
    736: "RUDP_S2C_SHOOTRATETOMOVESPEEDSkill", 737: "RUDP_C2S_NOT_HIGH_PING",
    738: "RUDP_Spawn_DWShield", 739: "RUDP_Del_DWShield", 740: "RUDP_C2S_RERANDOM_SKILL",
    741: "RUDP_S2C_FlagBattle_CreateEnergyStoneBox",
    742: "RUDP_S2C_FlagBattle_DestroyEnergyStoneBox",
    743: "RUDP_C2S_FlagBattle_UseEnergyStoneBoxReq",
    744: "RUDP_Sync_FlagBattle_TeamGetAllEnergyStone",
    745: "RUDP_Sync_FlagBattle_BackEnergyStone", 746: "RUDP_C2S_FlagBattle_UseChokePointReq",
    747: "RUDP_Sync_FlagBattle_TeamUseChokePoint",
    748: "RUDP_Sync_FlagBattle_TeamCloseToVictory", 749: "RUDP_SYNC_PETSKILL_CD_START",
    750: "RUDP_S2C_PETSHARK_SPEED", 751: "RUDP_AIRDROP_SIGNALFLARE_SYNCSTATE",
    752: "RUDP_AIRDROP_SIGNALFLARE_REENTERSYNC", 753: "RUDP_AIRDROP_LIGHT_SYNCSTATE",
    754: "RUDP_S2C_SYNC_LOW_GRAVITY_AREA_CONFIG", 755: "RUDP_TUTORIAL_CS_PAUSE_GAME",
    756: "RUDP_FIND_PATH", 757: "RUDP_S2C_FlagBattle_AddScoreByScoreRegion",
    758: "RUDP_C2S_INFECTION_CHANGE_ZOMBIE_TYPE", 759: "RUDP_C2S_INFECTION_CHANGE_WEAPON",
    760: "RUDP_S2C_INFECTION_CHANGE_ITEM", 761: "RUDP_S2C_INFECTION_ITEM_SELECTED",
    762: "RUDP_Sync_FlagBattle_EnergyStoneBoxActive", 763: "RUDP_C2S_UGC_ENTITY_EVENT_SYNC",
    764: "RUDP_S2C_InstantKillPlayer", 765: "RUDP_S2C_SyncInstantKillPlayerIDs",
    766: "RUDP_FateRandom_NotifySubMode", 767: "RUDP_BuySelfRevive", 768: "RUDP_KillAddCoin",
    769: "RUDP_FateRandom_Notify_TeamBornPoints", 770: "RUDP_S2C_QuitFeedbackConfig",
    771: "RUDP_C2S_QuitFeedbackSelected", 772: "RUDP_S2C_SYNC_LUCKYDRAWBOX_INFO",
    773: "RUDP_S2C_SYNC_LUCKYDRAWBOX_LEVELUP_INFO", 774: "RUDP_C2S_USE_LUCKYDRAWBOX",
    775: "RUDP_C2S_BALLOON_GUN_FIRE", 776: "RUDP_S2C_BALLOON_CREATE",
    777: "RUDP_ADD_SPEEDOBJ", 778: "RUDP_REMOVE_SPEEDOBJ", 779: "RUDP_SYNC_SPEEDOBJ",
    780: "RUDP_SYNC_SPEEDPARAM", 781: "RUDP_SYNC_SPEEDSkill",
    782: "RUDP_NOTIFY_SINGERSB_SHOWTIME", 783: "RUDP_C2S_SINGERSB_RequestDropMusicStick",
    784: "RUDP_S2C_SINGERSB_CallDance", 785: "RUDP_S2C_SINGERSB_PostCallDanceTeleport",
    786: "RUDP_S2C_SINGERSB_STARTTIME", 787: "RUDP_NOTIFY_SINGERSB_SENDMUSICSTICK",
    788: "RUDP_S2C_UPDATE_MARK_ICE_WALL_INFO", 789: "RUDP_S2C_UPDATE_BE_MARK_ICE_WALL_INFO",
    790: "RUDP_S2C_DEUBG_SAFEZONECENTER", 791: "RUDP_REFRESH_PRESET",
    792: "RUDP_C2S_SHOOT_FOOTBALL", 793: "RUDP_S2C_SYNC_BOSS_ZONE_CREATE",
    794: "RUDP_S2C_SYNC_BOSS_ZONE_INFO", 795: "RUDP_S2C_SYNC_BOSS_COMING_INFO",
    796: "RUDP_UPDATE_PETWOLF_EPRECOVER", 797: "RUDP_UPDATE_SCOREBOARD_INVENTORY",
    798: "RUDP_C2S_ABANDONLIFE", 799: "RUDP_SYNC_WEAPONATTRIBUTE_BUFF",
    800: "RUDP_SYNC_RANDOMAVATARATTRIBUTE", 801: "RUDP_C2S_AVATARATTRIBUTE_CHOOSERESULT",
    802: "RUDP_SYNC_BUFFOBTAINITEM", 803: "RUDP_SYNC_EXPLODEEFFECT",
    804: "RUDP_SYNC_FROZENEEFFECT", 805: "RUDP_SYNC_ORBEEFFECT",
    806: "RUDP_C2S_QTE_UNFREEZE", 807: "RUDP_HuntingGround_Notify", 808: "RUDP_SYNC_AI_HP",
    809: "RUDP_Spawn_DeIceWallZone", 810: "RUDP_Del_DeIceWallZone", 811: "RUDP_UGC_SHOP_BUY",
    812: "RUDP_S2C_REPORTFEEDBACK", 813: "RUDP_SYNC_SKILL_STATE_LONEWOLFCD",
    814: "RUDP_S2C_UGC_DYEING_RESET", 815: "RUDP_S2C_UGC_DYEING_POSITION",
    816: "RUDP_S2C_UGC_DYEING_MULTIPLY_POSITION", 817: "RUDP_S2C_UGC_HOSTILITY_MODULE_UPDATE",
    818: "RUDP_S2C_UGC_FACTION_JOIN", 819: "RUDP_S2C_OBPlayerNameList",
    820: "RUDP_BOT_FAKE_LIKE", 821: "RUDP_Sync_HeatGunAdsorb_Req",
    822: "RUDP_Sync_HeatGunAdsorb_Res", 823: "RUDP_USE_ACTIVE_SKILL_FAIL",
    824: "RUDP_Sync_OBObserverNameList", 825: "RUDP_C2S_FootballChooseSkill",
    826: "RUDP_S2C_SYNC_FootballSkill", 827: "RUDP_ADD_JUMPPAD", 828: "RUDP_SYNC_JUMPPAD",
    829: "RUDP_JUMPPAD_RESYNC", 830: "RUDP_ADD_HAND_CATAPULT",
    831: "RUDP_REMOVE_HAND_CATAPULT", 832: "RUDP_HAND_CATAPULT_REENTER",
    833: "RUDP_SYNC_CREATE_LEVELWISHINGTREE", 834: "RUDP_C2S_USE_LEVELWISHINGTREE",
    835: "RUDP_S2C_USE_LEVELWISHINGTREE_SUCCESS", 836: "RUDP_SYNC_CREATE_LEVELSNOWMAN",
    837: "RUDP_C2S_USE_LEVELSNOWMAN", 838: "RUDP_S2C_USE_LEVELSNOWMAN_SUCCESS",
    839: "RUDP_SYNC_CREATE_LEVELINSTRUMENT", 840: "RUDP_C2S_USE_LEVELINSTRUMENT",
    841: "RUDP_S2C_USE_LEVELINSTRUMENT_RESULT", 842: "RUDP_S2C_SYNC_FOOTBALL_ITEM_SPAWN_CHANGE",
    843: "RUDP_S2C_Sync_WeaponRuntimeExParams",
    844: "RUDP_S2C_Sync_PlayerWeaponDamageReviseValue", 845: "RUDP_C2S_BRTUTORIAL_ONPLAYERENTER",
    846: "RUDP_S2C_BRTUTORIAL_ONPLAYERENTER_CONFIRM", 847: "RUDP_USE_TELESCOPE",
    848: "RUDP_LOCKAIRDROP_INTERACT_STATE_SYNC", 849: "RUDP_S2C_CONFIG_OVERWRITE",
    850: "RUDP_S2C_SYNC_3P_INVENTORY_COUNT", 851: "RUDP_S2C_SYNC_FOOTBALL_ITEM_SPAWN_POINTS",
    852: "RUDP_S2C_SYNC_SNOWBALL_EXPLODE_RES", 853: "RUDP_S2C_USE_INVENTORY_FAIL",
    854: "RUDP_S2C_RUDP_BIG_HEAD_SYNC_PLAYER_BUFF", 855: "RUDP_CONTAINER_PICKUPSTATE",
    856: "RUDP_C2S_OBPLAYERNAMELIST_REQ", 857: "RUDP_C2S_REFRESH_AVATARATTRIBUTE",
    858: "RUDP_S2C_REFRESH_AVATARATTRIBUTE_RESULT", 859: "RUDP_SYNC_CSRANDOMBUFF",
    860: "RUDP_C2S_CSRANDOMBUFF_CHOOSERESULT", 861: "RUDP_C2S_DROP_MATCH_RESULT",
    862: "RUDP_S2C_PET_SKILL_AUTOADD_FLYINGCREATURE_ITEM",
    863: "RUDP_SYNC_PETSKILL_EFFECT_STATE", 864: "RUDP_SYNC_SantinoDummy_Create",
    865: "RUDP_SANTINODUMMY_TAKE_DAMAGE", 866: "RUDP_SYNC_SantinoMarkInfo_Sync",
    867: "RUDP_SYNC_ASSISTANT_MARK_NOTIFY_TEAMMATE", 868: "RUDP_GAMEGLOBALMISSION_INITIALIZE",
    869: "RUDP_GAMEGLOBALMISSION_UPDATEINFO", 870: "RUDP_GAMEGLOBALMISSION_END",
    871: "RUDP_GAMEGLOBALMISSIONEVENT_RESEND", 872: "RUDP_MATCH_EVENT_ACHIEVEMENT",
    873: "RUDP_GAMEGLOBALMISSIONEVENT_PERMANENTSCAN", 874: "RUDP_UAV_STATE_INVINCIBLE_SYNC",
    875: "RUDP_SYNC_SLOWDOWN_MARK", 876: "RUDP_SYNC_FORD_RECOVERHPWHENHURTENDTIME",
    877: "RUDP_S2C_SHOW_SAFEZONE_INFO", 878: "RUDP_Create_BloodPoolLines",
    879: "RUDP_Delete_BloodPoolLine", 880: "RUDP_S2C_REFRESH_COMMON_SHOP_INFO",
    881: "RUDP_S2C_REFRESH_AIRDROP_SHOP_INFO", 882: "RUDP_S2C_RADAR_LOCATIONS",
    883: "RUDP_C2S_RADAR_START_SCAN", 884: "RUDP_C2S_RADAR_REFRESH",
    885: "RUDP_SYNC_RADAR_INFO", 886: "RUDP_SYNC_RADAR_INFO_BATCH",
    887: "RUDP_SYNC_RADAR_SCAN_POSTIONS",
    888: "RUDP_SYNC_VERTICLE_VIEW_PLAYER_CUR_SELECTED_ROLE",
    889: "RUDP_SYNC_SantinoDummy_Destory", 890: "RUDP_SYNC_FLOATINGLAND",
    891: "RUDP_SYNC_FLOATINGLAND_PLAYER", 892: "RUDP_SYNC_FLOATINGLAND_TEAM",
    893: "RUDP_SYNC_FLOATINGLAND_WAITPLAYER", 894: "RUDP_SYNC_FLOATINGLAND_COLORINFO",
    895: "RUDP_SYNC_FLOATINGLAND_LANDCOLOR",
    896: "RUDP_SKILL_INCREASESHOOTANDMOVESPEED_SYNC", 897: "RUDP_C2S_FATERADOM_REVIVE_SELECT",
    898: "RUDP_S2C_SYNC_FATERADOM_REVIVE_SELECT", 899: "RUDP_C2S_LOADING_END",
    900: "RUDP_S2C_FATERADOM_REVIVE_RES", 901: "RUDP_S2C_PROJECTILE_SPLIT_RES",
    902: "RUDP_S2C_SYNC_FATERADOM_REVIVE_POS", 903: "RUDP_SYNC_VVObject",
    904: "RUDP_C2S_UGC_SPRAY_BULLET_CREATE", 905: "RUDP_S2C_UGC_SPRAY_BULLET_SYNC",
    906: "RUDP_SC2_UGC_SPRAY_BULLET_EXPLODE", 907: "RUDP_S2C_SYNC_HEALINGSPREAD_EFFECTING",
    908: "RUDP_S2C_SYNC_FIRST_USE_INSTRUMENT",
    909: "RUDP_S2C_CABIN_WAITING_UPDATE_WAITING_TIME", 910: "RUDP_C2S_ADD_SKILLS",
    911: "RUDP_C2S_DELETE_SKILLS", 912: "RUDP_S2C_ARMOR_BROKEN",
    913: "RUDP_S2C_SYNC_MAGICCUBE_SKILL_START", 914: "RUDP_S2C_SYNC_MAGICCUBE_SKILL_STOP",
    915: "RUDP_Create_MusicalNotation", 916: "RUDP_Delete_MusicalNotation",
    917: "RUDP_SYNC_GATHEREEFFECT", 918: "RUDP_SYNC_IMPULSEWAVE",
    919: "RUDP_C2S_CONFIRM_CHOOSE_SKILLS", 920: "RUDP_S2C_SYNC_CONFIRM_CHOOSE_SKILLS",
    921: "RUDP_SYNC_MINISENTRYGATHER", 922: "RUDP_SYNC_AUTOPATHBOMB_CREATE",
    923: "RUDP_SYNC_AUTOPATHBOMB_STATE", 924: "RUDP_S2C_Sync_VehicleHitIceWall",
    925: "RUDP_S2C_Sync_HitFlyByVehicle", 926: "RUDP_SYNC_ImmortalitySkillState",
    927: "RUDP_C2S_Change_Faction", 928: "RUDP_Sync_Call_MetroItem",
    929: "RUDP_C2S_Arrest_Player", 930: "RUDP_C2S_Use_Metropolis_Point",
    931: "RUDP_UPDATE_CSSHOPITEMS_LIST", 932: "RUDP_S2C_Show_Metropolis_Msg",
    933: "RUDP_C2S_Metropolis_AddBuff", 934: "RUDP_S2C_Sync_MetropolisMission",
    935: "RUDP_Sync_MetropolisMiniGameGym", 936: "RUDP_C2S_Finish_MetropolisMission",
    937: "RUDP_Sync_Metropolis_Draw", 938: "RUDP_C2S_UGC_CAMERA_RAYCAST",
    939: "RUDP_PUNISH_PLAYER_FROM_BACKEND", 940: "RUDP_S2C_SYNC_MAGICCUBE_SKILL_PRE_START",
    941: "RUDP_S2C_SYNC_SPEEDMODE_PLAYER_VEHICLE_STATE",
    942: "RUDP_S2C_SYNC_CHOOSE_SKILLS_CONFIRMED_STATUS", 943: "RUDP_S2C_SENSITIVE_GAMEVAR",
    944: "RUDP_S2C_CABINWAITING_TeamParachuteInfo", 945: "RUDP_S2C_Noitfy_Pickup_Effect",
    946: "RUDP_S2C_SYNC_INVENTORY_INFO_FORDEATH", 947: "RUDP_S2C_NTF_SKILL_TEAMSHIELD",
    948: "RUDP_S2C_GAMEMISSION_HUNT_ADD_PLAYER", 949: "RUDP_S2C_GAMEMISSION_HUNT_DEL_PLAYER",
    950: "RUDP_SWITCH_WEAPON_SKIN", 951: "RUDP_START_EXECUTE", 952: "RUDP_STOP_EXECUTE",
    953: "RUDP_EXECUTE_KILL", 954: "RUDP_S2C_ADD_RESTRICTEDAREAS",
    955: "RUDP_S2C_REMOVE_RESTRICTEDAREAS", 956: "RUDP_S2C_RANDOMAREAEVENT_ENVIRONMENT",
    957: "RUDP_CS_NOTIFY_TOKEN_NUM", 958: "RUDP_S2C_FireBoyFlame_Create",
    959: "RUDP_UPDATE_LEVELOBJECT_BUFFBEHAVIOR", 960: "RUDP_SYNC_CREATE_LEVELONIZONE",
    961: "RUDP_C2S_ONI_QUEST_START", 962: "RUDP_SYNC_ONIZONE_STATE",
    963: "RUDP_S2C_EARN_MONEY_ONI_QUEST", 964: "RUDP_S2C_SYNC_ONI_BOSS_DROP_POS",
    965: "RUDP_S2C_TREASURY_CHARGE_TRIGGER_ADD_PLAYER",
    966: "RUDP_S2C_TREASURY_CHARGE_TRIGGER_DEL_PLAYER",
    967: "RUDP_S2C_SYNC_TREASURY_CHARGE_TRIGGER_PLAYERS", 968: "RUDP_REQUESTHELPREVIVE",
    969: "RUDP_HG_ReviveTeammate", 970: "RUDP_S2C_Sync_Common_Mark_Info",
    971: "RUDP_S2C_SYNC_OWNED_DEBUFF", 972: "RUDP_HuntingGround_InitBossOneLayerHP",
    973: "RUDP_S2C_RemoteRescue_Create", 974: "RUDP_S2C_RemoteRescue_Destroy",
    975: "RUDP_C2S_RemoteRescue_CancelByTarget", 976: "RUDP_S2C_SYNC_DROP_ITEM_FORDEATH",
    977: "RUDP_S2C_Lock3PStateTickCount", 978: "RUDP_S2C_Metropolis_EnterArea",
    979: "RUDP_S2C_INGAME_PERSONAL_SHOP_AVAILABLE_SYNC",
    980: "RUDP_S2C_INGAME_PERSONAL_SHOP_PERSONAL_AVAILABLE_SYNC",
    981: "RUDP_S2C_REFRESH_PERSONAL_SHOP_INFO", 982: "RUDP_S2C_INGAME_PERSONAL_SHOP_ITEMS",
    983: "RUDP_C2S_PERSONAL_SHOP_USE_END", 984: "RUDP_S2C_Sync_TokenMachine_Infos",
    985: "RUDP_S2C_GetTokenDetail", 986: "RUDP_C2S_DuoEmoteJoin", 987: "RUDP_S2C_DuoEmoteJoin",
    988: "RUDP_ADD_TELEPORT_DOOR", 989: "RUDP_PERSISTENT_DATA",
    990: "RUDP_SYNCCSPICKUPBUFFDETECTINFO", 991: "RUDP_SYNC_TEAM_FLIGHT",
    992: "RUDP_S2C_SYNC_BATTLE_SELECTION_STATUS",
    993: "RUDP_S2C_NOTIFY_BATTLE_SELECTION_CHANGE",
    994: "RUDP_S2C_NOTIFY_BATTLE_SELECTION_CHANGE_BATCH",
    995: "RUDP_C2S_CHANGE_BATTLE_SELECTION", 996: "RUDP_C2S_PERSONAL_SHOP_REQUEST_INFOS",
    997: "RUDP_HINDER_BUFF_FAIL", 998: "RUDP_SuperArmorSkillStateChange",
    999: "RUDP_SYNC_WEAPON_UPGRADE_PROGRESS", 1000: "RUDP_WEAPON_UPGRADE_REQ",
    1001: "RUDP_GAMEPLAYMODIFY_UPDATE_CONFIG", 1002: "RUDP_RETRIGGER_ACTIVE_SKILL",
    1003: "RUDP_S2C_CREATE_ARCSHIELD", 1004: "RUDP_S2C_DESTROY_ARCSHIELD",
    1005: "RUDP_SYNC_CYBERMUSHROOMS", 1006: "RUDP_CYBERMUSHROOM_SCAN",
    1007: "RUDP_S2C_SYNC_KNOCKDOWN_SHIELD_STATE", 1008: "RUDP_KNOCKDOWN_SHIELD_TAKEDAMAGE",
    1009: "RUDP_S2C_NOTIFY_FRIEND_OBSERVRE_TOQUIT", 1010: "RUDP_PERSONAL_AIRDROP_SIGN_CREATE",
    1011: "RUDP_PERSONAL_AIRDROP_SIGN_DESTROY", 1012: "RUDP_C2S_USE_SERVER_TRIGGER",
    1013: "RUDP_SYNC_CREATE_SERVER_TRIGGER", 1014: "RUDP_NOTIFY_CS_MARK",
    1015: "RUDP_USE_STYLE_LOADOUT_LOOT", 1016: "RUDP_SYNC_KING_CHANGED",
    1017: "RUDP_SYNC_SKILL_Skin", 1018: "RUDP_SYNC_VEHICLE_CHIP_ENABLE_CHANGE",
    1019: "RUDP_NOTIFY_VEHICLE_CHIP_ENABLE_LONGIN", 1020: "RUDP_NOTIFY_VEHICLE_CHIP_SACN",
    1021: "RUDP_TRANSFER_INVENTORY", 1022: "RUDP_S2C_SYNC_PLAYER_SKILL_HUD_FLASH",
    1023: "RUDP_S2C_SYNC_PLAYER_SKILL_HUD_BRIGHT", 1024: "RUDP_S2C_SYNC_PLAYER_SKILL_PASSIVE_CD",
    1025: "RUDP_TRAINING_KILL_DETAIL", 1026: "RUDP_C2S_SYSTEM_INFO",
    1027: "RUDP_C2S_REQUEST_WITHDRAW_TRANSACTION",
    1028: "RUDP_S2C_RESPONSE_WITHDRAW_TRANSACTION",
    1029: "RUDP_S2C_SYNC_FINANCIAL_TRANSACTION_RECORDS",
    1030: "RUDP_S2C_TELEPORTKNOCKDOWN_LEVEL_CREATE",
    1031: "RUDP_S2C_TELEPORTKNOCKDOWN_LEVEL_DESTROY",
    1032: "RUDP_C2S_TELEPORTKNOCKDOWN_LEVEL_DESTROY", 1033: "RUDP_ARCSHIELD_HIT",
    1034: "RUDP_SYNC_ADD_CSSHOPITEMS_LIST", 1035: "RUDP_S2C_FRIENDOB_DATA_CHECK",
    1036: "RUDP_C2S_FRIENDOB_DATA_CHECK",
    1037: "RUDP_C2S_ZOMBIEPLUSMODE_CHOOSE_OPTIONAL_BUFF",
    1038: "RUDP_S2C_ZOMBIEPLUSMODE_REMIND_CHOOSE_OPTIONAL_BUFF",
    1039: "RUDP_C2S_AMMO_REFRESH_ACK", 1040: "RUDP_S2C_PERSONA_HIT",
    1041: "RUDP_S2C_FEEDBACK", 1042: "RUDP_C2S_WAITINGPHASE_THUMBUP",
    1043: "RUDP_S2C_CSROUNDDRAGON_STATE_INIT", 1044: "RUDP_S2C_ANGELNDEMON_INFO",
    1045: "RUDP_S2C_CSROUNDDRAGON_STATE_DEAD", 1046: "RUDP_GET_PLAYERWISHLIST",
    1047: "RUDP_S2C_SYNC_AUTORECOMMENDMESSAGE_EVENT", 1049: "RUDP_S2C_FRIENDLY_REMINDER",
    1050: "RUDP_S2C_SYNC_BLOODPOOLORB_STATE", 1051: "RUDP_S2C_NOTIFY_FRIENDOB_MATCHEND",
    1052: "RUDP_S2C_NOTIFY_FRIENDOB_WAIT_FOR_DEALY", 1053: "RUDP_S2C_SYNC_DRAGON_INFO",
    1054: "RUDP_CALL_FOR_REVIVE", 1055: "RUDP_SYNC_DRAGONHEAD_REBORN",
    1056: "RUDP_SYNC_DRAGONBALL_CREATE", 1057: "RUDP_SYNC_DRAGONBALL_DESTROY",
    1058: "RUDP_SYNC_DRAGONLASER_CREATE", 1059: "RUDP_SYNC_DRAGONLASER_DESTROY",
    1060: "RUDP_SYNC_DRAGONWAVE_CREATE", 1061: "RUDP_SYNC_DRAGONWAVE_DESTROY",
    1062: "RUDP_SYNC_DRAGONBOLT_CREATE", 1063: "RUDP_SYNC_DRAGONBOLT_DESTROY",
    1064: "RUDP_SYNC_DRAGONICECLAWSPAWN_CREATE", 1065: "RUDP_SYNC_DRAGONICECLAWSPAWN_DESTROY",
    1066: "RUDP_C2S_TELEPORTDOOR_PREPARE", 1067: "RUDP_S2C_Sync_Player_BuffECAGroup",
    1068: "RUDP_S2C_Sync_Player_BuffActionFunction",
    1069: "RUDP_S2C_Sync_Player_BuffActionClientShowEffect",
    1070: "RUDP_C2S_StartHangUpBotAgent",
    1071: "RUDP_S2C_MULTIEXPLOSIVEGRENADE_NEXTEXPLODE_SYNC",
    1072: "RUDP_S2C_SYNC_PET_SKILL_HUD_FLASH", 1073: "RUDP_S2C_SYNC_PET_SKILL_CD",
    1074: "RUDP_S2C_SYNC_PET_SKILL_HUD_BRIGHT", 1075: "RUDP_C2S_Player_USE_HGEventTrigger",
    1076: "RUDP_S2C_Sync_UsedHGEventTrigger", 1077: "RUDP_S2C_Sync_CurHGRunningEventInfo",
    1078: "RUDP_S2C_CreateBuffECATrigger", 1079: "RUDP_C2S_GIN_CHECK_INFO",
    1080: "RUDP_SYNC_START_DRAGON_TASK", 1081: "RUDP_SYNC_DRAGON_TASK_STATE",
    1082: "RUDP_KillCam_Start", 1083: "RUDP_KillCam_End",
    1084: "RUDP_S2C_PenetrateGrenadeInfo", 1085: "RUDP_S2C_Use_LuckyDrawBox_Failed",
    1086: "RUDP_C2S_TrainingHuman_TakeDamage", 1087: "RUDP_C2S_Voice_BeReported_Punish",
    1088: "RUDP_S2C_Voice_Teammate_BeReportedPunish",
    1089: "RUDP_C2S_RequestDragonTaskWhenCanSkip", 1090: "RUDP_S2C_AutoFightBombs",
    1091: "RUDP_S2C_PERSONA_BREAK", 1092: "RUDP_S2C_REMOVE_SAFEZONE",
    1093: "RUDP_DRAGON_SKIP", 1094: "RUDP_S2C_ShowUIFXFollowPlayer",
    1101: "RUDP_C2S_SAP_START_SUMMON_PORTAL", 1102: "RUDP_C2S_SAP_END_SUMMON_PORTAL",
    1103: "RUDP_S2C_SAP_SYNC_PORTAL_DATA", 1104: "RUDP_S2C_SAP_DESTROY_PORTAL_DATA",
    1105: "RUDP_C2S_SAP_USE_PORTAL", 1106: "RUDP_S2C_SAP_USE_PORTAL_RES",
    1107: "RUDP_S2C_SAP_SYNC_GIFTBOX", 1108: "RUDP_S2C_SAP_DESTROY_GIFTBOX",
    1109: "RUDP_S2C_ENEMY_HIT_NOTIFY", 1110: "RUDP_Ingame_CallVehicle",
    1111: "RUDP_S2C_Sync_Packed_WeaponRuntimeExParams", 1113: "RUDP_C2S_ELECTRICGIRL_UNBIND",
    1114: "RUDP_S2C_SAP_HighTower_Create", 1115: "RUDP_SYNC_CREATE_LevelSocialObj",
    1116: "RUDP_SYNC_SocialAreaSwitch", 1117: "RUDP_CHOOSE_VEHICLE_UPGRATE_ROUTE",
    1118: "RUDP_C2S_SAP_START_TEAMMATE_PORTAL_TRANSPORT",
    1119: "RUDP_C2S_SAP_STOP_TEAMMATE_PORTAL_TRANSPORT", 1120: "RUDP_C2S_SAP_HIGHFLY_START",
    1121: "RUDP_S2C_BEACH_CREATE_GOAL_TRIGGER", 1122: "RUDP_S2C_BEACH_ON_GOAL",
    1123: "RUDP_BEACH_SPAWN_POINT_CREATE", 1124: "RUDP_BEACH_SPAWN_POINT_DESTROY",
    1125: "RUDP_C2S_SAP_USE_SHADOWPOINT", 1126: "RUDP_S2C_SAP_USE_SHADOWPOINT",
    1127: "RUDP_C2S_WEAPON_EXPANSION_ABILITY_EXECUTION",
    1128: "RUDP_C2S_INVENTORY_EXCHANGE_ITEM_REQ", 1129: "RUDP_S2C_INVENTORY_EXCHANGE_ITEM_RES",
    1130: "RUDP_C2S_NEAR_DEADBOX_EMPTY", 1131: "RUDP_S2C_NEAR_DEADBOX_EMPTY_RES",
    1132: "RUDP_C2S_SAP_SHADOWPOINT_DATA", 1133: "RUDP_S2C_SAP_NEED_SHADOWPOINT_DATA",
    1134: "RUDP_S2C_SAP_CREATE_SHAODWPOINT", 1135: "RUDP_S2C_SAP_DESTROY_SHADOWPOINT",
    1136: "RUDP_S2C_WEAPON_EXPANSION_ABILITY_EXECUTION",
    1138: "RUDP_S2C_SYNC_REVIVEPOINT_CHARGE_TRIGGER_PLAYERS",
    1139: "RUDP_S2C_SYNC_REVIVEPOINT_CHARGE_TRIGGER_ADDPLAYERS",
    1140: "RUDP_S2C_SYNC_REVIVEPOINT_CHARGE_TRIGGER_REMOVEPLAYERS",
    1141: "RUDP_S2C_Sync_Common_BeMark_Info", 1142: "RUDP_S2C_VehicleInventoryUse",
    1143: "RUDP_S2C_VehicleInventoryStopUse", 1144: "RUDP_S2C_SYNC_ITEMGENERATOR_INFOS",
    1145: "RUDP_C2S_SYNC_CURRENT_HUDSETTING", 1148: "RUDP_S2C_SYNC_CDN_GUIDE",
    1149: "RUDP_S2C_UGC_START_PARACHUTE", 1150: "RUDP_C2S_FPP_WEAPON_INSPECTION",
    1151: "RUDP_S2C_SYNC_CURRENT_HUDSETTING", 1152: "RUDP_S2C_PARABOLIC_CURVE",
    1153: "RUDP_DuoEmote_Invite", 1154: "RUDP_BEACH_AREA_CREATE",
    1155: "RUDP_C2S_SPECTOR_CHANGE_OBSERVER", 1156: "RUDP_REAL_CHOOSE_VEHICLE_UPGRATE_ROUTE",
    1157: "RUDP_CANNON_FORCESYNC_ACK", 1159: "RUDP_C2S_DEBUG_TELEPORT_MENU_REQUEST",
    1160: "RUDP_S2C_DEBUG_TELEPORT_MENU_RESPONSE",
    1161: "RUDP_C2S_DEBUG_QUERY_TELEPORT_TARGETS_REQUEST",
    1162: "RUDP_S2C_DEBUG_QUERY_TELEPORT_TARGETS_RESPONSE",
    1163: "RUDP_C2S_DEBUG_TELEPORT_WITH_TARGET_REQUEST",
    1164: "RUDP_S2C_DEBUG_TELEPORT_WITH_TARGET_RESPONSE",
    1165: "RUDP_S2C_AIRPLANE_MAPNAME_OVERRIDE", 1166: "RUDP_S2C_IceDestructibleInfo",
    1167: "RUDP_S2C_LEVELOBJECTSCANNER", 1168: "RUDP_S2C_RUDP_LEVELOBJGIVEITEM",
    1169: "RUDP_S2C_RUDP_SYNC_VIRTUALICEWALL", 1170: "RUDP_S2C_RUDP_REMOVE_VIRTUALICEWALL",
    1171: "RUDP_C2S_RUDP_AcceptMiniGameInvite", 1172: "RUDP_S2C_SYNC_MULTIPLE_AIRDROP_POS",
    1173: "RUDP_S2C_LOCKBOUNTYVEHICLE_STATE", 1174: "RUDP_C2S_UNLOCKBOUNTYVEHICLE",
    1175: "RUDP_SYNC_CS_TeamGoal_Select", 1176: "RUDP_S2C_SyncIceDestructibleState",
    1177: "RUDP_S2C_BOUNTYBOX_INFOS", 1178: "RUDP_S2C_BOUNTYBOX_SHOPINFO",
    1179: "RUDP_C2S_GET_BOUNTYBOX_SHOP_ITEM", 1180: "RUDP_S2C_ADD_BOOYAHBOUNTY_RANKINGSTATUES",
    1181: "RUDP_S2C_SYNC_BOOYAHBOUNTY_RANKINGSTATUES",
    1182: "RUDP_S2C_REMOVE_BOOYAHBOUNTY_RANKINGSTATUES",
    1183: "RUDP_C2S_CS_REFRESH_SHOP_REFRESH_REQUEST",
    1184: "RUDP_S2C_CS_REFRESH_SHOP_REFRESH_RESPONSE", 1185: "RUDP_C2S_ResetBigHead",
    1186: "RUDP_S2C_SYNC_ICE_DESTRUCTIBLE_AIRDROP_STATE", 1187: "RUDP_S2C_SYNC_SHARDKEY",
    1188: "RUDP_S2C_BOUNTYBOXSHOPITEM_GET_RES", 1189: "RUDP_C2S_QTE_KNOCK_DOWN",
    1190: "RUDP_S2C_SP_TeamWinRate", 1191: "RUDP_S2C_SP_PCRoomAchievement_Noify",
    1192: "RUDP_S2C_SocialModeTopRankInfo",
    1193: "RUDP_S2C_PURCHASE_CALL_VEHICLE_FOR_OTHER_FAILED",
    1194: "RUDP_UPDATE_TEAM_SCOREBOARD_INVENTORY",
    1195: "RUDP_C2S_REQUEST_CABIN_GLOOAIRDROP_REWARD",
    1196: "RUDP_S2C_SEND_CABIN_GLOOAIRDROP_REWARD_INFO",
    1197: "RUDP_C2S_ICEDESTRUCTIBLE_DESTROY", 1198: "RUDP_S2C_GLOOAIRDROP_PERSONAL_REWARD",
    1199: "RUDP_C2S_OCCUPATION_CONTINUEHIT_REFRESH", 1200: "RUDP_C2S_SYNC_GROUPINFO_GROUPID",
    1201: "RUDP_NOTIFY_LEVELOBJ_SACN", 1202: "RUDP_SYNC_WEAPON_EXPANSION_ABILITY_STATE",
    1203: "RUDP_S2C_SYNC_BOOYAHBOUNTY_KINGINFO", 1204: "RUDP_S2C_SYNC_RIFLE_GRIL_EFFECT",
    1205: "RUDP_S2C_SYNC_CSSHOP_ITEMDATA_CHANGE", 1206: "RUDP_START_ACTIVE_SKILL_CHARGE",
    1207: "RUDP_CANCEL_ACTIVE_SKILL_CHARGE", 1208: "RUDP_S2C_SYNC_SUMMONED_COFFIN_STATE",
    1209: "RUDP_NBOrangeFox_Sync", 1210: "RUDP_NBOrangeFox_Attack",
    1211: "RUDP_SYNC_NBSPITSKILLBALL_CREATE", 1212: "RUDP_SYNC_NBSPITSKILLBALL_DESTROY",
    1213: "RUDP_SYNC_NBSPITSKILLBALLAREA_CREATE", 1214: "RUDP_SYNC_NBSPITSKILLBALLAREA_DESTROY",
    1215: "RUDP_UGC_PREMIUM_CENTER_STATE", 1216: "RUDP_C2S_UGC_PREMIUM_INFO",
    1217: "RUDP_SYNC_MusicBoxSwitchData", 1218: "RUDP_SYNC_SquareDanceSwitchData",
    1219: "RUDP_PLAY_SUPEREMOTE", 1220: "RUDP_PROJECTILE_MULTIPLYTHROW",
    1221: "RUDP_S2C_INGAME_SHOP_INFORMATION", 1222: "RUDP_SYNC_AuroraInteractTokenMachine",
    1223: "RUDP_SYNC_AuroraWeather", 1224: "RUDP_S2C_Kunai_Create",
    1225: "RUDP_SYNC_AuroraInteractItemGenerator", 1227: "RUDP_C2S_USE_NB_EAT_NOODLE",
    1228: "RUDP_S2C_SYNC_NB_SCROLL_STATE", 1229: "RUDP_C2S_USE_NB_SCROLL",
    1230: "RUDP_S2C_IceSculpture_INFOS", 1231: "RUDP_SUPEREMOTE_LIKE",
    1233: "RUDP_C2S_USE_ICE_SCULPTURE", 1234: "RUDP_S2C_USE_HOT_PURSUIT",
    1235: "RUDP_S2C_USE_ICE_SCULPTURE_FAIL", 1236: "RUDP_C2S_EDITOR_JOIN_REQ",
    1237: "RUDP_S2C_EDITOR_JOIN_RES", 1238: "RUDP_S2C_USE_ICE_BOX_RES",
    1239: "RUDP_S2C_SYNC_SLIDEPATH", 1240: "RUDP_S2C_PASSENGER_FIRE_VEHICLE_GET_ON_RES",
    1241: "RUDP_S2C_SYNC_OB_HIGHLIGHT_LIKE", 1242: "RUDP_S2C_FORCEFIELD_CREATE",
    1243: "RUDP_S2C_FORCEFIELD_DESTROY", 1244: "RUDP_S2C_HOT_PURSUIT_SCAN_CHANGED",
    1245: "RUDP_C2S_COLLIDER_INVALID_ROUND", 1246: "RUDP_S2C_PLAY_SUPEREMOTE_FAILURE",
    1247: "RUDP_NB_START_EAT_NOODLE", 1248: "RUDP_SYNC_AuroraItemGenerator_GetCoin",
    1249: "RUDP_S2C_KILLCAM_REVIVE_NOTIFY", 1250: "RUDP_S2C_CabinWaitingPassTime",
    1251: "RUDP_S2C_SYNC_GET_TECHPOINT", 1252: "RUDP_GETON_RAIL_STROP",
    1253: "RUDP_SWICH_STROP_RAIL", 1254: "RUDP_S2C_SYNC_AICHAT_INFO_FORDEATH",
    1255: "RUDP_S2C_ADD_TECHBUILDPOINT", 1256: "RUDP_S2C_SYNC_TECHBUILDPOINTS",
    1257: "RUDP_S2C_REMOVE_TECHBUILDPOINT", 1258: "RUDP_S2C_RAMADAN_WEATHER_CHANGE",
    1259: "RUDP_HIPPOCRISIS_PLAYER_GAME_OVER", 1260: "RUDP_S2C_ADD_TECHBUILD_SafeZoneController",
    1261: "RUDP_S2C_SYNC_TECHBUILD_SafeZoneController",
    1262: "RUDP_S2C_REMOVE_TECHBUILD_SafeZoneController",
    1263: "RUDP_S2C_ADD_TECHBUILD_MapScanMachine",
    1264: "RUDP_S2C_SYNC_TECHBUILD_MapScanMachine",
    1265: "RUDP_S2C_REMOVE_TECHBUILD_MapScanMachine",
    1266: "RUDP_C2S_SafeZoneController_Use", 1267: "RUDP_SafeZone_Choose_Point",
    1268: "RUDP_C2S_MapScanMachine_Use", 1269: "RUDP_S2C_ADD_Hypercrate",
    1270: "RUDP_S2C_SYNC_Hypercrate", 1271: "RUDP_S2C_REMOVE_Hypercrate",
    1272: "RUDP_S2C_WeatherSwitchInfoNotify", 1273: "RUDP_S2C_ADD_KingSword",
    1274: "RUDP_S2C_SYNC_KingSword", 1275: "RUDP_S2C_REMOVE_KingSword",
    1276: "RUDP_S2C_SYNC_MissionMachineInfo", 1277: "RUDP_S2C_RAMADAN_CLOCKTOWER",
    1278: "RUDP_SYNC_SCAN_POSTIONS", 1279: "RUDP_S2C_SYNC_MAPSCAN_INFO",
    1280: "RUDP_S2C_ADD_CyberMushroomGenerator", 1281: "RUDP_S2C_SYNC_CyberMushroomGenerator",
    1282: "RUDP_S2C_REMOVE_CyberMushroomGenerator", 1283: "RUDP_S2C_ADD_SensorBeacon",
    1284: "RUDP_S2C_SYNC_SensorBeacon", 1285: "RUDP_S2C_REMOVE_SensorBeacon",
    1286: "RUDP_C2S_GET_MISSIONS_FROM_MACHINE", 1287: "RUDP_S2C_BATCH_ADD_TECHBUILDPOINTS",
    1288: "RUDP_S2C_BATCH_REMOVE_TECHBUILDPOINTS", 1289: "RUDP_S2C_SYNC_TECH_DEVICE_DATA",
    1290: "RUDP_S2C_SYNC_TECHBUILD_CONSTRUCTION_MODULE_INFO", 1291: "RUDP_S2C_Exposure_Player_Pos",
    1292: "RUDP_C2S_REQUEST_START_USING_TECHBUILDPOINT",
    1293: "RUDP_S2C_RESPONSE_START_USING_TECHBUILDPOINT",
    1294: "RUDP_C2S_REQUEST_STOP_USING_TECHBUILDPOINT",
    1295: "RUDP_S2C_RAMADAN_SNACKBAR_SPAWN", 1296: "RUDP_S2C_RAMADAN_SNACK_STATE",
    1297: "RUDP_RAMADAN_EAT_FOOD", 1298: "RUDP_PICKUP_INVENTORYSAFEBOX",
    1299: "RUDP_S2C_Use_King_Sword", 1300: "RUDP_S2C_Use_Hypercrate",
    1301: "RUDP_OPEN_HYPERCRATE",
    1302: "RUDP_S2C_NOTIFY_TECHBUILD_CONSTRUCTION_AVAILABLE_CHANGE",
    1303: "RUDP_SYNC_SLIDE_PAHT_ENEMY_INFO", 1304: "RUDP_C2S_REQUEST_BUILD_WITH_TECHBUILDPOINT",
    1305: "RUDP_S2C_RESPONSE_BUILD_WITH_TECHBUILDPOINT", 1306: "RUDP_C2S_USE_TECH_DEVICE",
    1307: "RUDP_S2C_SYNC_TECHBUILD_ROUND_CONSTRUCTION_MODULE_INFO",
    1308: "RUDP_S2C_RAMADAN_EVENTS_START", 1309: "RUDP_S2C_COMMON_COINS_GOT",
    1310: "RUDP_S2C_CYBERMUSHROOMGENERATOR_SPAWN",
    1311: "RUDP_S2C_TOXIC_SQUATUP_FORBIDCROUCHING_LEFTTIME",
    1312: "RUDP_S2C_SyncHippoCrisisGetHighLevelItem", 1313: "RUDP_S2C_AddShelter",
    1314: "RUDP_S2C_RemoveShelter", 1315: "UDP_S2C_FORCEFIELD_SYNC_STATE",
    1316: "RUDP_C2S_SPECTOR_FOCUS_TEAM", 1317: "RUDP_UGC_PLOT_COUNT",
    1318: "RUDP_S2C_REMOVE_CYBERMUSHROOM",
    1319: "RUDP_C2S_START_HOLD_INTERACTABLELEVELOBJECT",
    1320: "RUDP_C2S_CANCEL_HOLD_INTERACTABLELEVELOBJECT", 1321: "RUDP_FinalShot_Start",
    1322: "RUDP_TAKE_DAMAGE_PENETRATED", 1323: "RUDP_C2S_USE_Seafood_GP_BR_EAT_Cookie",
    1324: "RUDP_Seafood_GP_BR_START_EAT_Cookie", 1325: "RUDP_Seafood_GP_BR_Sync_CookieShops",
    1326: "RUDP_S2C_Eight_Open_Info", 1327: "RUDP_S2C_Create_TrainStations",
    1328: "RUDP_S2C_TrainStations_Sync_State", 1329: "RUDP_S2C_TeamInStation_State",
    1330: "RUDP_S2C_EighthSubgame_Plyer_ReadyGo", 1331: "RUDP_S2C_Enter_EighthSubgame_State",
    1332: "RUDP_S2C_Leave_EighthSubgame_State", 1333: "RUDP_S2C_EighthSubgame_CurPhase",
    1334: "RUDP_S2C_EighthSubgame_PlayerJoin", 1335: "RUDP_S2C_Eighth_Sync_AllWaveTrainInfo",
    1336: "RUDP_S2C_Create_PureModelObject", 1337: "RUDP_S2C_Delete_PureModelObject",
    1338: "RUDP_Seafood_GP_BR_Sync_LittleGirls", 1339: "RUDP_Seafood_GP_BR_Sync_LittleGirlBoxs",
    1340: "RUDP_Seafood_GP_BR_Open_LittleGirlBox", 1341: "RUDP_Seafood_GP_BR_Sync_Gates",
    1342: "RUDP_S2C_Play_PickupBuff", 1343: "RUDP_Sync_DynamicCollider",
    1344: "RUDP_S2C_ADD_EIGHTH_INFINITE_EFFECT", 1345: "RUDP_S2C_REMOVE_EIGHTH_INFINITE_EFFECT",
    1346: "RUDP_Seafood_GP_BR_Sync_LittleGirl_GameState", 1347: "RUDP_Take_Damge_DynamicCollider",
    1348: "RUDP_Seafood_GP_BR_Sync_LittleGirl_Game_Detected",
    1349: "RUDP_S2C_RUDP_SYNC_HIPPOCRISIS_CUR_GUIDEPHASE",
    1350: "RUDP_Seafood_GP_BR_LittleGirl_Scan_ClientValid",
    1351: "RUDP_C2S_ACTIVE_EIGHTH_CS_INFINITE_EFFECT", 1352: "RUDP_S2C_EighthSubgame_NotifyWin",
    1353: "RUDP_Active_Infinite_IceWall", 1354: "RUDP_S2C_EighthSubgame_Player_ReadyLeave",
    1355: "RUDP_C2S_INGAME_CAMERAMODE_ACTION",
    1356: "RUDP_S2C_EIGHTH_CS_NOTIFY_TRAIN_ROUND_TYPE",
    1357: "RUDP_S2C_Create_EighthDescendBlock", 1358: "RUDP_S2C_Eighth_Gift_Transfer",
    1359: "RUDP_S2C_EIGHTH_CS_NOTIFY_EIGHTH_EFFECT_STATUS", 1360: "RUDP_Sync_InfiniteCakes",
    1361: "RUDP_C2S_EAT_InfiniteCake", 1362: "RUDP_S2C_CAMERAZONE_SYNC",
    1363: "RUDP_Sync_EAT_InfiniteCake", 1364: "RUDP_C2S_GGPInfoExt",
    1365: "RUDP_S2C_Eighth_Sync_PlayerIsOnLand", 1366: "RUDP_S2C_GAMEMISSION_TREASURE_START_USE",
    1367: "RUDP_S2C_EighthSubgame_Player_LeaveReward", 1368: "RUDP_S2C_Notify_CacheRes",
    1369: "RUDP_S2C_Eighth_EnterExpireStation", 1370: "RUDP_FORCE_SYNC_MOTION_PLATFORM_STATE",
    1371: "RUDP_S2C_Sync_WeRun_WinPlayers",
    1372: "RUDP_HIPPOCRISIS_ABANDON_PLAYER_FROM_BACKEND",
    1373: "RUDP_S2C_EighthSubgame_ClearPlayerTeamFlight",
    1374: "RUDP_SFRoleplay_Sync_Notebooks", 1375: "RUDP_SFRoleplay_S2C_Sync_Role_Info",
    1376: "RUDP_S2C_Roleplay_Create_GhostCircle", 1377: "RUDP_S2C_Roleplay_Delete_GhostCircle",
    1378: "RUDP_S2C_DARKCIRCLE_STATE", 1379: "RUDP_SFRoleplay_Sync_MatchRole",
    1380: "RUDP_S2C_Roleplay_PreStart_GhostCircle", 1381: "RUDP_SFRoleplay_C2S_Select_Role",
    1382: "RUDP_SYNC_SUMMONERBOX_CREATE", 1383: "RUDP_S2C_SUMMONERBOX_DESTROY",
    1384: "RUDP_C2S_Set_Training_CD_Info", 1385: "RUDP_S2C_AddNaru2ExplosionCombine",
    1386: "RUDP_S2C_SyncNaru2ExplosionCombine", 1387: "RUDP_S2C_RemoveNaru2ExplosionCombine",
    1388: "RUDP_S2C_UpdateNaru2ExplosionCombine",
    1389: "RUDP_S2C_SYNC_NARU2NBGP_GAME_MODULE_INFO",
    1390: "RUDP_S2C_ADD_NARU2NBGP_BIGITEMS_INSTANCES",
    1391: "RUDP_S2C_POSITION_SYNC_NARU2NBGP_BIGITEMS_INSTANCES",
    1392: "RUDP_S2C_REMOVE_NARU2NBGP_BIGITEMS_INSTANCES",
    1393: "RUDP_S2C_AddNaru2BigItem", 1394: "RUDP_S2C_SyncNaru2BigItem",
    1395: "RUDP_S2C_RemoveNaru2BigItem", 1396: "RUDP_S2C_BatchAddNaru2BigItems",
    1397: "RUDP_S2C_BatchRemoveNaru2BigItems", 1398: "RUDP_S2C_ADD_NARU2NBGP_BLOODMOON_INSTANCES",
    1399: "RUDP_S2C_NARU2NBGP_BLOODMOON_PHASE_END", 1400: "RUDP_S2C_CREATE_SCOUT",
    1401: "RUDP_S2C_REMOVE_SCOUT", 1402: "RUDP_C2S_REMOVE_SCOUT", 1403: "UDP_SYNC_SCOUT",
    1404: "RUDP_S2C_STATE_SYNC_NARU2NBGP_NARU2NBGP_BIGITEM",
    1405: "RUDP_S2C_SEND_NARU2NBGP_NOTIFICATION", 1406: "RUDP_FORCE_SYNC_SCOUT",
    1407: "RUDP_S2C_AddNaru2CampBuff", 1408: "RUDP_S2C_SyncNaru2CampBuff",
    1409: "RUDP_S2C_GetNaru2CampBuff",
    1410: "RUDP_S2C_SYNC_NARU2NBGP_ROUND_GAME_MODULE_INFO",
    1411: "RUDP_S2C_NARU2NBGP_BLOOD_MOON_ROUND_DECIDED",
    1412: "RUDP_START_ACTIVE_SKILL_HOLDING", 1413: "RUDP_S2C_NOTIFY_TELEPORTPLAYER",
    1414: "RUDP_START_ACTIVE_SKILL_THROWPROJECTILE",
    1415: "RUDP_S2C_SYNC_2NBGPLEVELHIRAISHIN",
    1416: "RUDP_S2C_Create2NBGPTreeHoleEntrance", 1417: "RUDP_S2C_Remove2NBGPTreeHoleEntrance",
    1418: "RUDP_C2S_2NBGPTreeHoleTeleport", 1419: "RUDP_S2C_ADD_HIT_AND_EXPLODE_GIFT_BOX",
    1420: "RUDP_S2C_SYNC_HIT_AND_EXPLODE_GIFT_BOXES",
    1421: "RUDP_S2C_REMOVE_HIT_AND_EXPLODE_GIFT_BOX",
    1422: "RUDP_S2C_UPDATE_HIT_AND_EXPLODE_GIFT_BOX_STATE",
    1423: "RUDP_S2C_2NBGPTreeHoleTeleport", 1424: "RUDP_C2S_SUMMONERBOX_REVIVE",
    1425: "RUDP_C2S_SFRoleplay_USEABILITY", 1426: "RUDP_C2S_SFRoleplay_STOPABILITY",
    1427: "RUDP_S2C_SFRoleplay_Reaper_Notify_3P_Be_Excuted_State",
    1428: "RUDP_S2C_SFRoleplay_STOPABILITY", 1429: "RUDP_S2C_SFRoleplay_TRACKERTARGETUPDATE",
    1430: "RUDP_S2C_NinjaGirlProjectile_Create", 1431: "RUDP_S2C_NinjaGirlProjectile_Update",
    1432: "RUDP_S2C_NinjaGirlProjectile_Destroy", 1433: "RUDP_S2C_CSShop_ChangeSingleEffect",
    1434: "RUDP_S2C_CSShop_SyncFilterEffects", 1435: "RUDP_S2C_SYNC_CS_TEAM_SPAWN_POINTS_INDEX",
    1436: "RUDP_S2C_Roleplay_Use_Ghost", 1437: "RUDP_SYNC_SFRoleplay_Phantom_CREATE",
    1438: "RUDP_SYNC_SFRoleplay_Phantom_REENTER", 1440: "RUDP_SYNC_SFRoleplay_Phantom_PUSHSTATE",
    1441: "RUDP_SYNC_SFRoleplay_GhostCircle_ReviveCount_Change",
    1442: "RUDP_S2C_CreateAlwaysShowMapEffect", 1443: "RUDP_S2C_DeleteAlwaysShowMapEffect",
    1444: "RUDP_S2C_CreateShortTimeEffect", 1445: "RUDP_S2C_LoutsLampStayUnlock",
    1446: "RUDP_SYNC_ALL_LOADOUT_SUPPORT_SLOT_STATE",
    1447: "RUDP_C2S_UNLOCK_LOADOUT_SUPPORT_SLOT", 1448: "RUDP_MODIFY_ALL_LOADOUT_SUPPORT_BUFF",
    1449: "RUDP_C2S_TEAM_BUFF_SUPPORTER_USE_END", 1450: "RUDP_USE_MAP_THROWER",
    1451: "RUDP_GETON_SNOWSLIDE", 1452: "RUDP_GETOFF_SNOWSLIDE", 1453: "RUDP_REINFORCE_WEAPON",
    1454: "RUDP_FFWS_GAME_MODULE_INFO", 1455: "RUDP_FFWS_FLAGS_CHANGE",
    1456: "RUDP_USE_LOADOUT_HEALROBOT", 1457: "RUDP_S2C_ROUTEPLANNING_SYNC_MODULE_INFO",
    1458: "RUDP_C2S_ROUTEPLANNING_ADD_LAST_MARKER_REQ",
    1459: "RUDP_S2C_ROUTEPLANNING_ADD_LAST_MARKER_RES",
    1460: "RUDP_S2C_ROUTEPLANNING_ADD_LAST_MARKER_NOTIFY",
    1461: "RUDP_C2S_ROUTEPLANNING_REMOVE_LAST_MARKER_REQ",
    1462: "RUDP_S2C_ROUTEPLANNING_REMOVE_LAST_MARKER_RES",
    1463: "RUDP_S2C_ROUTEPLANNING_REMOVE_LAST_MARKER_NOTIFY",
    1464: "RUDP_C2S_ROUTEPLANNING_REMOVE_ALL_MARKERS_REQ",
    1465: "RUDP_S2C_ROUTEPLANNING_REMOVE_ALL_MARKERS_RES",
    1466: "RUDP_S2C_ROUTEPLANNING_REMOVE_ALL_MARKERS_NOTIFY",
    1467: "RUDP_FFWS_VOICE_BROADCAST", 1468: "RUDP_S2C_WINTERLAND_ISLAND_STATE_CHANGE",
    1469: "RUDP_S2C_WINTERLAND_NOTIFY_DATA", 1470: "RUDP_SYNC_SNOWSLIDE_GRAB_ROTATE",
    1471: "RUDP_S2C_Create_HEALROBOTLEVELOBJECT", 1472: "RUDP_S2C_Delete_HEALROBOTLEVELOBJECT",
    1473: "RUDP_C2S_STOP_USE_REINFORCED_ANVIL", 1474: "RUDP_REINFORCE_CSSHOP_ITEM",
    1475: "RUDP_SYNC_REINFORCE_CSSHOP_ITEMS", 1476: "RUDP_S2C_DREAMLANDBOYPET_CREATE",
    1477: "RUDP_S2C_DREAMLANDBOYPET_DESTROY", 1478: "RUDP_S2C_DREAMLANDBOYPET_FORCESYNC",
    1479: "RUDP_S2C_Sync_WishPool_State", 1480: "RUDP_C2S_Action_WishPool",
    1481: "RUDP_S2C_ADD_POCKET_REVIVE_POINT", 1482: "RUDP_S2C_SYNC_POCKET_REVIVE_POINTS",
    1483: "RUDP_S2C_REMOVE_POCKET_REVIVE_POINT",
    1484: "RUDP_C2S_START_OPERATING_LEVELOBJECT_REQ",
    1485: "RUDP_S2C_START_OPERATING_LEVELOBJECT_RES",
    1486: "RUDP_C2S_POCKET_REVIVE_POINT_QUERY_TARGETS_REQ",
    1487: "RUDP_S2C_POCKET_REVIVE_POINT_QUERY_TARGETS_RES",
    1488: "RUDP_C2S_POCKET_REVIVE_POINT_CONFIRM_TARGETS_REQ",
    1489: "RUDP_S2C_POCKET_REVIVE_POINT_CONFIRM_TARGETS_RES",
    1490: "RUDP_C2S_STOP_OPERATING_LEVELOBJECT_REQ", 1491: "RUDP_USE_BOMBERMAKER",
    1492: "RUDP_C2S_SYNC_USE_CSSHOP", 1493: "RUDP_S2C_ACTION_WISHPOOL_RESULT",
    1494: "RUDP_CooperateEmote_Notify", 1495: "RUDP_CooperateEmote_Join",
    1496: "RUDP_S2C_Create_LevelSnowSlideWay", 1497: "RUDP_S2C_Delete_LevelSnowSlideWay",
    1498: "RUDP_SyncToSpectator_SlidePathEnemyInfo",
    1499: "RUDP_SyncToSpectator_SlidePathTeamInfo", 1500: "RUDP_C2S_PLACE_LEVELOBJECT_REQ",
    1501: "RUDP_S2C_PLACE_LEVELOBJECT_RES", 1502: "RUDP_Treasury_Upgrade",
    1503: "RUDP_S2C_RUDP_CS_WL_ROUND_FIREWORK",
    1504: "RUDP_SYNC_WEAPON_MOUNT_GRENADE_FIRE", 1505: "RUDP_C2S_RUDP_WLGP25_ACTION_DEER",
    1506: "RUDP_S2C_RUDP_WLGP25_SYNC_DEER", 1507: "RUDP_CANCEL_ACTIVE_SKILL_HOLDING",
    1508: "RUDP_S2C_AIRDROP_ROUND", 1509: "RUDP_S2C_AIRDROP_OBTAIN_ROUND_INFO",
    1510: "RUDP_C2S_USE_REVIVE_CHEST", 1511: "RUDP_S2C_SYNC_REVIVE_CHEST_STATE",
    1512: "RUDP_S2C_CREATE_LEVELFIREDRAGON", 1513: "RUDP_C2S_USE_LEVELFIREDRAGON",
    1514: "RUDP_S2C_USE_LEVELFIREDRAGON_SUCCESS",
    1515: "RUDP_S2C_ROUTEPLANNING_REACH_MARKERS_NOTIFY", 1516: "RUDP_S2C_UGCObjectLayerData_Res",
    1517: "RUDP_S2C_DREAMLANDBOYPET_SYNCTRACKING",
    1518: "RUDP_SYNC_WEAPON_MOUNT_GRENADE_FIRETIME",
    1519: "RUDP_C2S_PlayerStartDashOnSnowSlideWay",
    1520: "RUDP_START_FIRE_FOR_CLIENT_REPLAY", 1521: "RUDP_STOP_FIRE_FOR_CLIENT_REPLAY",
    1522: "RUDP_START_SNIPER_FOR_CLIENT_REPLAY", 1523: "RUDP_STOP_SNIPER_FOR_CLIENT_REPLAY",
    1524: "RUDP_S2C_NOTIFY_GAME_MESSAGE", 1525: "RUDP_S2C_Create_IIVGP_CursedEnergys",
    1526: "RUDP_S2C_Del_IIVGP_CursedEnergy", 1527: "RUDP_S2C_Sync_IIVGP_UnlockSkills",
    1528: "RUDP_C2S_IIVGP_UnlockSkill", 1529: "RUDP_S2C_IIV_1v1_ReadyGo",
    1530: "RUDP_S2C_IIV_1v1_ReadyLeave", 1531: "RUDP_S2C_IIV_Sync_1v1_PlayerInBattle",
    1532: "RUDP_S2C_IIV_Sync_1v1_BattlePhase",
    1533: "RUDP_S2C_IIV_Sync_1v1_Enter_Subgame_State",
    1534: "RUDP_S2C_IIV_1v1_Leave_Subgame_State", 1535: "RUDP_C2S_IIVGP_SelecSkill",
    1536: "RUDP_S2C_IIVGP_SyncCursedEnergyChange", 1537: "RUDP_C2S_IIV_HammerSpawnProjectile",
    1538: "RUDP_S2C_ShowPoupTip", 1539: "RUDP_C2S_TRAINING_BATTLE_REVIVE_SHOP_STATE",
    1540: "RUDP_TreasureHunt_Sync_UnderTreasury", 1541: "RUDP_Upgrade_Gem_Notify",
    1542: "RUDP_S2C_ADD_CARNI_ALOK_SHOW", 1543: "RUDP_S2C_SYNC_CARNI_ALOK_SHOW",
    1544: "RUDP_S2C_REMOVE_CARNI_ALOK_SHOW", 1545: "RUDP_S2C_UPDATE_CARNI_ALOK_SHOW",
    1546: "RUDP_S2C_CARNI25GP_NOTIFY_DATA", 1547: "RUDP_S2C_CARNI25GP_NOTIFY_STATECHANGE",
    1548: "RUDP_SYNC_AI_ChangeToKnockdownBev", 1549: "RUDP_TreasureHunt_OpenTreasury",
    1550: "RUDP_S2C_AddPantherTruck", 1551: "RUDP_S2C_SyncPantherTruck",
    1552: "RUDP_SYNC_RUDP_ACTION_PANTHERTRUCK", 1553: "RUDP_S2C_Create_IIV_TeleportDoor",
    1554: "RUDP_S2C_Del_IIV_TeleportDoor", 1555: "RUDP_C2S_USE_IIV_TeleportDoor_Req",
    1556: "RUDP_S2C_SYNC_IIV_FloatingLandGameState", 1557: "RUDP_C2S_HighlightInStealth",
    1558: "RUDP_S2C_HighlightInStealth",
    1559: "RUDP_S2C_TREASUREHUNT_SYNC_NORMALTREASURES",
    1560: "RUDP_S2C_TREASUREHUNT_ADD_NORMALTREASURE",
    1561: "RUDP_S2C_TREASUREHUNT_UPDATE_TREASUREINFO",
    1562: "RUDP_TreasureHunt_Play_OpenAnimation", 1563: "RUDP_SYNC_CSABILITYPOINT_INFO",
    1564: "RUDP_SYNC_CSABILITYPOINT_LEVEL_INFO", 1565: "RUDP_SYNC_ENERGYDEVICE_CREATE",
    1566: "RUDP_SYNC_ENERGYDEVICE_SYNC", 1567: "RUDP_RESPONSE_CSABILITYPOINT_CHOOSEABILITY",
    1568: "RUDP_RequestTeamParachuteLeader", 1569: "RUDP_RequestTeamParachuteLeaderResponse",
    1570: "RUDP_AstrolGate_FirstTeleport", 1571: "RUDP_AstrolGate_Teleport",
    1572: "RUDP_SYNC_AstrolGates", 1573: "RUDP_Add_AstrolGate", 1574: "RUDP_Del_AstrolGate",
    1575: "RUDP_C2S_ActiveSkillPerksReq", 1576: "RUDP_S2C_SyncIIVPreTeleport",
    1577: "RUDP_SYNC_REPLACE_CSSHOPITEMS_LIST", 1578: "RUDP_SYNC_REPLACE_CSSHOPITEM",
    1579: "RUDP_SYNC_ENERGYDEVICECRYSTAL_CREATE", 1580: "RUDP_S2C_TechAirdropAppetizerGot",
    1581: "RUDP_SYNC_ENERGYDEVICECRYSTAL_DELETE",
    1582: "RUDP_S2C_CARNI25_Sync_Cabin_Dance_Trigger",
    1583: "RUDP_S2C_Create_IIV_FloatingLandEgg", 1584: "RUDP_S2C_Del_IIV_FloatingLandEgg",
    1585: "RUDP_SYNC_ENERGYDEVICEBATTERY_CREATE", 1586: "RUDP_SYNC_ENERGYDEVICEBATTERY_DELETE",
    1587: "RUDP_C2S_ENERGYDEVICEBATTERY_ACTION", 1588: "RUDP_C2S_AuroraBoyXRayedPlayer",
    1589: "RUDP_Show_CS_TreasureHunt_Gift_Tip", 1590: "RUDP_Show_Effect",
    1591: "RUDP_WEAPON_AWAKEN_RANDOM_TERM", 1592: "RUDP_WEAPON_AWAKEN_CHOOSE_TERM",
    1593: "RUDP_C2S_Vehicle_Overdrive_Req", 1594: "RUDP_S2C_Vehicle_Overdrive_Res",
    1595: "RUDP_S2C_ShowTweenTip", 1596: "RUDP_S2C_ShowReduceActiveSkillCD_Effect",
    1597: "RUDP_S2C_ShowReduceTechDeviceCD_Effect", 1598: "RUDP_S2C_IIV_1V1_Result",
    1599: "RUDP_S2C_AgainstStealth", 1600: "RUDP_SYNC_CSABILITYPOINT_CANCHOOSELEVEL",
    1601: "RUDP_SYNC_CSABILITYPOINT_CHOOSEABILITY_RECORD",
    1602: "RUDP_S2C_UpdateTeamScanInfo", 1603: "RUDP_RequestTeamGather",
    1604: "RUDP_ResponseTeamGather", 1605: "RUDP_S2C_LEVELTEAMGATHER_STATE",
    1606: "RUDP_S2C_AddGlass", 1607: "RUDP_S2C_RemoveGlass",
    1609: "RUDP_C2S_Claim_ReviveCardBubble", 1610: "RUDP_S2C_Claim_ReviveCardBubbleRes",
    1611: "RUDP_S2C_Sync_ReviveCardBubbleInfo", 1612: "RUDP_ADD_TEAMGATHERPOINT",
    1613: "RUDP_S2C_IIV_1v1_Spectator_ReadyLeave", 1614: "RUDP_S2C_IIV_CS_Open",
    1615: "RUDP_S2C_Spectator_Create_IIV_FloatingLand",
    1616: "RUDP_S2C_Active_IIV_FloatingLandEgg", 1617: "RUDP_SYNC_WEAPON_ALL_TERMS",
    1618: "RUDP_SYNC_WEAPON_TERM_MODIFY", 1619: "RUDP_GB_GP_PLAYER_KICK_BALL",
    1620: "RUDP_S2C_INGAME_QUICK_CHATV2_TRIGGER",
    1621: "RUDP_C2S_INGAME_QUICK_CHATV2_SEND_CHAT",
    1622: "RUDP_S2C_INGAME_QUICK_CHATV2_BROADCAST_TEAM",
    1623: "RUDP_C2S_ENTER_GBFOOTBALL", 1624: "RUDP_C2S_CANCEL_GBFOOTBALL",
    1625: "RUDP_S2C_NOTIFY_GBFOOTBALL_STATE", 1626: "RUDP_SYNC_VEHICLE_BRAKE",
    1627: "RUDP_SYNC_InGame_Chat", 1628: "RUDP_SYNC_BT_ISLAND",
    1629: "RUDP_SYNC_BT_FISHINGPOOL", 1630: "RUDP_C2S_AccelerateBluetearsAirdrop",
    1631: "RUDP_S2C_GAMEEVENT_THUNDERSTORM", 1632: "RUDP_S2C_PresetChanged",
    1633: "RUDP_C2S_PresetChanged_Request", 1634: "RUDP_S2C_PetSkill_Changed",
    1635: "RUDP_S2C_SunMoon_Create", 1636: "RUDP_S2C_SunMoon_Pick",
    1637: "RUDP_S2C_SunMoon_Delete", 1638: "RUDP_S2C_SYNCBLUETEARS_WHALE",
    1639: "RUDP_S2C_SYNCBLUETEARS_BUBBLEACCELERATE", 1641: "RUDP_BT_FISHING_FINISHED",
    1643: "RUDP_S2C_BT_UPDATE_FISH_TAIL", 1644: "RUDP_ADD_GB_GP_SOCCERGOAL",
    1645: "RUDP_SYNC_GB_GP_SOCCERGOAL", 1646: "RUDP_GB_GP_SOCCERGOAL_ONGOAL",
    1647: "RUDP_S2C_GB_GP_Gulag_Enter_Subgame", 1648: "RUDP_S2C_GB_GP_Gulag_Leave_Subgame",
    1649: "RUDP_S2C_GB_GP_Gulag_EnterQueue", 1650: "RUDP_S2C_GB_GP_Gulag_ReadyGo",
    1651: "RUDP_S2C_GB_GP_Gulag_Sync_BattlePhase", 1652: "RUDP_S2C_GB_GP_Gulag_PlayerInBattle",
    1653: "RUDP_S2C_GB_GP_Gulag_ReadyLeave", 1654: "RUDP_C2S_GB_GP_Gulag_ImmediateRevive",
    1655: "RUDP_S2C_BT_BubblesDropProcess", 1656: "RUDP_C2S_LoadoutChange_Req",
    1657: "RUDP_S2C_LoadoutChanged", 1658: "RUDP_S2C_SyncPresetInfo",
    1659: "RUDP_ChangeReLoadSpeed", 1660: "RUDP_SYNC_BT_ISLANDENTRY",
    1661: "RUDP_C2S_GB_GP_Football_Hit", 1662: "RUDP_C2S_Preset_ChangingState_Update",
    1663: "RUDP_S2C_ScanByTypeResule", 1664: "RUDP_C2S_TeamRally_Req",
    1665: "RUDP_S2C_TeamRally_Sync", 1666: "RUDP_GB_GP_PLAY_KICK_BALL_ANIM",
    1667: "RUDP_SYNC_PROJECTILE_SMOKE_EXPLODE_EFFECT", 1668: "RUDP_SYNC_QTE_START",
    1669: "RUDP_S2C_FoldWingMachine_Create", 1670: "RUDP_S2C_FoldWingMachine_Item_Create",
    1671: "RUDP_S2C_FoldWingMachine_Item_Pick", 1672: "RUDP_C2S_SecStart",
    1673: "RUDP_SYNC_BT_TELEPORT", 1674: "RUDP_USE_BT_TELEPORT",
    1677: "RUDP_SYNC_GBFOOTBALL_PLAY_GROUND_SOUND", 1678: "RUDP_S2C_HIDE_GRASS",
    1679: "RUDP_S2C_VEHICLE_PLAY_EFFECT", 1680: "RUDP_SYNC_REMAINING_FISHING_CNT",
    1681: "RUDP_SYNC_BT_TELEPORT_BEGIN", 1682: "RUDP_S2C_AddReviveBox",
    1683: "RUDP_S2C_RemoveReviveBox", 1684: "RUDP_S2C_Create_POIMission",
    1685: "RUDP_S2C_Del_POIMission", 1686: "RUDP_C2S_Start_POIMission",
    1687: "RUDP_S2C_AddFragment", 1688: "RUDP_S2C_RemoveFragment",
    1689: "RUDP_S2C_Sync_POIMission_Completed_Data",
    1690: "RUDP_S2C_Sync_CommonIngameShop_ExtraItems",
    1691: "RUDP_S2C_Sync_CommonIngameShop_Available_ExtraItems",
    1692: "RUDP_S2C_AddOccupyPoint", 1693: "RUDP_S2C_RemoveOccupyPoint",
    1694: "RUDP_S2C_AddFragmentCollector", 1695: "RUDP_S2C_RemoveFragmentCollector",
    1696: "RUDP_S2C_FragmentFly", 1697: "RUDP_S2C_Sync_POIMissionInGameShopDiscountInfo",
    1698: "RUDP_PLAY_FOLLOW_EMOTE", 1699: "RUDP_JOIN_FOLLOW_EMOTE",
    1700: "RUDP_S2C_DRIVER_RES", 1701: "RUDP_S2C_JOIN_FOLLOW_RES",
    1702: "RUDP_S2C_CANCEL_FOLLOW_PASSENGER", 1703: "RUDP_C2S_CANCEL_FOLLOW_PASSENGER",
    1704: "RUDP_SYNC_WukongIllusion_Create", 1705: "RUDP_SYNC_WukongIllusion_Destory",
    1706: "RUDP_CARRY_PLAYER", 1707: "RUDP_RELEASE_CARRY",
    1709: "RUDP_CARRY_BATTLE_HIT", 1710: "RUDP_S2C_POI_DISPLAY_INFO",
    1711: "RUDP_S2C_BounceCoin_Create", 1712: "RUDP_S2C_BounceCoin_Remove",
    1713: "RUDP_S2C_AddBounceCoinCollector", 1714: "RUDP_S2C_RemoveBounceCoinCollector",
    1715: "RUDP_S2C_SYNC_GAMEEVENT_BLOODMOON_GP_INFO",
    1716: "RUDP_S2C_NOTIFY_BLOODMOON_GP_TASK_COMPLETED",
    1717: "RUDP_S2C_NOTIFY_BLOODMOON_GP_TEAM_SCORE",
    1718: "RUDP_S2C_CREATE_FLIGHTBUBBLE", 1719: "RUDP_S2C_REMOVE_FLIGHTBUBBLE",
    1720: "RUDP_S2C_NOTIFY_BLOODMOON_GP_TASK_STARTED",
    1721: "RUDP_S2C_NOTIFY_BLOODMOON_GP_TASK_FAILED",
    1722: "RUDP_S2C_Givemefive_sticker_result",
    1723: "RUDP_S2C_NOTIFY_BLOODMOON_GP_SHOW_WOLF_HP",
    1724: "RUDP_S2C_Show_Chat_Bubble",
    1725: "RUDP_S2C_SYNC_ELECTRICGIRL_ED_MINIPAWN_STATE",
    1726: "RUDP_DETECTIVE_SCAN_READ_BAR_NOTIFY",
    1727: "RUDP_S2C_POIMissionFinishLootFly", 1728: "RUDP_TRAINING_INGAMECHAT",
    1729: "RUDP_S2C_SYNC_BLOODMOON_GP_GAME_MODULE_INFO",
    1730: "RUDP_DETECTIVE_SCAN_COUNTER_NOTIFY",
    1731: "RUDP_S2C_NOTIFY_BLOODMOON_GP_TOTEM_RESPAWN_VFX",
    1732: "RUDP_S2C_DESTROY_PARACHUTING_FIREWORK",
    1733: "RUDP_C2S_ACCEPT_BLOODMOON_GP_TASK",
    1734: "RUDP_S2C_NOTIFY_BLOODMOON_GP_ACCEPT_TASK_FAILED",
    1900: "RUDP_VAR_SYNC_PRI_DATA", 1901: "RUDP_VAR_SYNC_GRI_DATA",
    1902: "RUDP_VAR_SYNC_PRI_MSG", 1903: "RUDP_VAR_SYNC_GRI_MSG",
    2000: "UDP_SYNC_SERVER_TIME", 2001: "UDP_PLAYER_STATE_SYNC",
    2002: "UDP_VEHICLE_STATE_SYNC", 2003: "UDP_AIRDROP_STATE_SYNC",
    2004: "UDP_SYNC_AI_MOVE", 2005: "UDP_UAV_STATE_SYNC",
    2006: "UDP_PASSENGER_STATE_SYNC", 2007: "UDP_LevelMovePlatform_STATE_SYNC",
    2008: "UDP_VEHICLE_MACHINEGUN_SYNC", 2009: "UDP_AI_STATE_SYNC",
    2010: "UDP_PLAYER_HURT", 2011: "UDP_PET_STATE_SYNC",
    2012: "UDP_PLAYER_STATE_SYNC_V2", 2013: "UDP_PLAYER_HEAL",
    2014: "UDP_PLAYER_POSITION_ONLY", 2015: "UDP_SYNC_CATAPULT",
    2016: "UDP_SYNC_AIM_ROTATION", 2017: "UDP_SYNC_ASSISTANT_AUDIO_INFO",
    2018: "UDP_SYNC_ASSISTANT_TRIGGER_INFO", 2019: "RUDP_SYNC_PROTECTED_HELMET_EVENT",
    2020: "UDP_TRAINING_INGAMECHAT", 2021: "UDP_UAVDROP_STATE_SYNC",
    2022: "UDP_FERRISWHEEL_STATE_SYNC", 2023: "UDP_ZEPPELIN_STATE_SYNC",
    2024: "UDP_ZEPPELIN_DROP_STATE_SYNC", 2025: "UDP_ESCORT_MATCH_BOSS_STATE_SYNC",
    2026: "UDP_BLOWUPICEWALL_BALL_STATE_SYNC", 2027: "UDP_SYNC_PETRACER_STATE",
    2028: "UDP_C2S_VEHICLE_GEARVFX", 2029: "UDP_WHEELROLL_STATE_SYNC",
    2030: "UDP_INGAMECHAT", 2031: "UDP_SYNC_CANNON", 2032: "UDP_SYNC_FOOTBALLSTATE",
    2033: "UDP_SYNC_FOOTBALLHIT", 2034: "UDP_SYNC_FOOTBALLGOAL",
    2035: "RUDP_SYNC_AI_HP32", 2036: "UDP_VERTICLE_VIEW_PLAYER",
    2037: "UDP_SYNC_SantinoDummy_State", 2038: "UDP_PLAYER_STATE_SYNC_WAITINGPHASE",
    2039: "UDP_SKILL_BLOODPOOLORB_HURT", 2040: "UDP_S2C_CSROUNDDRAGON_STATE_SYNC",
    2041: "RUDP_UGC_DebugBreakPoint", 2042: "RUDP_UGC_DebugCmd",
    2043: "RUDP_UGC_QueryVariable", 2044: "RUDP_UGC_CodeParamVariable",
    2045: "RUDP_UGC_ConsoleLog", 2046: "RUDP_UGC_DebugGMCmd",
    2047: "RUDP_UGC_NotifyCmd", 2048: "RUDP_UGC_DebugInformation",
    2049: "RUDP_UGC_LoadedSubLevelList", 2050: "RUDP_UGC_SwitchSubLevel",
    2051: "RUDP_UGC_SwitchSubLevelSucc", 2052: "RUDP_UGC_Profile_Cmd",
    2053: "RUDP_UGC_FEDebug_Database_Sync", 2054: "UDP_PLAYER_STATE_SYNC_InLeague",
    2055: "UDP_PLAYER_HUD_OPERATE_SYNC", 2056: "RUDP_C2S_OBSERVSER_REWARD_REQ",
    2057: "RUDP_S2C_OBSERVSER_REWARD_INFO_RES", 2058: "RUDP_S2C_OBSERVSER_REWARD_SHOW_RES",
    2059: "RUDP_C2S_Get_Team_ScoreBoard_Inventory", 2060: "RUDP_UGC_FEDebug_Database_Get",
    2061: "UDP_S2C_UGC_TRSSyncData", 2062: "UDP_S2C_UGC_TRSSyncData_PB",
    2063: "UDP_S2C_Give_FreeIceWall", 2064: "UDP_S2C_Sync_EighthDescendBlock_State",
    2065: "UDP_SYNC_SFRoleplay_Phantom_PUSHPOS", 2066: "UDP_SYNC_WINTERLAND_ISLAND_STATE",
    2067: "UDP_PLAYER_STATE_SYNC_FOR_CLIENT_REPLAY", 2068: "UDP_SYNC_ENERGYDEVICE_SYNC",
    2069: "UDP_VEHICLEWEAPONFIRE_STATE_SYNC", 2070: "UDP_S2C_ICEWALL_PENETRATED",
    2071: "UDP_SYNC_BLUETEARSBUBBLE_SYNC", 2072: "UDP_SYNC_WUKONGILLUSION_STATE",
    2073: "RUDP_S2C_POIMission_LeaveWarningArea", 2200: "RUDP_UGC_AssertInformation",
    3000: "RUDP_DEBUG_TEST_RECIPE", 3001: "RUDP_DEBUG_START_BOT_AGENT",
    3002: "RUDP_DEBUG_SET_SKIN_ID", 3003: "RUDP_DEBUG_ADD_PICKUP",
    3004: "RUDP_DEBUG_ADD_UGCLevelObject", 3005: "RUDP_DEBUG_CLEAR_UGCLevelObject",
    3006: "RUDP_DEBUG_TURN_ZONE_DAMAGE_ONOFF", 3007: "RUDP_DEBUG_ADD_AIRDROP",
    3008: "RUDP_DEBUG_TOGGLE_GOD", 3009: "RUDP_DEBUG_SPEED_HACK",
    3010: "RUDP_DEBUG_ADD_BOT", 3011: "RUDP_DEBUG_Goto_Level",
    3012: "RUDP_DEBUG_ChangePhaseTime", 3013: "RUDP_DEBUG_ADD_AI",
    3014: "RUDP_DEBUG_ADD_PROJECTILE", 3015: "RUDP_DEBUG_ADD_EP",
    3016: "RUDP_DEBUG_AIMOVE", 3017: "RUDP_DEBUG_REMOVE_ZONE",
    3018: "RUDP_DEBUG_ADD_VEHICLE", 3019: "RUDP_DEBUG_ADD_VEHICLE_ITEM",
    3020: "RUDP_DEBUG_INFINITE_AMMO", 3021: "RUDP_DEBUG_ADD_ICEWALL",
    3022: "RUDP_DEBUG_ADD_ReaperSoul", 3023: "RUDP_DEBUG_TELEPORT_PLAYER",
    3024: "RUDP_DEBUG", 3025: "RUDP_DEBUG_FORCE_TAKE_DAMAGE",
    3026: "RUDP_DEBUG_ADD_PET", 3027: "RUDP_DEBUG_TOGGLE_IGNORE_BY_AI",
    3028: "RUDP_DEBUG_CHANGE_CLOTH", 3029: "RUDP_DEBUG_ADD_HYPE",
    3030: "RUDP_TRIGGER_GRENADE", 3031: "RUDP_DEBUG_TAKE_DAMAGE",
    3032: "RUDP_DEBUG_ADS_SWITCHTO_1V1", 3033: "RUDP_DEBUG_WheelRoll",
    3034: "RUDP_DEBUG_LudoGameRandom", 3035: "RUDP_DEBUG_ADD_MULTICONTROLPLAYER",
    3036: "RUDP_DEBUG_SWITCH_MULTICONTROLPLAYER", 3037: "RUDP_DEBUG_ADD_LUCKYDRAWBOX",
    3038: "RUDP_OBSERVER_EMOJI", 3039: "RUDP_SYNC_WHOLE_BODY_FIRE",
    3040: "RUDP_DEBUG_ADD_BUFF", 3041: "RUDP_CUSTOMIZE_CLOTH",
    3042: "RUDP_SYNC_CUSTOMIZE_CLOTHES",
    3043: "RUDP_SYNC_UGC_RES_DOWNLOAD_CLIENT_STATE_REQ",
    3044: "RUDP_SYNC_UGC_RES_DOWNLOAD_CLIENT_STATE_RES",
    3045: "RUDP_SYNC_UGC_RES_DOWNLOAD_SERVER_STATE", 3046: "RUDP_DEBUG_CHANGE_SKILLS",
    3047: "RUDP_DEBUG_ShowDamage", 3048: "RUDP_SWINGSPIDER_SPAWN",
    3049: "RUDP_SWINGSPIDER_ATTACHED", 3050: "RUDP_SWINGSPIDER_DESTROY",
    3051: "RUDP_SWINGSPIDER_REENTER_SYNC", 3052: "RUDP_SYNC_CREATE_LEVELCOLORCUBE",
    3053: "RUDP_SYNC_ICEWALLMAKER_PROCESS", 3054: "RUDP_SYNC_ICEWALLMAKER_EXP",
    3055: "RUDP_SYNC_ICEWALLMAKER_EXTRAPARAMS", 3056: "RUDP_DEBUG_ADD_SP",
    3057: "RUDP_DEBUG_Metropolis", 3058: "RUDP_SYNC_CLANWARACE_MATCHEND_INFO",
    3059: "RUDP_DEBUG_UPDATE_CLOTH", 3060: "RUDP_DEBUG_SYNC_ICEWALL",
    3061: "RUDP_DEBUG_PLAYERMATCHSUMMARYDATA", 3062: "RUDP_DEBUG_SetDragonHeadHp",
    3063: "RUDP_DEBUG_SetDragonHeadRebornType", 3064: "RUDP_DEBUG_C2S_ShowLevelObjectDamage",
    3065: "RUDP_DEBUG_S2C_ShowLevelObjectDamageInfo", 3066: "RUDP_DEBUG_EnterDragonTask",
    3067: "RUDP_DEBUG_SkipDragonTask", 3068: "RUDP_DEBUG_SYNC_PICKUPINFO",
    3069: "RUDP_PlayerInShopBuy_SyncToSpectator",
    3070: "RUDP_DEBUG_S2C_SyncIceDestructilePartInfo",
    3071: "RUDP_DEBUG_S2C_SyncAirDropIceDestructileInfo",
    3072: "RUDP_SYNC_SECOND_PHASE_FIRE_DATA", 3073: "RUDP_SYNC_FIRST_PHASE_FIRE_DATA",
    3074: "RUDP_DEBUG_GetContainer", 3075: "RUDP_SWITCH_STROP",
    3076: "RUDP_STROP_DASH", 3077: "RUDP_S2C_CHANGE_TEAM",
    3078: "RUDP_DEBUG_GetPlayerStatus", 3079: "RUDP_DEBUG_GetServerColliders",
    3100: "RUDP_S2C_HippoCrisisRetreatPoints_Sync", 3101: "RUDP_S2C_HippoCrisisBox_Sync",
    3102: "RUDP_C2S_WERUNOPENBOX", 3103: "RUDP_OPEN_DEADBOX",
    3104: "RUDP_S2C_HippoCrisisBoxIcon_Sync", 3105: "RUDP_TRAINING_REQUESTADDINVENTORY_AUTO",
    3106: "RUDP_SafeBoxInventoyChanged", 3107: "RUDP_S2C_ReEnterSyncTeammateDeadBox",
    3108: "RUDP_S2C_HippoCrisisBoxOpen", 3109: "RUDP_S2C_Debug_ChangeHangUp",
    3110: "RUDP_S2C_HippoCrisisMissionBoxIcon_Sync", 3111: "RUDP_SYNC_DEBUG_SAMOAI",
    3112: "RUDP_C2S_UGC_MatchMaking_Res_Info",
    3113: "RUDP_C2S_UGC_MatchMaking_Success_From_Backend",
    3114: "RUDP_C2S_UGC_MatchMaking_Fail_From_Backend", 3115: "RUDP_Notify_Target_Leave",
    3116: "RUDP_DEBUG_WLGP25_Show_All_Island", 3117: "RUDP_DEBUG_WLGP25_Show_Island_Move_Line",
    3118: "RUDP_C2S_Debug_Add_IIVCursedEnergyNum", 3119: "RUDP_RequestReviveByCard",
    3120: "RUDP_S2C_ShowHudOnceEffect", 3121: "RUDP_C2S_ReqAssistRescure",
    3122: "RUDP_S2C_SyncAssistRescure", 3123: "RUDP_DEBUG_ADD_WEAPON_TERM",
    3500: "RUDP_FE_MATCHRESULT", 3501: "RUDP_FE_ADDPLAYER",
    3502: "RUDP_S2C_INGAME_SHOP_TEAM_AVAILABLE_SYNC",
    3503: "RUDP_S2C_BOUNTYPOST_STATE_SYNC", 3504: "RUDP_C2S_USE_LEVELBOUNTYPOST",
    3505: "RUDP_S2C_USE_LEVELBOUNTYPOST_RESULT", 3506: "RUDP_S2C_REVIVEPOINT_INGAME_SHOP_ITEMS",
    3507: "RUDP_C2S_TRAING_MATCH_PLAYER_CONTROL_CHANGE_IN_GOD_TIME",
    3508: "RUDP_C2S_TRAING_MATCH_OPEN_AUTO_RIVIVE",
    3509: "RUDP_S2C_SHOW_GET_LANDING_FIGHT_PROTECTION_TIPS",
    3510: "RUDP_C2S_UGC_COMMERCEIAP_INFO", 3511: "RUDP_UGC_COMMERCEIAP_STATE",
    3512: "RUDP_S2C_UGC_COMMERCEIAP_QuickPurchase_Info",
    3513: "RUDP_S2C_SHOW_ECLIPSEMANSKILL_REFRESH_EFFECT", 3514: "RUDP_S2C_VBADGE_BROADCAST_NTF",
    3516: "RUDP_S2C_Enter_SubgameLobbyLW", 3517: "RUDP_S2C_Leave_SubgameLobbyLW",
    3518: "RUDP_S2C_SubgameLobbyLW_PlayerJoin", 3519: "RUDP_S2C_SubgameLobbyLW_Bleeding",
    3520: "RUDP_C2S_SubgameLobbyLW_RequestEnd", 3521: "RUDP_S2C_SubgameLobbyLW_SyncCurrentRound",
    3522: "RUDP_S2C_SubgameLobbyLW_SyncCurrentPhase", 3523: "RUDP_S2C_SubgameLobbyLW_SyncMatchPoint",
    3524: "RUDP_S2C_SubgameLobbyLW_SyncGameResult", 3525: "RUDP_C2S_LobbySocialArea_TeleportPlayer",
    3526: "RUDP_C2S_SubgameLobbyLW_Defender", 3527: "RUDP_S2C_SubgameLobbyLW_QueueState",
    3528: "RUDP_S2C_SubgameLobbyLW_SubgameLWState", 3529: "RUDP_C2S_SubgameLobbyLW_JoinQueue",
    3530: "RUDP_C2S_SubgameLobbyLW_LeaveQueue",
    3531: "RUDP_S2C_LobbySocialArea_DelayTeleportCountdown", 3532: "RUDP_C2S_ShopTokenGun_Hit",
    3533: "RUDP_DancePool_Start", 3534: "RUDP_DancePool_Stop",
    3535: "RUDP_S2C_DancePoolStateSync", 3536: "RUDP_S2C_ShopTokenGun_TeamHit_Grant",
    3537: "RUDP_S2C_SOCIALLOBBY_UPDATE_CLOTHES", 3538: "RUDP_S2C_SOCIALLOBBY_SELECT_PROFILE",
    3539: "RUDP_S2C_SOCIALLOBBY_CHOOSE_GAME_BAG_SHOW", 3540: "RUDP_S2C_SOCIALLOBBY_CHOOSE_EMOTE",
    3541: "RUDP_S2C_SOCIALLOBBY_CHOOSE_HEAD_PIC", 3542: "RUDP_S2C_SOCIALLOBBY_CHOOSE_BANNER",
    3543: "RUDP_S2C_SOCIALLOBBY_CHOOSE_SLOTS", 3544: "RUDP_S2C_SOCIALLOBBY_CHOOSE_SHOW",
    3545: "RUDP_S2C_SOCIALLOBBY_CHOOSE_COLLECTION_ACTIONS",
    3546: "RUDP_S2C_SOCIALLOBBY_CHOOSE_PIN", 3547: "RUDP_S2C_SOCIALLOBBY_CHOOSE_SUPER_EMOTE",
    3548: "RUDP_C2S_SubgameLobbyLW_Recruit", 3549: "RUDP_S2C_SubgameLobbyLW_RecruitResult",
    3550: "RUDP_S2C_SOCIALLOBBY_UPDATE_COLLECTION_CUSTOM_LIST",
    3551: "RUDP_S2C_SOCIALLOBBY_MODIFY_NICKNAME", 3552: "RUDP_S2C_SOCIALLOBBY_UPDATE_ARENA_INFO",
    3556: "RUDP_SOCIALLOBBY_CLAIMED_DANCE_TITLE", 3557: "RUDP_SOCIALLOBBY_UPDATE_DANCE_INFO",
    3558: "RUDP_S2C_SOCIALLOBBY_UPDATE_DANCE_INFO", 3559: "RUDP_S2C_SOCIALLOBBY_CHOOSE_TITLE",
    3561: "RUDP_S2C_BRReviewDataChunk", 3562: "RUDP_S2C_SOCIALLOBBY_UPDATE_SHARED_SET",
    3563: "RUDP_SOCIALLOBBY_CLAIMED_ARENA_TITLE",
    3564: "RUDP_C2S_LobbySocialArea_ReportCustomRoomId",
    3565: "RUDP_S2C_SOCIALLOBBY_UPDATE_TITLE_INFO",
    3570: "RUDP_C2S_SEE_SAW_REQUEST_SEAT", 3571: "RUDP_C2S_SEE_SAW_REQUEST_LEAVE",
    3572: "RUDP_S2C_SEE_SAW_STATE", 3573: "RUDP_S2C_SEE_SAW_ERROR",
    3574: "RUDP_C2S_SOCIALLOBBY_PRIVILEGE_DEFORM", 3575: "RUDP_S2C_SOCIALLOBBY_PRIVILEGE_DEFORM",
    3576: "RUDP_C2S_PRIVILEGE_ITEM_EXPIRED", 3577: "RUDP_SYNC_PRIVILEGE_ITEMS",
    3578: "RUDP_S2C_OBSERVER_TRACKING_ITEM_STATE_SYNC",
    3579: "RUDP_C2S_SubgameLobbyLW_SpectatorState",
    3580: "RUDP_S2C_SubgameLobbyLW_SpectatorState",
    3581: "RUDP_S2C_OBSERVER_TRACKING_ITEM_STATE_UPDATE",
    3582: "RUDP_C2S_CLIENT_REQUEST_SWITCH_PHYSX_STATE",
    3583: "RUDP_S2C_SERVER_AUTHORIZED_SWITCH_PHYSX_STATE",
    3584: "RUDP_S2C_SOCIALLOBBY_PRIVILEGE_ITEM_USED", 3585: "RUDP_S2C_REMOVE_TELEPORT_DOORS",
    3586: "RUDP_S2C_SubgameLobbyLW_BattleFenceState",
}

# message.proto OPNCEEBBMJH legacy RUDP command offsets (reference fallback)
LEGACY_RUDP_CMD_NAMES = {
    294: "RUDP_SyncShowCase", 303: "RUDP_PLAY_EPIC_CLOTHES_EFFECT",
    425: "RUDP_SEND_MTPINFO", 445: "RUDP_SEND_MTPINFOEXT",
    679: "RUDP_S2C_UGC_PRISyncDirtyDataset",
    1000: "UDP_SYNC_SERVER_TIME", 1001: "UDP_PLAYER_STATE_SYNC",
    1002: "UDP_VEHICLE_STATE_SYNC", 1003: "UDP_AIRDROP_STATE_SYNC",
    1004: "UDP_SYNC_AI_MOVE", 1005: "UDP_UAV_STATE_SYNC",
    1006: "UDP_PASSENGER_STATE_SYNC", 1007: "UDP_LevelMovePlatform_STATE_SYNC",
    1008: "UDP_VEHICLE_MACHINEGUN_SYNC", 1009: "UDP_AI_STATE_SYNC",
    1010: "UDP_PLAYER_HURT", 1011: "UDP_PET_STATE_SYNC",
    1012: "UDP_PLAYER_STATE_SYNC_V2", 1013: "UDP_PLAYER_HEAL",
    1014: "UDP_PLAYER_POSITION_ONLY", 1015: "UDP_SYNC_CATAPULT",
    1016: "UDP_SYNC_AIM_ROTATION", 1017: "UDP_SYNC_ASSISTANT_AUDIO_INFO",
    1018: "UDP_SYNC_ASSISTANT_TRIGGER_INFO", 1019: "UDP_SYNC_PROTECTED_HELMET_EVENT",
    1020: "UDP_TRAINING_INGAMECHAT", 1021: "UDP_UAVDROP_STATE_SYNC",
    1022: "UDP_FERRISWHEEL_STATE_SYNC", 1023: "UDP_ZEPPELIN_STATE_SYNC",
    1024: "UDP_ZEPPELIN_DROP_STATE_SYNC", 1025: "UDP_ESCORT_MATCH_BOSS_STATE_SYNC",
    1026: "UDP_BLOWUPICEWALL_BALL_STATE_SYNC", 1027: "UDP_SYNC_PETRACER_STATE",
    1028: "UDP_C2S_VEHICLE_GEARVFX", 1029: "UDP_WHEELROLL_STATE_SYNC",
    1030: "UDP_INGAMECHAT", 1031: "UDP_SYNC_CANNON",
    2000: "RUDP_DEBUG_TEST_RECIPE", 2001: "RUDP_DEBUG_START_BOT_AGENT",
    2002: "RUDP_DEBUG_SET_SKIN_ID", 2003: "RUDP_DEBUG_ADD_PICKUP",
    2004: "RUDP_DEBUG_TURN_ZONE_DAMAGE_ONOFF", 2005: "RUDP_DEBUG_ADD_AIRDROP",
    2006: "RUDP_DEBUG_TOGGLE_GOD", 2007: "RUDP_DEBUG_SPEED_HACK",
    2008: "RUDP_DEBUG_ADD_BOT", 2009: "RUDP_DEBUG_Goto_Level",
    2010: "RUDP_DEBUG_ChangePhaseTime", 2011: "RUDP_DEBUG_ADD_AI",
    2012: "RUDP_DEBUG_ADD_PROJECTILE", 2013: "RUDP_DEBUG_ADD_EP",
    2014: "RUDP_DEBUG_AIMOVE", 2015: "RUDP_DEBUG_REMOVE_ZONE",
    2016: "RUDP_DEBUG_ADD_VEHICLE", 2017: "RUDP_DEBUG_ADD_VEHICLE_ITEM",
    2018: "RUDP_DEBUG_INFINITE_AMMO", 2019: "RUDP_DEBUG_ADD_ICEWALL",
    2020: "RUDP_DEBUG_ADD_ReaperSoul", 2021: "RUDP_DEBUG_TELEPORT_PLAYER",
    2022: "RUDP_DEBUG", 2023: "RUDP_DEBUG_FORCE_TAKE_DAMAGE",
    2024: "RUDP_DEBUG_ADD_PET", 2025: "RUDP_DEBUG_TOGGLE_IGNORE_BY_AI",
    2026: "RUDP_DEBUG_CHANGE_CLOTH", 2027: "RUDP_DEBUG_ADD_HYPE",
    2028: "RUDP_TRIGGER_GRENADE", 2029: "RUDP_DEBUG_TAKE_DAMAGE",
    2030: "RUDP_DEBUG_ADS_SWITCHTO_1V1", 2031: "RUDP_DEBUG_WheelRoll",
    2032: "RUDP_DEBUG_LudoGameRandom",
}

# ServiceMessageTypeHTTP (0..547 from tcp.proto)
_HTTP_METHODS_RAW = """
0:LogEvent 1:Login 2:DebugLogin 3:ChooseRegion 4:GetPlatformProfile 5:AccountMatchStats
6:GetWallet 7:GetBackpack 8:GetCardsAndIAPInfo 9:IAPPurchase 10:GetPBWSpecialStoreDesc
11:GetPayBundleWindowDesc 12:PayBundleWindowPurchase 13:GetRebateReward
14:GetRebateSubscriptionBonusStatus 15:Billboard 16:GetFriend 17:SetFriendAlias
18:RemoveFriendAlias 19:GetFriendRequestList 20:RemoveFriend 21:DeclineFriendRequest
22:ConfirmFriendRequest 23:RequestAddingFriend 24:GetBlockList 25:BlockPlayer 26:CancelBlock
27:DeclineAllFriendRequests 28:FuzzySearchAccountByName 29:GetAccountInfoByAccountID
30:GetRecommendedPlayersByCondition 31:GetFacebookFriend 32:GetPlatformFriends
33:AddStarFriend 34:RemoveStarFriend 35:GetStore 36:Purchase 37:OpenTreasureBox
38:GetRecommendedFriend 39:Leaderboard 40:GetClanWeekLeaderboardInfo 41:GetPlayerStats
42:GetAttendanceList 43:AttendanceSignin 44:ChooseLoadout 45:LinkFacebookAccount
46:Logout 47:GetTopNDailyLeaderboard 48:GetDailyLeaderboardByAccountID
49:LoginGetSplash 50:GetPresenceByAccountIds 51:GetCBTGiftsAnnouncement
52:ReadCBTGiftsAnnouncement 53:GetAccountFreshInfo 54:ClaimFreshSigninRewards
55:ClaimFreshActivityRewards 56:GetNewPlayerRewardsList 57:GetActivityDesc
58:GetActivityRewards 59:GetBingoRewardsInfo 60:FlipBingo 61:GetBingoRewards
62:FinishBingoActivity 63:ActivityTrigger 64:GetActivenessAndRewardInfo
65:GetActivenessDesc 66:GetActivenessReward 67:QueryOrUploadSettingsInfo
68:QueryOrDownloadSettingsInfo 69:CSVConfig 70:GetMatchDailyBonus 71:CreateClan
72:RequestJoinClan 73:GetClanApplicantListByClanID 74:ApproveJoinClanApplication
75:DeclineJoinClanApplication 76:InviteToClan 77:ApproveJoinClanInvitation
78:ChangeMemberTypeByCaptain 79:ReassignCaptain 80:RemoveClanMember 81:QuitClan
82:GetClanInfoByClanID 83:GetClanInfoByClanName 84:FuzzySearchClanByName
85:GetClanMembers 86:ModifyClanInfo 87:ModifyClanName 88:GetRandomClanList
89:GetClanWarBasicInfo 90:GetClanWarTeamMemberStatus 91:GetClanWarTeamInfo
92:GetClanWarRecruitInfo 93:ModifyClanWarRecruitInfo 94:CreateClanWarTeam
95:JoinClanWarTeam 96:QuitClanWarTeam 97:InviteToClanWarTeam
98:AppointClanWarTeamCaptain 99:RemoveClanWarTeamMember 100:PrepareForClanWar
101:ApproveJoinClanWarTeamInvitation 102:CheckAllClanWarMembersPrepareStatus
103:CheckAccountIsMemberOfClanWarTeam 104:ClaimClanWarTeamAward
105:ClaimClanWarPersonalAward 106:OpenBundle 107:OpenOptionalBundle
108:GetLadderMatchLeaderBoardRank 109:GetProfiles 110:GetSkills 111:LoginGetProfile
112:SetPregameShowChoices 113:GetLimitedEventEPSetting 114:GetLimitedEventEPInfo
115:PurchaseLimitedEventEP 116:ClaimLimitedEventEPReward
117:ExchangeLimitedEventEPProgress 118:GetLimitedEventInventorySetting
119:GetLimitedEventInventoryInfo 120:ClaimLimitedEventSettleRewards
121:SelectProfile 122:UnlockProfile 123:UpgradeProfile 124:EquipSkill 125:ChangeClothes
126:MajorModifyNickname 127:DismissClan 128:ExtendClanScale 129:GetPlayerRankingInfo
130:GetMailList 131:ReadMail 132:GetMatchStatsHistory 133:ChooseBanner
134:ChooseHeadPic 135:ChoosePin 136:ChooseSlots 137:GetRoomList 138:GetAds
139:GetAdvert 140:GetBundle 141:GetTreasureBox 142:GetEPInfo 143:EPPurchase
144:EPClaimReward 145:EPClaimBadge 146:EPPurchaseBadge 147:EPPreorder
148:GetEPDebrisIngame 149:GetDailyQuestRewards 150:GetEPTreasureBoxReward
151:GetEPSubscriptionBonusStatus 152:GetCurOrRecentRankingConfig 153:GetGachaDesc
154:GetGachaInfo 155:GetGachaSpecialExchangeDesc 156:GetGachaProbability
157:ExchangeGachaExtraReward 158:PurchaseGacha 159:UnlockSkillSlot
160:GetAvatarSkillSlots 161:GetScrollMarquee 162:GetUnlockProfileInfo 163:GetGiftStore
164:GetGiftStoreDetails 165:SendGift 166:GetPlayerPersonalShow 167:GetPlayerBriefInfo
168:GetHeroicInfo 169:GetBattleTag 170:GetFriendIDs 171:GetPlatformFriendIDs
172:GetBroadcastList 173:MajorDelAccount 174:SetShowRank 175:GetExchangeStore
176:GetWeeklyChallengeProcessRewards 177:ExchangeStorePurchase
178:GetVeteranRewardList 179:VeteranClaimReward 180:VeteranTaskTrigger
181:GetVeteranTaskDesc 182:GetVeteranTaskInfo 183:GetVeteranTaskRewards
184:GetVeteranTaskBigPrize 185:ClaimVeteranReturnAward 186:ClaimVeteranBundleAward
187:GetVeteranConfigDesc 188:ConfirmVeteranBundleItem 189:GetTreasureBoxPR
190:GetAllSwitchs 191:GetHideAvatar 192:GetAvatarAwakenTaskInfo
193:RefreshAvatarAwakenTaskInfo 194:GetAvatarAwakenComicInfo
195:UnlockAvatarAwakenComic 196:ClaimAwakenTaskRewards
197:GetAwakenAvatarByAwakenComic 198:BatchGetSelectedProfiles 199:ClanSignIn
200:TransformGeneralDebris 201:GetClanSignInRewardsByLevel 202:ClaimSignInReward
203:GetClanRaceInfo 204:ClaimClanRaceAward 205:ExchangeAwardWithRP 206:FriendInvite
207:GetReturnPlayerDesc 208:LoginGetBroadcast 209:ChooseEmote 210:LoginGetDesc
211:GetAttendance 212:ChooseShow 213:ChooseGameBagShow 214:GetPlayerRankingSeasonStats
215:GetDailyRankingReward 216:GetGiftRankDesc 217:GetGiftRankRewardInfo
218:GetGiftRankReward 219:ChooseRankingCards 220:ResetNeedLastSeasonInfo
221:GetPetList 222:SelectPet 223:FeedPet 224:RenamePet 225:GetPetSkins
226:GetPetActions 227:SelectPetSkin 228:DoGachaSpecialExchange 229:EPVideoAdPortal
230:GetAgoraToken 231:BuyChatItems 232:ChoosePVEPrimaryWeapon 233:GetDiscountStore
234:DiscountStorePurchase 235:FestivalAttendanceSignin 236:GetFestivalAttendanceInfo
237:GetFestivalItemInfo 238:FestivalGetRewards 239:GetWinnerTakesAllInfo
240:GetGoogleRewardsDesc 241:NetworkLogEvent 242:Settings 243:Upload
244:GetClanLuckyBagsInfo 245:DrawClanLuckyBag 246:BatchDrawClanLuckyBag
247:GetGameBonusEventDesc 248:GetFullscreenCg 249:GetClanNews 250:GetManualCollectInfo
251:GetManualAllWeaponRewardStates 252:GetManualAllMapRewardStates
253:GetManualWeaponReward 254:GetManualMapReward 255:CreateTeam 256:RequestJoinTeam
257:ModifyTeamInfo 258:AddTeamContactInfo 259:GetTeamInfoByTeamID 260:GetTeamMembers
261:QuitTeam 262:DismissTeam 263:GetTeamApplicantListByTeamID
264:ApproveJoinTeamApplication 265:DeclineJoinTeamApplication 266:InviteToTeam
267:ApproveJoinTeamInvitation 268:DeclineJoinTeamInvitation 269:GetTeamInvitationList
270:GetTeamInvitationListByTeamID 271:FuzzySearchTeamByName 272:RemoveTeamMember
273:GetTopupEventInfo 274:MysteryBonusSpin 275:GetMysteryBonusProbability
276:GetInGameBonusPR 277:InitTeamChampionshipInfo 278:GetTeamChampionshipInfo
279:GetChampionshipConfig 280:GetTeamChampionshipSeasonStats
281:InstallmentPurchase 282:GetInstallmentStore 283:GetInstallmentItems
284:GetAccountLifeSeasonStats 285:GetTeamMatchStatsHistory 286:MajorLogin
287:MajorRegister 288:GetLoginData 289:MajorGuestBind 290:MajorSecondaryAccountBind
291:SetAntiAddictionAgeState 292:MajorGetGlobalLeaderboard
293:PlayerClaimRetentionReward 294:GetSubscribeStore 295:GetAccountSubscriptions
296:ClaimSubscription 297:GetLinkEquipSet 298:OfferPurchase
299:GetNewPlayerLevelUpTaskInfo 300:GetBlockedIDs 301:SetHideMyLobbyInPrefers
302:SelectPetSkill 303:ActivateAccount 304:InitPlayerCSRankingInfo
305:GetPlayerCSRankingInfo 306:GetPlayerCSRankingSeasonStats
307:GetCurOrRecentCSRankingConfig 308:GetPlayerTCStats
309:GetPlayerCSRankingInfoByAccountID 310:GetCSRankMasterLevel 311:GetRankMasterLevel
312:InitPlayerPeriodicRankingInfo 313:GetPlayerPeriodicRankingInfo
314:GetCurOrRecentPeriodicRankingConfig 315:GetPlayerPeriodicRankingInfoByAccountID
316:NewbieChoice 317:GetWeaponSkinOpenTime 318:GetWeaponSkinUpgrade
319:UpgradeWeaponSkin 320:GetActGachaInfo 321:GetEPArchivesInfo
322:GetMysteryShopLuckyDraw 323:GetMysteryShopInfo 324:GetMysteryShopInfoList
325:GetMysteryShopProbability 326:GetMysteryPoolInfo 327:MysteryPurchase
328:PurchaseMysteryAnotherPool 329:GetLimitedEventStore 330:GetLimitedEventOpenInfo
331:GetLimitedEventEntrances 332:GetPlayerRampageInfo 333:GetRampageConfig
334:ChooseFaction 335:LimitedEventStorePurchase 336:EliminateGoodsFromLimitPool
337:GetMonopolyConfig 338:GetPlayerMonopolyInfo 339:MonopolyRoll
340:MonopolyEventChoose 341:GetMVPInfo 342:ClaimMVPProcessRewards
343:GetLimitedEventOpenEntries 344:GetAnniversaryNodesInfo 345:GetAnniversarySetting
346:ClaimAnniversaryRewards 347:GetDispatchInfo 348:ExecuteDispatchQuest
349:ClaimDispatchQuestRewards 350:GetBountySetting 351:GetBountyWarmUpStatus
352:GetBountyInfo 353:GetPlayerPayLevelInfo 354:ClaimPayLevelReward
355:RoleDebrisPurchase 356:ApplyForDeputyCaptain 357:ExchangeClanBadge
358:GetRankingSeasonInfo 359:GetLeaderBoardThresholdScore 360:GetMegaPunchSetting
361:GetBigEventTokenTipsDesc 362:GetBermudaSettings 363:GetBermudaInfo
364:ClaimBermudaAward 365:GetMVPSetting 366:ReRandomCompletionLottery
367:CompletionLotteryGainItems 368:GetLegendClothesDesc 369:UpdateSocialBasicInfo
370:GetGoliathSetting 371:GetAccountGoliathInfo 372:GetGoliathAFKGroupInfo
373:CreateGoliathAFKGroup 374:JoinGoliathAFKGroup 375:ClaimGoliathAFKGroupAwards
376:OpenGoliathAFKGroupActivity 377:SetWeaponRack 378:SetVehicleDisplay
379:SetLobbyDisplay 380:SetGlooDisplay 381:SendMatchLikeInfo 382:UpdateAuthInspect
383:GetSupercarSetting 384:GetSupercarInfo 385:HelpToAccelerateSupercar
386:TokenToAccelerateSupercar 387:ClaimSupercarRewards 388:SupercarChangeCar
389:GetSpecialFriendsState 390:GetSpecialFriendList
391:CreateOrDismissSpecialRelation 392:GetAccountSpecialFriendApps
393:ConfirmSpecialRelationRequest 394:GetIntimacyRankAwardInfo
395:ClaimIntimacyAward 396:GetIntimacyAllDesc 397:DeclineSpecialFriendRequest
398:CallbackDismissSpecialFriendRequest 399:UnlockFittingSlot 400:SaveFittingSlot
401:GetUnlockedFittingSlots 402:GetAllChummyDesc 403:GetChummyState
404:RegisterAsMentor 405:GetRecommendedMentorList 406:GetRecommendedStudentList
407:RequestAddingChummy 408:RequestDismissChummy 409:ConfirmAddingChummy
410:DeclineAddingChummy 411:ConfirmDismissChummy 412:DeclineDismissChummy
413:RevokeDismissChummyRequest 414:GetChummyRequests 415:GetChummyIntimacyAwardInfo
416:ClaimChummyIntimacyAward 417:GetBooyahday21Setting 418:GetBooyahday21Info
419:ClaimBooyahday21ProcessRewards 420:GetBooyahgoConfig 421:GetPlayerBooyahgoInfo
422:BooyahgoRoll 423:GetPoolLeaderboard 424:InitPoolLeaderboard
425:PoolLeaderboardClaimReward 426:GetPoolLeaderboardClaimedReward
427:GetPoolLeaderboardSetting 428:GetFFWS03Setting 429:GetFFWS03GuessingInfo
430:StartFFWS03Guessing 431:ClaimFFWS03GuessingAward 432:FFWS03GetManagerInfo
433:FFWS03ChooseTeamCards 434:FFWS03ChangeTeamCardsSequence 435:FFWS03SingleTrain
436:FFWS03Milestone 437:FFWS03StartMatch 438:DailyCheckInInfo
439:GetFourSymbolsSetting 440:GetFourSymbolsSignInInfo 441:FourSymbolsSignIn
442:ClaimFourSymbolsAccumulatedAwards 443:GetFourSymbolsRoadInfo
444:FourSymbolsRoadAdvance 445:ClaimFourSymbolsRoadBigAward 446:UploadWorkshop
447:DownloadWorkshop 448:GetWorkshopBasicInfo 449:UnlockWorkshopSlot
450:ShareWorkshopSlot 451:DeleteWorkshopInfo 452:PreviewWorkshopCode
453:SubscribeWorkshopCode 454:SearchWorkshopCode 455:ReportWorkshopCode
456:UpdateWorkshopBasicInfo 457:GetWorkshopRecommendationInfo
458:GetWorkshopLatestInfo 459:GetWorkshopHistoryInfo 460:GetWorkshopAccountInfo
461:SendWorkshopLike 462:GetWorkshopMatchInfo
463:GetWorkshopPersonalRecommendationInfo 464:GetAllCupConfig 465:CreateCupTeam
466:RequestJoinCupTeam 467:ModifyCupTeamInfo 468:GetCupTeamInfoByTeamID
469:GetCupTeamMemberByMemberID 470:GetCupTeamMembers 471:QuitCupTeam
472:DismissCupTeam 473:GetCupTeamApplicantList 474:GetCupTeamInvitationList
475:GetSentCupTeamInvitationList 476:ApproveJoinCupTeamApplication
477:DeclineJoinCupTeamApplication 478:InviteToCupTeam 479:ApproveJoinCupTeamInvitation
480:DeclineJoinCupTeamInvitation 481:RemoveCupTeamMember 482:VerifyAndLockCupTeam
483:InitAccountCupInfo 484:GetAccountCupInfo 485:ToggleCupTicket 486:ClaimCupReward
487:GetAccountCupInfoBundleByAccountIDsOrderly 488:GetLuckyWheelDesc
489:GetLuckyWheelInfo 490:SpinLuckyWheel 491:BuyLuckyWheelShopItem
492:RefreshLuckyWheelShop 493:GetSutoritoSetting 494:GetAccountSutoritoInfo
495:SutoritoAttack 496:SutoritoChoose 497:GetMusicFestSetting 498:GetMusicFestInfo
499:MusicFestUsePuzzleToken 500:MusicFestSendPuzzleToken 501:MusicFestReceivePuzzleToken
502:ClaimMusicFestPuzzleProgressRewards 503:ClaimMusicFestPuzzleBlockRewards
504:ClaimMusicFestCardReward 505:GetMocoMonthSetting 506:GetMocoMonthGameInfo
507:SubmitMocoHackGameData 508:GetMocoCurProcess 509:GetVipCardDescs 510:GetVipCardInfo
511:ClaimVipCardAward 512:GetVipCardStoreInfo 513:ClaimExpiredVipCardAward
514:VipCardStorePurchase 515:GetCustomEventOpenInfo 516:GetCustomEventProcessSetting
517:GetCustomEventProcessInfo 518:GetCustomEventCurrentProcess
519:ClaimCustomEventProcessRewards 520:GetJumpsuitSetting 521:GetJumpsuitInfo
522:CollectJumpsuitStorage 523:ClaimJumpsuitStageAwards 524:ClaimJumpsuitExtraBox
525:HelpJumpsuitFriend 526:GetJumpsuitFriendHelpToken 527:PutJumpsuitToken
528:SetAccountPrefers 529:GetLimitedChestInfo 530:PurchaseLimitedChest
531:SelectLimitedChestPrize 532:GetLimitedChestProbability 533:GetNewVaultItemDesc
534:HoodedkillerBAssassinate 535:GetHoodedkillerBSetting 536:GetHoodedkillerBInfo
537:GetHurricaneBSetting 538:GetHurricaneBAccountInfo 539:GetHurricaneBCheckPointSetting
540:SkipOffHurricaneBSelectedLevel 541:StartHurricaneBSelectedLevel
542:ProcessHurricaneBLevelSettlement 543:GetHurricaneBTeamSetting
544:JoinHurricaneBTeam 545:GetHurricaneBTeamInfo 546:GetHurricaneBTeamReward
547:GetFriendsHurricaneBTeamInfo
"""
HTTP_API_BY_ID: Dict[int, str] = {}
HTTP_API_LOOKUP: Dict[str, Tuple[int, str]] = {}
for _tok in _HTTP_METHODS_RAW.split():
    _id_s, _nm = _tok.split(":", 1)
    _id_i = int(_id_s)
    HTTP_API_BY_ID[_id_i] = _nm
    HTTP_API_LOOKUP[_nm.lower()] = (_id_i, _nm)

REGION_PREFIX_MAP = {"BD": "0319", "IND": "0314", "ME": "0315"}
MATCH_KEY_PREFIXES = ("0300", "0301", "0314", "0315", "0319")
MATCH_KEYS = tuple(range(0x0300, 0x031A))
LOGIN_KEYS = (0x0100, 0x0101, 0x0102, 0x0103, 0x011D, 0x0200, 0x0201, 0x0202, 0x0203,
              0x0214, 0x0215, 0x0219, 0x0B01, 0x0B02, 0x0B03, 0x0B04, 0x0B05, 0x0B06,
              0x7114, 0x7115, 0x7119, 0x9214, 0x9215, 0x9219)
UDP_INGAME_KEYS = (0x6B00, 0x6C00, 0x6D00, 0x6E00, 0x6F00, 0x6800, 0x6600, 0x6900, 0x7000,
                   0x006B, 0x006C, 0x006D, 0x0068, 0x0064, 0x0065, 0x0066, 0x0067, 0x0069, 0x006A,
                   0x006E, 0x006F, 0x0070, 0x0071, 0x0072, 0x0073, 0x0074, 0x0075,
                   0x07D0, 0x07D1, 0x07DB, 0x07DC)
UDP_HANDSHAKE_KEYS = (0x5A00, 0x5B00, 0x5E00, 0x6300, 0x005A, 0x005B, 0x005E, 0x0063, 0x0062, 0x005C)


def _build_key_extra_tags() -> Dict[int, Tuple[str, ...]]:
    d: Dict[int, Tuple[str, ...]] = {
        0x0100: ("login", "auth", "glory_login"),
        0x0101: ("login", "auth", "glory_login"),
        0x0102: ("login", "init", "glory_login"),
        0x0103: ("login", "init", "glory_login"),
        0x011D: ("login", "auth", "token", "glory_login"),
        0x0200: ("login", "glory_login"), 0x0201: ("login", "glory_login"),
        0x0202: ("heartbeat",), 0x0203: ("heartbeat",),
        0x0214: ("login", "glory_login", "region:IND"),
        0x0215: ("login", "glory_login", "region:ME"),
        0x0219: ("login", "glory_login", "region:BD"),
        0x7114: ("login", "auth", "region:IND"), 0x7115: ("login", "auth", "region:ME"),
        0x7119: ("login", "auth", "region:BD"),
        0x9214: ("login", "token", "region:IND"), 0x9215: ("login", "token", "region:ME"),
        0x9219: ("login", "token", "region:BD"),
        0x0300: ("match", "match_found", "glory_match"),
        0x0301: ("match", "match_found", "glory_match"),
        0x0314: ("match", "match_search", "match_start_candidate", "region:IND", "glory_match"),
        0x0315: ("match", "match_search", "match_start_candidate", "region:ME", "glory_match"),
        0x0319: ("match", "match_search", "match_start_candidate", "region:BD", "glory_match"),
        0x0401: ("stats", "match"),
        0x0514: ("team", "region:IND", "glory_team"), 0x0515: ("team", "region:GLOBAL", "glory_team"),
        0x0519: ("team", "region:BD", "glory_team"), 0x0516: ("team", "glory_team", "team_create"),
        0x0517: ("team", "glory_team", "team_join"), 0x0518: ("team", "glory_team", "team_leave"),
        0x0520: ("team", "glory_team", "team_ready"),
        0x0521: ("team", "match", "glory_team", "glory_match"),
        0x0501: ("team", "glory_team"), 0x0500: ("team", "glory_team"),
        0x0600: ("friend", "social"), 0x0701: ("mail",),
        0x0A01: ("activity", "reward"), 0x0E15: ("room", "chat"), 0x0F01: ("presence", "status"),
        0x0F15: ("presence", "status", "player_status"),
        0x1201: ("chat",), 0x1215: ("chat", "room"),
        0x6B00: ("udp_game", "movement", "glory_movement"),
        0x6C00: ("udp_game", "shoot", "glory_combat"),
        0x6D00: ("udp_game", "pickup"), 0x6E00: ("udp_game", "vehicle"),
        0x6F00: ("udp_game", "gun_switch", "weapon"),
        0x6800: ("udp_game", "anti_afk", "glory_movement"),
        0x6300: ("udp_game", "join", "glory_match"), 0x5A00: ("udp_game", "glory_match"),
        0x5B00: ("udp_game", "join", "glory_match"), 0x5E00: ("udp_game", "glory_match"),
        0x005A: ("udp_game", "glory_match", "rudp_join"),
        0x005B: ("udp_game", "join", "glory_match", "udp_hello"),
        0x005C: ("udp_game", "join", "glory_match"),
        0x005E: ("udp_game", "glory_match", "rudp_prepare"),
        0x0062: ("udp_game", "glory_match", "rudp_join"),
        0x0063: ("udp_game", "join", "glory_match", "udp_hello"),
        0x0064: ("udp_game", "udp_ack"),
        0x0065: ("udp_game", "movement", "player_state"),
        0x0066: ("udp_game", "movement", "player_state"),
        0x0067: ("udp_game", "movement", "player_state"),
        0x0068: ("udp_game", "anti_afk", "glory_movement"),
        0x0069: ("udp_game", "udp_ping"),
        0x006A: ("udp_game", "movement", "player_state"),
        0x006B: ("udp_game", "movement", "glory_movement"),
        0x006C: ("udp_game", "shoot", "glory_combat"),
        0x006D: ("udp_game", "udp_ping", "pickup"),
        0x006E: ("udp_game", "skill", "glory_skill"),
        0x006F: ("udp_game", "skill", "glory_skill"),
        0x0070: ("udp_game", "skill", "glory_skill"),
        0x0071: ("udp_game", "skill", "glory_skill"),
        0x0072: ("udp_game", "skill", "glory_skill"),
        0x0073: ("udp_game", "skill", "glory_skill"),
        0x0074: ("udp_game", "skill", "glory_skill"),
        0x0075: ("udp_game", "skill", "glory_skill"),
        0x00F8: ("skill", "glory_skill", "homor"), 0x00F9: ("skill", "glory_skill"),
        0x07D0: ("movement", "glory_movement"), 0x07D1: ("movement", "glory_movement", "player_state"),
        0x07DB: ("pet", "udp_game", "player_state"),
        0x07DC: ("movement", "glory_movement", "player_state"),
        0x00F0: ("character", "glory_character"), 0x00F1: ("character", "glory_character"),
        0x00F2: ("character", "glory_character", "newbie"),
    }
    proto_tags = {
        0x03: ("match", "glory_match"), 0x05: ("team", "glory_team"), 0x06: ("friend", "social"),
        0x08: ("inventory", "reward"), 0x0B: ("account", "login"), 0x0C: ("clan",),
        0x0D: ("profile", "character", "skill"), 0x0E: ("room", "team"),
        0x10: ("reward", "elitepass"), 0x12: ("chat",), 0x13: ("store", "reward"),
        0x15: ("pet",), 0x17: ("match", "championship"), 0x1D: ("anti_cheat", "mtp"),
        0x1E: ("chat",), 0x1F: ("match", "cup"), 0x20: ("reward", "vip"), 0x21: ("friend", "chummy"),
    }
    for k in MSG_KEY_NAMES:
        if k not in d:
            hi = (k >> 8) & 0xFF
            if hi in proto_tags:
                d[k] = proto_tags[hi]
    return d


KEY_EXTRA_TAGS = _build_key_extra_tags()

KEYWORD_TAGS = {
    "character": ("character", "char_id", "charid", "avatar", "hero", "outfit", "skin", "clothes"),
    "skill": ("skill", "ability", "talent"),
    "pet": ("pet_", "petid", "pet_info", "pet skill"),
    "weapon": ("weapon", "gun_id", "gunskin"),
    "clan": ("guild", "clan"),
    "chat": ("whisper", "chat", "text_msg"),
    "reward": ("lottery", "lotary", "reward", "spin", "award", "topup", "gems"),
    "vehicle": ("vehicle",),
    "device": ("device", "imei", "android_id"),
    "token": ("access_token", "open_id", "prepare_token", "token"),
    "map": ("map_id", "mapid", "map_ids"),
    "room": ("room_id", "room_info", "room_type"),
}


def _build_keyword_patterns() -> Dict[str, "re.Pattern"]:
    pats = {}
    for tag, needles in KEYWORD_TAGS.items():
        parts = []
        for nd in needles:
            if nd[-1].isalpha():
                parts.append(re.escape(nd) + r"s?(?![a-z])")
            else:
                parts.append(re.escape(nd))
        pats[tag] = re.compile(r"(?<![a-z])(?:" + "|".join(parts) + ")")
    return pats


KEYWORD_PATTERNS = _build_keyword_patterns()

SCHEMA_TAGS = {
    "MajorLogin": ("login", "majorlogin"),
    "StartMatch": ("match_start", "startmatch", "match_search"),
    "MatchmakingStartReq": ("match_start", "match_search", "glory_match"),
    "MatchmakingGroupStartReq": ("match_start", "team", "glory_match"),
    "MatchmakingSussNtf": ("match_found", "match", "glory_match"),
    "MatchPrepareInfo": ("match", "glory_match", "character", "skill"),
    "AccountMatchInfo": ("profile", "character", "skill", "clan"),
    "GroupInfo": ("team", "glory_team"),
    "GroupCreateReq": ("team", "team_create", "glory_team"),
    "RoomInfo": ("room", "team"),
    "TextMsgReq": ("chat",),
    "PresenceListRes": ("presence", "status"),
    "SecReportFlowReq": ("anti_cheat",),
}
SCHEMA_CATEGORY = {
    "MajorLogin": "login_auth", "StartMatch": "matchmaking",
    "MatchmakingStartReq": "matchmaking", "MatchmakingGroupStartReq": "matchmaking",
    "MatchmakingSussNtf": "matchmaking", "MatchmakingStartNtf": "matchmaking",
    "MatchPrepareInfo": "matchmaking", "GroupCreateReq": "lobby_social",
    "GroupInfo": "lobby_social", "RoomInfo": "lobby_social",
    "TextMsgReq": "lobby_social", "AccountMatchInfo": "lobby_social",
}

REPORT_TAGS = ("match_start", "match_start_candidate", "match_found", "login", "team",
               "room", "chat", "character", "skill", "pet", "weapon", "clan",
               "reward", "vehicle", "token", "anti_cheat", "http_api", "window")

ACTION_LISTS = OrderedDict([
    ("character", {"character", "glory_character", "newbie", "profile"}),
    ("skill", {"skill", "glory_skill", "homor"}),
    ("pet", {"pet"}),
    ("weapon", {"weapon", "gun_switch"}),
    ("movement", {"movement", "glory_movement", "player_state", "anti_afk"}),
    ("shoot", {"shoot", "glory_combat"}),
    ("pickup", {"pickup"}),
    ("vehicle", {"vehicle"}),
    ("match", {"match_start", "match_start_candidate", "match_found", "glory_match"}),
    ("team", {"team", "glory_team", "team_create", "team_join", "team_leave", "team_ready", "room"}),
    ("chat", {"chat"}),
    ("clan", {"clan"}),
    ("reward", {"reward"}),
    ("login", {"login", "token", "glory_login", "auth", "account"}),
    ("glory_movement", {"glory_movement", "movement", "player_state", "anti_afk"}),
    ("glory_character", {"glory_character", "character", "newbie"}),
    ("glory_skill", {"glory_skill", "skill", "homor"}),
    ("glory_team", {"glory_team", "team", "team_create", "team_join"}),
    ("glory_match", {"glory_match", "match", "match_found", "match_start"}),
    ("glory_login", {"glory_login", "login", "auth", "token"}),
])
CONF_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3}

EXPORT_FORMATS = ("jsonl", "hex")
FORMAT_SUFFIX = {
    "jsonl": "jsonl", "hex": "hex.txt",
}

CATEGORY_TO_BUCKET = {
    "login_auth": "login", "lobby_social": "lobby", "matchmaking": "match",
    "match_join_handshake": "match", "ingame_realtime": "ingame",
    "misc_tcp": "misc", "misc_udp": "misc",
}
BUCKET_TITLES = [("login", "Login/Auth"), ("lobby", "Lobby/Social"), ("match", "Matchmaking"),
                 ("ingame", "In-Game"), ("misc", "Misc")]
BUCKET_DIRS = {"login": "01_Login_Auth", "lobby": "02_Lobby_Social", "match": "03_Matchmaking",
               "ingame": "04_InGame_Realtime", "misc": "05_Misc_Network"}

# Non-overlapping mack_glory folder map
MACK_GLORY_DIRS = OrderedDict([
    ("glory_login", "mack_glory/01_Login"),
    ("glory_team", "mack_glory/02_Team"),
    ("glory_match", "mack_glory/03_Match"),
    ("glory_movement", "mack_glory/04_Movement"),
    ("glory_character", "mack_glory/05_Character"),
    ("glory_skill", "mack_glory/06_Skill"),
    ("shoot", "mack_glory/07_Combat"),
    ("weapon", "mack_glory/08_Weapon"),
    ("pet", "mack_glory/09_Pet"),
    ("clan", "mack_glory/10_Clan"),
    ("chat", "mack_glory/11_Chat"),
    ("reward", "mack_glory/12_Reward"),
    ("vehicle", "mack_glory/13_Vehicle"),
    ("pickup", "mack_glory/14_Pickup"),
])

MAGIC_BYTE_ALIASES = {f"{k:04x}": v for k, v in MSG_KEY_NAMES.items()}

NON_GAME_UDP_PORTS = {53, 67, 68, 123, 137, 138, 443, 853, 1900, 3478, 3479, 5353, 5355,
                      19302, 19303, 19304, 19305, 19306, 19307, 19308, 19309}
HTTP_PREFIXES = (b"GET ", b"POST", b"HEAD", b"PUT ", b"HTTP", b"OPTI", b"DELE", b"PATC", b"CONN")


# -----------------------------------------------------------------------------
# PROTO SCHEMA BUILDER (MajorLogin + StartMatch + tcp.proto + message.proto)
# -----------------------------------------------------------------------------
# Type IDs: 1:double 2:float 3:int64 4:uint64 5:int32 6:fixed64 7:fixed32 8:bool
#           9:string 11:message 12:bytes 13:uint32 14:enum 15:sfixed32 16:sfixed64 17:sint32 18:sint64
def _build_ff_schema() -> Dict[str, Any]:
    msgs_raw: Dict[str, List[tuple]] = {
        # --- Existing MajorLogin / StartMatch ---
        "MajorLogin": [
            (3, "event_time", 9), (4, "game_name", 9), (5, "platform_id", 5),
            (7, "client_version", 9), (8, "system_software", 9), (9, "system_hardware", 9),
            (10, "telecom_operator", 9), (11, "network_type", 9), (12, "screen_width", 13),
            (13, "screen_height", 13), (14, "screen_dpi", 9), (15, "processor_details", 9),
            (16, "memory", 13), (17, "gpu_renderer", 9), (18, "gpu_version", 9),
            (19, "unique_device_id", 9), (20, "client_ip", 9), (21, "language", 9),
            (22, "open_id", 9), (23, "open_id_type", 9), (24, "device_type", 9),
            (25, "memory_available", 11, "MajorLoginGameSecurity"),
            (29, "access_token", 9), (30, "platform_sdk_id", 5),
            (41, "network_operator_a", 9), (42, "network_type_a", 9),
            (57, "client_using_version", 9), (73, "login_by", 5),
            (74, "library_path", 9), (76, "reg_avatar", 5), (77, "library_token", 9),
            (78, "channel_type", 5), (79, "cpu_type", 5), (81, "cpu_architecture", 9),
            (83, "client_version_code", 9), (86, "graphics_api", 9),
            (88, "login_open_id_type", 5), (89, "analytics_detail", 12),
            (92, "loading_time", 13), (93, "release_channel", 9), (94, "extra_info", 9),
            (97, "if_push", 5), (98, "is_vpn", 5), (99, "origin_platform_type", 9),
            (100, "primary_platform_type", 9),
        ],
        "MajorLoginGameSecurity": [(6, "version", 5), (8, "hidden_value", 4)],
        "StartMatch": [(2, "main", 11, "StartMatchMain")],
        "StartMatchMain": [
            (7, "region_list", 11, "RegionItem", 3),
            (12, "client_version", 11, "ClientVersion"),
        ],
        "RegionItem": [(3, "region", 9)],
        "ClientVersion": [(8, "remote_version", 9)],

        # --- tcp.proto messages ---
        "AccountAntiAddictionInfo": [(1, "ban_mode", 13), (2, "unban_time", 13)],
        "AccountEmoteRandomID": [(1, "account_id", 4), (2, "random_id", 13)],
        "AccountEPLevelUpInfo": [(1, "account_id", 4), (2, "level_before", 13), (3, "level_after", 13), (4, "unlock_ids", 13, "", 3)],
        "AccountHackerTagInfo": [(1, "hacker_tag", 13), (2, "hackerpool_time", 3)],
        "AccountIDCPingInfo": [(1, "idc", 9), (2, "ping", 5)],
        "AccountLevelUpInfo": [(1, "account_id", 4), (2, "level_before", 13), (3, "level_after", 13), (4, "new_exp", 13), (5, "awards", 11, "AwardDataTCP")],
        "AccountMatchInfo": [
            (1, "account_id", 4), (2, "nickname", 9), (3, "lock_region", 9), (4, "level", 13),
            (5, "avatar_id", 13), (6, "skin_color", 13), (7, "clothes", 13, "", 3),
            (8, "loadouts", 11, "LoadoutInfo", 3), (9, "banner_id", 13), (10, "head_pic", 13),
            (11, "slots", 13, "", 3), (12, "skills", 13, "", 3), (13, "clan_name", 9),
            (14, "mmr_info", 11, "MMRInfo", 3), (15, "rank", 13), (16, "ranking_points", 13),
            (17, "role", 13), (18, "has_elite_pass", 8), (19, "badge_cnt", 13), (20, "badge_id", 13),
            (21, "ep_goldlimit_bonus", 13), (22, "room_cards", 11, "RoomCardInfo", 3),
            (23, "show_rank", 8), (24, "emotes", 11, "EmoteInfo", 3),
            (25, "red_envelopes", 11, "RedEnvelopeInfo", 3), (26, "shows", 13, "", 3),
            (27, "pet_info", 11, "PetInfo"), (28, "pve_primary_weapon_skin", 13),
            (29, "revive_tokens", 11, "ReviveTokenInfo", 3), (30, "wallet", 11, "WalletInfo"),
            (31, "platform_type", 13), (32, "wta_free_match_num_today", 13),
            (33, "chips", 11, "ChipInfo"), (34, "wtaDesc", 11, "WinnerTakesAllDesc"),
            (35, "warm_game", 11, "WarmGameInfo"), (36, "anti_addiction_info", 11, "AccountAntiAddictionInfo"),
            (37, "championship_info", 11, "ChampionshipInfo"), (38, "linkage_info", 11, "LinkageInfo"),
            (39, "cs_rank", 13), (40, "cs_ranking_points", 13), (41, "pin_id", 13),
            (42, "is_cs_ranking_ban", 8), (43, "is_trial_avatar", 8),
            (44, "hacker_tag", 11, "AccountHackerTagInfo"), (45, "create_at", 3),
            (46, "training_token_info", 11, "TrainingTokenInfo"), (47, "ranking_bot_points", 13),
            (48, "intimacy_relation_info", 11, "IntimacyRelation", 3), (49, "mem_value", 9),
            (50, "workshop", 11, "WorkshopInfo"), (51, "cup_match_info", 11, "CupMatchInfo"),
            (52, "game_bag_show", 13), (53, "ingame_items", 11, "IngameItem", 3),
            (54, "clan_war_match_info", 11, "ClanWarMatchInfo"), (55, "peak_rank_pos", 13),
            (56, "cs_peak_rank_pos", 13), (57, "clan_badge", 13),
            (58, "cs_ranking_stats", 11, "StatsInfo"), (59, "cs_heroic_seasons", 13, "", 3),
            (60, "battle_tags", 11, "BattleTagInfo", 3), (61, "prefers_info", 11, "AccountPrefersInfo"),
            (62, "clan_id", 4), (63, "periodic_rank", 13), (64, "periodic_ranking_points", 13),
            (65, "max_lobby_display_info", 11, "MaxLobbyDisplayInfo"), (66, "cs_ranking_bot_points", 13),
        ],
        "AccountPrefersInfo": [(3, "pregame_show_choices", 13, "", 3), (4, "hide_captain_lobby", 8)],
        "AccountRoleInfo": [(1, "account_id", 4), (2, "role", 13)],
        "ActivityUpdateInfo": [(1, "id", 13), (2, "data", 13), (3, "state", 13), (4, "context", 9)],
        "ActivityUpdateNtf": [(1, "activitys", 11, "ActivityUpdateInfo", 3)],
        "AddMoneyHeistHelpNtf": [(1, "helper_id", 4), (2, "helper_name", 9), (3, "deposit", 13), (4, "current_speed_from_friend", 13), (5, "speed_change_time", 13)],
        "AIInfo": [(1, "ai_index", 9), (2, "ai_num", 13)],
        "AntiAddictionHint": [(1, "account_id", 4), (2, "title_string", 9), (3, "hint_string", 9), (4, "play_time", 13), (5, "ban_mode", 13), (6, "unban_time", 13), (7, "age_state", 13)],
        "AntiAddictionPlayerInfoNtf": [(1, "nick_name", 9), (2, "ban_mode", 13)],
        "ApplyForDeputyReq": [(1, "clan_id", 4)],
        "AppointClanWarNewCaptainReq": [(1, "old_captain_id", 4), (2, "new_captain_id", 4)],
        "ApproveChampionshipTeamInvitationReq": [(1, "invitee_id", 4), (2, "team_id", 4)],
        "ApproveCupTeamInvitationReq": [(1, "invitee_id", 4), (2, "cup_team_id", 4), (3, "cup_type", 13), (4, "cup_id", 13)],
        "ApproveInvitationReq": [(1, "invitee_id", 4), (2, "clan_id", 4)],
        "AutoJoinReq": [(1, "clan_id", 4), (2, "clan_channel_secret", 9)],
        "AwakenTaskChangeInfo": [(1, "avatar_id", 13), (2, "task_type", 13), (3, "data", 13), (4, "state", 13)],
        "AwakenTaskChangeNtf": [(1, "awaken_tasks", 11, "AwakenTaskChangeInfo", 3)],
        "AwardDataTCP": [(1, "items", 11, "ItemTCP", 3)],
        "BattleTagInfo": [(1, "tag_id", 13), (2, "count", 13)],
        "BriefProfile": [(1, "nickname", 9), (2, "head_pic", 13), (3, "banner_id", 13), (4, "rank", 13), (5, "pin_id", 13), (6, "role", 13)],
        "ChampionshipInfo": [(1, "team_id", 4), (2, "country_or_area", 9), (3, "member_ids", 4, "", 3), (4, "limited_level", 13), (5, "limited_ranking_point", 13), (6, "is_qualified", 8), (7, "upper_limited_level", 13), (8, "upper_limited_ranking_point", 13), (9, "player_num_min", 13)],
        "ChangeMapNtf": [(1, "map_ids", 13, "", 3), (2, "game_mode", 13)],
        "ChangePubPvtNtf": [(1, "is_public", 8)],
        "ChangePubPvtReq": [(1, "is_public", 8)],
        "ChannelIDReq": [(1, "channel_id", 4), (2, "channel_type", 13), (3, "channel_lang", 9), (4, "channel_secret", 9)],
        "ChatMutedTTLNtf": [(1, "ttl", 3)],
        "ChipInfo": [(1, "id", 13), (2, "cnt", 13), (3, "expire_time", 13)],
        "ChummyDismissedNtf": [(1, "chummy_id", 4), (2, "multi_relation_type", 13)],
        "ChummyIntimacyChangeNtf": [(1, "chummy_id", 4), (2, "multi_relation_type", 13), (3, "total_intimacy", 13)],
        "ChummyRequestNtf": [(1, "applicant_id", 4)],
        "ChummyStateChangeNtf": [(1, "chummy_id", 4), (2, "multi_relation_type", 13), (3, "relation_state", 13), (4, "state_update_at", 3)],
        "ClanWarMatchInfo": [(1, "team_id", 4), (2, "captain_id", 4), (3, "member_ids", 4, "", 3), (4, "min_player", 13), (5, "members_match_info", 11, "ClanWarMemberMatchInfo", 3), (6, "clan_war_mmr", 13)],
        "ClanWarMemberMatchInfo": [(1, "member_id", 4), (2, "signature_md5", 9), (3, "using_version", 13), (4, "system_platform", 13), (5, "client_info", 11, "MatchClientInfo")],
        "ConfirmAddChampionshipTeamReq": [(1, "team_id", 4), (2, "confirmer_id", 4)],
        "ConfirmAddCupTeamReq": [(1, "cup_team_id", 4), (2, "confirmer_id", 4), (3, "cup_type", 13), (4, "cup_id", 13)],
        "ConfirmAddingChummyNtf": [(1, "applicant_id", 4)],
        "ConfirmAddReq": [(1, "clan_id", 4), (2, "confirmer_id", 4), (3, "clan_channel_secret", 9)],
        "CSRankingBanNtf": [(1, "nickname", 9)],
        "CupMatchInfo": [(1, "infos", 11, "TypedCupMatchInfo", 3), (2, "limited_level", 13), (3, "limited_rank", 13), (4, "upper_limited_level", 13), (5, "upper_limited_rank", 13), (6, "player_count_limit", 13)],
        "CustomRoomSinglePlayerMatchStats": [(1, "group_score", 13), (2, "group_rank", 13), (3, "player_kills", 13), (4, "player_headshot", 13), (5, "player_damage", 13), (6, "player_grenade_use_count", 13), (7, "player_ice_wall_use_count", 13), (8, "player_survival_time", 13), (9, "player_help_teammates_count", 13), (11, "player_match_count", 13)],
        "DeclineChampionshipTeamInvitationReq": [(1, "invitee_id", 4)],
        "DeputyCaptainReq": [(1, "clan_id", 4), (2, "deputy_id", 4)],
        "DismissChampionshipTeamReq": [(1, "team_id", 4), (2, "dismisser_id", 4), (3, "team_name", 9)],
        "DismissCupTeamReq": [(1, "cup_team_id", 4), (2, "dismisser_id", 4), (3, "cup_team_name", 9), (4, "cup_type", 13), (5, "cup_id", 13)],
        "DismissReq": [(1, "clan_id", 4), (2, "dismisser_id", 4), (3, "clan_name", 9)],
        "EmoteInfo": [(1, "slot_id", 13), (2, "emote_id", 13)],
        "Empty": [],
        "EmulatorCheckPlayersNtf": [(1, "account_ids", 4, "", 3)],
        "EmulatorPlayerNtf": [(1, "emulator_account_id", 4)],
        "FreshActivityUpdateInfo": [(1, "id", 13), (2, "data", 13), (3, "state", 13)],
        "FreshActivityUpdateNtf": [(1, "activitys", 11, "FreshActivityUpdateInfo", 3)],
        "FriendReq": [(1, "adder", 4), (3, "addee", 4), (4, "lock_region", 9), (5, "noti_region", 9)],
        "GameOpeningInfoReq": [(1, "region", 9), (2, "language", 9)],
        "GetGroupCodeNtf": [(1, "group_code", 9)],
        "GetGroupCodeReq": [(1, "group_id", 4)],
        "GoliathAFKGroupUpdateNtf": [(1, "group_id", 4)],
        "GroupAcceptJoinReq": [(1, "group_id", 4), (2, "joiner_account_id", 4), (3, "joiner_available_maps", 13, "", 3), (4, "joiner_emulator_score", 13), (5, "joiner_country_code", 9), (6, "joiner_signature_md5", 9), (7, "joiner_using_version", 13), (8, "invitee_type", 14, "COW.InviteeType"), (11, "joiner_system_platform", 13), (12, "joiner_client_info", 11, "MatchClientInfo"), (13, "joiner_ping_list", 11, "AccountIDCPingInfo", 3)],
        "GroupAcceptReq": [(1, "group_id", 4), (3, "inviter_account_id", 4), (4, "available_maps", 13, "", 3), (5, "group_code", 9), (6, "invite_channel_type", 14, "InviteChannelType"), (8, "system_platform", 13), (9, "client_info", 11, "MatchClientInfo"), (10, "secret_code", 9), (11, "ping_list", 11, "AccountIDCPingInfo", 3)],
        "GroupChangeAvailableMapsNtf": [(1, "account_id", 4), (2, "available_maps", 13, "", 3)],
        "GroupChangeAvailableMapsReq": [(1, "group_id", 4), (2, "available_maps", 13, "", 3)],
        "GroupChangeReq": [(1, "group_id", 4), (2, "auto_group", 8), (3, "group_mode", 13), (4, "game_mode", 13), (5, "map_ids", 13, "", 3), (7, "difficulty", 13), (8, "match_mode", 13), (9, "required_rank", 13), (10, "group_tag", 9), (11, "workshop_code", 9), (12, "workshop_name", 9)],
        "GroupCreateReq": [(2, "map_ids", 13, "", 3), (3, "game_mode", 13), (4, "group_mode", 13), (5, "language", 9), (6, "difficulty", 13), (8, "ping_list", 11, "AccountIDCPingInfo", 3), (9, "match_mode", 13), (10, "available_maps", 13, "", 3), (11, "from_type", 14, "CreateFromType"), (13, "system_platform", 13), (14, "client_info", 11, "MatchClientInfo"), (15, "required_rank", 13), (16, "group_tag", 9), (17, "workshop_code", 9), (18, "workshop_name", 9)],
        "GroupDismissNtf": [(1, "leaver_id", 4), (2, "group_id", 4), (3, "reason", 14, "LeaveReason")],
        "GroupInfo": [(1, "group_id", 4), (2, "region", 9), (3, "auto_group", 8), (4, "group_mode", 13), (6, "members", 11, "GroupMemberInfo", 3), (7, "map_ids", 13, "", 3), (8, "game_mode", 13), (9, "difficulty", 13), (10, "match_mode", 13), (11, "group_code", 9), (12, "ranking_match_type", 13), (13, "is_public", 8), (14, "secret_code", 9), (15, "required_rank", 13), (16, "group_tag", 9), (17, "voice_id", 4), (18, "workshop_code", 9), (19, "workshop_name", 9), (20, "max_lobby_display_info", 11, "MaxLobbyDisplayInfo"), (21, "hide_captain_lobby", 8)],
        "GroupInfoReq": [(1, "group_id", 4)],
        "GroupInviteNtf": [(1, "group_id", 4), (2, "inviter_info", 11, "GroupMemberInfo"), (4, "map_ids", 13, "", 3), (5, "game_mode", 13), (6, "group_mode", 13), (7, "match_mode", 13), (8, "secret_code", 9)],
        "GroupInviteReq": [(1, "invitee_id", 4), (2, "invitee_region", 9), (3, "channel_type", 14, "InviteChannelType"), (4, "invitee_type", 14, "COW.InviteeType")],
        "GroupJoinReq": [(1, "participant_id", 4), (2, "self_region", 9), (3, "from_type", 14, "JoinFromType"), (4, "target_type", 14, "COW.InviteeType"), (5, "available_maps", 13, "", 3), (6, "nickname", 9), (7, "rank", 13), (8, "ranking_points", 13), (9, "emulator_score", 13), (10, "country_code", 9), (11, "signature_md5", 9), (12, "using_version", 13), (13, "partic_group_id", 4), (16, "system_platform", 13), (17, "client_info", 11, "MatchClientInfo"), (18, "cs_rank", 13), (19, "cs_ranking_points", 13), (20, "ping_list", 11, "AccountIDCPingInfo", 3), (21, "peak_rank_pos", 13), (22, "cs_peak_rank_pos", 13)],
        "GroupJoinRequestNtf": [(1, "joiner_id", 4), (2, "available_maps", 13, "", 3), (3, "nickname", 9), (4, "rank", 13), (5, "ranking_points", 13), (6, "emulator_score", 13), (7, "country_code", 9), (8, "signature_md5", 9), (9, "using_version", 13), (10, "target_type", 14, "COW.InviteeType"), (13, "system_platform", 13), (14, "client_info", 11, "MatchClientInfo"), (15, "cs_rank", 13), (16, "cs_ranking_points", 13), (17, "ping_list", 11, "AccountIDCPingInfo", 3), (18, "peak_rank_pos", 13), (19, "cs_peak_rank_pos", 13)],
        "GroupJoinRoomReq": [(1, "room_id", 4), (2, "code", 9), (3, "group_id", 4), (4, "is_solo", 8), (5, "group_name", 9), (6, "room_type", 14, "RoomType"), (7, "group_abbr_name", 9)],
        "GroupLeaveNtf": [(1, "leaver_id", 4), (2, "reason", 14, "LeaveReason"), (3, "group_info", 11, "GroupInfo")],
        "GroupLeaveReq": [(1, "group_id", 4)],
        "GroupMemberAccounts": [(1, "ids", 4, "", 3)],
        "GroupMemberInfo": [(1, "account_id", 4), (2, "nickname", 9), (3, "region", 9), (4, "join_time", 4), (5, "level", 13), (6, "avatar_id", 13), (7, "skin_color", 13), (8, "clothes", 13, "", 3), (9, "ready", 8), (10, "rank", 13), (11, "ranking_points", 13), (12, "banner_id", 13), (13, "head_pic", 13), (14, "role", 13), (15, "shows", 13, "", 3), (16, "pet_info", 11, "GroupMemberPetInfo"), (17, "pve_weapon_id", 13), (18, "available_maps", 13, "", 3), (19, "cs_rank", 13), (20, "cs_ranking_points", 13), (21, "pin_id", 13), (22, "is_cs_ranking_ban", 8), (23, "intimacy_relations", 11, "IntimacyRelation", 3), (24, "using_version", 13), (25, "is_emulator", 8), (26, "game_bag_show", 13), (27, "peak_rank_pos", 13), (28, "cs_peak_rank_pos", 13), (29, "periodic_rank", 13), (30, "periodic_ranking_points", 13)],
        "GroupMemberPetInfo": [(1, "id", 13), (2, "name", 9), (3, "level", 13), (4, "skin_id", 13)],
        "GroupReadyReq": [(1, "group_id", 4), (2, "ready", 8)],
        "GroupRefuseReq": [(1, "group_id", 4)],
        "GroupSpectateRoomReq": [(1, "room_id", 4), (2, "code", 9), (3, "group_id", 4), (4, "is_solo", 8), (5, "room_type", 14, "RoomType")],
        "GroupStartNtf": [(1, "group_info", 11, "GroupInfo"), (2, "avg_wait_time_sec", 13)],
        "GroupStartReq": [(1, "group_id", 4), (2, "workshop_group_mode", 13), (3, "workshop_codes", 9, "", 3), (4, "is_workshop_team_contest", 8), (5, "workshop_name", 9), (6, "workshop_team_counts", 13, "", 3)],
        "GroupStopNtf": [(1, "stoper_info", 11, "GroupMemberInfo"), (2, "group_info", 11, "GroupInfo")],
        "GroupStopReq": [(1, "group_id", 4)],
        "IngameItem": [(1, "item_id", 13), (2, "cnt", 13)],
        "IntimacyChangeNtf": [(1, "related_friend_id", 4), (2, "relation_type", 13), (3, "add_value", 13)],
        "IntimacyRelation": [(1, "related_friend_id", 4), (2, "relation_type", 13), (3, "intimacy", 13)],
        "InventoryEpCardNtf": [(1, "code", 9), (2, "is_active", 8)],
        "InventoryRebateCardNtf": [(1, "txn_type", 13), (2, "rebate_card_id", 13), (3, "point_amount", 5), (4, "channel_id", 13), (5, "channel_name", 9), (6, "currency", 9), (7, "currency_amount", 2)],
        "InventoryTopupNtf": [(1, "txn_type", 13), (2, "recharge_points", 5), (3, "currency", 9), (4, "currency_amount", 2)],
        "InventoryWalletUpdateNtf": [(1, "coins", 13), (2, "gems", 5)],
        "InviteToChampionshipTeamReq": [(1, "inviter_id", 4), (2, "inviter_name", 9), (3, "team_id", 4), (4, "team_name", 9)],
        "InviteToClanReq": [(1, "inviter_id", 4), (2, "clan_id", 4), (3, "clan_name", 9), (4, "inviter_name", 9)],
        "InviteToClanWarReq": [(1, "inviter_id", 4)],
        "InviteToCupTeamReq": [(1, "inviter_id", 4), (2, "inviter_name", 9), (3, "cup_team_id", 4), (4, "cup_team_name", 9), (5, "cup_type", 13), (6, "cup_id", 13)],
        "ItemTCP": [(1, "id", 13), (2, "cnt", 13)],
        "JoinClanWarReq": [(1, "new_member_id", 4), (2, "new_member_type", 13)],
        "JoinRoomPlayerInfo": [(1, "conn_id", 4), (2, "emulator_score", 13), (3, "basic_info", 11, "AccountMatchInfo"), (4, "available_maps", 13, "", 3), (5, "country_code", 9), (6, "using_version", 13)],
        "JoinWorldChanNtf": [(1, "channel_id", 4), (2, "left_talk_times_default", 13), (3, "left_talk_times_fast", 13), (4, "daily_msg_limit_default", 13), (5, "daily_msg_limit_fast", 13), (6, "enable_custom_msg", 8)],
        "JumpsuitReceiveHelpNtf": [(1, "helper_id", 4), (2, "helper_name", 9), (3, "help_time", 3)],
        "KickOutReq": [(1, "kickout_id", 4)],
        "LightFeatureNtf": [(1, "feature_name", 9), (2, "feature_data", 12), (3, "data_len", 13), (4, "data_crc", 13)],
        "LikeMsg": [(1, "account_id", 4), (2, "liked", 8)],
        "LikeMsgReq": [(1, "sender_id", 4), (2, "like_list", 11, "LikeMsg", 3)],
        "LinkageActivityUpdateInfo": [(1, "id", 13), (2, "today_data", 13), (3, "total_data", 13), (4, "state", 13)],
        "LinkageActivityUpdateNtf": [(1, "activity", 11, "LinkageActivityUpdateInfo")],
        "LinkageInfo": [(1, "activity_id", 13), (2, "activity_type", 13), (3, "today_data", 13), (4, "day", 13)],
        "LoadoutInfo": [(1, "loadout_id", 13), (2, "loadout_num", 13), (3, "is_free_play", 8)],
        "LockCupTeamReq": [(1, "cup_team_id", 4), (2, "cup_type", 13), (3, "cup_id", 13)],
        "ManualMapRewardUpdateInfo": [(1, "map_id", 13), (2, "state", 13)],
        "ManualMapRewardUpdateNtf": [(1, "map_info", 11, "ManualMapRewardUpdateInfo")],
        "ManualWeaponRewardUpdateInfo": [(1, "quantity_period", 13), (2, "state", 13)],
        "ManualWeaponRewardUpdateNtf": [(1, "weapons", 11, "ManualWeaponRewardUpdateInfo", 3)],
        "MatchClientInfo": [(1, "tpsdk_str", 9), (2, "start_time", 13), (3, "file_exception", 12), (4, "lib_result", 12), (5, "exception_count", 13), (6, "scan_count", 13), (7, "native_result", 12), (8, "client_version", 9), (9, "channel_type", 13), (10, "architecture_type", 13)],
        "MatchEndInfo": [(1, "championship_type", 13)],
        "MatchmakingCheckIngamePlayerReq": [(1, "system_platform", 13)],
        "MatchmakingDropMatchReq": [(1, "group_id", 4), (2, "game_mode", 14, "COW.GameMode")],
        "MatchmakingGroupStartReq": [(1, "map_ids", 13, "", 3), (2, "group_id", 4), (3, "group_mode", 14, "GroupMode"), (4, "players", 11, "MatchmakingPlayer", 3), (6, "game_mode", 14, "COW.GameMode"), (7, "difficulty", 13), (8, "auto_group", 8), (9, "group_members", 11, "GroupMemberAccounts", 3), (11, "group_idc", 9), (12, "match_mode", 14, "MatchMode"), (13, "random_map_id", 13), (14, "voice_id", 4), (15, "workshop_codes", 9, "", 3), (16, "is_workshop_team_contest", 8), (17, "workshop_team_counts", 13, "", 3)],
        "MatchmakingMassGroupCancelReq": [(1, "group_id", 4)],
        "MatchmakingMassGroupStartReq": [(1, "map_ids", 13, "", 3), (2, "group_id", 4), (3, "match_mode", 14, "MatchMode"), (4, "group_mode", 14, "GroupMode"), (5, "game_mode", 14, "COW.GameMode"), (6, "difficulty", 13), (7, "member_ids", 4, "", 3), (8, "ping_list", 11, "AccountIDCPingInfo", 3), (9, "system_platform", 13), (10, "client_info", 11, "MatchClientInfo")],
        "MatchmakingPlayer": [(1, "account_id", 4), (2, "conn_id", 4), (3, "group_id", 4), (4, "noti_region", 9), (5, "basic_info", 11, "AccountMatchInfo"), (6, "is_hacker", 8), (7, "using_version", 13), (8, "ip_region", 9), (9, "emulator_score", 13), (10, "hacker_cdt_id", 13), (11, "ping_list", 11, "AccountIDCPingInfo", 3), (12, "pre_group_idc", 9)],
        "MatchmakingStartNtf": [(1, "map_ids", 13, "", 3), (2, "game_mode", 13), (3, "difficulty", 13), (4, "match_mode", 13), (5, "avg_wait_time_sec", 13)],
        "MatchmakingStartReq": [(1, "map_ids", 13, "", 3), (2, "game_mode", 13), (4, "difficulty", 13), (5, "wta_currency_type", 13), (7, "ping_list", 11, "AccountIDCPingInfo", 3), (8, "match_mode", 13), (9, "available_maps", 13, "", 3), (11, "system_platform", 13), (12, "client_info", 11, "MatchClientInfo"), (13, "workshop_codes", 9, "", 3), (14, "workshop_group_mode", 14, "GroupMode"), (15, "is_workshop_team_contest", 8), (16, "workshop_team_counts", 13, "", 3)],
        "MatchmakingSussNtf": [(1, "match_id", 4), (2, "server_addr", 9), (3, "secret", 9), (4, "prepare_token", 9), (5, "sleep_ms", 13), (6, "map_id", 13), (7, "game_mode", 13), (8, "match_mode", 13), (9, "use_cache", 8), (11, "level_visual_style", 13), (12, "difficulty", 13), (13, "first_login", 8), (14, "is_in_special_pool", 8), (15, "workshop_settings", 12), (17, "object_attribute_settings", 12), (18, "pregame_infos", 11, "MatchPregameInfo", 3), (19, "workshop_code", 9), (20, "workshop_name", 9), (21, "group_mode", 14, "GroupMode"), (22, "is_in_emulator_pool", 8)],
        "MatchPregameInfo": [(1, "account_id", 4), (2, "head_pic", 13), (3, "nickname", 9), (4, "avatar_id", 13), (5, "has_elite_pass", 8), (6, "badge_cnt", 13), (7, "badge_id", 13), (8, "battle_tags", 11, "BattleTagInfo", 3), (9, "cs_rank", 13), (10, "cs_ranking_points", 13), (11, "cs_heroic_seasons", 13, "", 3), (12, "cs_ranking_stats", 11, "StatsInfo"), (14, "prefers", 11, "AccountPrefersInfo")],
        "MatchPrepareInfo": [(1, "account_id", 4), (2, "nickname", 9), (3, "level", 13), (4, "avatar_id", 13), (5, "skin_color", 13), (6, "clothes", 13, "", 3), (7, "slots", 13, "", 3), (8, "group_id", 4), (9, "group_mode", 14, "GroupMode"), (10, "match_id", 4), (11, "wait_join_time", 13), (12, "room_role", 13), (13, "bot_cnt", 13), (14, "ranking_points", 5), (15, "skills", 13, "", 3), (16, "lock_region", 9), (17, "noti_region", 9), (18, "match_mode", 14, "MatchMode"), (19, "banner_id", 13), (20, "head_pic", 13), (21, "clan_name", 9), (22, "season_rank", 13), (23, "loadouts", 11, "LoadoutInfo", 3), (24, "map_id", 13), (25, "game_mode", 14, "COW.GameMode"), (26, "room_id", 4), (27, "has_elite_pass", 8), (28, "badge_cnt", 13), (29, "badge_id", 13), (30, "use_cache", 8), (32, "ep_goldlimit_bonus", 13), (33, "bot_cnt_lv1", 13), (34, "bot_cnt_lv2", 13), (35, "bot_cnt_lv3", 13), (36, "bot_cnt_lv4", 13), (37, "enable_death_spectate", 8), (39, "room_type", 13), (40, "show_rank", 8), (41, "emotes", 11, "EmoteInfo", 3), (42, "group_name", 9), (43, "enable_group_icon", 8), (44, "red_envelopes", 11, "RedEnvelopeInfo", 3), (45, "shows", 13, "", 3), (46, "pet_info", 11, "PetInfo"), (47, "difficulty", 13), (48, "pve_primary_weapon_skin", 13), (49, "revive_tokens", 11, "ReviveTokenInfo", 3), (50, "wallet", 11, "WalletInfo"), (51, "revive_token_cost", 11, "ReviveTokenCost"), (52, "wta_currency_type", 13), (53, "warmGame", 11, "WarmGameInfo"), (55, "room_max_mmr", 13), (56, "max_level", 13), (57, "room_setting", 13), (58, "custom_room_match_stats", 11, "CustomRoomSinglePlayerMatchStats"), (59, "championship_info", 11, "ChampionshipInfo"), (60, "room_creator_id", 4), (61, "linkage_activity_info", 11, "LinkageInfo"), (62, "room_min_mmr", 13), (63, "level_of_min_mmr_player", 13), (64, "bot_cnt_lv5", 13), (65, "bot_cnt_lv6", 13), (66, "casual_player_safe_zone_switch", 13), (67, "pin_id", 13), (68, "room_setting2", 13), (69, "training_token_info", 11, "TrainingTokenInfo"), (70, "group_abbr_name", 9), (71, "is_cs_advanced", 8), (72, "cs_advanced_setting", 12), (73, "werewolves_room_param", 13), (74, "werewolves_room_param2", 13), (75, "cup_info", 11, "TokenCupMatchInfo"), (76, "game_bag_show", 13), (77, "ingame_items", 11, "IngameItem", 3), (78, "werewolves_room_param3", 13), (79, "voice_id", 4), (80, "pre_group_id", 4), (81, "peak_rank_pos", 13), (82, "mode_settings", 12), (83, "clan_badge", 13), (84, "clan_id", 4), (85, "ai_cnt", 13), (86, "ai_infos", 11, "AIInfo", 3), (87, "workshop_team_index", 13)],
        "MatchStatsRes": [(1, "account_id", 4), (2, "match_id", 4), (5, "level_before", 13), (6, "level_after", 13), (7, "income", 12), (8, "match_stats", 12), (9, "group_mode", 13)],
        "MaxLobbyDisplayInfo": [(1, "weapon_ids", 13, "", 3), (2, "vehicle_display", 13), (3, "gloo_display", 13), (4, "skyboard_display", 13)],
        "MemberPrepareReq": [(1, "member_id", 4), (2, "need_prepare", 8)],
        "MMRInfo": [(1, "game_mode", 14, "COW.GameMode"), (2, "mmr", 13), (3, "bot_point", 13)],
        "NewLuckyBagList": [(1, "new_lucky_bags", 11, "NewLuckyBagReq", 3)],
        "NewLuckyBagReq": [(1, "clan_id", 4), (2, "bag_id", 4), (3, "creater_id", 4), (4, "created_at", 4), (5, "total_num", 13), (6, "reason", 13), (7, "level", 13), (8, "type", 13)],
        "NewPlayerLevelUpTaskUpdateInfo": [(1, "id", 13), (2, "state", 13)],
        "NewPlayerLevelUpTaskUpdateNtf": [(1, "tasks", 11, "NewPlayerLevelUpTaskUpdateInfo", 3)],
        "PetInfo": [(1, "id", 13), (2, "name", 9), (3, "level", 13), (4, "exp", 13), (5, "skin_id", 13), (7, "actions", 13, "", 3), (8, "skills", 11, "PetSkillInfo", 3)],
        "PetLevelUpNtf": [(1, "id", 13), (2, "old_level", 13), (3, "new_level", 13), (4, "old_exp", 13), (5, "new_exp", 13), (6, "add_exp", 13)],
        "PetSkillInfo": [(1, "skill_id", 13), (2, "skill_level", 13)],
        "PrepareClanWarReq": [(1, "member_id", 4), (2, "has_prepared", 8)],
        "PresenceInfo": [(1, "i", 4), (2, "r", 9), (3, "p", 13), (4, "update_time", 3), (5, "m", 13), (6, "g", 13), (7, "a", 13), (8, "gi", 4)],
        "PresenceListReq": [(1, "account_ids", 4, "", 3), (2, "account_list_type", 13)],
        "PresenceListRes": [(1, "presences", 11, "PresenceInfo", 3), (2, "account_list_type", 13), (3, "offline_account_ids", 4, "", 3)],
        "ProfileNewSkillNtf": [(1, "new_skill_id", 13)],
        "ProtoReq": [(1, "cmd", 13), (2, "data", 12)],
        "PushMailNtf": [(1, "new_mail_cnt", 13)],
        "QuitClanWarReq": [(1, "quit_member_id", 4), (2, "new_captain_id", 4)],
        "RampagePointsUpdateNtf": [(1, "account_id", 4), (2, "rampage_points", 4), (3, "rampage_rank", 13)],
        "RecvAntiDataReq": [(1, "anti_data", 12), (2, "data_len", 13)],
        "RedEnvelopeInfo": [(1, "id", 13), (2, "cnt", 13), (3, "expire_time", 13)],
        "RelatedFriendOnlineNtf": [(1, "account_id", 4), (2, "relation_type", 13)],
        "RelatedFriendRequestNtf": [(1, "friend_id", 4), (2, "request_time", 3), (3, "relation_type", 13), (4, "is_create", 8)],
        "RemoveChampionshipTeamMemberReq": [(1, "team_id", 4), (2, "removee_id", 4)],
        "RemoveClanWarMemberReq": [(1, "removee_id", 4), (2, "new_captain_id", 4)],
        "RemoveCupTeamMemberReq": [(1, "cup_team_id", 4), (2, "removee_id", 4), (3, "cup_type", 13), (4, "cup_id", 13)],
        "RemoveMemberReq": [(1, "clan_id", 4), (2, "remover_id", 4)],
        "ReportChatReq": [(1, "target_account_id", 4), (2, "reason", 13), (3, "message", 9)],
        "RequestJoinChampionshipTeamReq": [(1, "applicant_id", 4)],
        "RequestJoinCupTeamReq": [(1, "applicant_id", 4), (2, "cup_type", 13), (3, "cup_id", 13)],
        "ReviveTokenCost": [(1, "gem_cost_self", 13), (2, "gem_cost_teammate", 13), (3, "gem_cost_wiped", 13)],
        "ReviveTokenInfo": [(1, "id", 13), (2, "cnt", 13), (3, "expire_time", 13)],
        "RoleCheckPlayersNtf": [(1, "account_ids", 4, "", 3)],
        "RoomBasicInfo": [(1, "id", 4), (2, "name", 9), (3, "map_id", 13), (4, "game_mode", 13), (5, "group_mode", 13), (6, "cur_member_num", 13), (7, "max_member_num", 13), (8, "cur_spectator_num", 13), (9, "max_spectator_num", 13), (10, "state", 13), (11, "need_code", 8), (12, "banner", 13), (13, "color", 13), (14, "icon", 13), (15, "room_type", 14, "SimpleJSON.Type"), (16, "level_visual_style", 13), (17, "enable_emulator_check", 8), (18, "owner_role", 13), (19, "is_cs_advanced", 8), (20, "language", 13), (21, "contestant_role_check", 8), (22, "room_setting", 13)],
        "RoomCardInfo": [(1, "id", 13), (2, "cnt", 13), (3, "expire_time", 13)],
        "RoomChangeAvailableMapsNtf": [(1, "account_id", 4), (2, "available_maps", 13, "", 3), (3, "room_id", 4)],
        "RoomChangeAvailableMapsReq": [(1, "room_id", 4), (2, "available_maps", 13, "", 3), (3, "room_type", 14, "SimpleJSON.Type")],
        "RoomChangeReq": [(1, "room_id", 4), (2, "room_name", 9), (3, "code", 9), (4, "map_id", 13), (5, "game_mode", 13), (6, "max_member_num", 13), (7, "max_spectator_num", 13), (8, "enable_death_spectate", 8), (9, "enable_group_icon", 8), (10, "level_visual_style", 13), (11, "room_setting", 13), (12, "room_setting2", 13), (13, "room_type", 14, "SimpleJSON.Type"), (14, "cs_advanced_setting", 12), (15, "werewolves_room_param", 13), (16, "werewolves_room_param2", 13), (17, "werewolves_room_param3", 13)],
        "RoomCountDownNtf": [(1, "count_down_seconds", 13)],
        "RoomCountDownReq": [(1, "room_id", 4), (2, "count_down_seconds", 13)],
        "RoomCreateReq": [(1, "map_id", 13), (2, "game_mode", 13), (3, "group_mode", 13), (4, "room_name", 9), (5, "code", 9), (6, "max_member_num", 13), (7, "max_spectator_num", 13), (8, "enable_death_spectate", 8), (9, "room_type", 14, "SimpleJSON.Type"), (10, "group_id", 4), (11, "enable_group_icon", 8), (12, "level_visual_style", 13), (13, "room_id", 4), (14, "room_setting", 13), (15, "ping_list", 11, "AccountIDCPingInfo", 3), (16, "available_maps", 13, "", 3), (17, "reopen_id", 4), (18, "room_setting2", 13), (19, "enable_emulator_check", 8), (20, "creater_role", 13), (21, "is_cs_advanced", 8), (22, "cs_advanced_setting", 12), (23, "werewolves_room_param", 13), (24, "werewolves_room_param2", 13), (25, "language", 13), (26, "contestant_role_check", 8), (27, "room_data_inherit", 8), (28, "workshop_id", 13), (29, "werewolves_room_param3", 13), (30, "workshop_slot_type", 13), (31, "workshop_code", 9), (32, "workshop_update_time", 3), (33, "workshop_map_source", 13)],
        "RoomDismissNtf": [(1, "leaver_id", 4), (2, "room_id", 4), (3, "reason", 14, "DismissReason")],
        "RoomGroupInfo": [(1, "id", 4), (2, "name", 9), (3, "members", 11, "RoomPlayerInfo", 3), (4, "abbr_name", 9)],
        "RoomIDReq": [(1, "room_id", 4), (2, "room_type", 14, "SimpleJSON.Type")],
        "RoomInfo": [(1, "id", 4), (2, "name", 9), (3, "owner", 4), (4, "map_id", 13), (5, "game_mode", 13), (6, "group_mode", 13), (7, "max_member_num", 13), (8, "max_spectator_num", 13), (9, "state", 13), (10, "code", 9), (11, "groups", 11, "RoomGroupInfo", 3), (12, "spectators", 11, "RoomPlayerInfo", 3), (13, "enable_death_spectate", 8), (14, "room_type", 14, "SimpleJSON.Type"), (15, "enable_group_icon", 8), (16, "match_times", 13), (17, "level_visual_style", 13), (18, "room_setting", 13), (19, "room_setting2", 13), (20, "enable_emulator_check", 8), (21, "is_cs_advanced", 8), (22, "cs_advanced_setting", 12), (23, "werewolves_room_param", 13), (24, "werewolves_room_param2", 13), (25, "language", 13), (26, "contestant_role_check", 8), (27, "workshop", 11, "WorkshopInfo"), (28, "werewolves_room_param3", 13), (29, "enough_room_card", 8), (30, "owner_online", 8), (31, "voice_id", 4)],
        "RoomInfoReq": [(1, "room_id", 4), (2, "room_type", 14, "SimpleJSON.Type")],
        "RoomInviteNtf": [(1, "room_id", 4), (2, "inviter_info", 11, "RoomPlayerInfo"), (3, "map_id", 13), (4, "game_mode", 13), (5, "group_mode", 13), (6, "owner_id", 4), (7, "room_type", 14, "SimpleJSON.Type")],
        "RoomInviteReq": [(1, "invitee_id", 4)],
        "RoomJoinNtf": [(1, "join_player_list", 11, "RoomPlayerInfo", 3), (2, "room_info", 11, "RoomInfo")],
        "RoomJoinReq": [(1, "room_id", 4), (2, "code", 9), (3, "group_id", 4), (4, "is_solo", 8), (5, "players", 11, "JoinRoomPlayerInfo", 3), (6, "group_name", 9), (7, "inviter_account_id", 4), (8, "ping_list", 11, "AccountIDCPingInfo", 3), (9, "available_maps", 13, "", 3), (10, "room_type", 14, "SimpleJSON.Type"), (11, "group_abbr_name", 9)],
        "RoomKickNtf": [(1, "kick_player_info", 11, "RoomPlayerInfo"), (2, "room_info", 11, "RoomInfo")],
        "RoomKickReq": [(1, "kick_account_id", 4), (2, "room_id", 4)],
        "RoomLeaveNtf": [(1, "leaver_info", 11, "RoomPlayerInfo"), (2, "room_info", 11, "RoomInfo")],
        "RoomLeaveReq": [(1, "room_id", 4)],
        "RoomListReq": [(1, "room_id", 4), (2, "room_type", 14, "SimpleJSON.Type"), (3, "game_modes", 14, "COW.GameMode", 3), (4, "room_tab_type", 14, "COW.TabType")],
        "RoomListRes": [(1, "room_list", 11, "RoomBasicInfo", 3)],
        "RoomOwnerSwitchGroupReq": [(1, "room_id", 4), (2, "from_group_pos", 13), (3, "from_group_id", 4), (4, "to_group_pos", 13), (5, "to_group_id", 4), (6, "room_type", 14, "SimpleJSON.Type")],
        "RoomPlayerInfo": [(1, "group_id", 4), (2, "account_id", 4), (3, "nickname", 9), (4, "emulator_score", 13), (5, "head_pic", 13), (6, "ready", 8), (7, "banner_id", 13), (8, "role", 13), (9, "available_maps", 13, "", 3), (10, "pin_id", 13), (11, "using_version", 13), (12, "rank", 13), (13, "ranking_points", 13), (14, "cs_rank", 13), (15, "cs_ranking_points", 13), (16, "voice_id", 4), (17, "peak_rank_pos", 13), (18, "cs_peak_rank_pos", 13)],
        "RoomSetReadyNtf": [(1, "room_id", 4), (2, "players", 11, "RoomPlayerInfo", 3)],
        "RoomSetReadyReq": [(1, "ready", 8), (2, "set_group", 8)],
        "RoomSpectateReq": [(1, "room_id", 4), (2, "code", 9), (3, "group_id", 4), (4, "is_solo", 8), (5, "players", 11, "JoinRoomPlayerInfo", 3), (6, "ping_list", 11, "AccountIDCPingInfo", 3), (7, "available_maps", 13, "", 3), (8, "room_type", 14, "SimpleJSON.Type")],
        "RoomStartReq": [(1, "room_id", 4)],
        "RoomStateNtf": [(1, "room_id", 4), (2, "state", 13)],
        "RoomSwitchSeatReq": [(1, "room_id", 4), (2, "account_id", 4), (3, "to_role", 14, "PlayerRole"), (4, "to_room_pos", 13), (5, "to_group_pos", 13), (6, "room_type", 14, "SimpleJSON.Type")],
        "SecReportFlowReq": [(1, "plat_id", 13), (2, "area_id", 13), (3, "open_id", 9), (4, "battle_id", 4), (5, "be_report_open_id", 9), (6, "be_report_camp", 13), (7, "complaint_type", 13), (8, "sec_report_data", 9), (9, "is_special_mode", 13), (10, "be_report_plat_id", 13)],
        "SendDataToClientNtf": [(1, "anti_data", 12), (2, "data_len", 13)],
        "ShowEmoteNtf": [(1, "account_id", 4), (2, "emote_id", 13), (4, "random_id_list", 11, "AccountEmoteRandomID", 3)],
        "ShowEmoteReq": [(1, "group_id", 4), (2, "emote_id", 13), (4, "random_id_list", 11, "AccountEmoteRandomID", 3)],
        "ShowPetActionNtf": [(1, "account_id", 4), (2, "action_id", 13)],
        "ShowPetActionReq": [(1, "group_id", 4), (2, "action_id", 13)],
        "SpeedFromTaskChangeNtf": [(1, "deposit", 13), (2, "current_speed_from_task", 13), (3, "speed_change_time", 13)],
        "StatsInfo": [(1, "wins", 13), (2, "kills", 13), (3, "deaths", 13), (4, "mvp_count", 13), (5, "damage", 13), (6, "games_played", 13), (7, "double_kills", 13), (8, "triple_kills", 13), (9, "four_kills", 13), (10, "head_shot_kills", 13)],
        "TeamMatchEndInfo": [(1, "cup_type", 13), (2, "cup_id", 13), (3, "is_invalid_match", 8), (4, "opponent_team_id", 4), (5, "opponent_team_name", 9), (6, "opponent_head_pic", 13)],
        "TeammateCheatingNtf": [(1, "invitee_nickname", 9)],
        "TextMsgReq": [(1, "sender_id", 4), (2, "channel_id", 4), (3, "channel_type", 13), (4, "content", 9), (5, "send_at", 4), (6, "group_id", 4), (7, "msg_type", 14, "MsgType"), (8, "extra_info", 9), (9, "profile", 11, "BriefProfile"), (10, "channel_lang", 9)],
        "TokenCupMatchInfo": [(1, "team_id", 4), (2, "cup_type", 13), (3, "cup_id", 13), (4, "team_name", 9), (5, "head_pic", 13)],
        "TrainingTokenInfo": [(1, "token_id", 13), (2, "daily_gained_cnt", 13), (3, "token_cnt", 13)],
        "TypedCupMatchInfo": [(1, "team_id", 4), (2, "cup_type", 13), (3, "cup_id", 13), (4, "tier", 13), (5, "team_name", 9), (6, "country_or_area", 9), (7, "head_pic", 13), (8, "banner_id", 13), (9, "is_locked", 8), (10, "captain_id", 4), (11, "member_num", 13), (12, "win_count", 13), (13, "member_ids", 4, "", 3), (14, "is_qualified", 8), (15, "battle_record", 8, "", 3)],
        "VeteranTaskUpdateInfo": [(1, "id", 13), (2, "data", 13), (3, "state", 13), (4, "context", 9)],
        "VeteranTaskUpdateNtf": [(1, "tasks", 11, "VeteranTaskUpdateInfo", 3), (2, "finished_task_cnt", 13)],
        "VipCardPurchaseNtf": [(1, "card_types", 14, "VipCardType", 3)],
        "WalletInfo": [(1, "coins", 13), (2, "gems", 5)],
        "WarmGameInfo": [(1, "type", 13), (2, "level", 13)],
        "WinnerTakesAllDesc": [(1, "chip_cost", 13), (2, "diamond_cost", 13)],
        "WorkshopInfo": [(2, "workshop_name", 9), (3, "perf_cost", 4), (4, "workshop_settings", 12), (5, "slot_type", 13), (6, "slot_id", 13), (7, "resource_statistics", 4), (8, "last_update_time", 3), (9, "workshop_code", 9), (10, "author_name", 9), (11, "like_count", 4), (12, "subscribe_count", 4), (13, "workshop_desc", 9), (14, "author_id", 4), (15, "mode_settings", 12), (16, "group_mode", 14, "GroupMode"), (17, "tags", 13, "", 3), (18, "object_attribute_settings", 12), (19, "game_mode", 14, "COW.GameMode"), (20, "team_count", 13), (21, "mini_map_settings", 12), (22, "mini_map_object_settings", 12)],

        # --- message.proto messages ---
        "AIMFEGFEKBM": [(1, "PJNEFKEEFFI", 13), (2, "BDLDBPFPGHN", 5), (3, "PDPCDAMOJCG", 8)],
        "APFBHDAOCKO": [(1, "KFAGOCNBNJO", 13), (2, "GNMOCEINFIC", 13), (3, "OGAFCJBHMFK", 8)],
        "BAJPKFPIKHB": [(1, "OFEGPBBHBMC", 11, "MHJLCENIECM"), (2, "AKPKHNCJDHE", 13), (3, "GDHPGKNOLIO", 13), (4, "OKCMCNILCBL", 13)],
        "BHCGDOPNLAC": [(1, "PIDDPDLIGJP", 11, "CJCONPEJOLP"), (2, "GAOIGFOJPAL", 8), (3, "DPKEOMCGKGJ", 5), (4, "IGLEKNPOPEH", 2), (5, "ACJPGKABGMG", 9), (6, "JCGAOHPJDCK", 11, "EOJMIMOFFJD")],
        "BMLMDIHIKOI": [(1, "PJNEFKEEFFI", 13), (2, "EPEHBMAPDKF", 5), (3, "JKDPPAJEGLC", 11, "AIMFEGFEKBM", 3)],
        "BPDHFLCPOLN": [(1, "IDNEFEOPGIF", 5), (2, "HAKMLEADCGE", 8), (3, "IBBCEKAHMID", 5), (4, "FBGMDCJLMGG", 2)],
        "CCFANLIJFIN": [(1, "KFAGOCNBNJO", 13), (2, "CKCAHFGMLGE", 13)],
        "CJCONPEJOLP": [(1, "KNGEOKPPMFL", 9), (2, "HMEBLIODHEO", 14, "GKHIPJFCCNI"), (3, "GBMPAEIHFGN", 11, "BHCGDOPNLAC", 3)],
        "DBPGGHECCFD": [(1, "NBIPDAIMBJN", 14, "KLEHHINDFNA"), (2, "ALFNFJMAKCC", 5)],
        "DEHIKKOIEGD": [(1, "MHOFNBLGEOL", 11, "DBPGGHECCFD", 3)],
        "DFEENNHEIMD": [(1, "LBBAKJINPAI", 14, "OJBGMIOAJFN", 3), (2, "AIFLKMEKNGF", 11, "KCPLKJFFGDK"), (3, "ANEFJEAPIDJ", 11, "LAAIHPOLBPA", 3)],
        "DGPLHCMEGEA": [(1, "x", 2), (2, "y", 2), (3, "z", 2)],
        "EOJMIMOFFJD": [(1, "NHJNFPKBBLI", 5), (2, "LGALHNNDGNE", 5), (3, "GPGDDPJHNIO", 5)],
        "FEIGJAGLKLM": [(1, "OHNPJGGODHN", 12), (2, "CGGIELDGBKN", 11, "PLPOJKGPFDL"), (3, "GFOFGGJNHLG", 13)],
        "HEEMHLGIDKJ": [(1, "KNGEOKPPMFL", 9), (2, "DHOBGKEJLHA", 11, "DFEENNHEIMD", 3)],
        "HMBEHFKBDAB": [(1, "BNDLDFLHGIF", 9), (2, "KPFLJODODGH", 9)],
        "HOOHOMMBFAN": [(1, "KNGEOKPPMFL", 9), (2, "KAMACHPLGJK", 11, "JOAHJFNEHPD", 3), (3, "AIFLKMEKNGF", 11, "KCPLKJFFGDK"), (4, "PJPDNMOANLB", 11, "LAAIHPOLBPA", 3)],
        "IFEAJLCOKOI": [(1, "KFAGOCNBNJO", 13), (2, "OMONJPHHAKG", 13), (3, "DCOAIEBIMCA", 13)],
        "IGPHAEPCICJ": [(1, "KFAGOCNBNJO", 13), (2, "HICOIJICPCF", 13)],
        "JCPEKHFBFNI": [(1, "DNLFAAFEGJA", 13), (2, "PJGJAKHIEKH", 13), (3, "KFAGOCNBNJO", 13), (4, "EFPMKOMIDCE", 13), (5, "GFAHIBOCHML", 13)],
        "JFKPPNACDCI": [(1, "FDMALNPFPOE", 14, "GPBIKBKCCKI"), (2, "FHCAGDALMKK", 11, "PICNPIBCNGN", 3)],
        "JGKAPCGCLMH": [(1, "BNDLDFLHGIF", 9), (2, "KPFLJODODGH", 5)],
        "JIGKKOKBLCK": [(1, "PEMPBHDIKGF", 11, "PDGNDCNOJCC"), (2, "AKPMILKFPOH", 11, "FEIGJAGLKLM"), (3, "EPEIENDDIIC", 11, "LKNGAKLACGK"), (4, "DBEGJEKNEGH", 12)],
        "JOAHJFNEHPD": [(1, "OFACGADHIII", 14, "LCIPBALGMFC")],
        "KAFGHEBAPBF": [(1, "x", 2), (2, "y", 2), (3, "z", 2), (4, "w", 2)],
        "KCPLKJFFGDK": [(1, "KNGEOKPPMFL", 9), (2, "ECBADLAPEHK", 14, "OHAAMABDKEN"), (3, "ECBCNPHGEJE", 11, "CJCONPEJOLP"), (4, "DKOBGNGNAFC", 11, "CJCONPEJOLP"), (5, "BFDKKODDJJB", 14, "NKLPCICJPND")],
        "KDGJNNIKPPM": [(1, "IIFBDPJCEJF", 11, "PJEMCNKALKH", 3), (2, "DBKHFBDLIBD", 11, "JGKAPCGCLMH", 3), (3, "OOJPKCBHBIK", 11, "LJGAIGGDGHI", 3), (4, "MDNAEBNFMNP", 11, "HMBEHFKBDAB", 3), (5, "JPCNNLBJMMK", 11, "PHHNKBAKLLG", 3)],
        "LAAIHPOLBPA": [(1, "KNGEOKPPMFL", 9), (2, "HMEBLIODHEO", 14, "JOBLHFHJHJA"), (3, "FPPJJJBLBAJ", 11, "CJCONPEJOLP", 3)],
        "LBAKDLEBIIH": [(1, "FHCAGDALMKK", 11, "PICNPIBCNGN", 3)],
        "LBDNKHHGGNF": [(1, "LHPEHOEHFPE", 11, "DGPLHCMEGEA", 3)],
        "LBGPLOBJPBG": [(1, "KFAGOCNBNJO", 13), (2, "MFNGGEBIABA", 13), (3, "CNANOAEMNAA", 13), (4, "FDAAADBFKJN", 13)],
        "LDJIHDBAJHL": [(1, "MHOFNBLGEOL", 11, "HEEMHLGIDKJ", 3)],
        "LJGAIGGDGHI": [(1, "BNDLDFLHGIF", 9), (2, "KPFLJODODGH", 2)],
        "LKNGAKLACGK": [(1, "NIFEGMOKGOF", 11, "CCFANLIJFIN", 3), (2, "FMJGBBFLFNJ", 11, "IGPHAEPCICJ", 3), (3, "EGNIKKLHKPD", 11, "IFEAJLCOKOI", 3), (4, "EDDDGKPDMFP", 11, "OIJPJIMHPAH", 3), (5, "DNMBGKBGAAI", 11, "LBGPLOBJPBG", 3), (6, "NJEKMIEKPBG", 11, "PCOHLPBEODK", 3), (7, "LJMCAPLFFGN", 11, "APFBHDAOCKO", 3)],
        "MHJLCENIECM": [(1, "NMOHCFJIEMJ", 13), (2, "DBGBPGFHKHE", 13), (3, "BBONBGMNDKF", 13)],
        "MNGKNHENJOG": [(1, "JKDPPAJEGLC", 11, "AIMFEGFEKBM", 3), (2, "PMBOPIJFOHK", 11, "BMLMDIHIKOI", 3), (3, "OGNEOLLNECM", 11, "DEHIKKOIEGD"), (4, "JJBJCDCCJHA", 11, "HOOHOMMBFAN", 3), (5, "NIKNAKCKIFE", 11, "LBAKDLEBIIH"), (6, "KKDNGCDKELA", 11, "JFKPPNACDCI", 3), (7, "NEICOFKLAEE", 11, "KDGJNNIKPPM")],
        "NFEKCMOMHJJ": [(1, "EHIMODIEDDP", 11, "BPDHFLCPOLN", 3)],
        "NOHCBCKKJLK": [(1, "HDCMOBBMOHD", 5, "", 3)],
        "OIJPJIMHPAH": [(1, "KFAGOCNBNJO", 13), (2, "FMGKFIJCMDH", 13)],
        "OKBFAGMCOKP": [(1, "OFEGPBBHBMC", 11, "MHJLCENIECM")],
        "OMAFMFJKMPB": [(1, "OFEGPBBHBMC", 11, "MHJLCENIECM"), (2, "PKOHDMDBCEN", 2), (3, "OJENKLFCLFN", 13)],
        "PCOHLPBEODK": [(1, "KFAGOCNBNJO", 13), (2, "KBMICAIJLLH", 13)],
        "PDGNDCNOJCC": [(1, "LKHJCNHFMLM", 11, "JCPEKHFBFNI", 3)],
        "PHHNKBAKLLG": [(1, "BNDLDFLHGIF", 9), (2, "KPFLJODODGH", 11, "NOHCBCKKJLK")],
        "PICNPIBCNGN": [(1, "KNGEOKPPMFL", 9), (2, "HMEBLIODHEO", 14, "OHAAMABDKEN"), (3, "KPFLJODODGH", 11, "BHCGDOPNLAC")],
        "PJEMCNKALKH": [(1, "BNDLDFLHGIF", 9), (2, "KPFLJODODGH", 8)],
        "PLOLPKGFELA": [(1, "pos", 11, "DGPLHCMEGEA"), (2, "rot", 11, "KAFGHEBAPBF")],
        "PLPOJKGPFDL": [(1, "OOOPBBEBGOA", 13), (2, "ALNGNOKDJBK", 13), (3, "DADDINPLJDP", 13), (4, "PCMLBMFMHCI", 8), (5, "JLKLMFHFHFF", 13), (6, "IJNIBNCEDEC", 13), (7, "MOLCNOBCPIP", 2), (8, "GFKAKIJJHOE", 2), (9, "HPJFLNBDGNJ", 8)],
    }

    enums_raw: Dict[str, Dict[int, str]] = {
        "LeaveReason": {0: "NORMAL", 1: "OFFLINE", 2: "DROPMATCH", 3: "ALLJOINROOM", 4: "SOLOJOINROOM", 5: "KICKOUT"},
        "InviteChannelType": {0: "PLAYER", 1: "WORLD", 2: "GUILD"},
        "CreateFromType": {0: "NONE", 1: "OWNSELF", 2: "GROUP", 3: "RESERVATION"},
        "JoinFromType": {0: "NONE", 1: "GROUP"},
        "InviteeType": {0: "NONE", 1: "FRIEND", 2: "GUILD", 3: "MATCHGROUP", 4: "MATCHKILLER", 5: "MATCHCHICKEN", 6: "CHAMPIONSHIP", 7: "REVENGER", 8: "CUP", 9: "RESERVATION"},
        "RoomType": {0: "NONE", 1: "CASUAL", 2: "LEAGUE_NORMAL", 3: "LEAGUE_OFFICIAL", 4: "CHAMPIONSHIP", 5: "LEAGUE_ULTIMATE", 6: "LEAGUE_BATCH"},
        "Type": {0: "NONE", 1: "CASUAL", 2: "LEAGUE_NORMAL", 6: "LEAGUE_BATCH", 7: "WEREWOLVES", 8: "WORKSHOP", 9: "RUSHING_PETS"},
        "TabType": {0: "NONE", 1: "NORMAL", 2: "LEAGUE", 3: "WEREWOLVES", 4: "WORKSHOP", 5: "RUSHING_PETS"},
        "PlayerRole": {0: "NONE", 1: "MEMBER", 2: "SPECTATOR"},
        "DismissReason": {0: "NONE", 1: "NORMAL", 2: "OFFLINE", 3: "TIMEOUT", 4: "ADMIN"},
        "MatchMode": {0: "NONE", 1: "CASUAL", 2: "RANKING", 3: "ROOM", 4: "CHAMPIONSHIP", 5: "TRAINING", 6: "CSRANKING", 7: "CUP", 8: "UGC", 9: "PERIODIC", 10: "UGC_PLUS", 999: "COMMON"},
        "GameMode": {0: "NONE", 1: "BattleRoyale", 2: "SpeedRoyale", 3: "FateRoyale", 4: "ZombieSpeedRoyale", 7: "ZombieGround", 9: "Jankenpon", 11: "WinnerTakesAll", 12: "Purge", 13: "Reborn", 14: "HookBrick", 15: "CS", 16: "BigHead", 21: "PumpkinSnatch", 22: "ThrowingKnife", 23: "Training", 24: "TDM", 25: "Snowman", 26: "ArmsRace", 27: "BombMatch", 28: "Token", 29: "Escort", 30: "Reaper", 31: "AttackOnHead", 32: "Control", 33: "BankNote", 34: "TeamArmsRace", 35: "ADSpace", 36: "StrikeOut", 37: "Werewolves", 38: "Party", 39: "FourSymbols", 40: "TutorialBR", 41: "TutorialCS", 42: "ClanWar", 43: "FightClub", 44: "RushingPets", 45: "UGCParty", 46: "UGC", 48: "CombineWeapon", 49: "LoneWolfStrikeOut", 50: "Ludo", 51: "HappyFriday", 52: "CSHardCore", 53: "UGCCommon", 54: "PVP_MaxMode", 99: "PVP", 100: "PVE_MinMode", 101: "PVE_HYAKKI", 102: "PVE_SVZombie", 103: "PVE_MaxMode"},
        "GroupMode": {0: "SOLO", 1: "DUAL", 2: "TRIPLE", 3: "QUAD", 4: "PENTA", 5: "HEXA", 7: "OCTA", 11: "DOZEN"},
        "MsgType": {0: "DEFAULT", 1: "FAST", 2: "STICKY_SPEAKER", 3: "RESERVATION", 4: "INTERACTION"},
        "VipCardType": {0: "NONE", 1: "WEEKLY", 2: "MONTHLY", 3: "SVIP"},
        "GKHIPJFCCNI": {0: "Unknown", 1: "MatchGameTimeMs", 2: "PhaseEndTime", 3: "ATeamIndex", 4: "BTeamIndex", 5: "AllTeams", 6: "AllSurvivalTeamIndex", 7: "MatchCurPhaseIndex", 8: "MatchLastWinTeamIndex", 9: "MatchLastWinReason", 10: "AllPlayers", 11: "MatchCurRoundIndex", 12: "TeamPlayers", 13: "LevelObjects", 14: "IsInvalidMatch", 15: "PhaseStartTime", 16: "GetMapCenterPos", 1001: "ArrayLength", 1002: "GetArrayElementByIndex", 1003: "Compare", 1004: "Arithmetic", 2001: "EventParamByIndex", 2002: "MechanismBoolParam", 2003: "MechanismIntParam", 2004: "MechanismFloatParam", 2005: "GRIParamByIndex", 2006: "GRIParamByName", 2007: "ConstBool", 2008: "ConstInt", 2009: "ConstFloat", 2010: "ConstString", 2011: "ConstVector3", 2050: "Iterator", 3001: "SpawnPosByID", 3002: "SpawnPosByRandomID", 3003: "EntityPRIByName", 3004: "IsCanTriggerEnterActionByPriority", 3005: "IsCheckPointCanTrigger", 3006: "IsCheckPointAllFinished", 20001: "FilterPlayers", 20004: "PlayerPRIByIndex", 20005: "PlayerHostTeam", 20006: "PlayerCheckPointID", 20007: "GetPlayerBornPos", 20008: "GetCheckPointPos", 20009: "GetTeamateNearPos", 40002: "GetTeamByTeamIndex", 40003: "GetTeamByTeamEntityID", 40004: "TeamPRIByIndex", 40005: "TeamScore"},
        "JOBLHFHJHJA": {0: "Unknown", 1: "MatchSwitch2Phase", 2: "SetGRIParamByIndex", 3: "SetGRIParamByName", 4: "ChangeHudState", 5: "SetMatchCanMove", 6: "DelLevelObject", 7: "AddLevelObject", 8: "EnableUGCSpawnFence", 9: "SetPRIParamByIndex", 10: "SetPRIParamByName", 11: "GenerateRoundResult", 12: "OpenSafeZone", 13: "CloseSafeZone", 14: "ShrinkSafeZone", 20001: "PlayerAddScore", 20002: "PlayerTeleport", 20003: "PlayerSetScore", 20004: "PlayerChangeHudState", 20005: "PlayerChangeGodState", 20006: "PlayerEnterKillZone", 20007: "PlayerUpdateAndCheckTriggerPriorityModule", 20008: "PlayerUpdateCheckPointModule", 20009: "SetRevivePosition", 20010: "BeginPendingRevive", 20011: "MsgNotify", 40001: "TeamAddScore", 40002: "TeamSetScore", 40003: "TeamScoreSync", 40004: "TeamRank1ToWin"},
        "LCIPBALGMFC": {0: "Unknown", 1: "OnMatchStart", 2: "OnMatchLoop", 3: "OnMatchEnd", 4: "OnRoundStart", 5: "OnRoundEnd", 6: "OnSwitchFaction", 7: "OnPhaseStart", 8: "OnPhaseEnd", 9: "OnCustomizeGRIChange", 10: "OnGRIParamChange", 11: "OnUserQuit", 10001: "OnPlayerRoundScoreChange", 10002: "OnTeamRoundScoreChange", 10003: "OnEntityCustomizePRIChange", 10004: "OnEntityPRIChange", 20001: "OnMatchAIArriveStronghold", 20002: "OnMatchAIKillByPlayer", 20003: "OnPlayerDead", 20004: "OnPlayerAssist", 20005: "OnPlayerDamage", 20006: "OnPlayerKill", 20007: "OnPlayerAdd", 20008: "OnPlayerRevive", 40001: "OnRemoveTeam", 40002: "OnAddTeam", 40003: "OnTeamAllMemberDead"},
        "NKLPCICJPND": {0: "Unknown", 1: "AlwaysTrue", 2: "Less", 3: "LessEqual", 4: "GreaterEqual", 5: "Greater", 6: "Equal", 7: "NotEqual", 8: "And", 9: "Or"},
        "OHAAMABDKEN": {0: "Unknown", 1: "Bool", 2: "Int", 3: "Float", 4: "String", 5: "Vector3", 6: "IntArray"},
        "OJBGMIOAJFN": {0: "Unknown", 1: "OnPlayerEnter", 2: "OnPlayerExit", 3: "OnPlayerEnterUpdatePriorityModule", 4: "OnPlayerExitUpdatePriorityModule"},
        "GPBIKBKCCKI": {0: "Unknown", 1: "Player", 2: "Team"},
        "KLEHHINDFNA": {0: "Phase", 1: "Round"},
        "OPNCEEBBMJH": LEGACY_RUDP_CMD_NAMES,
    }
    enums_raw["COW.InviteeType"] = enums_raw["InviteeType"]
    enums_raw["COW.GameMode"] = enums_raw["GameMode"]
    enums_raw["COW.TabType"] = enums_raw["TabType"]
    enums_raw["SimpleJSON.Type"] = enums_raw["Type"]

    messages = {}
    for mname, flist in msgs_raw.items():
        fdict = {}
        for spec in flist:
            fn, fname, ftype = spec[0], spec[1], spec[2]
            entry: Dict[str, Any] = {"name": fname, "type": ftype}
            if len(spec) >= 4 and spec[3]:
                entry["type_name"] = spec[3]
            if len(spec) >= 5 and spec[4]:
                entry["label"] = spec[4]
            fdict[fn] = entry
        messages[mname] = {"fields": fdict}
    return {"messages": messages, "enums": enums_raw}


FF_SCHEMA = _build_ff_schema()
TOP_LEVEL_SCHEMAS = (
    "MajorLogin", "StartMatch", "MatchmakingStartReq", "MatchmakingGroupStartReq",
    "MatchmakingSussNtf", "MatchmakingStartNtf", "MatchPrepareInfo", "AccountMatchInfo",
    "GroupCreateReq", "GroupJoinReq", "GroupInfo", "GroupChangeReq", "GroupStartReq",
    "RoomCreateReq", "RoomJoinReq", "RoomInfo", "RoomListRes", "TextMsgReq",
    "PresenceListRes", "AccountLevelUpInfo", "SecReportFlowReq", "MNGKNHENJOG",
)

_WT_COMPAT = {
    "varint": {3, 4, 5, 8, 13, 14, 17, 18},
    "string": {9, 11, 12},
    "bytes": {9, 11, 12},
    "length_delimited": {9, 11, 12},
    "fixed32": {2, 7, 15},
    "fixed64": {1, 6, 16},
}
_PACKED_VARINT_TYPES = {3, 4, 5, 8, 13, 14, 17, 18}
_PACKED_FIXED32_TYPES = {2, 7, 15}
_PACKED_FIXED64_TYPES = {1, 6, 16}


# -----------------------------------------------------------------------------
# SMALL HELPERS
# -----------------------------------------------------------------------------
def ts_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def fmt_ts(ts) -> str:
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    except Exception:
        return "-"


def human_size(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.2f} {u}"
        n /= 1024
    return f"{n:.2f} PB"


def human_dur(sec: float) -> str:
    sec = max(float(sec), 0.0)
    if sec < 60:
        return f"{sec:.1f}s"
    m, s = divmod(int(sec), 60)
    if m < 60:
        return f"{m}m {s:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h {m:02d}m {s:02d}s"


def hex_dump(data: bytes, width=16):
    out = []
    if not data:
        return ["<empty>"]
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"    {i:04x}  {hex_part:<{width * 3}}  {ascii_part}")
    return out


def sanitize_hex(s: str) -> Tuple[bool, str]:
    s = s.replace("\n", "").replace("\r", "")
    if not HEX_PATTERN.match(s):
        return False, ""
    s = re.sub(r'\s+', '', s)
    if len(s) % 2 != 0:
        return False, ""
    return True, s


def seq_diff(a: int, b: int) -> int:
    return ((a - b + 0x80000000) & 0xFFFFFFFF) - 0x80000000


def fmt_ep(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except Exception:
        return False


def shannon_entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())


_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")


def ascii_strings(data: bytes, maxn: int = 24) -> List[str]:
    out: List[str] = []
    for m in _ASCII_RE.finditer(data[:8192]):
        s = m.group().decode("ascii", "replace")[:120]
        if s not in out:
            out.append(s)
        if len(out) >= maxn:
            break
    return out


def flatten(obj, prefix="", out=None, limit=4000):
    if out is None:
        out = []
    if len(out) >= limit:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            flatten(v, f"{prefix}.{k}" if prefix else str(k), out, limit)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            flatten(v, f"{prefix}[{i}]", out, limit)
    else:
        out.append((prefix, obj))
    return out


class Forms:
    __slots__ = ("raw", "_c")

    def __init__(self, raw: bytes):
        self.raw = raw
        self._c: Dict[str, str] = {}

    def get(self, kind: str) -> str:
        v = self._c.get(kind)
        if v is None:
            raw = self.raw
            if kind == "hex":
                v = raw.hex()
            elif kind == "base64":
                v = base64.b64encode(raw).decode("ascii")
            elif kind == "u":
                v = json.dumps(raw.decode("latin-1"))
            elif kind == "x":
                v = "".join("\\x%02x" % b for b in raw)
            else:
                v = ""
            self._c[kind] = v
        return v


# -----------------------------------------------------------------------------
# PROTOBUF PARSER (with proto3 packed repeated + ProtoReq support)
# -----------------------------------------------------------------------------
class FixedBitsValue:
    def __init__(self, bit_value: int, bits: int):
        if bits not in (32, 64):
            raise ValueError(f"Not Supported: {bits} bits")
        self._bits = bits
        nbytes = bits // 8
        self._unsigned_int_value = bit_value & ((1 << bits) - 1)
        raw = self._unsigned_int_value.to_bytes(nbytes, "little")
        self._signed_int_value = int.from_bytes(raw, "little", signed=True)
        if bits == 64:
            self._value_type = "double"
            self._value = struct.unpack("<d", raw)[0]
        else:
            self._value_type = "float"
            self._value = struct.unpack("<f", raw)[0]
        self._is_unsigned = self._signed_int_value != self._unsigned_int_value

    @property
    def signed_int(self): return self._signed_int_value
    @property
    def unsigned_int(self): return self._unsigned_int_value
    @property
    def value(self): return self._value

    def to_dict(self):
        v = self._value
        if not math.isfinite(v):
            v = str(v)
        d = {"value": v, "signed_int": self.signed_int, "value_type": self._value_type}
        if self._is_unsigned:
            d["unsigned_int"] = self.unsigned_int
        return d


@dataclass
class ParsedResult:
    field_num: int
    wire_type: str
    data: Any
    raw: Optional[bytes] = None

    def to_dict(self):
        data_out = self.data.to_dict() if hasattr(self.data, "to_dict") else self.data
        return {"field": self.field_num, "wire_type": self.wire_type, "data": data_out}


@dataclass
class ParsedResults:
    results: List[ParsedResult] = dc_field(default_factory=list)
    remain_data: Optional[str] = None

    @property
    def has_results(self): return len(self.results) > 0

    def to_dict(self):
        d = {"results": [r.to_dict() for r in self.results]}
        if self.remain_data:
            d["remain_data"] = self.remain_data
        return d


def _read_varint(data, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    n = len(data)
    while True:
        if pos >= n:
            raise ValueError("truncated varint")
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")


def _looks_like_text(b: bytes) -> Optional[str]:
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not s:
        return s
    if ord(s[0]) < 0x20:
        return None
    for c in s:
        if not (c.isprintable() or c in "\t\r\n"):
            return None
    return s


_WORDLIKE = re.compile(r"[A-Za-z0-9 _\-./:,;=@+%]+")


class Parser:
    def __init__(self, nested_depth=0, strict=False):
        self._nested_depth = nested_depth
        self._is_strict = strict

    def _try_nested(self, chunk: bytes) -> Optional[ParsedResults]:
        if self._nested_depth >= MAX_PB_DEPTH:
            return None
        sub = Parser(self._nested_depth + 1, True)
        results, _pos, error = sub._parse_message(chunk)
        if not error and results:
            return ParsedResults(results=results)
        return None

    def _make_length_delimited(self, fn: int, chunk: bytes) -> ParsedResult:
        if not chunk:
            return ParsedResult(fn, "string", "", raw=b"")
        text = _looks_like_text(chunk)
        if text is not None:
            if _WORDLIKE.fullmatch(text):
                return ParsedResult(fn, "string", text, raw=chunk)
            if any(ord(c) > 127 for c in text):
                return ParsedResult(fn, "string", text, raw=chunk)
        nested = self._try_nested(chunk)
        if nested is not None:
            return ParsedResult(fn, "length_delimited", nested, raw=chunk)
        if text is not None:
            return ParsedResult(fn, "string", text, raw=chunk)
        return ParsedResult(fn, "bytes", chunk.hex(), raw=chunk)

    def _parse_message(self, data) -> Tuple[List[ParsedResult], int, bool]:
        results: List[ParsedResult] = []
        pos = 0
        n = len(data)
        error = False
        while pos < n:
            start = pos
            try:
                tag, pos = _read_varint(data, pos)
                wt = tag & 7
                fn = tag >> 3
                if fn == 0 or fn > 536870911:
                    raise ValueError("bad field number")
                if wt == 0:
                    v, pos = _read_varint(data, pos)
                    results.append(ParsedResult(fn, "varint", v))
                elif wt == 1:
                    if pos + 8 > n:
                        raise ValueError("truncated fixed64")
                    iv = int.from_bytes(data[pos:pos + 8], "little")
                    pos += 8
                    results.append(ParsedResult(fn, "fixed64", FixedBitsValue(iv, 64)))
                elif wt == 5:
                    if pos + 4 > n:
                        raise ValueError("truncated fixed32")
                    iv = int.from_bytes(data[pos:pos + 4], "little")
                    pos += 4
                    results.append(ParsedResult(fn, "fixed32", FixedBitsValue(iv, 32)))
                elif wt == 2:
                    ln, pos = _read_varint(data, pos)
                    if pos + ln > n:
                        raise ValueError("truncated length-delimited")
                    chunk = bytes(data[pos:pos + ln])
                    pos += ln
                    results.append(self._make_length_delimited(fn, chunk))
                else:
                    raise ValueError("unsupported wire type")
            except ValueError:
                error = True
                pos = start
                break
        return results, pos, error

    def parse_bytes(self, data: bytes) -> ParsedResults:
        results, pos, error = self._parse_message(data)
        pr = ParsedResults(results=results)
        if error and pos < len(data):
            pr.remain_data = bytes(data[pos:]).hex()
        return pr

    def parse(self, hex_string: str) -> ParsedResults:
        valid, clean_hex = sanitize_hex(hex_string)
        if not valid:
            return ParsedResults([])
        try:
            return self.parse_bytes(bytes.fromhex(clean_hex))
        except ValueError:
            return ParsedResults([])


def aes_decrypt_static(data) -> Optional[bytes]:
    if not HAS_AES or not data:
        return None
    try:
        if isinstance(data, str):
            data = bytes.fromhex(data)
        if len(data) == 0 or len(data) % 16 != 0:
            return None
        cipher = AES.new(STATIC_KEY, AES.MODE_CBC, STATIC_IV)
        return unpad(cipher.decrypt(bytes(data)), AES.block_size)
    except Exception:
        return None


def _plausible(res: ParsedResults, body_len: int, allow_partial: bool = False) -> bool:
    if not res.has_results:
        return False
    for r in res.results:
        if r.field_num > MAX_PLAUSIBLE_FIELD:
            return False
    if res.remain_data:
        if not allow_partial:
            return False
        covered = 1.0 - (len(res.remain_data) / 2.0) / max(body_len, 1)
        return covered >= 0.8
    return True


def _put(result: OrderedDict, key: str, val, force_list=False):
    if isinstance(val, list) and force_list:
        if key not in result:
            result[key] = list(val)
        elif isinstance(result[key], list):
            result[key].extend(val)
        else:
            result[key] = [result[key]] + list(val)
        return
    if key not in result:
        result[key] = [val] if force_list else val
    elif isinstance(result[key], list):
        result[key].append(val)
    else:
        result[key] = [result[key], val]


def _plain(item: ParsedResult):
    return item.data.to_dict() if hasattr(item.data, "to_dict") else item.data


def _lookup_enum(tname: str, val: int):
    enums = FF_SCHEMA.get("enums", {})
    emap = enums.get(tname) or enums.get(tname.split(".")[-1], {})
    return emap.get(val, f"UNKNOWN_{val}")


def _can_unpack_packed(raw: Optional[bytes], ftype: int) -> bool:
    if raw is None:
        return False
    if not raw:
        return True
    if ftype in _PACKED_VARINT_TYPES:
        pos = 0
        n = len(raw)
        try:
            while pos < n:
                _, pos = _read_varint(raw, pos)
            return True
        except ValueError:
            return False
    if ftype in _PACKED_FIXED32_TYPES:
        return len(raw) % 4 == 0
    if ftype in _PACKED_FIXED64_TYPES:
        return len(raw) % 8 == 0
    return False


def _unpack_packed_repeated(raw: bytes, ftype: int, fdef: dict) -> Optional[List[Any]]:
    if not raw:
        return []
    out: List[Any] = []
    if ftype in _PACKED_VARINT_TYPES:
        pos = 0
        n = len(raw)
        while pos < n:
            v, pos = _read_varint(raw, pos)
            if ftype == 8:
                out.append(bool(v))
            elif ftype == 14:
                out.append(_lookup_enum(fdef.get("type_name", ""), v))
            elif ftype == 5:
                v &= 0xFFFFFFFF
                out.append(v - (1 << 32) if v >= (1 << 31) else v)
            elif ftype == 3:
                out.append(v - (1 << 64) if v >= (1 << 63) else v)
            elif ftype in (17, 18):
                out.append((v >> 1) ^ -(v & 1))
            else:
                out.append(v)
        return out
    if ftype in _PACKED_FIXED32_TYPES and len(raw) % 4 == 0:
        fmt = "<f" if ftype == 2 else ("<I" if ftype == 7 else "<i")
        for (val,) in struct.iter_unpack(fmt, raw):
            out.append(val if (ftype != 2 or math.isfinite(val)) else str(val))
        return out
    if ftype in _PACKED_FIXED64_TYPES and len(raw) % 8 == 0:
        fmt = "<d" if ftype == 1 else ("<Q" if ftype == 6 else "<q")
        for (val,) in struct.iter_unpack(fmt, raw):
            out.append(val if (ftype != 1 or math.isfinite(val)) else str(val))
        return out
    return None


def _convert_item(item: ParsedResult, fdef: dict, depth: int):
    ftype = fdef.get("type", 0)
    wt = item.wire_type

    if wt == "varint":
        v = item.data
        if ftype == 8:
            return bool(v)
        if ftype == 14:
            return _lookup_enum(fdef.get("type_name", ""), v)
        if ftype == 5:
            v &= 0xFFFFFFFF
            return v - (1 << 32) if v >= (1 << 31) else v
        if ftype == 3:
            return v - (1 << 64) if v >= (1 << 63) else v
        if ftype in (17, 18):
            return (v >> 1) ^ -(v & 1)
        return v

    if wt in ("string", "bytes", "length_delimited"):
        raw = item.raw if item.raw is not None else b""
        if fdef.get("label") == 3 and ftype in (_PACKED_VARINT_TYPES | _PACKED_FIXED32_TYPES | _PACKED_FIXED64_TYPES):
            unpacked = _unpack_packed_repeated(raw, ftype, fdef)
            if unpacked is not None:
                return unpacked
        if ftype == 9:
            return raw.decode("utf-8", "replace")
        if ftype == 12:
            return raw.hex()
        if ftype == 11:
            ntype = fdef.get("type_name", "").split(".")[-1]
            ndef = FF_SCHEMA["messages"].get(ntype)
            sub = item.data if isinstance(item.data, ParsedResults) else Parser(depth + 1, False).parse_bytes(raw)
            if ndef:
                return _rename_fields(sub, ndef, depth + 1)
            return sub.to_dict()
        return _plain(item)

    if wt.startswith("fixed"):
        d = item.data
        if isinstance(d, FixedBitsValue):
            if ftype in (6, 7):
                return d.unsigned_int
            if ftype in (15, 16):
                return d.signed_int
            return d.value if math.isfinite(d.value) else str(d.value)
        return str(d)

    return _plain(item)


def _rename_fields(parsed_results: ParsedResults, msg_def: dict, depth=0) -> OrderedDict:
    if depth > 12:
        return OrderedDict([("_max_depth_reached", True)])
    fields = msg_def.get("fields", {})
    result = OrderedDict()
    for item in parsed_results.results:
        fn = item.field_num
        fdef = fields.get(fn)
        if not fdef:
            _put(result, f"unknown_f{fn}", _plain(item))
            continue
        try:
            val = _convert_item(item, fdef, depth)
        except Exception:
            val = _plain(item)
        _put(result, fdef["name"], val, force_list=(fdef.get("label") == 3))
    return result


def _score_schema(res: ParsedResults, msg_def: dict, depth: int = 0) -> Tuple[int, int, int]:
    fields = msg_def.get("fields", {})
    known = unknown = mismatch = 0
    for item in res.results:
        fdef = fields.get(item.field_num)
        if not fdef:
            unknown += 1
            continue
        ftype = fdef.get("type")
        is_packed = (
            fdef.get("label") == 3
            and item.wire_type in ("string", "bytes", "length_delimited")
            and ftype in (_PACKED_VARINT_TYPES | _PACKED_FIXED32_TYPES | _PACKED_FIXED64_TYPES)
        )
        if is_packed:
            if _can_unpack_packed(item.raw, ftype):
                known += 1
            else:
                mismatch += 1
            continue
        if ftype not in _WT_COMPAT.get(item.wire_type, ()):
            mismatch += 1
            continue
        known += 1
        if ftype == 11 and depth < 6:
            ndef = FF_SCHEMA["messages"].get(fdef.get("type_name", "").split(".")[-1])
            if ndef and item.raw is not None:
                sub = item.data if isinstance(item.data, ParsedResults) else Parser(depth + 1, True).parse_bytes(item.raw)
                if sub.remain_data:
                    mismatch += 1
                    continue
                k, u, m = _score_schema(sub, ndef, depth + 1)
                known += k
                unknown += u
                mismatch += m
    return known, unknown, mismatch


def _detect_from_parsed(res: ParsedResults, candidates: Optional[List[str]] = None) -> Tuple[Optional[str], int]:
    best_name, best_key = None, (-1, -1)
    search_list = candidates if candidates else TOP_LEVEL_SCHEMAS
    min_known = 1 if candidates else 3
    for name in search_list:
        msg_def = FF_SCHEMA["messages"].get(name)
        if not msg_def:
            continue
        try:
            known, unknown, mismatch = _score_schema(res, msg_def)
        except Exception:
            continue
        total = known + unknown
        ratio_ok = total > 0 and (known / total) >= MIN_SCHEMA_KNOWN_RATIO
        if known >= min_known and mismatch == 0 and unknown <= known and ratio_ok:
            score_key = (known, -unknown)
            if score_key > best_key:
                best_name, best_key = name, score_key
    return best_name, max(best_key[0], 0)


def decode_parsed(res: ParsedResults, body_len: int, msg_name_hint: Optional[str] = None,
                  require_clean: bool = False,
                  candidate_schemas: Optional[List[str]] = None) -> Tuple[Optional[Any], Optional[str], int]:
    if not res.has_results:
        return None, None, 0
    if require_clean and (res.remain_data or body_len < 2):
        return None, None, 0
    name, score = (msg_name_hint, 0) if msg_name_hint in FF_SCHEMA["messages"] else (None, 0)
    if name is None and not res.remain_data:
        if candidate_schemas:
            name, score = _detect_from_parsed(res, candidate_schemas)
        if name is None:
            name, score = _detect_from_parsed(res, None)
    if name:
        return _rename_fields(res, FF_SCHEMA["messages"][name]), name, score
    return res.to_dict(), None, 0


def _thunderff_decode_startmatch(protobuf_bytes: bytes) -> Optional[Dict]:
    if not HAS_THUNDERFF_PB2:
        return None
    try:
        m = thunderFF_pb2.StartMatch()
        m.ParseFromString(protobuf_bytes)
        out = {}
        if hasattr(m, "main"):
            main = m.main
            if hasattr(main, "region_list"):
                out["main.region_list"] = [{"region": str(r.region)} for r in main.region_list]
            if hasattr(main, "client_version"):
                out["main.client_version.remote_version"] = str(main.client_version.remote_version)
        return out
    except Exception:
        return None


# -----------------------------------------------------------------------------
# CAPTURE FILE READER (pcap / pcapng / .gz)
# -----------------------------------------------------------------------------
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False), b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True), b"\xa1\xb2\x3c\x4d": (">", True),
}


class PcapSource:
    def __init__(self, path: str):
        self.path = path
        self.size = os.path.getsize(path)
        self.pos = 0
        self.truncated = False
        self.corrupt = False
        self.format = "?"

    def __iter__(self):
        f = open(self.path, "rb")
        try:
            magic = f.read(4)
            if magic[:2] == b"\x1f\x8b":
                f.close()
                f = gzip.open(self.path, "rb")
                self.size = 0
                magic = f.read(4)
            if magic in PCAP_MAGICS:
                self.format = "pcap"
                yield from self._iter_pcap(f, magic)
            elif magic == b"\x0a\x0d\x0d\x0a":
                self.format = "pcapng"
                yield from self._iter_pcapng(f)
            else:
                raise ValueError(f"not a pcap/pcapng file (magic={magic.hex()})")
        finally:
            try:
                f.close()
            except Exception:
                pass

    def _iter_pcap(self, f, magic):
        endian, nano = PCAP_MAGICS[magic]
        hdr = f.read(20)
        if len(hdr) < 20:
            raise ValueError("truncated pcap header")
        _maj, _min, _tz, _sig, _snap, network = struct.unpack(endian + "HHiIII", hdr)
        linktype = network & 0x0FFFFFFF
        div = 1e9 if nano else 1e6
        rec = struct.Struct(endian + "IIII")
        self.pos = 24
        while True:
            h = f.read(16)
            if not h:
                break
            if len(h) < 16:
                self.truncated = True
                break
            sec, frac, incl, _orig = rec.unpack(h)
            if incl > MAX_CAPLEN:
                self.corrupt = True
                break
            data = f.read(incl)
            if len(data) < incl:
                self.truncated = True
                break
            self.pos += 16 + incl
            yield sec + frac / div, linktype, data

    def _iter_pcapng(self, f):
        rest = f.read(8)
        if len(rest) < 8:
            raise ValueError("truncated pcapng header")
        endian = self._pcapng_endian(rest[4:8])
        blen = struct.unpack(endian + "I", rest[0:4])[0]
        if blen < 12 or blen > MAX_BLOCK_LEN:
            raise ValueError("bad pcapng section header")
        f.read(blen - 12)
        self.pos = blen
        interfaces: List[Tuple[int, float]] = []
        last_ts = 0.0
        while True:
            h = f.read(8)
            if not h:
                break
            if len(h) < 8:
                self.truncated = True
                break
            btype = struct.unpack(endian + "I", h[0:4])[0]
            if h[0:4] == b"\x0a\x0d\x0d\x0a":
                bom = f.read(4)
                if len(bom) < 4:
                    self.truncated = True
                    break
                try:
                    endian = self._pcapng_endian(bom)
                except ValueError:
                    self.corrupt = True
                    break
                blen = struct.unpack(endian + "I", h[4:8])[0]
                if blen < 12 or blen > MAX_BLOCK_LEN:
                    self.corrupt = True
                    break
                f.read(blen - 12)
                self.pos += blen
                interfaces = []
                continue
            blen = struct.unpack(endian + "I", h[4:8])[0]
            if blen < 12 or blen % 4 or blen > MAX_BLOCK_LEN:
                self.corrupt = True
                break
            body = f.read(blen - 8)
            if len(body) < blen - 8:
                self.truncated = True
                break
            self.pos += blen
            plen = blen - 12
            if btype == 1 and plen >= 8:
                linktype, _res, _snap = struct.unpack_from(endian + "HHI", body, 0)
                tsdiv = 1e6
                o = 8
                while o + 4 <= plen:
                    code, ol = struct.unpack_from(endian + "HH", body, o)
                    o += 4
                    if code == 0:
                        break
                    if code == 9 and ol >= 1 and o < plen:
                        v = body[o]
                        tsdiv = float(2 ** (v & 0x7F)) if (v & 0x80) else float(10 ** v)
                    o += (ol + 3) & ~3
                interfaces.append((linktype, tsdiv))
            elif btype == 6 and plen >= 20:
                ifid, th, tl, cap, _orig = struct.unpack_from(endian + "IIIII", body, 0)
                data = body[20:20 + cap]
                if len(data) < cap or ifid >= len(interfaces):
                    continue
                linktype, tsdiv = interfaces[ifid]
                last_ts = ((th << 32) | tl) / tsdiv
                yield last_ts, linktype, bytes(data)
            elif btype == 3 and plen >= 4 and interfaces:
                orig = struct.unpack_from(endian + "I", body, 0)[0]
                data = body[4:plen][:orig]
                yield last_ts, interfaces[0][0], bytes(data)

    @staticmethod
    def _pcapng_endian(bom: bytes) -> str:
        if bom == b"\x4d\x3c\x2b\x1a":
            return "<"
        if bom == b"\x1a\x2b\x3c\x4d":
            return ">"
        raise ValueError("bad pcapng byte-order magic")


# -----------------------------------------------------------------------------
# PACKET DECODING (link / IP / TCP / UDP / DNS / TLS / FF / HTTP)
# -----------------------------------------------------------------------------
SUPPORTED_LINKTYPES = (0, 1, 12, 14, 101, 108, 113, 228, 229, 276)


def strip_link(linktype: int, data: bytes) -> Optional[bytes]:
    n = len(data)
    if linktype == 1:
        if n < 14:
            return None
        et = (data[12] << 8) | data[13]
        off = 14
        while et in (0x8100, 0x88A8, 0x9100) and n >= off + 4:
            et = (data[off + 2] << 8) | data[off + 3]
            off += 4
        return data[off:] if et in (0x0800, 0x86DD) else None
    if linktype in (101, 12, 14, 228, 229):
        return data if n else None
    if linktype in (0, 108):
        return data[4:] if n > 4 else None
    if linktype == 113:
        if n < 16:
            return None
        return data[16:] if ((data[14] << 8) | data[15]) in (0x0800, 0x86DD) else None
    if linktype == 276:
        if n < 20:
            return None
        return data[20:] if ((data[0] << 8) | data[1]) in (0x0800, 0x86DD) else None
    return None


def parse_ip(data: bytes):
    n = len(data)
    if n < 20:
        return None
    ver = data[0] >> 4
    if ver == 4:
        ihl = (data[0] & 0x0F) * 4
        if ihl < 20 or n < ihl:
            return None
        total = (data[2] << 8) | data[3]
        end = total if ihl <= total <= n else n
        ident = (data[4] << 8) | data[5]
        mf = bool(data[6] & 0x20)
        frag_off = ((data[6] & 0x1F) << 8) | data[7]
        return (4, socket.inet_ntoa(data[12:16]), socket.inet_ntoa(data[16:20]),
                data[9], data[ihl:end], False, ident, mf, frag_off)
    if ver == 6:
        if n < 40:
            return None
        plen = (data[4] << 8) | data[5]
        nh = data[6]
        src = socket.inet_ntop(socket.AF_INET6, data[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, data[24:40])
        off = 40
        v6_ident, v6_mf, v6_off8, has_frag = 0, False, 0, False
        while nh in (0, 43, 60, 44, 51):
            if nh == 44:
                if off + 8 > n:
                    return None
                frag_word = (data[off + 2] << 8) | data[off + 3]
                v6_off8 = frag_word >> 3
                v6_mf = bool(frag_word & 1)
                v6_ident = (data[off + 4] << 24) | (data[off + 5] << 16) | (data[off + 6] << 8) | data[off + 7]
                has_frag = True
                nh = data[off]
                off += 8
            elif nh == 51:
                if off + 2 > n:
                    return None
                nxt = data[off]
                off += (data[off + 1] + 2) * 4
                nh = nxt
            else:
                if off + 2 > n:
                    return None
                nxt = data[off]
                off += (data[off + 1] + 1) * 8
                nh = nxt
            if off > n:
                return None
        end = 40 + plen if plen and 40 + plen <= n else n
        return (6, src, dst, nh, data[off:end], has_frag, v6_ident, v6_mf, v6_off8)
    return None


def _dns_name(data: bytes, pos: int) -> Tuple[str, int]:
    labels = []
    end = None
    hops = 0
    n = len(data)
    while True:
        if pos >= n:
            raise ValueError("dns name overflow")
        ln = data[pos]
        if ln == 0:
            pos += 1
            break
        if ln & 0xC0 == 0xC0:
            if pos + 1 >= n:
                raise ValueError("dns pointer overflow")
            ptr = ((ln & 0x3F) << 8) | data[pos + 1]
            if end is None:
                end = pos + 2
            pos = ptr
            hops += 1
            if hops > 20:
                raise ValueError("dns pointer loop")
            continue
        pos += 1
        if pos + ln > n:
            raise ValueError("dns label overflow")
        labels.append(data[pos:pos + ln].decode("utf-8", "replace"))
        pos += ln
    return ".".join(labels), (end if end is not None else pos)


def parse_dns(payload: bytes) -> Optional[Dict]:
    if len(payload) < 12:
        return None
    try:
        _id, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", payload[:12])
        if qd > 16 or an > 256 or ((flags >> 11) & 0xF) > 5:
            return None
        pos = 12
        qname = ""
        qtype = 0
        for i in range(qd):
            name, pos = _dns_name(payload, pos)
            if pos + 4 > len(payload):
                return None
            t, _c = struct.unpack_from("!HH", payload, pos)
            pos += 4
            if i == 0:
                qname, qtype = name, t
        answers = []
        if flags >> 15:
            try:
                for _ in range(min(an, 20)):
                    _name, pos = _dns_name(payload, pos)
                    if pos + 10 > len(payload):
                        break
                    rtype, _rc, _ttl, rdlen = struct.unpack_from("!HHIH", payload, pos)
                    pos += 10
                    rdata = payload[pos:pos + rdlen]
                    pos += rdlen
                    if rtype == 1 and rdlen == 4:
                        answers.append(socket.inet_ntoa(rdata))
                    elif rtype == 28 and rdlen == 16:
                        answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
            except Exception:
                pass
        if qd == 0 and not (flags >> 15):
            return None
        return {"qr": flags >> 15, "qname": qname, "qtype": qtype, "answers": answers}
    except Exception:
        return None


_TLS_RE = re.compile(rb"[\x14-\x17]\x03[\x00-\x04]")


def is_tls_record(p: bytes) -> bool:
    if len(p) < 5:
        return False
    if not (p[0] in (20, 21, 22, 23) and p[1] == 0x03 and 0x00 <= p[2] <= 0x04):
        return False
    ln = (p[3] << 8) | p[4]
    return 0 < ln <= MAX_TLS_RECORD


def _tls_info(p: bytes) -> Optional[Dict]:
    if len(p) < 5:
        return None
    ct, ver, ln = p[0], (p[1] << 8) | p[2], (p[3] << 8) | p[4]
    names = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData"}
    i = {"type": names.get(ct, f"TLS-{ct}"), "version": f"0x{ver:04x}", "length": ln}
    if ct == 22 and len(p) > 5:
        hs = {1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket", 8: "EncryptedExtensions",
              11: "Certificate", 12: "ServerKeyExchange", 14: "ServerHelloDone",
              15: "CertificateVerify", 16: "ClientKeyExchange", 20: "Finished"}
        i["handshake"] = hs.get(p[5], f"Handshake-{p[5]}")
    return i


def extract_sni(p: bytes) -> Optional[str]:
    try:
        if len(p) < 44 or p[0] != 0x16 or p[5] != 0x01:
            return None
        idx = 43
        if idx >= len(p):
            return None
        idx += 1 + p[idx]
        if idx + 2 > len(p):
            return None
        idx += 2 + ((p[idx] << 8) | p[idx + 1])
        if idx >= len(p):
            return None
        idx += 1 + p[idx]
        if idx + 2 > len(p):
            return None
        ext_total_len = (p[idx] << 8) | p[idx + 1]
        idx += 2
        end_idx = min(idx + ext_total_len, len(p))
        while idx + 4 <= end_idx:
            ext_type = (p[idx] << 8) | p[idx + 1]
            ext_len = (p[idx + 2] << 8) | p[idx + 3]
            idx += 4
            if ext_type == 0 and idx + 5 <= len(p):
                nl = (p[idx + 3] << 8) | p[idx + 4]
                return p[idx + 5: idx + 5 + nl].decode("utf-8", "replace")
            idx += ext_len
    except Exception:
        pass
    return None


def parse_ff_packet(payload: bytes) -> Tuple[Optional[int], Optional[bytes], Dict]:
    if len(payload) < 6:
        return None, payload, {}
    try:
        msg_key = (payload[0] << 8) | payload[1]
        reserved = (payload[2] << 8) | payload[3]
        length = (payload[4] << 8) | payload[5]
        if reserved == 0:
            return msg_key, payload[6:], {"header": "ff", "declared_length": length}
    except Exception:
        pass
    return None, payload, {}


def ff_header_ok(buf, off: int = 0) -> bool:
    if len(buf) < off + 6:
        return False
    if buf[off + 2] != 0 or buf[off + 3] != 0:
        return False
    key = (buf[off] << 8) | buf[off + 1]
    declared = (buf[off + 4] << 8) | buf[off + 5]
    if key == 0:
        return declared == 0
    if key not in MSG_KEY_NAMES and declared > MAX_FF_UNKNOWN_LEN:
        return False
    return True


def identify_udp(payload: bytes, sport: int, dport: int) -> Optional[str]:
    ports = (sport, dport)
    n = len(payload)
    if 5353 in ports:
        return "mDNS"
    if 5355 in ports:
        return "LLMNR"
    if 123 in ports and n in (48, 68, 76, 90):
        return "NTP"
    if 67 in ports or 68 in ports:
        return "DHCP"
    if 1900 in ports:
        return "SSDP"
    if n >= 20 and payload[4:8] == b"\x21\x12\xa4\x42":
        return "STUN"
    if (443 in ports or 853 in ports) and n >= 5 and (payload[0] & 0x80 or payload[0] & 0x40):
        return "QUIC"
    if n >= 13 and payload[0] in (20, 21, 22, 23) and payload[1:3] in (b"\xfe\xfd", b"\xfe\xff"):
        return "DTLS"
    return None


def categorize_msg(msg_key: Optional[int], msg_name: str, protocol_type: str,
                   schema: Optional[str] = None) -> str:
    n = (msg_name or "").lower()
    words = set(re.split(r"[^a-z0-9]+", n))
    if schema in SCHEMA_CATEGORY:
        return SCHEMA_CATEGORY[schema]
    if protocol_type == "UDP":
        if msg_key in UDP_INGAME_KEYS:
            return "ingame_realtime"
        if msg_key in UDP_HANDSHAKE_KEYS:
            return "match_join_handshake"
    if msg_key in LOGIN_KEYS:
        return "login_auth"
    if msg_key in MATCH_KEYS:
        return "matchmaking"
    if words & {"login", "auth", "token", "security", "account", "init"} or "major_login" in n:
        return "login_auth"
    if words & {"rafin", "profile", "account", "avatar", "social", "pet", "clan",
                "whisper", "chat", "message", "guild", "lotary", "lottery", "reward",
                "spin", "team", "squad", "room", "player", "friend", "presence",
                "chummy", "vipcard", "inventory"}:
        return "lobby_social"
    if words & {"match", "matchmaking", "cup", "championship"}:
        return "matchmaking"
    return "misc_tcp" if protocol_type == "TCP" else "misc_udp"


def _short(v, limit=1000):
    s = str(v)
    return s if len(s) <= limit else s[:limit] + f"...(+{len(s) - limit} chars)"


def _fmt_decoded(obj: Any, indent=0) -> List[str]:
    lines = []
    prefix = "  " * indent
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, dict):
                lines.append(f"{prefix}{k}:")
                lines.extend(_fmt_decoded(v, indent + 1))
            elif isinstance(v, list):
                lines.append(f"{prefix}{k}: [{len(v)} items]")
                for i, item in enumerate(v):
                    if isinstance(item, dict):
                        lines.append(f"{prefix}  [{i}]:")
                        lines.extend(_fmt_decoded(item, indent + 2))
                    else:
                        lines.append(f"{prefix}  [{i}]: {_short(item)}")
            else:
                lines.append(f"{prefix}{k}: {_short(v)}")
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            lines.append(f"{prefix}[{i}]: {_short(item)}")
    else:
        lines.append(f"{prefix}{_short(obj)}")
    return lines


# -----------------------------------------------------------------------------
# WRITERS & SEARCH
# -----------------------------------------------------------------------------
def format_entry_text(e: Dict) -> str:
    lines = [f"[PKT {e['idx']}] {e['time']} | {e.get('direction', '?')} | {e['size']} bytes",
             f"  PROTOCOL : {e.get('protocol', '?')}"]
    if e.get("stream"):
        lines.append(f"  STREAM   : {e['stream']}")
    if e.get("src") and e.get("dst"):
        lines.append(f"  SRC -> DST: {e['src']} -> {e['dst']}")
    if e.get("host"):
        lines.append(f"  HOST     : {e['host']}")
    if e.get("url"):
        lines.append(f"  URL      : {e['url']}")
    if e.get("segments", 1) > 1:
        lines.append(f"  PKT RANGE: {e['idx']}-{e.get('pkt_end', e['idx'])} ({e['segments']} segments)")
    if e.get("msg_key"):
        lines.append(f"  MSG_KEY  : {e['msg_key']} ({e.get('msg_key_name') or e.get('msg_name', '?')})")
    elif e.get("msg_name"):
        lines.append(f"  NAME     : {e['msg_name']}")
    if e.get("cmd") is not None:
        lines.append(f"  CMD      : {e['cmd']} ({e.get('cmd_name', '?')})")
    if e.get("schema"):
        lines.append(f"  SCHEMA   : {e['schema']} (matched {e.get('schema_score', 0)} fields)")
    lines.append(f"  CATEGORY : {e.get('category', '?')}")
    if e.get("confidence"):
        lines.append(f"  CONFIDENCE: {e['confidence']} (basis: {', '.join(e.get('basis', [])) or '-'})")
    if e.get("digest"):
        lines.append(f"  DIGEST   : {e['digest']}")
    if e.get("tags"):
        lines.append(f"  TAGS     : {', '.join(e['tags'])}")
    if e.get("strings"):
        lines.append(f"  STRINGS  : {' | '.join(e['strings'][:8])}")
    if e.get("decoded"):
        lines.append("  BODY DECODED:")
        lines.extend(_fmt_decoded(e["decoded"], indent=2))
    if e.get("thunderff_startmatch"):
        lines.append("  THUNDERFF StartMatch:")
        lines.extend(_fmt_decoded(e["thunderff_startmatch"], indent=2))
    lines.append("-" * 78)
    return "\n".join(lines) + "\n"


class MultiFormatWriter:
    def __init__(self, folder: str, stem: str, formats, title: str = ""):
        self.folder = folder
        self.stem = stem
        self.formats = [f for f in EXPORT_FORMATS if f in formats]
        self.title = title or stem
        self.count = 0
        self.failed = False
        self.paths: List[str] = []
        self.fh: Dict[str, Any] = {}

    def _open(self):
        os.makedirs(self.folder, exist_ok=True)
        for fmt in self.formats:
            path = os.path.join(self.folder, f"{self.stem}.{FORMAT_SUFFIX[fmt]}")
            self.paths.append(path)
            self.fh[fmt] = open(path, "w", encoding="utf-8", errors="replace", newline="")
        if "hex" in self.fh:
            self.fh["hex"].write(f"# {self.title} | format=hex | columns: pkt\ttime\tkey\tname\tsize\tconfidence\tdata\n")

    def add(self, e: Dict, rec: Dict, bucket: str, forms: Forms):
        if self.failed or not self.formats:
            return
        try:
            if not self.fh:
                self._open()
            if "jsonl" in self.fh:
                self.fh["jsonl"].write(json.dumps(rec, default=str) + "\n")
            if "hex" in self.fh:
                meta = (f"{e['idx']}\t{e['time']}\t{e.get('msg_key', '') or '-'}\t"
                        f"{(e.get('msg_name', '') or '-').replace(chr(9), ' ')}\t{e['size']}\t"
                        f"{e.get('confidence', '')}\t")
                self.fh["hex"].write(meta + forms.get("hex") + "\n")
            self.count += 1
        except Exception as ex:
            self.failed = True
            err(f"Export write failed for {self.stem}: {ex}")

    def close(self):
        for fh in self.fh.values():
            try:
                fh.close()
            except Exception:
                pass
        self.fh = {}


class ActionList:
    def __init__(self, name: str, tags, folder: str, formats):
        self.name = name
        self.tags = set(tags)
        self.writer = MultiFormatWriter(folder, f"{name}_packets", formats, title=f"ACTION LIST: {name}")
        self.count = 0
        self.records: List[Dict] = []
        self.digests: Counter = Counter()
        self.digest_first: Dict[str, Tuple] = {}

    def add(self, e: Dict, rec: Dict, bucket: str, forms: Forms):
        self.writer.add(e, rec, bucket, forms)
        self.count += 1
        if len(self.records) < MAX_ACTION_RECORDS:
            self.records.append(dict(rec))
        d = e.get("digest", "")
        if d in self.digests or len(self.digests) < MAX_ACTION_DIGESTS:
            self.digests[d] += 1
            self.digest_first.setdefault(d, (e["idx"], e["size"], e.get("msg_name", ""), e.get("msg_key", "")))


class Progress:
    def __init__(self, source, desc: str = "Analyzing"):
        self.src = source
        self.desc = desc
        self._last = 0.0
        self.t0 = time.monotonic()
        self.tty = sys.stdout.isatty()

    def _render(self, done: int, pkts: int, final: bool = False):
        total = self.src.size
        elapsed = max(time.monotonic() - self.t0, 1e-6)
        speed = done / elapsed
        pps = pkts / elapsed
        if total:
            frac = min(done / total, 1.0)
            eta = (total - done) / speed if speed > 0 else 0
            line = (f"{self.desc} {Colors.CYAN}{bar(frac, 22)}{Colors.END} {int(frac * 100):3d}% "
                    f"{DOT} {pkts:,} pkts {DOT} {human_size(done)} {DOT} {pps:,.0f} pkt/s "
                    f"{DOT} ETA {human_dur(eta)}")
        else:
            line = f"{self.desc} {pkts:,} pkts {DOT} {human_size(done)} {DOT} {pps:,.0f} pkt/s"
        if final:
            line = f"{self.desc} {Colors.GREEN}{bar(1.0, 22)}{Colors.END} 100% {DOT} {pkts:,} pkts " \
                   f"{DOT} {human_size(done)} {DOT} {human_dur(elapsed)}"
        sys.stdout.write("\r\033[K" + line if self.tty else line)
        sys.stdout.flush()

    def update(self, done: int, pkts: int):
        if not self.tty:
            return
        now = time.monotonic()
        if now - self._last < 0.25:
            return
        self._last = now
        self._render(done, pkts)

    def close(self, done: int, pkts: int):
        self._render(done, pkts, final=True)
        sys.stdout.write("\n")
        sys.stdout.flush()


INDEX_COLUMNS = ["pkt", "time", "proto", "dir", "src", "dst", "host", "url", "key", "name",
                 "cmd", "schema", "category", "bucket", "conf", "tags", "size", "hex", "digest", "body", "text"]

SEARCH_FIELDS = {
    "key": "key", "magic": "key", "proto": "proto", "dir": "dir", "name": "name",
    "schema": "schema", "cat": "category", "category": "category", "bucket": "bucket",
    "tag": "tags", "tags": "tags", "ip": "ip", "port": "port", "host": "host",
    "url": "url", "hex": "hex", "body": "body", "text": "text", "num": "num",
    "pkt": "pkt", "src": "src", "dst": "dst", "conf": "conf", "confidence": "conf",
    "digest": "digest", "cmd": "cmd",
}


def _iter_index(index_path: str):
    with open(index_path, "r", encoding="utf-8", errors="replace") as f:
        header = f.readline().rstrip("\n").split("\t")
        ncol = len(header)
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < ncol:
                parts += [""] * (ncol - len(parts))
            elif len(parts) > ncol:
                parts = parts[:ncol - 1] + [" ".join(parts[ncol - 1:])]
            yield dict(zip(header, parts))


def compile_query(q: str):
    try:
        toks = shlex.split(q)
    except ValueError:
        toks = q.split()
    conds = []
    for t in toks:
        neg = False
        if t.startswith("-") and len(t) > 1:
            neg, t = True, t[1:]
        field, val = None, t
        if ":" in t:
            f, v = t.split(":", 1)
            f = f.lower()
            if f in SEARCH_FIELDS and v:
                field, val = SEARCH_FIELDS[f], v
        conds.append((neg, field, val.lower()))
    return conds


def _norm_key(s: str) -> str:
    s = s.lower().strip()
    return s[2:] if s.startswith("0x") else s


def row_matches(row: Dict[str, str], conds) -> bool:
    blob = None
    for neg, field, val in conds:
        if field is None:
            if blob is None:
                blob = " ".join(row.get(c, "") for c in INDEX_COLUMNS if c != "hex").lower()
            hit = val in blob
        elif field == "ip":
            hit = val in row.get("src", "").lower() or val in row.get("dst", "").lower()
        elif field == "port":
            hit = row.get("src", "").endswith(":" + val) or row.get("dst", "").endswith(":" + val)
        elif field == "num":
            hit = re.search(r"=%s(?!\d)" % re.escape(val), row.get("body", "") + " " + row.get("text", "")) is not None
        elif field == "key":
            nk, rk = _norm_key(val), _norm_key(row.get("key", ""))
            hit = (nk == rk) if len(nk) == 4 else (nk in rk)
        elif field == "pkt":
            hit = row.get("pkt", "") == val
        elif field == "body":
            hit = val in row.get("body", "").lower() or val in row.get("text", "").lower()
        elif field == "cmd":
            hit = val == row.get("cmd", "").lower() or val in row.get("name", "").lower()
        else:
            hit = val in row.get(field, "").lower()
        if neg:
            hit = not hit
        if not hit:
            return False
    return True


def _load_output_packets(out_root: str) -> List[Dict]:
    rows: List[Dict] = []
    for name in ("tcp.json", "udp.json", "http.json"):
        path = os.path.join(out_root, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                doc = json.load(f)
        except Exception:
            continue
        for raw_p in doc.get("packets") or []:
            # Current format nests every field under "body"; stay compatible with any
            # older flat-format output that may still be lying around on disk (those
            # have "pkt" etc. at the top level already, with "body" holding only the
            # smaller decode-detail sub-object).
            inner = raw_p.get("body")
            if "pkt" not in raw_p and isinstance(inner, dict) and "pkt" in inner:
                p = inner
            else:
                p = raw_p
            body = p.get("decoded_detail", p.get("body"))
            body_str = json.dumps(body, ensure_ascii=False, default=str) if body else ""
            row = {
                "pkt": str(p.get("pkt", "")),
                "time": str(p.get("time", "")),
                "proto": str(p.get("proto", "")),
                "dir": str(p.get("dir", "")),
                "src": str(p.get("src", "")),
                "dst": str(p.get("dst", "")),
                "host": str(p.get("host", "")),
                "url": str(p.get("url", "")),
                "key": str(p.get("key", "")),
                "name": str(p.get("name") or p.get("cmd_name") or ""),
                "schema": str(p.get("schema", "")),
                "category": str(p.get("category", "")),
                "bucket": str(p.get("bucket", "")),
                "conf": str(p.get("confidence", "")),
                "tags": ",".join(p.get("tags") or []),
                "size": str(p.get("size", "")),
                "hex": str(p.get("hex", ""))[:128],
                "digest": str(p.get("digest", "")),
                "body": body_str[:2400],
                "text": str(p.get("search_text") or p.get("uri") or p.get("url") or ""),
                "cmd": str(p.get("cmd") if p.get("cmd") is not None else ""),
                "_file": name,
            }
            rows.append(row)
    return rows


def search_index(out_root: str, query: str, limit: int = 40) -> Tuple[List[Dict], int]:
    rows_all = _load_output_packets(out_root)
    if not rows_all:
        index_path = os.path.join(out_root, "_Search_Index", "packets_index.tsv")
        if not os.path.isfile(index_path):
            raise FileNotFoundError(f"No tcp.json/udp.json/http.json found in {out_root}")
        conds = compile_query(query)
        rows: List[Dict] = []
        total = 0
        for row in _iter_index(index_path):
            if row_matches(row, conds):
                total += 1
                if len(rows) < limit:
                    rows.append(row)
        return rows, total
    conds = compile_query(query)
    rows = []
    total = 0
    for row in rows_all:
        if row_matches(row, conds):
            total += 1
            if len(rows) < limit:
                rows.append(row)
    return rows, total


def print_search_results(rows: List[Dict], total: int, limit: int):
    if not rows:
        warn("No matching packets.")
        return
    w = term_width()
    print(f"{Colors.DIM}{'PKT':>7}  {'TIME':<12} {'PROTO':<8} {'DIR':<5} {'NAME / KEY':<30} {'SIZE':>6}{Colors.END}")
    print(H * w)
    for r in rows:
        t = (r.get("time", "") or "")[11:23]
        nm = (r.get("name", "") or "-")
        if r.get("key"):
            nm = f"{nm} {r['key']}"
        elif r.get("cmd"):
            nm = f"{nm} [cmd:{r['cmd']}]"
        line = (f"{r.get('pkt', ''):>7}  {t:<12} {r.get('proto', '')[:8]:<8} {r.get('dir', '')[:5]:<5} "
                f"{nm[:30]:<30} {r.get('size', ''):>6}")
        print(line[:w])
        extra = []
        if r.get("schema"):
            extra.append("schema: " + r["schema"])
        if r.get("conf"):
            extra.append("conf: " + r["conf"])
        if r.get("tags"):
            extra.append("tags: " + r["tags"])
        if r.get("src") and r.get("dst"):
            extra.append(f"{r['src']} {ARROW} {r['dst']}")
        if r.get("host"):
            extra.append(f"host: {r['host']}")
        if r.get("url"):
            extra.append(f"url: {r['url']}")
        if r.get("_file"):
            extra.append(r["_file"])
        if extra:
            print(f"{Colors.DIM}{'':>9}{'  |  '.join(extra)[:w - 9]}{Colors.END}")
    shown = len(rows)
    print(H * w)
    msg = f"{total:,} match(es)"
    if total > shown:
        msg += f", showing first {shown} (use 'more' or narrow with key:/tag:/proto:/body:)"
    ok(msg)
    by_file = Counter(r.get("_file", "?") for r in rows)
    if by_file:
        print(f"  {Colors.DIM}files:{Colors.END} " + ", ".join(f"{k}={v}" for k, v in by_file.items()))
    print(f"  {Colors.DIM}details: type  show <PKT>{Colors.END}")


def show_entry(out_root: str, pkt_idx: str, max_lines: int = 400) -> int:
    found = 0
    target = str(pkt_idx).strip()
    for name in ("tcp.json", "udp.json", "http.json"):
        path = os.path.join(out_root, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                doc = json.load(f)
        except Exception:
            continue
        for raw_p in doc.get("packets") or []:
            inner = raw_p.get("body")
            p = inner if ("pkt" not in raw_p and isinstance(inner, dict) and "pkt" in inner) else raw_p
            if str(p.get("pkt")) != target:
                continue
            found += 1
            print(f"{Colors.DIM}# {name}{Colors.END}")
            text = json.dumps(raw_p, indent=2, ensure_ascii=False, default=str)
            lines = text.splitlines()
            print("\n".join(lines[:max_lines]))
            if len(lines) > max_lines:
                print(f"... ({len(lines) - max_lines} more lines)")
            if p.get("url"):
                print(f"\n  {Colors.CYAN}URL:{Colors.END} {p['url']}")
            if p.get("host"):
                print(f"  {Colors.CYAN}HOST:{Colors.END} {p['host']}")
    if not found:
        warn(f"PKT {pkt_idx} not found in tcp.json / udp.json / http.json")
    return found


def tag_summary(out_root: str):
    c: Counter = Counter()
    names: Counter = Counter()
    for row in _load_output_packets(out_root):
        for t in (row.get("tags") or "").split(","):
            if t:
                c[t] += 1
        if row.get("name"):
            names[row["name"]] += 1
    section("TAGS (searchable with tag:NAME)")
    for t, n in c.most_common(60):
        print(f"  {t:<28} {n:>9,}")
    section("MESSAGE NAMES (searchable with name:NAME)")
    for t, n in names.most_common(40):
        print(f"  {t:<28} {n:>9,}")


def interactive_search(out_root: str):
    has = any(os.path.isfile(os.path.join(out_root, n)) for n in ("tcp.json", "udp.json", "http.json"))
    if not has:
        err(f"No tcp.json / udp.json / http.json found in {out_root}")
        return
    section("SEARCH")
    print(f"  {Colors.DIM}Type words to search (e.g. character, key:0x0319, magic:0502, body:nickname, tag:match).{Colors.END}")
    print(f"  {Colors.DIM}Commands: show <PKT> | tags | help | q{Colors.END}")
    last_q, last_limit = None, 40
    while True:
        try:
            q = input(f"\n{Colors.CYAN}search>{Colors.END} ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not q:
            continue
        low = q.lower()
        if low in ("q", "quit", "exit"):
            break
        if low == "help":
            print(__doc__)
            continue
        if low == "tags":
            tag_summary(out_root)
            continue
        if low.startswith("show "):
            show_entry(out_root, q.split(None, 1)[1].strip())
            continue
        if low == "more" and last_q:
            last_limit *= 5
            q = last_q
        else:
            last_q, last_limit = q, 40
        try:
            rows, total = search_index(out_root, q, last_limit)
            print_search_results(rows, total, last_limit)
        except Exception as e:
            err(f"Search failed: {e}")
            # -----------------------------------------------------------------------------
# MAIN ANALYZER CLASS
# -----------------------------------------------------------------------------
class StreamState:
    __slots__ = ("mode", "buf", "base", "end", "chunks", "next_seq", "pending", "pending_bytes",
                 "discarded", "frames", "ctx", "flow", "bytes_seen")

    def __init__(self):
        self.mode = None
        self.buf = bytearray()
        self.base = 0
        self.end = 0
        self.chunks = deque()
        self.next_seq = None
        self.pending: Dict[int, Tuple[bytes, tuple]] = {}
        self.pending_bytes = 0
        self.discarded = 0
        self.frames = 0
        self.ctx = None
        self.flow = None
        self.bytes_seen = 0


HTTP_REQ_RE = re.compile(rb"^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT) (\S{1,2048}) HTTP/1\.[01]\r?\n")
HTTP_RES_RE = re.compile(rb"^HTTP/1\.[01] (\d{3}) ([^\r\n]*)\r?\n")
HTTP_HOST_RE = re.compile(rb"\r\nHost:[ \t]*([^\r\n]+)", re.I)


class ExonideAnalyzer:
    def __init__(self, pcap_path: str, out_root: str, include_known_udp: bool = False,
                 formats=EXPORT_FORMATS, full_export: bool = True,
                 window: Optional[Tuple[float, float]] = None,
                 min_confidence: str = "low", burst_gap: float = 1.0):
        self.pcap_path = pcap_path
        self.out_root = out_root
        self.include_known_udp = include_known_udp
        self.formats = tuple(formats)
        self.full_export = full_export
        self.window = window
        self.min_confidence = min_confidence
        self.min_rank = CONF_RANK.get(min_confidence, 1)
        self.burst_gap = burst_gap

        self.dirs = {"root": out_root}
        self.tcp_packets: List[Dict] = []
        self.udp_packets: List[Dict] = []
        self.http_packets: List[Dict] = []
        self.window_packets: List[Dict] = []
        self.actions: "OrderedDict[str, ActionList]" = OrderedDict()
        for _name, _tags in ACTION_LISTS.items():
            self.actions[_name] = ActionList(
                _name, _tags, os.path.join(self.out_root, "actions"), self.formats
            )

        self.streams: Dict[Tuple[str, str], StreamState] = {}
        self.stream_meta: Dict[str, Dict] = {}
        self.flows: Dict[tuple, Dict] = {}
        self.frags: "OrderedDict[tuple, Dict]" = OrderedDict()
        self.ip_names: Dict[str, str] = {}

        self.dns_events: List[Dict] = []
        self.tls_handshakes: List[Dict] = []
        self.sni_counter: Counter = Counter()
        self.domain_counter: Counter = Counter()
        self.tag_counter: Counter = Counter()
        self.conf_counter: Counter = Counter()
        self.key_packets: Dict[str, List[Dict]] = {}
        self.udp_known_counter: Counter = Counter()

        self.stats = {
            "total_pkts": 0, "tcp_pkts": 0, "udp_pkts": 0, "dns_pkts": 0,
            "tls_hs": 0, "tls_app": 0, "aes_dec": 0, "protobuf": 0, "http": 0,
            "non_ip_pkts": 0, "other_ip_pkts": 0, "malformed_pkts": 0,
            "ip_fragments_skipped": 0, "ip_reassembled": 0, "ip_frag_incomplete": 0,
            "unsupported_linktype_pkts": 0, "tcp_gaps_skipped": 0, "ff_frames": 0,
            "opaque_streams": 0, "unparsed_bytes": 0, "raw_entries": 0,
            "raw_entries_suppressed": 0, "udp_known_other": 0,
            "multi_segment_frames": 0, "frames_per_segment_max": 0,
            "schema_matches": 0, "weak_udp_keys": 0, "rudp_cmds": 0,
            "classified": {"login": 0, "lobby": 0, "match": 0, "ingame": 0, "misc": 0},
        }
        self.error_count = 0
        self.error_kinds: Counter = Counter()
        self.read_error: Optional[str] = None
        self.truncated = False
        self.corrupt = False
        self.interrupted = False
        self.capture_format = "?"
        self.first_ts: Optional[float] = None
        self.last_ts: Optional[float] = None
        self.elapsed = 0.0
        self._closed = False

    def _ensure_dirs(self) -> bool:
        try:
            os.makedirs(self.out_root, exist_ok=True)
            return True
        except Exception as e:
            err(f"Cannot create output dir {self.out_root}: {e}")
            return False

    def _packet_record(self, entry: Dict, bucket: str = "") -> Dict:
        raw = entry.get("raw", b"")
        hex_str = raw.hex() if isinstance(raw, (bytes, bytearray)) else (entry.get("hex") or "")
        host = entry.get("host") or ""
        url = entry.get("url") or ""
        if not url and entry.get("method") and host:
            uri = entry.get("uri") or "/"
            url = f"http://{host}{uri}"

        # Structured body for JSON search & inspection
        body_obj: OrderedDict = OrderedDict()
        if entry.get("msg_key"):
            body_obj["magic_bytes"] = entry["msg_key"]
            if entry.get("msg_key_name") or entry.get("msg_name"):
                body_obj["magic_name"] = entry.get("msg_key_name") or entry.get("msg_name")
        if entry.get("cmd") is not None:
            body_obj["cmd"] = entry["cmd"]
            if entry.get("cmd_name"):
                body_obj["cmd_name"] = entry["cmd_name"]
        if entry.get("cmd_name_legacy"):
            body_obj["cmd_name_legacy"] = entry["cmd_name_legacy"]
        if entry.get("header_hex"):
            body_obj["header_hex"] = entry["header_hex"]
        if entry.get("payload_hex"):
            body_obj["payload_hex"] = entry["payload_hex"]
        if entry.get("decrypted_hex"):
            body_obj["decrypted_hex"] = entry["decrypted_hex"]
        if entry.get("decode_mode"):
            body_obj["decode_mode"] = entry["decode_mode"]
        if entry.get("schema"):
            body_obj["schema"] = entry["schema"]
        if entry.get("decoded") is not None:
            body_obj["decoded"] = entry["decoded"]
            flat = OrderedDict()
            for p, v in flatten(entry["decoded"], limit=400):
                if not isinstance(v, (dict, list)):
                    flat[p] = v
            if flat:
                body_obj["fields_flat"] = flat
        if entry.get("http_headers"):
            body_obj["http_headers"] = entry["http_headers"]
        if entry.get("http_body") is not None:
            body_obj["http_body"] = entry["http_body"]
        if entry.get("strings"):
            body_obj["strings"] = list(entry["strings"])[:16]
        if hex_str and "payload_hex" not in body_obj:
            body_obj["raw_hex"] = hex_str

        body: Dict[str, Any] = {
            "pkt": entry.get("idx"),
            "pkt_end": entry.get("pkt_end", entry.get("idx")),
            "time": entry.get("time"),
            "ts": entry.get("ts"),
            "proto": entry.get("protocol", ""),
            "dir": entry.get("direction", ""),
            "src": entry.get("src", ""),
            "dst": entry.get("dst", ""),
            "host": host,
            "url": url,
            "key": entry.get("msg_key", "") or "",
            "name": entry.get("msg_name", "") or "",
            "cmd": entry.get("cmd"),
            "cmd_name": entry.get("cmd_name") or entry.get("msg_name") or "",
            "schema": entry.get("schema") or "",
            "category": entry.get("category") or "",
            "bucket": bucket or entry.get("category") or "",
            "confidence": entry.get("confidence") or "none",
            "key_confidence": entry.get("key_confidence") or "",
            "tags": list(entry.get("tags") or []),
            "size": entry.get("size", 0),
            "digest": entry.get("digest") or "",
            "hex": hex_str,
            "decrypted_hex": entry.get("decrypted_hex") or "",
            "decoded_detail": body_obj,
            "decoded": entry.get("decoded"),
            "strings": list(entry.get("strings") or [])[:16],
            "basis": list(entry.get("basis") or []),
            "stream": entry.get("stream") or "",
            "frame_no": entry.get("frame_no"),
            "segments": entry.get("segments", 1),
            "method": entry.get("method") or "",
            "uri": entry.get("uri") or "",
            "search_text": entry.get("search_text") or "",
        }
        for k in list(body.keys()):
            if body[k] in (None, "", [], {}):
                if k not in ("pkt", "time", "proto", "size", "hex", "tags", "confidence", "decoded_detail"):
                    del body[k]
        # Everything about a packet lives together under one "body" object per
        # record, instead of a flat top-level key/value layout.
        return {"body": body}

    def _flow(self, proto, src, sport, dst, dport, nbytes, ts) -> Dict:
        a, b = (src, sport), (dst, dport)
        k = (proto, a, b) if a <= b else (proto, b, a)
        fl = self.flows.get(k)
        if fl is None:
            fl = {"proto": proto, "a": k[1], "b": k[2], "pkts": 0, "bytes": 0,
                  "first": ts, "last": ts, "labels": set()}
            if len(self.flows) < MAX_FLOWS:
                self.flows[k] = fl
        fl["pkts"] += 1
        fl["bytes"] += nbytes
        fl["last"] = ts
        return fl

    def _host(self, key: Optional[str], direction: str, src: str, dst: str) -> str:
        if key:
            sni = self.stream_meta.get(key, {}).get("sni")
            if sni:
                return sni
        server = dst if direction == "C->S" else src if direction == "S->C" else None
        if server:
            return self.ip_names.get(server, "")
        return self.ip_names.get(dst, "") or self.ip_names.get(src, "")

    def _stream_id(self, src, sport, dst, dport, flags, ts) -> Tuple[str, str]:
        a, b = (src, sport), (dst, dport)
        ends = (a, b) if a <= b else (b, a)
        key = f"{fmt_ep(ends[0][0], ends[0][1])} <-> {fmt_ep(ends[1][0], ends[1][1])}"
        meta = self.stream_meta.get(key)
        if meta is None:
            if flags & 0x12 == 0x02:
                client, confirmed = a, True
            elif flags & 0x12 == 0x12:
                client, confirmed = b, True
            else:
                pa, pb = is_private(src), is_private(dst)
                client = (a if pa else b) if pa != pb else (a if sport > dport else b)
                confirmed = False
            meta = {"first_seen": ts, "last_seen": ts, "client": client, "confirmed": confirmed}
            self.stream_meta[key] = meta
        else:
            meta["last_seen"] = ts
            if not meta["confirmed"]:
                if flags & 0x12 == 0x02:
                    meta["client"], meta["confirmed"] = a, True
                elif flags & 0x12 == 0x12:
                    meta["client"], meta["confirmed"] = b, True
        return key, ("C->S" if a == meta["client"] else "S->C")

    # ------------------------------------------------------------ TCP engine
    def _handle_tcp(self, ts, idx, src, dst, l4):
        if len(l4) < 20:
            self.stats["malformed_pkts"] += 1
            return
        sport, dport, seq, _ack, off_res, flags = struct.unpack_from("!HHIIBB", l4, 0)
        hlen = (off_res >> 4) * 4
        if hlen < 20 or hlen > len(l4):
            self.stats["malformed_pkts"] += 1
            return
        payload = l4[hlen:]
        key, direction = self._stream_id(src, sport, dst, dport, flags, ts)
        skey = (key, direction)
        st = self.streams.get(skey)
        ctx = (key, direction, ts, idx, src, sport, dst, dport)
        fl = self._flow("TCP", src, sport, dst, dport, len(payload), ts)

        if flags & 0x02:
            if st is not None and (st.buf or st.pending):
                self._flush_stream(st)
            st = StreamState()
            st.next_seq = (seq + 1) & 0xFFFFFFFF
            self.streams[skey] = st
            seq = (seq + 1) & 0xFFFFFFFF

        if payload:
            if st is None:
                st = StreamState()
                self.streams[skey] = st
            if st.flow is None:
                st.flow = fl
            self._feed(st, seq, payload, ctx)

        if flags & 0x05:
            old = self.streams.pop(skey, None)
            if old is not None:
                self._flush_stream(old)

    def _feed(self, st: StreamState, seq: int, payload: bytes, ctx):
        if st.next_seq is None:
            st.next_seq = seq
        d = seq_diff(seq, st.next_seq)
        if d < 0:
            if -d >= len(payload):
                return
            payload = payload[-d:]
            d = 0
        if d > 0:
            old = st.pending.get(seq)
            if old is None or len(old[0]) < len(payload):
                st.pending_bytes += len(payload) - (len(old[0]) if old else 0)
                st.pending[seq] = (payload, ctx)
            if len(st.pending) > MAX_PENDING_SEGMENTS or st.pending_bytes > MAX_PENDING_BYTES:
                nearest = min(st.pending, key=lambda s: seq_diff(s, st.next_seq))
                self._gap(st)
                st.next_seq = nearest
                self.stats["tcp_gaps_skipped"] += 1
                self._drain(st)
            return
        self._append(st, payload, ctx)
        if st.pending:
            self._drain(st)

    def _gap(self, st: StreamState):
        if st.buf and st.ctx is not None:
            if st.mode == "ff":
                self._emit_junk(st, st.ctx, len(st.buf), "TCP_PARTIAL_FRAME", ["incomplete", "gap"])
            elif st.mode == "http":
                self._extract_http(st, st.ctx, final=True)
            else:
                self._consume(st, len(st.buf))

    def _drain(self, st: StreamState):
        while st.pending:
            hit = None
            for s in st.pending:
                if seq_diff(s, st.next_seq) <= 0:
                    hit = s
                    break
            if hit is None:
                break
            data, c = st.pending.pop(hit)
            st.pending_bytes -= len(data)
            d = seq_diff(hit, st.next_seq)
            if -d >= len(data):
                continue
            if d < 0:
                data = data[-d:]
            self._append(st, data, c)
            if st.mode == "raw":
                st.pending.clear()
                st.pending_bytes = 0
                break

    def _consume(self, st: StreamState, n: int):
        del st.buf[:n]
        st.base += n
        ch = st.chunks
        while ch and ch[0][0] <= st.base:
            ch.popleft()

    def _span(self, st: StreamState, a: int, b: int, ctx):
        first = last = None
        count = 0
        for end, i, t in st.chunks:
            if first is None:
                if end > a:
                    first = (i, t)
                    count = 1
                    last = (i, t)
                    if end >= b:
                        break
                continue
            count += 1
            last = (i, t)
            if end >= b:
                break
        if first is None:
            first = last = (ctx[3], ctx[2])
            count = 1
        return first[0], first[1], last[0], last[1], count

    def _append(self, st: StreamState, data: bytes, ctx):
        st.ctx = ctx
        st.bytes_seen += len(data)
        st.next_seq = (st.next_seq + len(data)) & 0xFFFFFFFF

        if st.mode == "raw":
            st.end += len(data)
            st.base += len(data)
            self._emit_raw(ctx, (ctx[3], ctx[2], ctx[3], ctx[2], 1), data, "TCP_RAW", ["unparsed"])
            return

        st.buf.extend(data)
        st.end += len(data)
        st.chunks.append((st.end, ctx[3], ctx[2]))

        if st.mode is None:
            if len(st.buf) < 5:
                return
            head = bytes(st.buf[:6])
            server_port = ctx[7] if ctx[1] == "C->S" else ctx[5]
            if is_tls_record(head):
                st.mode = "tls"
            elif head[:4] in HTTP_PREFIXES:
                st.mode = "http"
            elif server_port in TLS_PORTS:
                st.mode = "tls"
            else:
                st.mode = "ff"
            if st.flow is not None:
                st.flow["labels"].add({"tls": "TLS", "http": "HTTP", "ff": "FF-TCP"}[st.mode])

        if st.mode == "tls":
            self._extract_tls(st, ctx)
        elif st.mode == "ff":
            self._extract_frames(st, ctx)
        elif st.mode == "http":
            self._extract_http(st, ctx)

    # --- HTTP ---
    def _extract_http(self, st: StreamState, ctx, final: bool = False):
        buf = st.buf
        while buf:
            sep_idx = buf.find(b"\r\n\r\n")
            sep_len = 4
            if sep_idx == -1:
                sep_idx = buf.find(b"\n\n")
                sep_len = 2
            if sep_idx == -1:
                if not final or len(buf) < 8:
                    break
                hdr_bytes = bytes(buf)
                body_bytes = b""
                total = len(buf)
            else:
                hdr_end = sep_idx + sep_len
                hdr_bytes = bytes(buf[:sep_idx])
                lines = hdr_bytes.split(b"\n")
                headers: Dict[str, str] = {}
                for hl in lines[1:]:
                    hl_s = hl.rstrip(b"\r").decode("utf-8", "replace")
                    if ":" in hl_s:
                        hk, hv = hl_s.split(":", 1)
                        headers[hk.strip().lower()] = hv.strip()

                if "content-length" in headers:
                    try:
                        cl = max(0, int(headers["content-length"]))
                    except ValueError:
                        cl = 0
                    if len(buf) < hdr_end + cl:
                        if not final:
                            break
                        total = len(buf)
                    else:
                        total = hdr_end + cl
                    body_bytes = bytes(buf[hdr_end:total])
                elif "chunked" in headers.get("transfer-encoding", "").lower():
                    end_marker = buf.find(b"\r\n0\r\n\r\n", hdr_end)
                    if end_marker != -1:
                        total = end_marker + 7
                    elif buf[hdr_end:].startswith(b"0\r\n\r\n"):
                        total = hdr_end + 5
                    elif final:
                        total = len(buf)
                    else:
                        break
                    body_bytes = bytes(buf[hdr_end:total])
                else:
                    is_req = HTTP_REQ_RE.match(hdr_bytes + b"\n") is not None
                    if is_req and lines[0].split(b" ")[0] in (b"GET", b"HEAD", b"DELETE", b"OPTIONS"):
                        total = hdr_end
                        body_bytes = b""
                    elif final:
                        total = len(buf)
                        body_bytes = bytes(buf[hdr_end:total])
                    else:
                        total = hdr_end
                        body_bytes = b""

            a = st.base
            span = self._span(st, a, a + total, ctx)
            raw_msg = bytes(buf[:total])
            self._consume(st, total)
            st.frames += 1
            self._emit_http(ctx, span, raw_msg, hdr_bytes, body_bytes)

    def _emit_http(self, ctx, span, raw_msg: bytes, hdr_bytes: bytes, body_bytes: bytes):
        lines = hdr_bytes.split(b"\n")
        first_line = lines[0].rstrip(b"\r").decode("utf-8", "replace")
        headers: Dict[str, str] = {}
        for hl in lines[1:]:
            hl_s = hl.rstrip(b"\r").decode("utf-8", "replace")
            if ":" in hl_s:
                hk, hv = hl_s.split(":", 1)
                headers[hk.strip()] = hv.strip()

        host = headers.get("Host") or headers.get("host") or self._host(ctx[0], ctx[1], ctx[4], ctx[6])
        entry = self._base_entry(ctx, span, raw_msg, "HTTP")
        entry["host"] = host
        entry["http_headers"] = headers
        entry["header_hex"] = hdr_bytes.hex()
        entry["payload_hex"] = body_bytes.hex()
        extra_tags = ["http"]

        m_req = HTTP_REQ_RE.match(hdr_bytes + b"\n")
        m_res = HTTP_RES_RE.match(hdr_bytes + b"\n")
        api_schema = None
        if m_req:
            method = m_req.group(1).decode("ascii", "replace")
            uri = m_req.group(2).decode("utf-8", "replace")
            entry["method"] = method
            entry["uri"] = uri
            entry["url"] = f"http://{host}{uri}" if host and uri.startswith("/") else uri
            entry["msg_name"] = f"{method} {uri}"
            seg = uri.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1].lower()
            if seg in HTTP_API_LOOKUP:
                api_id, api_name = HTTP_API_LOOKUP[seg]
                entry["cmd"] = api_id
                entry["cmd_name"] = f"ServiceMessageTypeHTTP_{api_name}"
                entry["msg_name"] = f"HTTP_{api_name}"
                extra_tags.append("http_api")
                api_schema = api_name if api_name in FF_SCHEMA["messages"] else None
                low_api = api_name.lower()
                if any(w in low_api for w in ("login", "register", "auth")):
                    extra_tags.append("login")
                elif "clan" in low_api:
                    extra_tags.append("clan")
                elif "pet" in low_api:
                    extra_tags.append("pet")
                elif any(w in low_api for w in ("profile", "skill", "clothes", "avatar")):
                    extra_tags.append("character")
                elif "room" in low_api:
                    extra_tags.append("room")
                elif "team" in low_api:
                    extra_tags.append("team")
                elif any(w in low_api for w in ("store", "purchase", "gacha", "reward", "bundle")):
                    extra_tags.append("reward")
        elif m_res:
            code = m_res.group(1).decode("ascii", "replace")
            reason = m_res.group(2).decode("utf-8", "replace")
            entry["msg_name"] = f"HTTP_{code}_{reason}".strip("_")
        else:
            entry["msg_name"] = first_line[:64] or "HTTP_MSG"

        self.stats["http"] += 1
        probes = [body_bytes] if body_bytes else []
        if body_bytes:
            plain_body = body_bytes
            if body_bytes[:2] == b"\x1f\x8b":
                try:
                    plain_body = gzip.decompress(body_bytes)
                    probes.append(plain_body)
                except Exception:
                    pass
            stripped = plain_body.lstrip()
            if stripped.startswith((b"{", b"[")):
                try:
                    entry["http_body"] = json.loads(stripped.decode("utf-8", "replace"))
                except Exception:
                    entry["http_body"] = stripped[:500].decode("utf-8", "replace")
            else:
                probes = self._decode_body(entry, plain_body, [api_schema] if api_schema else None)
                if entry.get("decoded") is None:
                    txt = _looks_like_text(plain_body[:512])
                    if txt:
                        entry["http_body"] = txt

        entry["category"] = categorize_msg(None, entry.get("msg_name", ""), "TCP", entry.get("schema"))
        self._annotate(entry, probes, extra_tags=extra_tags)
        self._emit(CATEGORY_TO_BUCKET.get(entry["category"], "misc"), entry)

    # --- TLS ---
    def _extract_tls(self, st: StreamState, ctx, final=False):
        buf = st.buf
        while len(buf) >= 5:
            if not is_tls_record(bytes(buf[:5])):
                found = -1
                pos = 1
                while True:
                    m = _TLS_RE.search(buf, pos)
                    if not m:
                        break
                    if is_tls_record(bytes(buf[m.start():m.start() + 5])):
                        found = m.start()
                        break
                    pos = m.start() + 1
                if found == -1:
                    drop = len(buf) if final else max(len(buf) - 4, 1)
                    self._consume(st, drop)
                    st.discarded += drop
                    break
                self._consume(st, found)
                st.discarded += found
                continue
            total = 5 + ((buf[3] << 8) | buf[4])
            if len(buf) < total:
                break
            a = st.base
            span = self._span(st, a, a + total, ctx)
            rec = bytes(buf[:total])
            self._consume(st, total)
            st.frames += 1
            self._record_tls(rec, ctx, span)
        if st.frames == 0 and st.discarded > OPAQUE_DISCARD_LIMIT and st.mode == "tls":
            self._go_raw(st)

    def _record_tls(self, rec: bytes, ctx, span):
        key, direction, _ts, _idx, _src, _sport, _dst, _dport = ctx
        ti = _tls_info(rec)
        if not ti:
            return
        if ti["type"] == "Handshake":
            sni = extract_sni(rec)
            if sni:
                ti["sni"] = sni
                self.sni_counter[sni] += 1
                self.stream_meta.setdefault(key, {})["sni"] = sni
            self.stats["tls_hs"] += 1
            if len(self.tls_handshakes) < MAX_META_EVENTS:
                self.tls_handshakes.append({
                    "idx": span[0], "time": fmt_ts(span[1]), "stream": key, "direction": direction,
                    "size": len(rec), "tls_info": ti, "tls": True, "protocol": "TCP-TLS"
                })
        elif ti["type"] == "ApplicationData":
            self.stats["tls_app"] += 1

    # --- FF TCP framing ---
    def _go_raw(self, st: StreamState):
        if st.buf and st.ctx is not None:
            self._emit_junk(st, st.ctx, len(st.buf), "TCP_RAW", ["unparsed"])
        st.mode = "raw"
        st.buf.clear()
        st.chunks.clear()
        st.pending.clear()
        st.pending_bytes = 0
        self.stats["opaque_streams"] += 1
        if st.flow is not None:
            st.flow["labels"].add("RAW")

    def _emit_junk(self, st: StreamState, ctx, n: int, label="TCP_UNPARSED", tags=None):
        if n <= 0:
            return
        a = st.base
        span = self._span(st, a, a + n, ctx)
        data = bytes(st.buf[:n])
        self._consume(st, n)
        st.discarded += n
        self.stats["unparsed_bytes"] += n
        self._emit_raw(ctx, span, data, label, tags or ["unparsed"])

    def _extract_frames(self, st: StreamState, ctx, final=False):
        buf = st.buf
        per_call = 0
        while True:
            n = len(buf)
            if n == 0:
                break
            if n < 6:
                if final:
                    self._emit_junk(st, ctx, n, "TCP_PARTIAL_FRAME", ["incomplete"])
                break
            if not ff_header_ok(buf, 0):
                found = -1
                j = buf.find(b"\x00\x00", 3)
                while j != -1:
                    i = j - 2
                    if i >= 1 and ff_header_ok(buf, i):
                        nxt = i + 6 + ((buf[i + 4] << 8) | buf[i + 5])
                        if nxt + 6 > n or ff_header_ok(buf, nxt):
                            found = i
                            break
                    j = buf.find(b"\x00\x00", j + 1)
                if found == -1:
                    drop = n if final else max(n - 5, 0)
                    if drop == 0:
                        break
                    self._emit_junk(st, ctx, drop)
                    break
                self._emit_junk(st, ctx, found)
                continue
            declared = (buf[4] << 8) | buf[5]
            total = 6 + declared
            if n < total:
                if final:
                    self._emit_junk(st, ctx, n, "TCP_PARTIAL_FRAME", ["incomplete"])
                break
            a = st.base
            span = self._span(st, a, a + total, ctx)
            frame = bytes(buf[:total])
            self._consume(st, total)
            msg_key = (frame[0] << 8) | frame[1]
            if msg_key == 0 and declared == 0:
                continue
            st.frames += 1
            per_call += 1
            self.stats["ff_frames"] += 1
            if span[4] > 1:
                self.stats["multi_segment_frames"] += 1
            self.handle_complete_ff_message(ctx, span, st.frames, msg_key, frame[6:], frame)

        if per_call > self.stats["frames_per_segment_max"]:
            self.stats["frames_per_segment_max"] = per_call
        if st.frames == 0 and st.discarded > OPAQUE_DISCARD_LIMIT and st.mode == "ff":
            self._go_raw(st)

    def _flush_stream(self, st: StreamState):
        if st.ctx is None:
            return
        while st.pending:
            nearest = min(st.pending, key=lambda s: seq_diff(s, st.next_seq))
            data, c = st.pending.pop(nearest)
            st.pending_bytes -= len(data)
            d = seq_diff(nearest, st.next_seq)
            if d > 0:
                self._gap(st)
                st.next_seq = nearest
                self.stats["tcp_gaps_skipped"] += 1
            else:
                if -d >= len(data):
                    continue
                data = data[-d:]
            self._append(st, data, c)
        if st.mode == "ff":
            self._extract_frames(st, st.ctx, final=True)
        elif st.mode == "tls":
            self._extract_tls(st, st.ctx, final=True)
        elif st.mode == "http":
            self._extract_http(st, st.ctx, final=True)
        elif st.mode is None and st.buf:
            if bytes(st.buf[:4]) in HTTP_PREFIXES:
                self._extract_http(st, st.ctx, final=True)
            else:
                self._emit_junk(st, st.ctx, len(st.buf), "TCP_PARTIAL", ["incomplete"])

    def _flush_all(self):
        for st in list(self.streams.values()):
            try:
                self._flush_stream(st)
            except Exception as e:
                self._note_error(e)
        self.streams.clear()

    # --------------------------------------------------------- entry building
    def _base_entry(self, ctx, span, raw: bytes, protocol: str) -> Dict:
        key, direction, _ts, _idx, src, sport, dst, dport = ctx
        return {
            "idx": span[0], "pkt_end": span[2], "segments": span[4],
            "time": fmt_ts(span[1]), "time_end": fmt_ts(span[3]), "ts": span[1],
            "stream": key, "direction": direction, "size": len(raw), "raw": raw,
            "src": fmt_ep(src, sport), "dst": fmt_ep(dst, dport),
            "host": self._host(key, direction, src, dst),
            "protocol": protocol, "category": "misc_tcp",
        }

    def _emit_raw(self, ctx, span, data: bytes, label: str, tags: List[str]):
        if self.stats["raw_entries"] >= MAX_RAW_ENTRIES:
            self.stats["raw_entries_suppressed"] += 1
            return
        self.stats["raw_entries"] += 1
        e = self._base_entry(ctx, span, data, "TCP/RAW")
        e["msg_key"] = ""
        e["msg_name"] = label
        e["category"] = "misc_tcp"
        self._annotate(e, [data], extra_tags=tags)
        self._emit("misc", e)

    def _order_candidates(self, candidates: Optional[List[str]], direction: str) -> Optional[List[str]]:
        if not candidates:
            return None
        if direction == "C->S":
            return sorted(candidates, key=lambda s: (0 if s.endswith("Req") else 1))
        if direction == "S->C":
            return sorted(candidates, key=lambda s: (0 if s.endswith(("Ntf", "Res", "Info")) else 1))
        return list(candidates)

    def _decode_body(self, entry: Dict, body: bytes, candidates: Optional[List[str]] = None) -> List[bytes]:
        probes = [body]
        if not body:
            return probes

        dec = aes_decrypt_static(body)
        mode = None
        res = None
        src_bytes = body
        if dec and len(dec) >= 2:
            res_dec = Parser(strict=False).parse_bytes(dec)
            if _plausible(res_dec, len(dec)):
                mode, res, src_bytes = "aes", res_dec, dec
            elif _plausible(res_dec, len(dec), allow_partial=True):
                mode, res, src_bytes = "aes_partial", res_dec, dec

        if mode is None:
            if dec:
                entry["decrypted_hex"] = dec.hex()
            if len(body) >= 2:
                res_plain = Parser(strict=False).parse_bytes(body)
                if _plausible(res_plain, len(body)):
                    mode, res, src_bytes = "plain", res_plain, body

        if mode is None:
            return probes

        if mode in ("aes", "aes_partial"):
            self.stats["aes_dec"] += 1
            entry["decrypted_hex"] = dec.hex()
            probes = [dec]

        ordered = self._order_candidates(candidates, entry.get("direction", ""))
        decoded, sname, score = decode_parsed(
            res, len(src_bytes), require_clean=(mode == "plain"), candidate_schemas=ordered
        )
        if decoded is None:
            return probes

        # Unwrap ProtoReq { uint32 cmd = 1; bytes data = 2; }
        if sname == "ProtoReq" or (
            sname is None and len(res.results) == 2
            and res.results[0].field_num == 1 and res.results[0].wire_type == "varint"
            and res.results[1].field_num == 2 and res.results[1].raw is not None
        ):
            cmd_id = res.results[0].data
            inner_raw = res.results[1].raw or b""
            if entry.get("cmd") is None:
                entry["cmd"] = cmd_id
                entry["cmd_name"] = CMD_NAMES.get(cmd_id) or LEGACY_RUDP_CMD_NAMES.get(cmd_id) or HTTP_API_BY_ID.get(cmd_id) or f"CMD_{cmd_id}"
            inner_dec = aes_decrypt_static(inner_raw) or inner_raw
            if inner_dec and len(inner_dec) >= 2:
                ires = Parser(strict=False).parse_bytes(inner_dec)
                if _plausible(ires, len(inner_dec)):
                    idec, isname, iscore = decode_parsed(ires, len(inner_dec), candidate_schemas=ordered)
                    if idec is not None:
                        decoded = OrderedDict([("cmd", cmd_id), ("cmd_name", entry.get("cmd_name", "")),
                                               ("inner_schema", isname or ""), ("data", idec)])
                        sname = isname or "ProtoReq"
                        score = iscore
                        probes.append(inner_dec)

        entry["decoded"] = decoded
        entry["decode_mode"] = mode
        self.stats["protobuf"] += 1
        if sname:
            entry["schema"] = sname
            entry["schema_score"] = score
            self.stats["schema_matches"] += 1
            if sname == "StartMatch":
                tf = _thunderff_decode_startmatch(src_bytes)
                if tf:
                    entry["thunderff_startmatch"] = tf
        return probes

    def handle_complete_ff_message(self, ctx, span, frame_no, msg_key, body, raw_full):
        key_name = MSG_KEY_NAMES.get(msg_key, f"Unknown_{msg_key:04x}")
        entry = self._base_entry(ctx, span, raw_full, "TCP/FF")
        entry.update({
            "frame_no": frame_no,
            "msg_key": f"0x{msg_key:04x}",
            "msg_key_int": msg_key,
            "msg_key_name": key_name,
            "msg_name": key_name,
            "key_confidence": "exact" if msg_key in MSG_KEY_NAMES else "unknown",
            "header_hex": raw_full[:6].hex(),
            "payload_hex": body.hex(),
            "decoded": None,
        })
        if msg_key in CMD_NAMES:
            entry["cmd"] = msg_key
            entry["cmd_name"] = CMD_NAMES[msg_key]
        probes = self._decode_body(entry, body, KEY_SCHEMA_HINTS.get(msg_key))
        cat = categorize_msg(msg_key, key_name, "TCP", entry.get("schema"))
        entry["category"] = cat
        self._annotate(entry, probes)
        self._emit(CATEGORY_TO_BUCKET.get(cat, "misc"), entry)

    # ------------------------------------------------------------ UDP / RUDP
    def _handle_udp(self, ts, idx, src, dst, l4):
        if len(l4) < 8:
            self.stats["malformed_pkts"] += 1
            return
        sport, dport, ulen = struct.unpack_from("!HHH", l4, 0)
        payload = l4[8:ulen] if 8 <= ulen <= len(l4) else l4[8:]
        fl = self._flow("UDP", src, sport, dst, dport, len(payload), ts)
        if not payload:
            # Zero-length UDP payload (some game keepalive/empty-ack datagrams use this):
            # record it instead of silently vanishing with no trace.
            self.stats["udp_empty"] = self.stats.get("udp_empty", 0) + 1
            ctx = (f"UDP {fmt_ep(src, sport)} <-> {fmt_ep(dst, dport)}", "UDP", ts, idx, src, sport, dst, dport)
            entry = self._base_entry(ctx, (idx, ts, idx, ts, 1), payload, "UDP")
            entry.update({"stream": "", "category": "misc_udp", "msg_key": "", "msg_name": "UDP_Empty",
                          "key_confidence": "", "host": self.ip_names.get(dst, "") or self.ip_names.get(src, "")})
            self._annotate(entry, [], extra_tags=["udp", "empty_payload"])
            self._emit(CATEGORY_TO_BUCKET.get(entry["category"], "misc"), entry)
            fl["labels"].add("UDP-EMPTY")
            return

        if sport == 53 or dport == 53:
            d = parse_dns(payload)
            if d is not None:
                fl["labels"].add("DNS")
                self._handle_dns(ts, idx, src, dst, d)
                return

        # A packet that starts with a recognized FF/game key must never be swallowed by a
        # generic non-game heuristic (QUIC/STUN/mDNS/...): those heuristics are broad and
        # would otherwise drop real game traffic that happens to run over 443/853/etc.
        looks_like_ff_key = bool(payload) and (
            payload[0] in MSG_KEY_NAMES or
            (len(payload) >= 2 and ((payload[0] << 8) | payload[1]) in MSG_KEY_NAMES)
        )
        known = None if looks_like_ff_key else identify_udp(payload, sport, dport)
        if known:
            fl["labels"].add(known)
            self.udp_known_counter[known] += 1
            if not self.include_known_udp:
                self.stats["udp_known_other"] += 1
                return

        pa, pb = is_private(src), is_private(dst)
        direction = "C->S" if (pa and not pb) else "S->C" if (pb and not pa) else "UDP"
        ctx = (f"UDP {fmt_ep(src, sport)} <-> {fmt_ep(dst, dport)}", direction, ts, idx, src, sport, dst, dport)
        entry = self._base_entry(ctx, (idx, ts, idx, ts, 1), payload, f"UDP/{known}" if known else "UDP")
        entry["stream"] = ""
        entry["category"] = "misc_udp"
        entry["host"] = self.ip_names.get(dst, "") or self.ip_names.get(src, "")

        probes = [payload]
        mk, body, meta = parse_ff_packet(payload)
        first2 = (payload[0] << 8) | payload[1] if len(payload) >= 2 else None
        first1 = payload[0] if payload else None
        framed = mk is not None
        exact = framed and meta.get("declared_length") == len(body)
        key_val = None
        kc = None
        if first2 is not None and first2 in MSG_KEY_NAMES:
            key_val = first2
            kc = "exact" if exact else ("framed" if framed else "weak")
        elif first1 is not None and first1 in MSG_KEY_NAMES:
            key_val = first1
            kc = "exact" if exact else ("framed" if framed else "weak")
        elif exact:
            key_val = mk
            kc = "exact"

        extra = ["udp"] if not known else ["udp", known.lower()]

        if key_val is not None and not known:
            name = MSG_KEY_NAMES.get(key_val, f"Unknown_{key_val:04x}")
            entry.update({"msg_key": f"0x{key_val:04x}", "msg_key_int": key_val,
                          "msg_key_name": name, "msg_name": name, "key_confidence": kc,
                          "protocol": "UDP/FF" if framed else "UDP"})
            if key_val in CMD_NAMES:
                entry["cmd"] = key_val
                entry["cmd_name"] = CMD_NAMES[key_val]
                if key_val in LEGACY_RUDP_CMD_NAMES and LEGACY_RUDP_CMD_NAMES[key_val] != CMD_NAMES[key_val]:
                    entry["cmd_name_legacy"] = LEGACY_RUDP_CMD_NAMES[key_val]
                self.stats["rudp_cmds"] += 1
            if kc == "weak":
                extra.append("weak_key")
                self.stats["weak_udp_keys"] += 1
            if framed:
                entry["header_hex"] = payload[:6].hex()
                entry["payload_hex"] = body.hex()
                probes = self._decode_body(entry, body, KEY_SCHEMA_HINTS.get(key_val))
            else:
                # Check if bytes after 2-byte/1-byte key decode as protobuf
                sub_off = 2 if (first2 == key_val and len(payload) > 4) else 1
                entry["header_hex"] = payload[:sub_off].hex()
                entry["payload_hex"] = payload[sub_off:].hex()
                probes = self._decode_body(entry, payload[sub_off:], KEY_SCHEMA_HINTS.get(key_val))
                if entry.get("decoded") is None and len(payload) >= 4:
                    be2 = (payload[0] << 8) | payload[1]
                    if be2 in CMD_NAMES and entry.get("cmd") is None:
                        entry["cmd"] = be2
                        entry["cmd_name"] = CMD_NAMES[be2]
            entry["category"] = categorize_msg(key_val, name, "UDP", entry.get("schema"))
            if entry["category"] == "misc_tcp":
                entry["category"] = "misc_udp"
            fl["labels"].add("FF-UDP")
        elif not known:
            # Try RUDP command prefix if remaining bytes decode cleanly as protobuf, else full datagram
            matched_rudp = False
            if len(payload) >= 6:
                for off, cid in ((0, (payload[0] << 8) | payload[1]),
                                 (0, payload[0] | (payload[1] << 8)),
                                 (1, (payload[1] << 8) | payload[2])):
                    if cid in CMD_NAMES and cid >= 100:
                        rem = payload[off + 2:]
                        p_try = self._decode_body(entry, rem)
                        if entry.get("decoded") is not None:
                            entry["cmd"] = cid
                            entry["cmd_name"] = CMD_NAMES[cid]
                            entry["msg_name"] = CMD_NAMES[cid]
                            entry["msg_key"] = f"0x{cid:04x}"
                            entry["header_hex"] = payload[:off + 2].hex()
                            entry["payload_hex"] = rem.hex()
                            entry["protocol"] = "UDP/RUDP"
                            extra.append("rudp")
                            self.stats["rudp_cmds"] += 1
                            probes = p_try
                            matched_rudp = True
                            break
            if not matched_rudp:
                if len(payload) >= 4:
                    probes = self._decode_body(entry, payload)
                entry["payload_hex"] = payload.hex()
                entry["msg_name"] = entry.get("cmd_name") or "UDP_Unknown"
                entry["msg_key"] = ""
            if sport not in NON_GAME_UDP_PORTS and dport not in NON_GAME_UDP_PORTS:
                entry["category"] = "ingame_realtime"
                if not matched_rudp:
                    entry["category_basis"] = "heuristic"
            fl["labels"].add("RUDP" if matched_rudp else "UDP-GAME?")
        else:
            entry["msg_name"] = f"UDP_{known}"
            entry["msg_key"] = ""

        self._annotate(entry, probes, extra_tags=extra)
        self._emit(CATEGORY_TO_BUCKET.get(entry["category"], "misc"), entry)

    def _handle_dns(self, ts, idx, src, dst, d):
        self.stats["dns_pkts"] += 1
        qs = d["qname"] or "?"
        if d["qr"] == 0:
            evt_type = "query"
            summary = f"QUERY {qs} type={d['qtype']}"
            if d["qname"]:
                self.domain_counter[d["qname"]] += 1
        else:
            evt_type = "response"
            summary = f"RESPONSE {qs} -> {', '.join(d['answers']) or '(none)'}"
            if d["qname"] and len(self.ip_names) < 200000:
                for ip in d["answers"]:
                    self.ip_names[ip] = d["qname"]
        if len(self.dns_events) < MAX_META_EVENTS:
            self.dns_events.append({
                "idx": idx, "time": fmt_ts(ts), "src": src, "dst": dst,
                "type": evt_type, "summary": summary, "qname": d["qname"]
            })

    # ------------------------------------------------------ tagging / output
    def _annotate(self, e: Dict, probes: List[bytes], extra_tags: Optional[List[str]] = None):
        tags: List[str] = list(extra_tags or [])
        basis = set()
        tag_conf: Dict[str, str] = {}

        def _lift(tag: str, level: str):
            if CONF_RANK[level] > CONF_RANK.get(tag_conf.get(tag, "none"), 0):
                tag_conf[tag] = level

        mk = e.get("msg_key_int")
        if mk is not None and mk in MSG_KEY_NAMES:
            name = MSG_KEY_NAMES[mk]
            key_level = {"exact": "high", "framed": "medium"}.get(e.get("key_confidence"), "low")
            key_tags = [w.lower() for w in name.split("_") if len(w) > 1] + list(KEY_EXTRA_TAGS.get(mk, ()))
            tags.extend(key_tags)
            for t in key_tags:
                _lift(t, key_level)
            basis.add("key")
        elif mk is not None:
            tags.append("unknown_key")

        if e.get("cmd") is not None and e.get("cmd_name"):
            cmd_words = [w.lower() for w in e["cmd_name"].split("_") if len(w) > 2 and w not in ("RUDP", "UDP", "S2C", "C2S")]
            tags.extend(cmd_words[:6])
            for t in cmd_words[:6]:
                _lift(t, "medium")
            basis.add("key")

        schema = e.get("schema")
        if schema in SCHEMA_TAGS:
            tags.extend(SCHEMA_TAGS[schema])
            for t in SCHEMA_TAGS[schema]:
                _lift(t, "high")
            basis.add("schema")
        elif schema:
            _lift(schema.lower(), "high")
            basis.add("schema")

        flat = flatten(e["decoded"]) if e.get("decoded") else []
        strings: List[str] = []
        for p in probes:
            if len(p) >= 64 and shannon_entropy(p[:4096]) > 7.2:
                continue
            for s in ascii_strings(p):
                if s not in strings:
                    strings.append(s)
            if len(strings) >= 24:
                break
        e["strings"] = strings[:24]

        hay = " ".join([p.lower() for p, _ in flat]
                       + [v.lower() for _, v in flat if isinstance(v, str)]
                       + [s.lower() for s in strings]
                       + [(e.get("uri") or "").lower(), (e.get("cmd_name") or "").lower()])
        for tag, pat in KEYWORD_PATTERNS.items():
            if pat.search(hay):
                tags.append(tag)
                _lift(tag, "low")
                basis.add("keyword")
        for path, v in flat:
            if path.endswith("region") and isinstance(v, str) and 0 < len(v) <= 8:
                tags.append("region:" + v.upper())

        raw = e.get("raw", b"")
        if len(raw) >= 64 and shannon_entropy(raw[:4096]) > 7.2 and not e.get("decoded"):
            tags.append("high_entropy")
        if e.get("category_basis") == "heuristic":
            tags.append("heuristic")

        seen = set()
        out = []
        for t in tags:
            if t and t not in seen:
                seen.add(t)
                out.append(t)
        e["tags"] = out

        if "schema" in basis:
            conf = "high"
        elif "key" in basis:
            conf = {"exact": "high", "framed": "medium"}.get(e.get("key_confidence"), "medium" if e.get("cmd") is not None else "low")
        elif "keyword" in basis or "http" in out:
            conf = "high" if "http_api" in out else "low"
        else:
            conf = "none"
        e["confidence"] = conf
        e["basis"] = sorted(basis)
        e["tag_confidence"] = {t: tag_conf[t] for t in out if t in tag_conf}

        vals = [f"{p}={v}" for p, v in flat if not isinstance(v, (dict, list))]
        extra_meta = [x for x in (e.get("msg_key"), e.get("msg_name"), e.get("cmd_name"), e.get("schema"), e.get("url")) if x]
        text = " ".join(extra_meta + strings + vals)
        e["search_text"] = re.sub(r"[\t\r\n]+", " ", text)[:2000]

    def _emit(self, bucket: str, entry: Dict):
        if bucket not in ("login", "lobby", "match", "ingame", "misc"):
            bucket = "misc"
        raw = entry.get("raw", b"")
        if isinstance(raw, (bytes, bytearray)):
            entry["digest"] = hashlib.blake2b(raw, digest_size=8).hexdigest()
        else:
            entry["digest"] = entry.get("digest") or ""
        self.stats["classified"][bucket] += 1
        self.conf_counter[entry.get("confidence", "none")] += 1

        in_window = False
        if self.window is not None and entry.get("ts") is not None and self.first_ts is not None:
            rel = entry["ts"] - self.first_ts
            if self.window[0] <= rel <= self.window[1]:
                in_window = True
                tags = list(entry.get("tags") or [])
                if "window" not in tags:
                    tags.append("window")
                    entry["tags"] = tags

        rec = self._packet_record(entry, bucket)
        if in_window:
            self.window_packets.append(rec)

        proto = (entry.get("protocol") or "").upper()
        if proto.startswith("HTTP") or entry.get("method"):
            self.http_packets.append(rec)
        elif proto.startswith("UDP"):
            self.udp_packets.append(rec)
        else:
            self.tcp_packets.append(rec)

        for t in entry.get("tags", ()):
            self.tag_counter[t] += 1
            if t in REPORT_TAGS:
                lst = self.key_packets.setdefault(t, [])
                if len(lst) < MAX_KEY_PACKETS_PER_TAG:
                    lst.append({"idx": entry["idx"], "time": entry["time"], "dir": entry.get("direction", ""),
                                "proto": entry.get("protocol", ""), "name": entry.get("msg_name", ""),
                                "key": entry.get("msg_key", ""), "size": entry["size"],
                                "src": entry.get("src", ""), "dst": entry.get("dst", ""),
                                "host": entry.get("host", ""), "bucket": bucket,
                                "conf": entry.get("confidence", "")})

        conf = entry.get("confidence", "none")
        if CONF_RANK.get(conf, 0) >= self.min_rank:
            tags_set = set(entry.get("tags") or ())
            forms = Forms(raw if isinstance(raw, (bytes, bytearray)) else b"")
            for al in self.actions.values():
                if tags_set & al.tags:
                    al.add(entry, rec, bucket, forms)

    def _reassemble(self, src, dst, proto, ident, off8, mf, l4) -> Optional[bytes]:
        k = (src, dst, proto, ident)
        fr = self.frags.get(k)
        if fr is None:
            if len(self.frags) >= 512:
                self.frags.popitem(last=False)
                self.stats["ip_frag_incomplete"] += 1
            fr = {"parts": {}, "total": None, "bytes": 0}
            self.frags[k] = fr
        off = off8 * 8
        if off not in fr["parts"]:
            fr["parts"][off] = l4
            fr["bytes"] += len(l4)
        if not mf:
            fr["total"] = off + len(l4)
        if fr["bytes"] > 131072:
            del self.frags[k]
            self.stats["ip_frag_incomplete"] += 1
            return None
        if fr["total"] is None:
            return None
        pos = 0
        out = bytearray()
        for o in sorted(fr["parts"]):
            if o > pos:
                return None
            part = fr["parts"][o]
            if o < pos:
                part = part[pos - o:]
            out += part
            pos += len(part)
        if pos >= fr["total"]:
            del self.frags[k]
            return bytes(out[:fr["total"]])
        return None

    def _process_record(self, ts, linktype, data, idx):
        self.stats["total_pkts"] += 1
        if self.first_ts is None:
            self.first_ts = ts
        self.last_ts = ts
        if linktype not in SUPPORTED_LINKTYPES:
            self.stats["unsupported_linktype_pkts"] += 1
            return
        ipdata = strip_link(linktype, data)
        if ipdata is None:
            self.stats["non_ip_pkts"] += 1
            return
        ip = parse_ip(ipdata)
        if ip is None:
            self.stats["malformed_pkts"] += 1
            return
        ver, src, dst, proto, l4, has_frag, ident, mf, off8 = ip
        if (ver == 4 and (mf or off8)) or (ver == 6 and has_frag):
            full = self._reassemble(src, dst, proto, ident, off8, mf, l4)
            if full is None:
                return
            self.stats["ip_reassembled"] += 1
            l4 = full
        if proto == 6:
            self.stats["tcp_pkts"] += 1
            self._handle_tcp(ts, idx, src, dst, l4)
        elif proto == 17:
            self.stats["udp_pkts"] += 1
            self._handle_udp(ts, idx, src, dst, l4)
        else:
            self.stats["other_ip_pkts"] += 1

    def _note_error(self, e: Exception):
        self.error_count += 1
        self.error_kinds[f"{type(e).__name__}: {str(e)[:80]}"] += 1

    def analyze(self) -> bool:
        info(f"Input  : {self.pcap_path}")
        if not self._ensure_dirs():
            return False
        try:
            source = PcapSource(self.pcap_path)
        except OSError as e:
            err(f"Cannot open capture: {e}")
            return False

        t0 = time.monotonic()
        progress = Progress(source)
        idx = 0
        try:
            for ts, linktype, data in source:
                idx += 1
                try:
                    self._process_record(ts, linktype, data, idx)
                except Exception as e:
                    self._note_error(e)
                progress.update(source.pos, idx)
        except KeyboardInterrupt:
            self.interrupted = True
        except Exception as e:
            self.read_error = str(e)
        finally:
            progress.close(source.pos, idx)

        try:
            self._flush_all()
        except Exception as e:
            self._note_error(e)
        self.stats["ip_frag_incomplete"] += len(self.frags)
        self.elapsed = time.monotonic() - t0
        self.capture_format = source.format
        self.truncated = source.truncated
        self.corrupt = source.corrupt

        if self.interrupted:
            warn("Interrupted by user - saving partial results.")
        if self.read_error:
            err(f"Capture read stopped: {self.read_error}")
        if self.truncated:
            warn("Capture file is truncated - results are partial.")
        if self.corrupt:
            warn("Capture file has a corrupt record - results are partial.")
        if self.error_count:
            warn(f"{self.error_count} packets raised internal errors (analysis continued).")
        return not (idx == 0 and self.read_error)

    # ------------------------------------------------------------------ export
    def _export_mack_glory_packs(self):
        root = os.path.join(self.out_root, "mack_glory")
        os.makedirs(root, exist_ok=True)
        index = {"version": VERSION, "packs": {}, "magic_bytes": MAGIC_BYTE_ALIASES}
        for name, sub in MACK_GLORY_DIRS.items():
            al = self.actions.get(name)
            if not al or not al.count:
                continue
            folder = os.path.join(self.out_root, sub)
            os.makedirs(folder, exist_ok=True)
            pack_path = os.path.join(folder, f"{name}_packets.json")
            records = []
            for rec in al.records[:5000]:
                item = dict(rec)
                item["action"] = name
                item["pack"] = sub
                records.append(item)
            with open(pack_path, "w", encoding="utf-8") as f:
                json.dump({
                    "action": name,
                    "count": al.count,
                    "unique": len(al.digests),
                    "folder": sub,
                    "packets": records,
                }, f, indent=2, ensure_ascii=False, default=str)
            hex_path = os.path.join(folder, f"{name}_magic_hex.txt")
            with open(hex_path, "w", encoding="utf-8") as f:
                f.write(f"# magic-byte searchable hex for {name}\n")
                for item in records[:2000]:
                    b = item.get("body") or {}
                    hx = b.get("hex") or b.get("decrypted_hex") or ""
                    if hx:
                        f.write(f"{b.get('pkt', '')}\t{b.get('key') or '-'}\t{b.get('name') or '-'}\t{hx[:512]}\n")
            index["packs"][name] = {
                "folder": sub,
                "packets": al.count,
                "json": os.path.relpath(pack_path, self.out_root),
                "hex": os.path.relpath(hex_path, self.out_root),
            }
        with open(os.path.join(root, "GLORY_INDEX.json"), "w", encoding="utf-8") as f:
            json.dump(index, f, indent=2, ensure_ascii=False)
        ok("mack_glory packs written -> " + root)

    def write_all(self):
        if self._closed:
            return
        self._closed = True
        if not self._ensure_dirs():
            return

        def _name_counts(packets):
            c = Counter()
            for p in packets:
                b = p.get("body") or {}
                n = b.get("cmd_name") or b.get("name") or b.get("key") or "unknown"
                c[str(n)] += 1
            return dict(c.most_common(80))

        def _write_proto_json(filename: str, packets: List[Dict], kind: str):
            path = os.path.join(self.out_root, filename)
            def _sort_key(x):
                b = x.get("body") or {}
                return (b.get("pkt") is None, b.get("pkt") or 0, b.get("ts") or 0)
            packets_sorted = sorted(packets, key=_sort_key)
            doc = {
                "version": VERSION,
                "kind": kind,
                "capture": os.path.basename(self.pcap_path),
                "capture_path": self.pcap_path,
                "generated_at": ts_str(),
                "capture_start_utc": fmt_ts(self.first_ts) if self.first_ts is not None else None,
                "capture_end_utc": fmt_ts(self.last_ts) if self.last_ts is not None else None,
                "duration_s": round((self.last_ts or 0) - (self.first_ts or 0), 3) if self.first_ts else None,
                "total_packets_in_file": len(packets_sorted),
                "name_counts": _name_counts(packets_sorted),
                "stats": {
                    "total_pkts": self.stats["total_pkts"],
                    "tcp_pkts": self.stats["tcp_pkts"],
                    "udp_pkts": self.stats["udp_pkts"],
                    "dns_pkts": self.stats["dns_pkts"],
                    "http": self.stats["http"],
                    "ff_frames": self.stats["ff_frames"],
                    "rudp_cmds": self.stats["rudp_cmds"],
                    "aes_dec": self.stats["aes_dec"],
                    "protobuf": self.stats["protobuf"],
                    "schema_matches": self.stats["schema_matches"],
                    "classified": self.stats["classified"],
                    "confidence": dict(self.conf_counter),
                    "top_tags": dict(self.tag_counter.most_common(40)),
                    "top_sni": dict(self.sni_counter.most_common(20)),
                    "top_domains": dict(self.domain_counter.most_common(20)),
                },
                "packets": packets_sorted,
            }
            with open(path, "w", encoding="utf-8") as f:
                json.dump(doc, f, indent=2, ensure_ascii=False, default=str)
            return path, os.path.getsize(path), len(packets_sorted)

        written = []
        for fn, pkts, kind in (("tcp.json", self.tcp_packets, "TCP"),
                               ("udp.json", self.udp_packets, "UDP"),
                               ("http.json", self.http_packets, "HTTP")):
            try:
                written.append(_write_proto_json(fn, pkts, kind))
            except Exception as e:
                err(f"{fn} write failed: {e}")

        if self.window is not None:
            try:
                written.append(_write_proto_json("window.json", self.window_packets, "WINDOW"))
            except Exception as e:
                err(f"window.json write failed: {e}")

        for al in self.actions.values():
            try:
                al.writer.close()
            except Exception:
                pass
        try:
            self._export_mack_glory_packs()
        except Exception as e:
            warn(f"mack_glory export skipped: {e}")

        section("OUTPUT FILES")
        for p, sz, cnt in written:
            rel = os.path.relpath(p, self.out_root)
            print(f"  {Colors.DIM}{rel:<24}{Colors.END} {human_size(sz):>10}  ({cnt:,} packets)")
        act_n = sum(al.count for al in self.actions.values())
        if act_n:
            print(f"  {Colors.DIM}{'actions/':<24}{Colors.END} {act_n:>10,} action-tagged packets")
        print()
        ok(f"All outputs written to: {self.out_root}")
        info("Core files: tcp.json  |  udp.json  |  http.json  (+ actions/ + mack_glory/)")

    def _flow_name(self, fl) -> Tuple[str, str]:
        (ia, pa), (ib, pb) = fl["a"], fl["b"]
        host = self.ip_names.get(ib, "") or self.ip_names.get(ia, "")
        return f"{fmt_ep(ia, pa)} <-> {fmt_ep(ib, pb)}", host

    def print_dashboard(self):
        s = self.stats
        section("CAPTURE")
        kv("File", os.path.basename(self.pcap_path))
        kv("Format", self.capture_format)
        if self.first_ts is not None:
            kv("Window (UTC)", f"{fmt_ts(self.first_ts)}  ->  {fmt_ts(self.last_ts)}")
            kv("Capture duration", human_dur((self.last_ts or 0) - self.first_ts))
        kv("Analysis time", human_dur(self.elapsed))
        if self.interrupted or self.truncated or self.corrupt or self.read_error:
            kv("Status", "PARTIAL", color=Colors.YELLOW)

        section("PROTOCOLS")
        total = max(s["total_pkts"], 1)
        for label, val in (("TCP", s["tcp_pkts"]), ("UDP", s["udp_pkts"]), ("DNS", s["dns_pkts"]),
                           ("HTTP", s["http"]), ("Other / non-IP", s["other_ip_pkts"] + s["non_ip_pkts"])):
            print(f"  {label:<16} {Colors.CYAN}{bar(val / total, 22)}{Colors.END} {val:>10,}")
        kv("TLS handshakes", f"{s['tls_hs']:,}   (SNI hosts: {len(self.sni_counter)})")
        kv("IP frags reassembled", f"{s['ip_reassembled']:,}")

        section("DECODING")
        kv("FF frames decoded", f"{s['ff_frames']:,}", color=Colors.GREEN)
        kv("RUDP commands matched", f"{s['rudp_cmds']:,}")
        kv("AES decrypted", f"{s['aes_dec']:,}" if HAS_AES else "disabled (PyCryptodome missing)",
           color="" if HAS_AES else Colors.YELLOW)
        kv("Protobuf decoded", f"{s['protobuf']:,}")
        kv("Schema matches", f"{s['schema_matches']:,}")
        kv("Unparsed (kept as RAW)", f"{human_size(s['unparsed_bytes'])}  in {s['raw_entries']:,} entries")
        kv("Known non-game UDP", f"{s['udp_known_other']:,}  (QUIC/STUN/mDNS/... not written)")

        section("LABEL CONFIDENCE")
        for lvl in ("high", "medium", "low", "none"):
            kv(lvl, f"{self.conf_counter.get(lvl, 0):,}")

        section("GAME PHASES")
        cl = s["classified"]
        tot_cl = max(sum(cl.values()), 1)
        for key, title in BUCKET_TITLES:
            n = cl.get(key, 0)
            print(f"  {title:<16} {Colors.MAGENTA}{bar(n / tot_cl, 22)}{Colors.END} {n:>10,}")

        section("OUTPUT JSON")
        kv("tcp.json", f"{len(self.tcp_packets):,} packets")
        kv("udp.json", f"{len(self.udp_packets):,} packets")
        kv("http.json", f"{len(self.http_packets):,} packets")
        if self.window is not None:
            kv("window.json", f"{len(self.window_packets):,} packets")

        shown = [t for t in REPORT_TAGS if self.tag_counter.get(t)]
        if shown:
            section("KEY PACKETS  (search: tag:NAME)")
            for t in shown:
                first = self.key_packets.get(t, [{}])[0]
                print(f"  {t:<24} {self.tag_counter[t]:>8,}   first PKT {first.get('idx', '-')}")

        if self.flows:
            section("TOP CONVERSATIONS")
            w = term_width()
            for fl in sorted(self.flows.values(), key=lambda x: -x["bytes"])[:6]:
                name, host = self._flow_name(fl)
                lbl = ",".join(sorted(fl["labels"])) or "-"
                print(f"  {fl['proto']:<3} {human_size(fl['bytes']):>10}  {lbl:<10} {host or name}"[:w])

        if self.sni_counter:
            section("TOP SNI")
            for sni, n in self.sni_counter.most_common(5):
                print(f"  {sni:<48} {n:>6,}")


# -----------------------------------------------------------------------------
# ENTRY POINT
# -----------------------------------------------------------------------------
def auto_run():
    ap = argparse.ArgumentParser(add_help=True, description="EXONIDE PRO PCAP analyzer",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("pcap", nargs="?", help="capture file (or output folder when using -s / -i)")
    ap.add_argument("out", nargs="?", help="output directory")
    ap.add_argument("-s", "--search", metavar="QUERY", help="search an existing output folder and exit")
    ap.add_argument("-i", "--interactive-search", action="store_true",
                    help="open the search prompt on an existing output folder")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--no-search-prompt", action="store_true", help="do not open the search prompt after analysis")
    ap.add_argument("--include-known-udp", action="store_true",
                    help="also write QUIC/STUN/mDNS/NTP/... UDP packets")
    ap.add_argument("--formats", default="all", metavar="LIST",
                    help="export formats, comma separated: " + ",".join(EXPORT_FORMATS) +
                         " (json + hex only, default: all)")
    ap.add_argument("--no-full-export", action="store_true", help="compatibility flag")
    ap.add_argument("--window", nargs=2, type=float, metavar=("START", "END"),
                    help="export packets between START and END seconds after capture start to window.json")
    ap.add_argument("--min-confidence", choices=("low", "medium", "high"), default="low",
                    help="minimum label confidence for action lists (default: low)")
    ap.add_argument("--burst-gap", type=float, default=1.0, metavar="SEC",
                    help="seconds gap for action clustering (default: 1.0)")
    args = ap.parse_args()

    if args.no_color or os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        Colors.disable()

    banner()

    if args.search is not None or args.interactive_search:
        out_dir = args.pcap or os.path.join(os.getcwd(), "exonide_pro_output")
        if not os.path.isdir(out_dir):
            err(f"Output folder not found: {out_dir}")
            sys.exit(1)
        if args.search is not None:
            try:
                rows, total = search_index(out_dir, args.search, 60)
            except Exception as e:
                err(f"Search failed: {e}")
                sys.exit(1)
            print_search_results(rows, total, 60)
        else:
            interactive_search(out_dir)
        return

    if args.formats.strip().lower() == "all":
        formats = EXPORT_FORMATS
    else:
        formats = tuple(f.strip().lower() for f in args.formats.split(",") if f.strip())
        bad = [f for f in formats if f not in EXPORT_FORMATS]
        if bad or not formats:
            err(f"Unknown format(s): {', '.join(bad) or '(none)'}")
            sys.exit(1)

    window = None
    if args.window is not None:
        if args.window[1] < args.window[0] or args.window[0] < 0:
            err("--window needs START >= 0 and END >= START.")
            sys.exit(1)
        window = (args.window[0], args.window[1])
    if args.burst_gap <= 0:
        err("--burst-gap must be > 0")
        sys.exit(1)

    if not HAS_AES:
        warn("PyCryptodome not found. Decryption will be disabled. Run: pip install pycryptodome")
    if not HAS_THUNDERFF_PB2:
        info("thunderFF_pb2 not found. Using built-in protobuf parser.")

    cli_file = args.pcap
    cli_out = args.out
    selected_file = None
    folder = None
    scan_first = None

    if cli_file and os.path.isfile(cli_file):
        selected_file = cli_file
        folder = os.path.dirname(os.path.abspath(cli_file))
    else:
        if cli_file and os.path.isdir(cli_file):
            scan_first = cli_file
        elif cli_file:
            warn(f"File not found: {cli_file}")
        info("Scanning for PCAP files...")
        DEFAULT_PATHS = [
            "/storage/emulated/0/Download/PCAPdroid",
            "/sdcard/Download/PCAPdroid",
            "/storage/emulated/0/Download",
            "/sdcard/Download",
            os.getcwd(),
        ]
        if scan_first:
            DEFAULT_PATHS.insert(0, scan_first)

        def find_pcap_files(directory):
            out = []
            try:
                for n in sorted(os.listdir(directory)):
                    p = os.path.join(directory, n)
                    if os.path.isfile(p) and n.lower().endswith((".pcap", ".pcapng", ".cap", ".pcap.gz", ".pcapng.gz")):
                        out.append(p)
            except (PermissionError, OSError):
                pass
            return out

        files = []
        for d in DEFAULT_PATHS:
            if os.path.isdir(d):
                fs = find_pcap_files(d)
                if fs:
                    folder, files = d, fs
                    break
        if not files:
            warn("No PCAP files found in default paths.")
            try:
                folder = input("  Enter folder path manually: ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                sys.exit(1)
            if not folder or not os.path.isdir(folder):
                err("Invalid folder.")
                sys.exit(1)
            files = find_pcap_files(folder)
            if not files:
                err(f"No PCAP files in {folder}.")
                sys.exit(1)

        ok(f"Scan Folder: {folder}")
        ok(f"Found {len(files)} PCAP file(s)")
        print()
        print(H * term_width())
        for i, f in enumerate(files, 1):
            try:
                sz = human_size(os.path.getsize(f))
            except OSError:
                sz = "?"
            print(f"  [{i:3}] {os.path.basename(f):<50} {sz:>10}")
        print(H * term_width())
        for _ in range(3):
            try:
                sel = input("  Select file number [1]: ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                sys.exit(1)
            try:
                if sel and not sel.isdigit() and os.path.isfile(sel):
                    selected_file = sel
                    break
                idx = int(sel) if sel else 1
                if 1 <= idx <= len(files):
                    selected_file = files[idx - 1]
                    break
                raise IndexError
            except (ValueError, IndexError):
                err("Invalid selection, try again.")
        if not selected_file:
            err("Invalid selection.")
            sys.exit(1)

    out_default = os.path.join(folder, "exonide_pro_output")
    if cli_out:
        out_dir = cli_out
    else:
        try:
            out_dir = input(f"  Output directory [{out_default}]: ").strip() or out_default
        except (EOFError, KeyboardInterrupt):
            print()
            sys.exit(1)

    if os.path.isfile(out_dir):
        err("Output path is a file.")
        sys.exit(1)

    t0 = time.time()
    section(f"PROCESSING  {os.path.basename(selected_file)}")
    try:
        analyzer = ExonideAnalyzer(
            selected_file, out_dir, include_known_udp=args.include_known_udp,
            formats=formats, full_export=not args.no_full_export,
            window=window, min_confidence=args.min_confidence, burst_gap=args.burst_gap
        )
        success = analyzer.analyze()
        if success or analyzer.stats["total_pkts"] > 0:
            analyzer.write_all()
            analyzer.print_dashboard()
        if success:
            ok(f"Analysis Complete! Time taken: {round(time.time() - t0, 2)}s")
            ok(f"Check output in: {out_dir}")
            info(f"Search later with:  python {os.path.basename(sys.argv[0])} -i \"{out_dir}\"")
            if not args.no_search_prompt and sys.stdin.isatty() and sys.stdout.isatty():
                interactive_search(out_dir)
        else:
            err("Analysis failed.")
            sys.exit(1)
    except KeyboardInterrupt:
        print("\nInterrupted by user.")
        sys.exit(130)
    except Exception as e:
        err(f"Unexpected error: {e}")
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    auto_run()