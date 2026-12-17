package com.example.core

data class ProtoFieldDef(
    val name: String,
    val type: Int,
    val typeName: String = "",
    val isRepeated: Boolean = false
)

object FfProtoSchema {
    val PACKED_VARINT_TYPES: Set<Int> = setOf(3, 4, 5, 8, 13, 14, 17, 18)
    val PACKED_FIXED32_TYPES: Set<Int> = setOf(2, 7, 15)
    val PACKED_FIXED64_TYPES: Set<Int> = setOf(1, 6, 16)

    val WT_COMPAT: Map<String, Set<Int>> = mapOf(
        "varint" to setOf(3, 4, 5, 8, 13, 14, 17, 18),
        "string" to setOf(9, 11, 12),
        "bytes" to setOf(9, 11, 12),
        "length_delimited" to setOf(9, 11, 12),
        "fixed32" to setOf(2, 7, 15),
        "fixed64" to setOf(1, 6, 16)
    )

    val ENUMS: Map<String, Map<Int, String>> by lazy {
        val base = HashMap<String, Map<Int, String>>(24).apply {
            put("LeaveReason", mapOf(0 to "NORMAL", 1 to "OFFLINE", 2 to "DROPMATCH", 3 to "ALLJOINROOM", 4 to "SOLOJOINROOM", 5 to "KICKOUT"))
            put("InviteChannelType", mapOf(0 to "PLAYER", 1 to "WORLD", 2 to "GUILD"))
            put("CreateFromType", mapOf(0 to "NONE", 1 to "OWNSELF", 2 to "GROUP", 3 to "RESERVATION"))
            put("JoinFromType", mapOf(0 to "NONE", 1 to "GROUP"))
            put("InviteeType", mapOf(0 to "NONE", 1 to "FRIEND", 2 to "GUILD", 3 to "MATCHGROUP", 4 to "MATCHKILLER", 5 to "MATCHCHICKEN", 6 to "CHAMPIONSHIP", 7 to "REVENGER", 8 to "CUP", 9 to "RESERVATION"))
            put("RoomType", mapOf(0 to "NONE", 1 to "CASUAL", 2 to "LEAGUE_NORMAL", 3 to "LEAGUE_OFFICIAL", 4 to "CHAMPIONSHIP", 5 to "LEAGUE_ULTIMATE", 6 to "LEAGUE_BATCH"))
            put("Type", mapOf(0 to "NONE", 1 to "CASUAL", 2 to "LEAGUE_NORMAL", 6 to "LEAGUE_BATCH", 7 to "WEREWOLVES", 8 to "WORKSHOP", 9 to "RUSHING_PETS"))
            put("TabType", mapOf(0 to "NONE", 1 to "NORMAL", 2 to "LEAGUE", 3 to "WEREWOLVES", 4 to "WORKSHOP", 5 to "RUSHING_PETS"))
            put("PlayerRole", mapOf(0 to "NONE", 1 to "MEMBER", 2 to "SPECTATOR"))
            put("DismissReason", mapOf(0 to "NONE", 1 to "NORMAL", 2 to "OFFLINE", 3 to "TIMEOUT", 4 to "ADMIN"))
            put("MatchMode", mapOf(0 to "NONE", 1 to "CASUAL", 2 to "RANKING", 3 to "ROOM", 4 to "CHAMPIONSHIP", 5 to "TRAINING", 6 to "CSRANKING", 7 to "CUP", 8 to "UGC", 9 to "PERIODIC", 10 to "UGC_PLUS", 999 to "COMMON"))
            put("GameMode", mapOf(
                0 to "NONE", 1 to "BattleRoyale", 2 to "SpeedRoyale", 3 to "FateRoyale", 4 to "ZombieSpeedRoyale",
                7 to "ZombieGround", 9 to "Jankenpon", 11 to "WinnerTakesAll", 12 to "Purge", 13 to "Reborn",
                14 to "HookBrick", 15 to "CS", 16 to "BigHead", 21 to "PumpkinSnatch", 22 to "ThrowingKnife",
                23 to "Training", 24 to "TDM", 25 to "Snowman", 26 to "ArmsRace", 27 to "BombMatch",
                28 to "Token", 29 to "Escort", 30 to "Reaper", 31 to "AttackOnHead", 32 to "Control",
                33 to "BankNote", 34 to "TeamArmsRace", 35 to "ADSpace", 36 to "StrikeOut", 37 to "Werewolves",
                38 to "Party", 39 to "FourSymbols", 40 to "TutorialBR", 41 to "TutorialCS", 42 to "ClanWar",
                43 to "FightClub", 44 to "RushingPets", 45 to "UGCParty", 46 to "UGC", 48 to "CombineWeapon",
                49 to "LoneWolfStrikeOut", 50 to "Ludo", 51 to "HappyFriday", 52 to "CSHardCore",
                53 to "UGCCommon", 54 to "PVP_MaxMode", 99 to "PVP", 100 to "PVE_MinMode",
                101 to "PVE_HYAKKI", 102 to "PVE_SVZombie", 103 to "PVE_MaxMode"
            ))
            put("GroupMode", mapOf(0 to "SOLO", 1 to "DUAL", 2 to "TRIPLE", 3 to "QUAD", 4 to "PENTA", 5 to "HEXA", 7 to "OCTA", 11 to "DOZEN"))
            put("MsgType", mapOf(0 to "DEFAULT", 1 to "FAST", 2 to "STICKY_SPEAKER", 3 to "RESERVATION", 4 to "INTERACTION"))
            put("VipCardType", mapOf(0 to "NONE", 1 to "WEEKLY", 2 to "MONTHLY", 3 to "SVIP"))
            put("GKHIPJFCCNI", mapOf(
                0 to "Unknown", 1 to "MatchGameTimeMs", 2 to "PhaseEndTime", 3 to "ATeamIndex", 4 to "BTeamIndex",
                5 to "AllTeams", 6 to "AllSurvivalTeamIndex", 7 to "MatchCurPhaseIndex", 8 to "MatchLastWinTeamIndex",
                9 to "MatchLastWinReason", 10 to "AllPlayers", 11 to "MatchCurRoundIndex", 12 to "TeamPlayers",
                13 to "LevelObjects", 14 to "IsInvalidMatch", 15 to "PhaseStartTime", 16 to "GetMapCenterPos",
                1001 to "ArrayLength", 1002 to "GetArrayElementByIndex", 1003 to "Compare", 1004 to "Arithmetic",
                2001 to "EventParamByIndex", 2002 to "MechanismBoolParam", 2003 to "MechanismIntParam",
                2004 to "MechanismFloatParam", 2005 to "GRIParamByIndex", 2006 to "GRIParamByName",
                2007 to "ConstBool", 2008 to "ConstInt", 2009 to "ConstFloat", 2010 to "ConstString",
                2011 to "ConstVector3", 2050 to "Iterator", 3001 to "SpawnPosByID", 3002 to "SpawnPosByRandomID",
                3003 to "EntityPRIByName", 3004 to "IsCanTriggerEnterActionByPriority", 3005 to "IsCheckPointCanTrigger",
                3006 to "IsCheckPointAllFinished", 20001 to "FilterPlayers", 20004 to "PlayerPRIByIndex",
                20005 to "PlayerHostTeam", 20006 to "PlayerCheckPointID", 20007 to "GetPlayerBornPos",
                20008 to "GetCheckPointPos", 20009 to "GetTeamateNearPos", 40002 to "GetTeamByTeamIndex",
                40003 to "GetTeamByTeamEntityID", 40004 to "TeamPRIByIndex", 40005 to "TeamScore"
            ))
            put("JOBLHFHJHJA", mapOf(
                0 to "Unknown", 1 to "MatchSwitch2Phase", 2 to "SetGRIParamByIndex", 3 to "SetGRIParamByName",
                4 to "ChangeHudState", 5 to "SetMatchCanMove", 6 to "DelLevelObject", 7 to "AddLevelObject",
                8 to "EnableUGCSpawnFence", 9 to "SetPRIParamByIndex", 10 to "SetPRIParamByName",
                11 to "GenerateRoundResult", 12 to "OpenSafeZone", 13 to "CloseSafeZone", 14 to "ShrinkSafeZone",
                20001 to "PlayerAddScore", 20002 to "PlayerTeleport", 20003 to "PlayerSetScore",
                20004 to "PlayerChangeHudState", 20005 to "PlayerChangeGodState", 20006 to "PlayerEnterKillZone",
                20007 to "PlayerUpdateAndCheckTriggerPriorityModule", 20008 to "PlayerUpdateCheckPointModule",
                20009 to "SetRevivePosition", 20010 to "BeginPendingRevive", 20011 to "MsgNotify",
                40001 to "TeamAddScore", 40002 to "TeamSetScore", 40003 to "TeamScoreSync", 40004 to "TeamRank1ToWin"
            ))
            put("LCIPBALGMFC", mapOf(
                0 to "Unknown", 1 to "OnMatchStart", 2 to "OnMatchLoop", 3 to "OnMatchEnd",
                4 to "OnRoundStart", 5 to "OnRoundEnd", 6 to "OnSwitchFaction", 7 to "OnPhaseStart",
                8 to "OnPhaseEnd", 9 to "OnCustomizeGRIChange", 10 to "OnGRIParamChange", 11 to "OnUserQuit",
                10001 to "OnPlayerRoundScoreChange", 10002 to "OnTeamRoundScoreChange",
                10003 to "OnEntityCustomizePRIChange", 10004 to "OnEntityPRIChange",
                20001 to "OnMatchAIArriveStronghold", 20002 to "OnMatchAIKillByPlayer",
                20003 to "OnPlayerDead", 20004 to "OnPlayerAssist", 20005 to "OnPlayerDamage",
                20006 to "OnPlayerKill", 20007 to "OnPlayerAdd", 20008 to "OnPlayerRevive",
                40001 to "OnRemoveTeam", 40002 to "OnAddTeam", 40003 to "OnTeamAllMemberDead"
            ))
            put("NKLPCICJPND", mapOf(0 to "Unknown", 1 to "AlwaysTrue", 2 to "Less", 3 to "LessEqual", 4 to "GreaterEqual", 5 to "Greater", 6 to "Equal", 7 to "NotEqual", 8 to "And", 9 to "Or"))
            put("OHAAMABDKEN", mapOf(0 to "Unknown", 1 to "Bool", 2 to "Int", 3 to "Float", 4 to "String", 5 to "Vector3", 6 to "IntArray"))
            put("OJBGMIOAJFN", mapOf(0 to "Unknown", 1 to "OnPlayerEnter", 2 to "OnPlayerExit", 3 to "OnPlayerEnterUpdatePriorityModule", 4 to "OnPlayerExitUpdatePriorityModule"))
            put("GPBIKBKCCKI", mapOf(0 to "Unknown", 1 to "Player", 2 to "Team"))
            put("KLEHHINDFNA", mapOf(0 to "Phase", 1 to "Round"))
            put("OPNCEEBBMJH", MagicByteCatalog.LEGACY_RUDP_CMD_NAMES)
        }
        base["COW.InviteeType"] = base["InviteeType"]!!
        base["COW.GameMode"] = base["GameMode"]!!
        base["COW.TabType"] = base["TabType"]!!
        base["SimpleJSON.Type"] = base["Type"]!!
        base
    }

    val MESSAGES: Map<String, Map<Int, ProtoFieldDef>> by lazy {
        HashMap<String, Map<Int, ProtoFieldDef>>(180).apply {
            addAuthAndLoginMessages(this)
            addAccountAndLobbyMessages(this)
            addGroupAndMatchMessages(this)
            addRoomAndSocialMessages(this)
            addRealtimeMessages(this)
        }
    }

    private fun f(num: Int, name: String, type: Int, typeName: String = "", repeated: Boolean = false): Pair<Int, ProtoFieldDef> =
        num to ProtoFieldDef(name = name, type = type, typeName = typeName, isRepeated = repeated)

    private fun MutableMap<String, Map<Int, ProtoFieldDef>>.def(name: String, vararg fields: Pair<Int, ProtoFieldDef>) {
        val m = LinkedHashMap<Int, ProtoFieldDef>(fields.size)
        for ((k, v) in fields) m[k] = v
        this[name] = m
    }

    private fun addAuthAndLoginMessages(m: MutableMap<String, Map<Int, ProtoFieldDef>>) {
        m.def(
            "MajorLogin",
            f(3, "event_time", 9), f(4, "game_name", 9), f(5, "platform_id", 5),
            f(7, "client_version", 9), f(8, "system_software", 9), f(9, "system_hardware", 9),
            f(10, "telecom_operator", 9), f(11, "network_type", 9), f(12, "screen_width", 13),
            f(13, "screen_height", 13), f(14, "screen_dpi", 9), f(15, "processor_details", 9),
            f(16, "memory", 13), f(17, "gpu_renderer", 9), f(18, "gpu_version", 9),
            f(19, "unique_device_id", 9), f(20, "client_ip", 9), f(21, "language", 9),
            f(22, "open_id", 9), f(23, "open_id_type", 9), f(24, "device_type", 9),
            f(25, "memory_available", 11, "MajorLoginGameSecurity"),
            f(29, "access_token", 9), f(30, "platform_sdk_id", 5),
            f(41, "network_operator_a", 9), f(42, "network_type_a", 9),
            f(57, "client_using_version", 9), f(73, "login_by", 5),
            f(74, "library_path", 9), f(76, "reg_avatar", 5), f(77, "library_token", 9),
            f(78, "channel_type", 5), f(79, "cpu_type", 5), f(81, "cpu_architecture", 9),
            f(83, "client_version_code", 9), f(86, "graphics_api", 9),
            f(88, "login_open_id_type", 5), f(89, "analytics_detail", 12),
            f(92, "loading_time", 13), f(93, "release_channel", 9), f(94, "extra_info", 9),
            f(97, "if_push", 5), f(98, "is_vpn", 5), f(99, "origin_platform_type", 9),
            f(100, "primary_platform_type", 9)
        )
        m.def("MajorLoginGameSecurity", f(6, "version", 5), f(8, "hidden_value", 4))
        m.def("StartMatch", f(2, "main", 11, "StartMatchMain"))
        m.def("StartMatchMain", f(7, "region_list", 11, "RegionItem", true), f(12, "client_version", 11, "ClientVersion"))
        m.def("RegionItem", f(3, "region", 9))
        m.def("ClientVersion", f(8, "remote_version", 9))
        m.def("ProtoReq", f(1, "cmd", 13), f(2, "data", 12))
    }

    private fun addAccountAndLobbyMessages(m: MutableMap<String, Map<Int, ProtoFieldDef>>) {
        m.def("AccountAntiAddictionInfo", f(1, "ban_mode", 13), f(2, "unban_time", 13))
        m.def("AccountEmoteRandomID", f(1, "account_id", 4), f(2, "random_id", 13))
        m.def("AccountEPLevelUpInfo", f(1, "account_id", 4), f(2, "level_before", 13), f(3, "level_after", 13), f(4, "unlock_ids", 13, "", true))
        m.def("AccountHackerTagInfo", f(1, "hacker_tag", 13), f(2, "hackerpool_time", 3))
        m.def("AccountIDCPingInfo", f(1, "idc", 9), f(2, "ping", 5))
        m.def("AccountLevelUpInfo", f(1, "account_id", 4), f(2, "level_before", 13), f(3, "level_after", 13), f(4, "new_exp", 13), f(5, "awards", 11, "AwardDataTCP"))
        m.def(
            "AccountMatchInfo",
            f(1, "account_id", 4), f(2, "nickname", 9), f(3, "lock_region", 9), f(4, "level", 13),
            f(5, "avatar_id", 13), f(6, "skin_color", 13), f(7, "clothes", 13, "", true),
            f(8, "loadouts", 11, "LoadoutInfo", true), f(9, "banner_id", 13), f(10, "head_pic", 13),
            f(11, "slots", 13, "", true), f(12, "skills", 13, "", true), f(13, "clan_name", 9),
            f(14, "mmr_info", 11, "MMRInfo", true), f(15, "rank", 13), f(16, "ranking_points", 13),
            f(17, "role", 13), f(18, "has_elite_pass", 8), f(19, "badge_cnt", 13), f(20, "badge_id", 13),
            f(21, "ep_goldlimit_bonus", 13), f(22, "room_cards", 11, "RoomCardInfo", true),
            f(23, "show_rank", 8), f(24, "emotes", 11, "EmoteInfo", true),
            f(25, "red_envelopes", 11, "RedEnvelopeInfo", true), f(26, "shows", 13, "", true),
            f(27, "pet_info", 11, "PetInfo"), f(28, "pve_primary_weapon_skin", 13),
            f(29, "revive_tokens", 11, "ReviveTokenInfo", true), f(30, "wallet", 11, "WalletInfo"),
            f(31, "platform_type", 13), f(32, "wta_free_match_num_today", 13),
            f(33, "chips", 11, "ChipInfo"), f(34, "wtaDesc", 11, "WinnerTakesAllDesc"),
            f(35, "warm_game", 11, "WarmGameInfo"), f(36, "anti_addiction_info", 11, "AccountAntiAddictionInfo"),
            f(37, "championship_info", 11, "ChampionshipInfo"), f(38, "linkage_info", 11, "LinkageInfo"),
            f(39, "cs_rank", 13), f(40, "cs_ranking_points", 13), f(41, "pin_id", 13),
            f(42, "is_cs_ranking_ban", 8), f(43, "is_trial_avatar", 8),
            f(44, "hacker_tag", 11, "AccountHackerTagInfo"), f(45, "create_at", 3),
            f(46, "training_token_info", 11, "TrainingTokenInfo"), f(47, "ranking_bot_points", 13),
            f(48, "intimacy_relation_info", 11, "IntimacyRelation", true), f(49, "mem_value", 9),
            f(50, "workshop", 11, "WorkshopInfo"), f(51, "cup_match_info", 11, "CupMatchInfo"),
            f(52, "game_bag_show", 13), f(53, "ingame_items", 11, "IngameItem", true),
            f(54, "clan_war_match_info", 11, "ClanWarMatchInfo"), f(55, "peak_rank_pos", 13),
            f(56, "cs_peak_rank_pos", 13), f(57, "clan_badge", 13),
            f(58, "cs_ranking_stats", 11, "StatsInfo"), f(59, "cs_heroic_seasons", 13, "", true),
            f(60, "battle_tags", 11, "BattleTagInfo", true), f(61, "prefers_info", 11, "AccountPrefersInfo"),
            f(62, "clan_id", 4), f(63, "periodic_rank", 13), f(64, "periodic_ranking_points", 13),
            f(65, "max_lobby_display_info", 11, "MaxLobbyDisplayInfo"), f(66, "cs_ranking_bot_points", 13)
        )
        m.def("AccountPrefersInfo", f(3, "pregame_show_choices", 13, "", true), f(4, "hide_captain_lobby", 8))
        m.def("AccountRoleInfo", f(1, "account_id", 4), f(2, "role", 13))
        m.def("ActivityUpdateInfo", f(1, "id", 13), f(2, "data", 13), f(3, "state", 13), f(4, "context", 9))
        m.def("ActivityUpdateNtf", f(1, "activitys", 11, "ActivityUpdateInfo", true))
        m.def("AddMoneyHeistHelpNtf", f(1, "helper_id", 4), f(2, "helper_name", 9), f(3, "deposit", 13), f(4, "current_speed_from_friend", 13), f(5, "speed_change_time", 13))
        m.def("AIInfo", f(1, "ai_index", 9), f(2, "ai_num", 13))
        m.def("AntiAddictionHint", f(1, "account_id", 4), f(2, "title_string", 9), f(3, "hint_string", 9), f(4, "play_time", 13), f(5, "ban_mode", 13), f(6, "unban_time", 13), f(7, "age_state", 13))
        m.def("AntiAddictionPlayerInfoNtf", f(1, "nick_name", 9), f(2, "ban_mode", 13))
        m.def("ApplyForDeputyReq", f(1, "clan_id", 4))
        m.def("AppointClanWarNewCaptainReq", f(1, "old_captain_id", 4), f(2, "new_captain_id", 4))
        m.def("ApproveChampionshipTeamInvitationReq", f(1, "invitee_id", 4), f(2, "team_id", 4))
        m.def("ApproveCupTeamInvitationReq", f(1, "invitee_id", 4), f(2, "cup_team_id", 4), f(3, "cup_type", 13), f(4, "cup_id", 13))
        m.def("ApproveInvitationReq", f(1, "invitee_id", 4), f(2, "clan_id", 4))
        m.def("AutoJoinReq", f(1, "clan_id", 4), f(2, "clan_channel_secret", 9))
        m.def("AwakenTaskChangeInfo", f(1, "avatar_id", 13), f(2, "task_type", 13), f(3, "data", 13), f(4, "state", 13))
        m.def("AwakenTaskChangeNtf", f(1, "awaken_tasks", 11, "AwakenTaskChangeInfo", true))
        m.def("AwardDataTCP", f(1, "items", 11, "ItemTCP", true))
        m.def("BattleTagInfo", f(1, "tag_id", 13), f(2, "count", 13))
        m.def("BriefProfile", f(1, "nickname", 9), f(2, "head_pic", 13), f(3, "banner_id", 13), f(4, "rank", 13), f(5, "pin_id", 13), f(6, "role", 13))
        m.def("ChampionshipInfo", f(1, "team_id", 4), f(2, "country_or_area", 9), f(3, "member_ids", 4, "", true), f(4, "limited_level", 13), f(5, "limited_ranking_point", 13), f(6, "is_qualified", 8), f(7, "upper_limited_level", 13), f(8, "upper_limited_ranking_point", 13), f(9, "player_num_min", 13))
        m.def("ChangeMapNtf", f(1, "map_ids", 13, "", true), f(2, "game_mode", 13))
        m.def("ChangePubPvtNtf", f(1, "is_public", 8))
        m.def("ChangePubPvtReq", f(1, "is_public", 8))
        m.def("ChannelIDReq", f(1, "channel_id", 4), f(2, "channel_type", 13), f(3, "channel_lang", 9), f(4, "channel_secret", 9))
        m.def("ChatMutedTTLNtf", f(1, "ttl", 3))
        m.def("ChipInfo", f(1, "id", 13), f(2, "cnt", 13), f(3, "expire_time", 13))
        m.def("ChummyDismissedNtf", f(1, "chummy_id", 4), f(2, "multi_relation_type", 13))
        m.def("ChummyIntimacyChangeNtf", f(1, "chummy_id", 4), f(2, "multi_relation_type", 13), f(3, "total_intimacy", 13))
        m.def("ChummyRequestNtf", f(1, "applicant_id", 4))
        m.def("ChummyStateChangeNtf", f(1, "chummy_id", 4), f(2, "multi_relation_type", 13), f(3, "relation_state", 13), f(4, "state_update_at", 3))
        m.def("ClanWarMatchInfo", f(1, "team_id", 4), f(2, "captain_id", 4), f(3, "member_ids", 4, "", true), f(4, "min_player", 13), f(5, "members_match_info", 11, "ClanWarMemberMatchInfo", true), f(6, "clan_war_mmr", 13))
        m.def("ClanWarMemberMatchInfo", f(1, "member_id", 4), f(2, "signature_md5", 9), f(3, "using_version", 13), f(4, "system_platform", 13), f(5, "client_info", 11, "MatchClientInfo"))
        m.def("ConfirmAddChampionshipTeamReq", f(1, "team_id", 4), f(2, "confirmer_id", 4))
        m.def("ConfirmAddCupTeamReq", f(1, "cup_team_id", 4), f(2, "confirmer_id", 4), f(3, "cup_type", 13), f(4, "cup_id", 13))
        m.def("ConfirmAddingChummyNtf", f(1, "applicant_id", 4))
        m.def("ConfirmAddReq", f(1, "clan_id", 4), f(2, "confirmer_id", 4), f(3, "clan_channel_secret", 9))
        m.def("CSRankingBanNtf", f(1, "nickname", 9))
        m.def("CupMatchInfo", f(1, "infos", 11, "TypedCupMatchInfo", true), f(2, "limited_level", 13), f(3, "limited_rank", 13), f(4, "upper_limited_level", 13), f(5, "upper_limited_rank", 13), f(6, "player_count_limit", 13))
        m.def("CustomRoomSinglePlayerMatchStats", f(1, "group_score", 13), f(2, "group_rank", 13), f(3, "player_kills", 13), f(4, "player_headshot", 13), f(5, "player_damage", 13), f(6, "player_grenade_use_count", 13), f(7, "player_ice_wall_use_count", 13), f(8, "player_survival_time", 13), f(9, "player_help_teammates_count", 13), f(11, "player_match_count", 13))
        m.def("DeclineChampionshipTeamInvitationReq", f(1, "invitee_id", 4))
        m.def("DeputyCaptainReq", f(1, "clan_id", 4), f(2, "deputy_id", 4))
        m.def("DismissChampionshipTeamReq", f(1, "team_id", 4), f(2, "dismisser_id", 4), f(3, "team_name", 9))
        m.def("DismissCupTeamReq", f(1, "cup_team_id", 4), f(2, "dismisser_id", 4), f(3, "cup_team_name", 9), f(4, "cup_type", 13), f(5, "cup_id", 13))
        m.def("DismissReq", f(1, "clan_id", 4), f(2, "dismisser_id", 4), f(3, "clan_name", 9))
        m.def("EmoteInfo", f(1, "slot_id", 13), f(2, "emote_id", 13))
        m.def("Empty")
        m.def("EmulatorCheckPlayersNtf", f(1, "account_ids", 4, "", true))
        m.def("EmulatorPlayerNtf", f(1, "emulator_account_id", 4))
        m.def("FreshActivityUpdateInfo", f(1, "id", 13), f(2, "data", 13), f(3, "state", 13))
        m.def("FreshActivityUpdateNtf", f(1, "activitys", 11, "FreshActivityUpdateInfo", true))
        m.def("FriendReq", f(1, "adder", 4), f(3, "addee", 4), f(4, "lock_region", 9), f(5, "noti_region", 9))
        m.def("GameOpeningInfoReq", f(1, "region", 9), f(2, "language", 9))
        m.def("GetGroupCodeNtf", f(1, "group_code", 9))
        m.def("GetGroupCodeReq", f(1, "group_id", 4))
        m.def("GoliathAFKGroupUpdateNtf", f(1, "group_id", 4))
    }

    private fun addGroupAndMatchMessages(m: MutableMap<String, Map<Int, ProtoFieldDef>>) {
        m.def("GroupAcceptJoinReq", f(1, "group_id", 4), f(2, "joiner_account_id", 4), f(3, "joiner_available_maps", 13, "", true), f(4, "joiner_emulator_score", 13), f(5, "joiner_country_code", 9), f(6, "joiner_signature_md5", 9), f(7, "joiner_using_version", 13), f(8, "invitee_type", 14, "COW.InviteeType"), f(11, "joiner_system_platform", 13), f(12, "joiner_client_info", 11, "MatchClientInfo"), f(13, "joiner_ping_list", 11, "AccountIDCPingInfo", true))
        m.def("GroupAcceptReq", f(1, "group_id", 4), f(3, "inviter_account_id", 4), f(4, "available_maps", 13, "", true), f(5, "group_code", 9), f(6, "invite_channel_type", 14, "InviteChannelType"), f(8, "system_platform", 13), f(9, "client_info", 11, "MatchClientInfo"), f(10, "secret_code", 9), f(11, "ping_list", 11, "AccountIDCPingInfo", true))
        m.def("GroupChangeAvailableMapsNtf", f(1, "account_id", 4), f(2, "available_maps", 13, "", true))
        m.def("GroupChangeAvailableMapsReq", f(1, "group_id", 4), f(2, "available_maps", 13, "", true))
        m.def("GroupChangeReq", f(1, "group_id", 4), f(2, "auto_group", 8), f(3, "group_mode", 13), f(4, "game_mode", 13), f(5, "map_ids", 13, "", true), f(7, "difficulty", 13), f(8, "match_mode", 13), f(9, "required_rank", 13), f(10, "group_tag", 9), f(11, "workshop_code", 9), f(12, "workshop_name", 9))
        m.def("GroupCreateReq", f(2, "map_ids", 13, "", true), f(3, "game_mode", 13), f(4, "group_mode", 13), f(5, "language", 9), f(6, "difficulty", 13), f(8, "ping_list", 11, "AccountIDCPingInfo", true), f(9, "match_mode", 13), f(10, "available_maps", 13, "", true), f(11, "from_type", 14, "CreateFromType"), f(13, "system_platform", 13), f(14, "client_info", 11, "MatchClientInfo"), f(15, "required_rank", 13), f(16, "group_tag", 9), f(17, "workshop_code", 9), f(18, "workshop_name", 9))
        m.def("GroupDismissNtf", f(1, "leaver_id", 4), f(2, "group_id", 4), f(3, "reason", 14, "LeaveReason"))
        m.def("GroupInfo", f(1, "group_id", 4), f(2, "region", 9), f(3, "auto_group", 8), f(4, "group_mode", 13), f(6, "members", 11, "GroupMemberInfo", true), f(7, "map_ids", 13, "", true), f(8, "game_mode", 13), f(9, "difficulty", 13), f(10, "match_mode", 13), f(11, "group_code", 9), f(12, "ranking_match_type", 13), f(13, "is_public", 8), f(14, "secret_code", 9), f(15, "required_rank", 13), f(16, "group_tag", 9), f(17, "voice_id", 4), f(18, "workshop_code", 9), f(19, "workshop_name", 9), f(20, "max_lobby_display_info", 11, "MaxLobbyDisplayInfo"), f(21, "hide_captain_lobby", 8))
        m.def("GroupInfoReq", f(1, "group_id", 4))
        m.def("GroupInviteNtf", f(1, "group_id", 4), f(2, "inviter_info", 11, "GroupMemberInfo"), f(4, "map_ids", 13, "", true), f(5, "game_mode", 13), f(6, "group_mode", 13), f(7, "match_mode", 13), f(8, "secret_code", 9))
        m.def("GroupInviteReq", f(1, "invitee_id", 4), f(2, "invitee_region", 9), f(3, "channel_type", 14, "InviteChannelType"), f(4, "invitee_type", 14, "COW.InviteeType"))
        m.def("GroupJoinReq", f(1, "participant_id", 4), f(2, "self_region", 9), f(3, "from_type", 14, "JoinFromType"), f(4, "target_type", 14, "COW.InviteeType"), f(5, "available_maps", 13, "", true), f(6, "nickname", 9), f(7, "rank", 13), f(8, "ranking_points", 13), f(9, "emulator_score", 13), f(10, "country_code", 9), f(11, "signature_md5", 9), f(12, "using_version", 13), f(13, "partic_group_id", 4), f(16, "system_platform", 13), f(17, "client_info", 11, "MatchClientInfo"), f(18, "cs_rank", 13), f(19, "cs_ranking_points", 13), f(20, "ping_list", 11, "AccountIDCPingInfo", true), f(21, "peak_rank_pos", 13), f(22, "cs_peak_rank_pos", 13))
        m.def("GroupJoinRequestNtf", f(1, "joiner_id", 4), f(2, "available_maps", 13, "", true), f(3, "nickname", 9), f(4, "rank", 13), f(5, "ranking_points", 13), f(6, "emulator_score", 13), f(7, "country_code", 9), f(8, "signature_md5", 9), f(9, "using_version", 13), f(10, "target_type", 14, "COW.InviteeType"), f(13, "system_platform", 13), f(14, "client_info", 11, "MatchClientInfo"), f(15, "cs_rank", 13), f(16, "cs_ranking_points", 13), f(17, "ping_list", 11, "AccountIDCPingInfo", true), f(18, "peak_rank_pos", 13), f(19, "cs_peak_rank_pos", 13))
        m.def("GroupJoinRoomReq", f(1, "room_id", 4), f(2, "code", 9), f(3, "group_id", 4), f(4, "is_solo", 8), f(5, "group_name", 9), f(6, "room_type", 14, "RoomType"), f(7, "group_abbr_name", 9))
        m.def("GroupLeaveNtf", f(1, "leaver_id", 4), f(2, "reason", 14, "LeaveReason"), f(3, "group_info", 11, "GroupInfo"))
        m.def("GroupLeaveReq", f(1, "group_id", 4))
        m.def("GroupMemberAccounts", f(1, "ids", 4, "", true))
        m.def("GroupMemberInfo", f(1, "account_id", 4), f(2, "nickname", 9), f(3, "region", 9), f(4, "join_time", 4), f(5, "level", 13), f(6, "avatar_id", 13), f(7, "skin_color", 13), f(8, "clothes", 13, "", true), f(9, "ready", 8), f(10, "rank", 13), f(11, "ranking_points", 13), f(12, "banner_id", 13), f(13, "head_pic", 13), f(14, "role", 13), f(15, "shows", 13, "", true), f(16, "pet_info", 11, "GroupMemberPetInfo"), f(17, "pve_weapon_id", 13), f(18, "available_maps", 13, "", true), f(19, "cs_rank", 13), f(20, "cs_ranking_points", 13), f(21, "pin_id", 13), f(22, "is_cs_ranking_ban", 8), f(23, "intimacy_relations", 11, "IntimacyRelation", true), f(24, "using_version", 13), f(25, "is_emulator", 8), f(26, "game_bag_show", 13), f(27, "peak_rank_pos", 13), f(28, "cs_peak_rank_pos", 13), f(29, "periodic_rank", 13), f(30, "periodic_ranking_points", 13))
        m.def("GroupMemberPetInfo", f(1, "id", 13), f(2, "name", 9), f(3, "level", 13), f(4, "skin_id", 13))
        m.def("GroupReadyReq", f(1, "group_id", 4), f(2, "ready", 8))
        m.def("GroupRefuseReq", f(1, "group_id", 4))
        m.def("GroupSpectateRoomReq", f(1, "room_id", 4), f(2, "code", 9), f(3, "group_id", 4), f(4, "is_solo", 8), f(5, "room_type", 14, "RoomType"))
        m.def("GroupStartNtf", f(1, "group_info", 11, "GroupInfo"), f(2, "avg_wait_time_sec", 13))
        m.def("GroupStartReq", f(1, "group_id", 4), f(2, "workshop_group_mode", 13), f(3, "workshop_codes", 9, "", true), f(4, "is_workshop_team_contest", 8), f(5, "workshop_name", 9), f(6, "workshop_team_counts", 13, "", true))
        m.def("GroupStopNtf", f(1, "stoper_info", 11, "GroupMemberInfo"), f(2, "group_info", 11, "GroupInfo"))
        m.def("GroupStopReq", f(1, "group_id", 4))
        m.def("MatchClientInfo", f(1, "tpsdk_str", 9), f(2, "start_time", 13), f(3, "file_exception", 12), f(4, "lib_result", 12), f(5, "exception_count", 13), f(6, "scan_count", 13), f(7, "native_result", 12), f(8, "client_version", 9), f(9, "channel_type", 13), f(10, "architecture_type", 13))
        m.def("MatchEndInfo", f(1, "championship_type", 13))
        m.def("MatchmakingCheckIngamePlayerReq", f(1, "system_platform", 13))
        m.def("MatchmakingDropMatchReq", f(1, "group_id", 4), f(2, "game_mode", 14, "COW.GameMode"))
        m.def("MatchmakingGroupStartReq", f(1, "map_ids", 13, "", true), f(2, "group_id", 4), f(3, "group_mode", 14, "GroupMode"), f(4, "players", 11, "MatchmakingPlayer", true), f(6, "game_mode", 14, "COW.GameMode"), f(7, "difficulty", 13), f(8, "auto_group", 8), f(9, "group_members", 11, "GroupMemberAccounts", true), f(11, "group_idc", 9), f(12, "match_mode", 14, "MatchMode"), f(13, "random_map_id", 13), f(14, "voice_id", 4), f(15, "workshop_codes", 9, "", true), f(16, "is_workshop_team_contest", 8), f(17, "workshop_team_counts", 13, "", true))
        m.def("MatchmakingMassGroupCancelReq", f(1, "group_id", 4))
        m.def("MatchmakingMassGroupStartReq", f(1, "map_ids", 13, "", true), f(2, "group_id", 4), f(3, "match_mode", 14, "MatchMode"), f(4, "group_mode", 14, "GroupMode"), f(5, "game_mode", 14, "COW.GameMode"), f(6, "difficulty", 13), f(7, "member_ids", 4, "", true), f(8, "ping_list", 11, "AccountIDCPingInfo", true), f(9, "system_platform", 13), f(10, "client_info", 11, "MatchClientInfo"))
        m.def("MatchmakingPlayer", f(1, "account_id", 4), f(2, "conn_id", 4), f(3, "group_id", 4), f(4, "noti_region", 9), f(5, "basic_info", 11, "AccountMatchInfo"), f(6, "is_hacker", 8), f(7, "using_version", 13), f(8, "ip_region", 9), f(9, "emulator_score", 13), f(10, "hacker_cdt_id", 13), f(11, "ping_list", 11, "AccountIDCPingInfo", true), f(12, "pre_group_idc", 9))
        m.def("MatchmakingStartNtf", f(1, "map_ids", 13, "", true), f(2, "game_mode", 13), f(3, "difficulty", 13), f(4, "match_mode", 13), f(5, "avg_wait_time_sec", 13))
        m.def("MatchmakingStartReq", f(1, "map_ids", 13, "", true), f(2, "game_mode", 13), f(4, "difficulty", 13), f(5, "wta_currency_type", 13), f(7, "ping_list", 11, "AccountIDCPingInfo", true), f(8, "match_mode", 13), f(9, "available_maps", 13, "", true), f(11, "system_platform", 13), f(12, "client_info", 11, "MatchClientInfo"), f(13, "workshop_codes", 9, "", true), f(14, "workshop_group_mode", 14, "GroupMode"), f(15, "is_workshop_team_contest", 8), f(16, "workshop_team_counts", 13, "", true))
        m.def("MatchmakingSussNtf", f(1, "match_id", 4), f(2, "server_addr", 9), f(3, "secret", 9), f(4, "prepare_token", 9), f(5, "sleep_ms", 13), f(6, "map_id", 13), f(7, "game_mode", 13), f(8, "match_mode", 13), f(9, "use_cache", 8), f(11, "level_visual_style", 13), f(12, "difficulty", 13), f(13, "first_login", 8), f(14, "is_in_special_pool", 8), f(15, "workshop_settings", 12), f(17, "object_attribute_settings", 12), f(18, "pregame_infos", 11, "MatchPregameInfo", true), f(19, "workshop_code", 9), f(20, "workshop_name", 9), f(21, "group_mode", 14, "GroupMode"), f(22, "is_in_emulator_pool", 8))
        m.def("MatchPregameInfo", f(1, "account_id", 4), f(2, "head_pic", 13), f(3, "nickname", 9), f(4, "avatar_id", 13), f(5, "has_elite_pass", 8), f(6, "badge_cnt", 13), f(7, "badge_id", 13), f(8, "battle_tags", 11, "BattleTagInfo", true), f(9, "cs_rank", 13), f(10, "cs_ranking_points", 13), f(11, "cs_heroic_seasons", 13, "", true), f(12, "cs_ranking_stats", 11, "StatsInfo"), f(14, "prefers", 11, "AccountPrefersInfo"))
        m.def(
            "MatchPrepareInfo",
            f(1, "account_id", 4), f(2, "nickname", 9), f(3, "level", 13), f(4, "avatar_id", 13),
            f(5, "skin_color", 13), f(6, "clothes", 13, "", true), f(7, "slots", 13, "", true),
            f(8, "group_id", 4), f(9, "group_mode", 14, "GroupMode"), f(10, "match_id", 4),
            f(11, "wait_join_time", 13), f(12, "room_role", 13), f(13, "bot_cnt", 13),
            f(14, "ranking_points", 5), f(15, "skills", 13, "", true), f(16, "lock_region", 9),
            f(17, "noti_region", 9), f(18, "match_mode", 14, "MatchMode"), f(19, "banner_id", 13),
            f(20, "head_pic", 13), f(21, "clan_name", 9), f(22, "season_rank", 13),
            f(23, "loadouts", 11, "LoadoutInfo", true), f(24, "map_id", 13),
            f(25, "game_mode", 14, "COW.GameMode"), f(26, "room_id", 4), f(27, "has_elite_pass", 8),
            f(28, "badge_cnt", 13), f(29, "badge_id", 13), f(30, "use_cache", 8),
            f(32, "ep_goldlimit_bonus", 13), f(33, "bot_cnt_lv1", 13), f(34, "bot_cnt_lv2", 13),
            f(35, "bot_cnt_lv3", 13), f(36, "bot_cnt_lv4", 13), f(37, "enable_death_spectate", 8),
            f(39, "room_type", 13), f(40, "show_rank", 8), f(41, "emotes", 11, "EmoteInfo", true),
            f(42, "group_name", 9), f(43, "enable_group_icon", 8), f(44, "red_envelopes", 11, "RedEnvelopeInfo", true),
            f(45, "shows", 13, "", true), f(46, "pet_info", 11, "PetInfo"), f(47, "difficulty", 13),
            f(48, "pve_primary_weapon_skin", 13), f(49, "revive_tokens", 11, "ReviveTokenInfo", true),
            f(50, "wallet", 11, "WalletInfo"), f(51, "revive_token_cost", 11, "ReviveTokenCost"),
            f(52, "wta_currency_type", 13), f(53, "warmGame", 11, "WarmGameInfo"), f(55, "room_max_mmr", 13),
            f(56, "max_level", 13), f(57, "room_setting", 13), f(58, "custom_room_match_stats", 11, "CustomRoomSinglePlayerMatchStats"),
            f(59, "championship_info", 11, "ChampionshipInfo"), f(60, "room_creator_id", 4),
            f(61, "linkage_activity_info", 11, "LinkageInfo"), f(62, "room_min_mmr", 13),
            f(63, "level_of_min_mmr_player", 13), f(64, "bot_cnt_lv5", 13), f(65, "bot_cnt_lv6", 13),
            f(66, "casual_player_safe_zone_switch", 13), f(67, "pin_id", 13), f(68, "room_setting2", 13),
            f(69, "training_token_info", 11, "TrainingTokenInfo"), f(70, "group_abbr_name", 9),
            f(71, "is_cs_advanced", 8), f(72, "cs_advanced_setting", 12), f(73, "werewolves_room_param", 13),
            f(74, "werewolves_room_param2", 13), f(75, "cup_info", 11, "TokenCupMatchInfo"),
            f(76, "game_bag_show", 13), f(77, "ingame_items", 11, "IngameItem", true),
            f(78, "werewolves_room_param3", 13), f(79, "voice_id", 4), f(80, "pre_group_id", 4),
            f(81, "peak_rank_pos", 13), f(82, "mode_settings", 12), f(83, "clan_badge", 13),
            f(84, "clan_id", 4), f(85, "ai_cnt", 13), f(86, "ai_infos", 11, "AIInfo", true),
            f(87, "workshop_team_index", 13)
        )
        m.def("MatchStatsRes", f(1, "account_id", 4), f(2, "match_id", 4), f(5, "level_before", 13), f(6, "level_after", 13), f(7, "income", 12), f(8, "match_stats", 12), f(9, "group_mode", 13))
    }

    private fun addRoomAndSocialMessages(m: MutableMap<String, Map<Int, ProtoFieldDef>>) {
        m.def("IngameItem", f(1, "item_id", 13), f(2, "cnt", 13))
        m.def("IntimacyChangeNtf", f(1, "related_friend_id", 4), f(2, "relation_type", 13), f(3, "add_value", 13))
        m.def("IntimacyRelation", f(1, "related_friend_id", 4), f(2, "relation_type", 13), f(3, "intimacy", 13))
        m.def("InventoryEpCardNtf", f(1, "code", 9), f(2, "is_active", 8))
        m.def("InventoryRebateCardNtf", f(1, "txn_type", 13), f(2, "rebate_card_id", 13), f(3, "point_amount", 5), f(4, "channel_id", 13), f(5, "channel_name", 9), f(6, "currency", 9), f(7, "currency_amount", 2))
        m.def("InventoryTopupNtf", f(1, "txn_type", 13), f(2, "recharge_points", 5), f(3, "currency", 9), f(4, "currency_amount", 2))
        m.def("InventoryWalletUpdateNtf", f(1, "coins", 13), f(2, "gems", 5))
        m.def("InviteToChampionshipTeamReq", f(1, "inviter_id", 4), f(2, "inviter_name", 9), f(3, "team_id", 4), f(4, "team_name", 9))
        m.def("InviteToClanReq", f(1, "inviter_id", 4), f(2, "clan_id", 4), f(3, "clan_name", 9), f(4, "inviter_name", 9))
        m.def("InviteToClanWarReq", f(1, "inviter_id", 4))
        m.def("InviteToCupTeamReq", f(1, "inviter_id", 4), f(2, "inviter_name", 9), f(3, "cup_team_id", 4), f(4, "cup_team_name", 9), f(5, "cup_type", 13), f(6, "cup_id", 13))
        m.def("ItemTCP", f(1, "id", 13), f(2, "cnt", 13))
        m.def("JoinClanWarReq", f(1, "new_member_id", 4), f(2, "new_member_type", 13))
        m.def("JoinRoomPlayerInfo", f(1, "conn_id", 4), f(2, "emulator_score", 13), f(3, "basic_info", 11, "AccountMatchInfo"), f(4, "available_maps", 13, "", true), f(5, "country_code", 9), f(6, "using_version", 13))
        m.def("JoinWorldChanNtf", f(1, "channel_id", 4), f(2, "left_talk_times_default", 13), f(3, "left_talk_times_fast", 13), f(4, "daily_msg_limit_default", 13), f(5, "daily_msg_limit_fast", 13), f(6, "enable_custom_msg", 8))
        m.def("JumpsuitReceiveHelpNtf", f(1, "helper_id", 4), f(2, "helper_name", 9), f(3, "help_time", 3))
        m.def("KickOutReq", f(1, "kickout_id", 4))
        m.def("LightFeatureNtf", f(1, "feature_name", 9), f(2, "feature_data", 12), f(3, "data_len", 13), f(4, "data_crc", 13))
        m.def("LikeMsg", f(1, "account_id", 4), f(2, "liked", 8))
        m.def("LikeMsgReq", f(1, "sender_id", 4), f(2, "like_list", 11, "LikeMsg", true))
        m.def("LinkageActivityUpdateInfo", f(1, "id", 13), f(2, "today_data", 13), f(3, "total_data", 13), f(4, "state", 13))
        m.def("LinkageActivityUpdateNtf", f(1, "activity", 11, "LinkageActivityUpdateInfo"))
        m.def("LinkageInfo", f(1, "activity_id", 13), f(2, "activity_type", 13), f(3, "today_data", 13), f(4, "day", 13))
        m.def("LoadoutInfo", f(1, "loadout_id", 13), f(2, "loadout_num", 13), f(3, "is_free_play", 8))
        m.def("LockCupTeamReq", f(1, "cup_team_id", 4), f(2, "cup_type", 13), f(3, "cup_id", 13))
        m.def("ManualMapRewardUpdateInfo", f(1, "map_id", 13), f(2, "state", 13))
        m.def("ManualMapRewardUpdateNtf", f(1, "map_info", 11, "ManualMapRewardUpdateInfo"))
        m.def("ManualWeaponRewardUpdateInfo", f(1, "quantity_period", 13), f(2, "state", 13))
        m.def("ManualWeaponRewardUpdateNtf", f(1, "weapons", 11, "ManualWeaponRewardUpdateInfo", true))
        m.def("MaxLobbyDisplayInfo", f(1, "weapon_ids", 13, "", true), f(2, "vehicle_display", 13), f(3, "gloo_display", 13), f(4, "skyboard_display", 13))
        m.def("MemberPrepareReq", f(1, "member_id", 4), f(2, "need_prepare", 8))
        m.def("MMRInfo", f(1, "game_mode", 14, "COW.GameMode"), f(2, "mmr", 13), f(3, "bot_point", 13))
        m.def("NewLuckyBagList", f(1, "new_lucky_bags", 11, "NewLuckyBagReq", true))
        m.def("NewLuckyBagReq", f(1, "clan_id", 4), f(2, "bag_id", 4), f(3, "creater_id", 4), f(4, "created_at", 4), f(5, "total_num", 13), f(6, "reason", 13), f(7, "level", 13), f(8, "type", 13))
        m.def("NewPlayerLevelUpTaskUpdateInfo", f(1, "id", 13), f(2, "state", 13))
        m.def("NewPlayerLevelUpTaskUpdateNtf", f(1, "tasks", 11, "NewPlayerLevelUpTaskUpdateInfo", true))
        m.def("PetInfo", f(1, "id", 13), f(2, "name", 9), f(3, "level", 13), f(4, "exp", 13), f(5, "skin_id", 13), f(7, "actions", 13, "", true), f(8, "skills", 11, "PetSkillInfo", true))
        m.def("PetLevelUpNtf", f(1, "id", 13), f(2, "old_level", 13), f(3, "new_level", 13), f(4, "old_exp", 13), f(5, "new_exp", 13), f(6, "add_exp", 13))
        m.def("PetSkillInfo", f(1, "skill_id", 13), f(2, "skill_level", 13))
        m.def("PrepareClanWarReq", f(1, "member_id", 4), f(2, "has_prepared", 8))
        m.def("PresenceInfo", f(1, "i", 4), f(2, "r", 9), f(3, "p", 13), f(4, "update_time", 3), f(5, "m", 13), f(6, "g", 13), f(7, "a", 13), f(8, "gi", 4))
        m.def("PresenceListReq", f(1, "account_ids", 4, "", true), f(2, "account_list_type", 13))
        m.def("PresenceListRes", f(1, "presences", 11, "PresenceInfo", true), f(2, "account_list_type", 13), f(3, "offline_account_ids", 4, "", true))
        m.def("ProfileNewSkillNtf", f(1, "new_skill_id", 13))
        m.def("PushMailNtf", f(1, "new_mail_cnt", 13))
        m.def("QuitClanWarReq", f(1, "quit_member_id", 4), f(2, "new_captain_id", 4))
        m.def("RampagePointsUpdateNtf", f(1, "account_id", 4), f(2, "rampage_points", 4), f(3, "rampage_rank", 13))
        m.def("RecvAntiDataReq", f(1, "anti_data", 12), f(2, "data_len", 13))
        m.def("RedEnvelopeInfo", f(1, "id", 13), f(2, "cnt", 13), f(3, "expire_time", 13))
        m.def("RelatedFriendOnlineNtf", f(1, "account_id", 4), f(2, "relation_type", 13))
        m.def("RelatedFriendRequestNtf", f(1, "friend_id", 4), f(2, "request_time", 3), f(3, "relation_type", 13), f(4, "is_create", 8))
        m.def("RemoveChampionshipTeamMemberReq", f(1, "team_id", 4), f(2, "removee_id", 4))
        m.def("RemoveClanWarMemberReq", f(1, "removee_id", 4), f(2, "new_captain_id", 4))
        m.def("RemoveCupTeamMemberReq", f(1, "cup_team_id", 4), f(2, "removee_id", 4), f(3, "cup_type", 13), f(4, "cup_id", 13))
        m.def("RemoveMemberReq", f(1, "clan_id", 4), f(2, "remover_id", 4))
        m.def("ReportChatReq", f(1, "target_account_id", 4), f(2, "reason", 13), f(3, "message", 9))
        m.def("RequestJoinChampionshipTeamReq", f(1, "applicant_id", 4))
        m.def("RequestJoinCupTeamReq", f(1, "applicant_id", 4), f(2, "cup_type", 13), f(3, "cup_id", 13))
        m.def("ReviveTokenCost", f(1, "gem_cost_self", 13), f(2, "gem_cost_teammate", 13), f(3, "gem_cost_wiped", 13))
        m.def("ReviveTokenInfo", f(1, "id", 13), f(2, "cnt", 13), f(3, "expire_time", 13))
        m.def("RoleCheckPlayersNtf", f(1, "account_ids", 4, "", true))
        m.def("RoomBasicInfo", f(1, "id", 4), f(2, "name", 9), f(3, "map_id", 13), f(4, "game_mode", 13), f(5, "group_mode", 13), f(6, "cur_member_num", 13), f(7, "max_member_num", 13), f(8, "cur_spectator_num", 13), f(9, "max_spectator_num", 13), f(10, "state", 13), f(11, "need_code", 8), f(12, "banner", 13), f(13, "color", 13), f(14, "icon", 13), f(15, "room_type", 14, "SimpleJSON.Type"), f(16, "level_visual_style", 13), f(17, "enable_emulator_check", 8), f(18, "owner_role", 13), f(19, "is_cs_advanced", 8), f(20, "language", 13), f(21, "contestant_role_check", 8), f(22, "room_setting", 13))
        m.def("RoomCardInfo", f(1, "id", 13), f(2, "cnt", 13), f(3, "expire_time", 13))
        m.def("RoomChangeAvailableMapsNtf", f(1, "account_id", 4), f(2, "available_maps", 13, "", true), f(3, "room_id", 4))
        m.def("RoomChangeAvailableMapsReq", f(1, "room_id", 4), f(2, "available_maps", 13, "", true), f(3, "room_type", 14, "SimpleJSON.Type"))
        m.def("RoomChangeReq", f(1, "room_id", 4), f(2, "room_name", 9), f(3, "code", 9), f(4, "map_id", 13), f(5, "game_mode", 13), f(6, "max_member_num", 13), f(7, "max_spectator_num", 13), f(8, "enable_death_spectate", 8), f(9, "enable_group_icon", 8), f(10, "level_visual_style", 13), f(11, "room_setting", 13), f(12, "room_setting2", 13), f(13, "room_type", 14, "SimpleJSON.Type"), f(14, "cs_advanced_setting", 12), f(15, "werewolves_room_param", 13), f(16, "werewolves_room_param2", 13), f(17, "werewolves_room_param3", 13))
        m.def("RoomCountDownNtf", f(1, "count_down_seconds", 13))
        m.def("RoomCountDownReq", f(1, "room_id", 4), f(2, "count_down_seconds", 13))
        m.def("RoomCreateReq", f(1, "map_id", 13), f(2, "game_mode", 13), f(3, "group_mode", 13), f(4, "room_name", 9), f(5, "code", 9), f(6, "max_member_num", 13), f(7, "max_spectator_num", 13), f(8, "enable_death_spectate", 8), f(9, "room_type", 14, "SimpleJSON.Type"), f(10, "group_id", 4), f(11, "enable_group_icon", 8), f(12, "level_visual_style", 13), f(13, "room_id", 4), f(14, "room_setting", 13), f(15, "ping_list", 11, "AccountIDCPingInfo", true), f(16, "available_maps", 13, "", true), f(17, "reopen_id", 4), f(18, "room_setting2", 13), f(19, "enable_emulator_check", 8), f(20, "creater_role", 13), f(21, "is_cs_advanced", 8), f(22, "cs_advanced_setting", 12), f(23, "werewolves_room_param", 13), f(24, "werewolves_room_param2", 13), f(25, "language", 13), f(26, "contestant_role_check", 8), f(27, "room_data_inherit", 8), f(28, "workshop_id", 13), f(29, "werewolves_room_param3", 13), f(30, "workshop_slot_type", 13), f(31, "workshop_code", 9), f(32, "workshop_update_time", 3), f(33, "workshop_map_source", 13))
        m.def("RoomDismissNtf", f(1, "leaver_id", 4), f(2, "room_id", 4), f(3, "reason", 14, "DismissReason"))
        m.def("RoomGroupInfo", f(1, "id", 4), f(2, "name", 9), f(3, "members", 11, "RoomPlayerInfo", true), f(4, "abbr_name", 9))
        m.def("RoomIDReq", f(1, "room_id", 4), f(2, "room_type", 14, "SimpleJSON.Type"))
        m.def("RoomInfo", f(1, "id", 4), f(2, "name", 9), f(3, "owner", 4), f(4, "map_id", 13), f(5, "game_mode", 13), f(6, "group_mode", 13), f(7, "max_member_num", 13), f(8, "max_spectator_num", 13), f(9, "state", 13), f(10, "code", 9), f(11, "groups", 11, "RoomGroupInfo", true), f(12, "spectators", 11, "RoomPlayerInfo", true), f(13, "enable_death_spectate", 8), f(14, "room_type", 14, "SimpleJSON.Type"), f(15, "enable_group_icon", 8), f(16, "match_times", 13), f(17, "level_visual_style", 13), f(18, "room_setting", 13), f(19, "room_setting2", 13), f(20, "enable_emulator_check", 8), f(21, "is_cs_advanced", 8), f(22, "cs_advanced_setting", 12), f(23, "werewolves_room_param", 13), f(24, "werewolves_room_param2", 13), f(25, "language", 13), f(26, "contestant_role_check", 8), f(27, "workshop", 11, "WorkshopInfo"), f(28, "werewolves_room_param3", 13), f(29, "enough_room_card", 8), f(30, "owner_online", 8), f(31, "voice_id", 4))
        m.def("RoomInfoReq", f(1, "room_id", 4), f(2, "room_type", 14, "SimpleJSON.Type"))
        m.def("RoomInviteNtf", f(1, "room_id", 4), f(2, "inviter_info", 11, "RoomPlayerInfo"), f(3, "map_id", 13), f(4, "game_mode", 13), f(5, "group_mode", 13), f(6, "owner_id", 4), f(7, "room_type", 14, "SimpleJSON.Type"))
        m.def("RoomInviteReq", f(1, "invitee_id", 4))
        m.def("RoomJoinNtf", f(1, "join_player_list", 11, "RoomPlayerInfo", true), f(2, "room_info", 11, "RoomInfo"))
        m.def("RoomJoinReq", f(1, "room_id", 4), f(2, "code", 9), f(3, "group_id", 4), f(4, "is_solo", 8), f(5, "players", 11, "JoinRoomPlayerInfo", true), f(6, "group_name", 9), f(7, "inviter_account_id", 4), f(8, "ping_list", 11, "AccountIDCPingInfo", true), f(9, "available_maps", 13, "", true), f(10, "room_type", 14, "SimpleJSON.Type"), f(11, "group_abbr_name", 9))
        m.def("RoomKickNtf", f(1, "kick_player_info", 11, "RoomPlayerInfo"), f(2, "room_info", 11, "RoomInfo"))
        m.def("RoomKickReq", f(1, "kick_account_id", 4), f(2, "room_id", 4))
        m.def("RoomLeaveNtf", f(1, "leaver_info", 11, "RoomPlayerInfo"), f(2, "room_info", 11, "RoomInfo"))
        m.def("RoomLeaveReq", f(1, "room_id", 4))
        m.def("RoomListReq", f(1, "room_id", 4), f(2, "room_type", 14, "SimpleJSON.Type"), f(3, "game_modes", 14, "COW.GameMode", true), f(4, "room_tab_type", 14, "COW.TabType"))
        m.def("RoomListRes", f(1, "room_list", 11, "RoomBasicInfo", true))
        m.def("RoomOwnerSwitchGroupReq", f(1, "room_id", 4), f(2, "from_group_pos", 13), f(3, "from_group_id", 4), f(4, "to_group_pos", 13), f(5, "to_group_id", 4), f(6, "room_type", 14, "SimpleJSON.Type"))
        m.def("RoomPlayerInfo", f(1, "group_id", 4), f(2, "account_id", 4), f(3, "nickname", 9), f(4, "emulator_score", 13), f(5, "head_pic", 13), f(6, "ready", 8), f(7, "banner_id", 13), f(8, "role", 13), f(9, "available_maps", 13, "", true), f(10, "pin_id", 13), f(11, "using_version", 13), f(12, "rank", 13), f(13, "ranking_points", 13), f(14, "cs_rank", 13), f(15, "cs_ranking_points", 13), f(16, "voice_id", 4), f(17, "peak_rank_pos", 13), f(18, "cs_peak_rank_pos", 13))
        m.def("RoomSetReadyNtf", f(1, "room_id", 4), f(2, "players", 11, "RoomPlayerInfo", true))
        m.def("RoomSetReadyReq", f(1, "ready", 8), f(2, "set_group", 8))
        m.def("RoomSpectateReq", f(1, "room_id", 4), f(2, "code", 9), f(3, "group_id", 4), f(4, "is_solo", 8), f(5, "players", 11, "JoinRoomPlayerInfo", true), f(6, "ping_list", 11, "AccountIDCPingInfo", true), f(7, "available_maps", 13, "", true), f(8, "room_type", 14, "SimpleJSON.Type"))
        m.def("RoomStartReq", f(1, "room_id", 4))
        m.def("RoomStateNtf", f(1, "room_id", 4), f(2, "state", 13))
        m.def("RoomSwitchSeatReq", f(1, "room_id", 4), f(2, "account_id", 4), f(3, "to_role", 14, "PlayerRole"), f(4, "to_room_pos", 13), f(5, "to_group_pos", 13), f(6, "room_type", 14, "SimpleJSON.Type"))
        m.def("SecReportFlowReq", f(1, "plat_id", 13), f(2, "area_id", 13), f(3, "open_id", 9), f(4, "battle_id", 4), f(5, "be_report_open_id", 9), f(6, "be_report_camp", 13), f(7, "complaint_type", 13), f(8, "sec_report_data", 9), f(9, "is_special_mode", 13), f(10, "be_report_plat_id", 13))
        m.def("SendDataToClientNtf", f(1, "anti_data", 12), f(2, "data_len", 13))
        m.def("ShowEmoteNtf", f(1, "account_id", 4), f(2, "emote_id", 13), f(4, "random_id_list", 11, "AccountEmoteRandomID", true))
        m.def("ShowEmoteReq", f(1, "group_id", 4), f(2, "emote_id", 13), f(4, "random_id_list", 11, "AccountEmoteRandomID", true))
        m.def("ShowPetActionNtf", f(1, "account_id", 4), f(2, "action_id", 13))
        m.def("ShowPetActionReq", f(1, "group_id", 4), f(2, "action_id", 13))
        m.def("SpeedFromTaskChangeNtf", f(1, "deposit", 13), f(2, "current_speed_from_task", 13), f(3, "speed_change_time", 13))
        m.def("StatsInfo", f(1, "wins", 13), f(2, "kills", 13), f(3, "deaths", 13), f(4, "mvp_count", 13), f(5, "damage", 13), f(6, "games_played", 13), f(7, "double_kills", 13), f(8, "triple_kills", 13), f(9, "four_kills", 13), f(10, "head_shot_kills", 13))
        m.def("TeamMatchEndInfo", f(1, "cup_type", 13), f(2, "cup_id", 13), f(3, "is_invalid_match", 8), f(4, "opponent_team_id", 4), f(5, "opponent_team_name", 9), f(6, "opponent_head_pic", 13))
        m.def("TeammateCheatingNtf", f(1, "invitee_nickname", 9))
        m.def("TextMsgReq", f(1, "sender_id", 4), f(2, "channel_id", 4), f(3, "channel_type", 13), f(4, "content", 9), f(5, "send_at", 4), f(6, "group_id", 4), f(7, "msg_type", 14, "MsgType"), f(8, "extra_info", 9), f(9, "profile", 11, "BriefProfile"), f(10, "channel_lang", 9))
        m.def("TokenCupMatchInfo", f(1, "team_id", 4), f(2, "cup_type", 13), f(3, "cup_id", 13), f(4, "team_name", 9), f(5, "head_pic", 13))
        m.def("TrainingTokenInfo", f(1, "token_id", 13), f(2, "daily_gained_cnt", 13), f(3, "token_cnt", 13))
        m.def("TypedCupMatchInfo", f(1, "team_id", 4), f(2, "cup_type", 13), f(3, "cup_id", 13), f(4, "tier", 13), f(5, "team_name", 9), f(6, "country_or_area", 9), f(7, "head_pic", 13), f(8, "banner_id", 13), f(9, "is_locked", 8), f(10, "captain_id", 4), f(11, "member_num", 13), f(12, "win_count", 13), f(13, "member_ids", 4, "", true), f(14, "is_qualified", 8), f(15, "battle_record", 8, "", true))
        m.def("VeteranTaskUpdateInfo", f(1, "id", 13), f(2, "data", 13), f(3, "state", 13), f(4, "context", 9))
        m.def("VeteranTaskUpdateNtf", f(1, "tasks", 11, "VeteranTaskUpdateInfo", true), f(2, "finished_task_cnt", 13))
        m.def("VipCardPurchaseNtf", f(1, "card_types", 14, "VipCardType", true))
        m.def("WalletInfo", f(1, "coins", 13), f(2, "gems", 5))
        m.def("WarmGameInfo", f(1, "type", 13), f(2, "level", 13))
        m.def("WinnerTakesAllDesc", f(1, "chip_cost", 13), f(2, "diamond_cost", 13))
        m.def("WorkshopInfo", f(2, "workshop_name", 9), f(3, "perf_cost", 4), f(4, "workshop_settings", 12), f(5, "slot_type", 13), f(6, "slot_id", 13), f(7, "resource_statistics", 4), f(8, "last_update_time", 3), f(9, "workshop_code", 9), f(10, "author_name", 9), f(11, "like_count", 4), f(12, "subscribe_count", 4), f(13, "workshop_desc", 9), f(14, "author_id", 4), f(15, "mode_settings", 12), f(16, "group_mode", 14, "GroupMode"), f(17, "tags", 13, "", true), f(18, "object_attribute_settings", 12), f(19, "game_mode", 14, "COW.GameMode"), f(20, "team_count", 13), f(21, "mini_map_settings", 12), f(22, "mini_map_object_settings", 12))
    }

    private fun addRealtimeMessages(m: MutableMap<String, Map<Int, ProtoFieldDef>>) {
        m.def("AIMFEGFEKBM", f(1, "PJNEFKEEFFI", 13), f(2, "BDLDBPFPGHN", 5), f(3, "PDPCDAMOJCG", 8))
        m.def("APFBHDAOCKO", f(1, "KFAGOCNBNJO", 13), f(2, "GNMOCEINFIC", 13), f(3, "OGAFCJBHMFK", 8))
        m.def("BAJPKFPIKHB", f(1, "OFEGPBBHBMC", 11, "MHJLCENIECM"), f(2, "AKPKHNCJDHE", 13), f(3, "GDHPGKNOLIO", 13), f(4, "OKCMCNILCBL", 13))
        m.def("BHCGDOPNLAC", f(1, "PIDDPDLIGJP", 11, "CJCONPEJOLP"), f(2, "GAOIGFOJPAL", 8), f(3, "DPKEOMCGKGJ", 5), f(4, "IGLEKNPOPEH", 2), f(5, "ACJPGKABGMG", 9), f(6, "JCGAOHPJDCK", 11, "EOJMIMOFFJD"))
        m.def("BMLMDIHIKOI", f(1, "PJNEFKEEFFI", 13), f(2, "EPEHBMAPDKF", 5), f(3, "JKDPPAJEGLC", 11, "AIMFEGFEKBM", true))
        m.def("BPDHFLCPOLN", f(1, "IDNEFEOPGIF", 5), f(2, "HAKMLEADCGE", 8), f(3, "IBBCEKAHMID", 5), f(4, "FBGMDCJLMGG", 2))
        m.def("CCFANLIJFIN", f(1, "KFAGOCNBNJO", 13), f(2, "CKCAHFGMLGE", 13))
        m.def("CJCONPEJOLP", f(1, "KNGEOKPPMFL", 9), f(2, "HMEBLIODHEO", 14, "GKHIPJFCCNI"), f(3, "GBMPAEIHFGN", 11, "BHCGDOPNLAC", true))
        m.def("DBPGGHECCFD", f(1, "NBIPDAIMBJN", 14, "KLEHHINDFNA"), f(2, "ALFNFJMAKCC", 5))
        m.def("DEHIKKOIEGD", f(1, "MHOFNBLGEOL", 11, "DBPGGHECCFD", true))
        m.def("DFEENNHEIMD", f(1, "LBBAKJINPAI", 14, "OJBGMIOAJFN", true), f(2, "AIFLKMEKNGF", 11, "KCPLKJFFGDK"), f(3, "ANEFJEAPIDJ", 11, "LAAIHPOLBPA", true))
        m.def("DGPLHCMEGEA", f(1, "x", 2), f(2, "y", 2), f(3, "z", 2))
        m.def("EOJMIMOFFJD", f(1, "NHJNFPKBBLI", 5), f(2, "LGALHNNDGNE", 5), f(3, "GPGDDPJHNIO", 5))
        m.def("FEIGJAGLKLM", f(1, "OHNPJGGODHN", 12), f(2, "CGGIELDGBKN", 11, "PLPOJKGPFDL"), f(3, "GFOFGGJNHLG", 13))
        m.def("HEEMHLGIDKJ", f(1, "KNGEOKPPMFL", 9), f(2, "DHOBGKEJLHA", 11, "DFEENNHEIMD", true))
        m.def("HMBEHFKBDAB", f(1, "BNDLDFLHGIF", 9), f(2, "KPFLJODODGH", 9))
        m.def("HOOHOMMBFAN", f(1, "KNGEOKPPMFL", 9), f(2, "KAMACHPLGJK", 11, "JOAHJFNEHPD", true), f(3, "AIFLKMEKNGF", 11, "KCPLKJFFGDK"), f(4, "PJPDNMOANLB", 11, "LAAIHPOLBPA", true))
        m.def("IFEAJLCOKOI", f(1, "KFAGOCNBNJO", 13), f(2, "OMONJPHHAKG", 13), f(3, "DCOAIEBIMCA", 13))
        m.def("IGPHAEPCICJ", f(1, "KFAGOCNBNJO", 13), f(2, "HICOIJICPCF", 13))
        m.def("JCPEKHFBFNI", f(1, "DNLFAAFEGJA", 13), f(2, "PJGJAKHIEKH", 13), f(3, "KFAGOCNBNJO", 13), f(4, "EFPMKOMIDCE", 13), f(5, "GFAHIBOCHML", 13))
        m.def("JFKPPNACDCI", f(1, "FDMALNPFPOE", 14, "GPBIKBKCCKI"), f(2, "FHCAGDALMKK", 11, "PICNPIBCNGN", true))
        m.def("JGKAPCGCLMH", f(1, "BNDLDFLHGIF", 9), f(2, "KPFLJODODGH", 5))
        m.def("JIGKKOKBLCK", f(1, "PEMPBHDIKGF", 11, "PDGNDCNOJCC"), f(2, "AKPMILKFPOH", 11, "FEIGJAGLKLM"), f(3, "EPEIENDDIIC", 11, "LKNGAKLACGK"), f(4, "DBEGJEKNEGH", 12))
        m.def("JOAHJFNEHPD", f(1, "OFACGADHIII", 14, "LCIPBALGMFC"))
        m.def("KAFGHEBAPBF", f(1, "x", 2), f(2, "y", 2), f(3, "z", 2), f(4, "w", 2))
        m.def("KCPLKJFFGDK", f(1, "KNGEOKPPMFL", 9), f(2, "ECBADLAPEHK", 14, "OHAAMABDKEN"), f(3, "ECBCNPHGEJE", 11, "CJCONPEJOLP"), f(4, "DKOBGNGNAFC", 11, "CJCONPEJOLP"), f(5, "BFDKKODDJJB", 14, "NKLPCICJPND"))
        m.def("KDGJNNIKPPM", f(1, "IIFBDPJCEJF", 11, "PJEMCNKALKH", true), f(2, "DBKHFBDLIBD", 11, "JGKAPCGCLMH", true), f(3, "OOJPKCBHBIK", 11, "LJGAIGGDGHI", true), f(4, "MDNAEBNFMNP", 11, "HMBEHFKBDAB", true), f(5, "JPCNNLBJMMK", 11, "PHHNKBAKLLG", true))
        m.def("LAAIHPOLBPA", f(1, "KNGEOKPPMFL", 9), f(2, "HMEBLIODHEO", 14, "JOBLHFHJHJA"), f(3, "FPPJJJBLBAJ", 11, "CJCONPEJOLP", true))
        m.def("LBAKDLEBIIH", f(1, "FHCAGDALMKK", 11, "PICNPIBCNGN", true))
        m.def("LBDNKHHGGNF", f(1, "LHPEHOEHFPE", 11, "DGPLHCMEGEA", true))
        m.def("LBGPLOBJPBG", f(1, "KFAGOCNBNJO", 13), f(2, "MFNGGEBIABA", 13), f(3, "CNANOAEMNAA", 13), f(4, "FDAAADBFKJN", 13))
        m.def("LDJIHDBAJHL", f(1, "MHOFNBLGEOL", 11, "HEEMHLGIDKJ", true))
        m.def("LJGAIGGDGHI", f(1, "BNDLDFLHGIF", 9), f(2, "KPFLJODODGH", 2))
        m.def("LKNGAKLACGK", f(1, "NIFEGMOKGOF", 11, "CCFANLIJFIN", true), f(2, "FMJGBBFLFNJ", 11, "IGPHAEPCICJ", true), f(3, "EGNIKKLHKPD", 11, "IFEAJLCOKOI", true), f(4, "EDDDGKPDMFP", 11, "OIJPJIMHPAH", true), f(5, "DNMBGKBGAAI", 11, "LBGPLOBJPBG", true), f(6, "NJEKMIEKPBG", 11, "PCOHLPBEODK", true), f(7, "LJMCAPLFFGN", 11, "APFBHDAOCKO", true))
        m.def("MHJLCENIECM", f(1, "NMOHCFJIEMJ", 13), f(2, "DBGBPGFHKHE", 13), f(3, "BBONBGMNDKF", 13))
        m.def("MNGKNHENJOG", f(1, "JKDPPAJEGLC", 11, "AIMFEGFEKBM", true), f(2, "PMBOPIJFOHK", 11, "BMLMDIHIKOI", true), f(3, "OGNEOLLNECM", 11, "DEHIKKOIEGD"), f(4, "JJBJCDCCJHA", 11, "HOOHOMMBFAN", true), f(5, "NIKNAKCKIFE", 11, "LBAKDLEBIIH"), f(6, "KKDNGCDKELA", 11, "JFKPPNACDCI", true), f(7, "NEICOFKLAEE", 11, "KDGJNNIKPPM"))
        m.def("NFEKCMOMHJJ", f(1, "EHIMODIEDDP", 11, "BPDHFLCPOLN", true))
        m.def("NOHCBCKKJLK", f(1, "HDCMOBBMOHD", 5, "", true))
        m.def("OIJPJIMHPAH", f(1, "KFAGOCNBNJO", 13), f(2, "FMGKFIJCMDH", 13))
        m.def("OKBFAGMCOKP", f(1, "OFEGPBBHBMC", 11, "MHJLCENIECM"))
        m.def("OMAFMFJKMPB", f(1, "OFEGPBBHBMC", 11, "MHJLCENIECM"), f(2, "PKOHDMDBCEN", 2), f(3, "OJENKLFCLFN", 13))
        m.def("PCOHLPBEODK", f(1, "KFAGOCNBNJO", 13), f(2, "KBMICAIJLLH", 13))
        m.def("PDGNDCNOJCC", f(1, "LKHJCNHFMLM", 11, "JCPEKHFBFNI", true))
        m.def("PHHNKBAKLLG", f(1, "BNDLDFLHGIF", 9), f(2, "KPFLJODODGH", 11, "NOHCBCKKJLK"))
        m.def("PICNPIBCNGN", f(1, "KNGEOKPPMFL", 9), f(2, "HMEBLIODHEO", 14, "OHAAMABDKEN"), f(3, "KPFLJODODGH", 11, "BHCGDOPNLAC"))
        m.def("PJEMCNKALKH", f(1, "BNDLDFLHGIF", 9), f(2, "KPFLJODODGH", 8))
        m.def("PLOLPKGFELA", f(1, "pos", 11, "DGPLHCMEGEA"), f(2, "rot", 11, "KAFGHEBAPBF"))
        m.def("PLPOJKGPFDL", f(1, "OOOPBBEBGOA", 13), f(2, "ALNGNOKDJBK", 13), f(3, "DADDINPLJDP", 13), f(4, "PCMLBMFMHCI", 8), f(5, "JLKLMFHFHFF", 13), f(6, "IJNIBNCEDEC", 13), f(7, "MOLCNOBCPIP", 2), f(8, "GFKAKIJJHOE", 2), f(9, "HPJFLNBDGNJ", 8))
    }
}
