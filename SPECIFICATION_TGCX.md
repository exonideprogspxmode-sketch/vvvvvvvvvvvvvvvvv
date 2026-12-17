# TARGS CODEX Proprietary `.tgcx` Binary Format & Module Architecture

## 1. Security & Integrity Architecture (No Dynamic Code Loading)
- All packet capture (`RootDiagnosticsEngine`, `tcpdump`, `/proc/net` kernel socket telemetry), TLS SNI & HTTP inspection, custom Mux decoding (`MuxDecoderEngine`), replay probing (`PacketReplayManager`), and Floating HUD overlay rendering (`FloatingHudService`) execute 100% natively inside the compiled APK.
- External `.dex`, `.jar`, or `.so` archives are **never** executed via `DexClassLoader` (enforced both for Google Play Policy integrity compliance and because raw `libsu` bytecode lacks a packet engine). `ModuleManager` inspects file headers and safely rejects `.dex` (`dex\n`) and `.jar` (`PK\x03\x04`) bytecode uploads with clear user guidance.

## 2. Proprietary `.tgcx` Binary Container Layout (Version 1)
Every `.tgcx` file uses a custom fixed 44-byte header, a 4-stage layered payload transform, and a trailing 32-byte HMAC-SHA256 authentication footer:

| Offset | Length | Field | Description |
| :--- | :--- | :--- | :--- |
| `0x00` | 4 B | Magic | `"TGCX"` (`0x54 0x47 0x43 0x58`) |
| `0x04` | 4 B | Sub-Signature | `0xA7 0x52 0x4F 0x4F` |
| `0x08` | 1 B | Version | `0x01` |
| `0x09` | 1 B | Payload Type | `0x01 = MODULE_CONFIG`, `0x02 = SESSION_ARCHIVE`, `0x03 = DECODER_BUNDLE` |
| `0x0A` | 1 B | Flags | `bit0 = Zlib Deflate`, `bit1 = Custom Passphrase`, `bit2 = SHA-256 Nibble Scramble` |
| `0x0B` | 1 B | KDF Rounds | PBKDF2-HMAC-SHA256 iterations in thousands (default `60` => 60,000 rounds) |
| `0x0C` | 4 B | Timestamp | Big-endian uint32 creation epoch seconds |
| `0x10` | 16 B | Salt | Cryptographic random salt |
| `0x20` | 12 B | IV / Nonce | AES-GCM 96-bit initialization vector |
| `0x2C` | Variable | Body | Zlib Deflate -> AES-256-GCM (44B header bound as AAD) -> Nibble Swap + SHA-256 XOR mask |
| `EOF-32` | 32 B | Integrity MAC | `HMAC-SHA256` over `[0x00 .. EOF-33]` using the derived 256-bit MAC sub-key |

## 3. Bundled `assets/main_module.tgcx` & Settings Persistence Flow
1. **Bundled Assets Module (`app/src/main/assets/main_module.tgcx`)**: Pre-packaged verified `.tgcx` `MODULE_CONFIG` container targeting `com.dts.freefireth` ports (`39698, 39700, 39800, 10001, 443, 80`) with FreeFire Mux, Protobuf Varint, and XOR decoders plus telemetry alert rules. Auto-activates seamlessly on first launch into private `filesDir/modules/active_module.tgcx`.
2. **Dynamic Import & Auto-Save in Settings**:
   - Users can import any external `.tgcx` container (optionally passphrase-locked) or legacy `.json` module profile (auto-wrapped into encrypted `.tgcx`) via the system file picker.
   - Users can export their current configuration as a new `.tgcx` module (`Save New .tgcx`), inspect/verify `.tgcx` archives, restore the bundled module (`Load Assets`), or `Clear Module` (persisted via `.cleared_flag` until re-imported or restored).
