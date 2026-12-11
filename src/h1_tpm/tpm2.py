"""TPM 2.0 command/response decoding (TCG TPM 2.0 Library, Parts 2 & 3)."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

TAGS = {0x8001: "TPM_ST_NO_SESSIONS", 0x8002: "TPM_ST_SESSIONS", 0x00C4: "TPM_ST_RSP_COMMAND(1.2)"}

# name, #handles in command, #handles in response
CC: dict[int, tuple[str, int, int]] = {
    0x11F: ("NV_UndefineSpaceSpecial", 2, 0),
    0x120: ("EvictControl", 2, 0),
    0x121: ("HierarchyControl", 1, 0),
    0x122: ("NV_UndefineSpace", 2, 0),
    0x124: ("ChangeEPS", 1, 0),
    0x125: ("ChangePPS", 1, 0),
    0x126: ("Clear", 1, 0),
    0x127: ("ClearControl", 1, 0),
    0x128: ("ClockSet", 1, 0),
    0x129: ("HierarchyChangeAuth", 1, 0),
    0x12A: ("NV_DefineSpace", 1, 0),
    0x12B: ("PCR_Allocate", 1, 0),
    0x12C: ("PCR_SetAuthPolicy", 1, 0),
    0x12D: ("PP_Commands", 1, 0),
    0x12E: ("SetPrimaryPolicy", 1, 0),
    0x130: ("ClockRateAdjust", 1, 0),
    0x131: ("CreatePrimary", 1, 1),
    0x132: ("NV_GlobalWriteLock", 1, 0),
    0x133: ("GetCommandAuditDigest", 2, 0),
    0x134: ("NV_Increment", 2, 0),
    0x135: ("NV_SetBits", 2, 0),
    0x136: ("NV_Extend", 2, 0),
    0x137: ("NV_Write", 2, 0),
    0x138: ("NV_WriteLock", 2, 0),
    0x139: ("DictionaryAttackLockReset", 1, 0),
    0x13A: ("DictionaryAttackParameters", 1, 0),
    0x13B: ("NV_ChangeAuth", 1, 0),
    0x13C: ("PCR_Event", 1, 0),
    0x13D: ("PCR_Reset", 1, 0),
    0x13E: ("SequenceComplete", 1, 0),
    0x13F: ("SetAlgorithmSet", 1, 0),
    0x140: ("SetCommandCodeAuditStatus", 1, 0),
    0x141: ("FieldUpgradeData", 0, 0),
    0x142: ("IncrementalSelfTest", 0, 0),
    0x143: ("SelfTest", 0, 0),
    0x144: ("Startup", 0, 0),
    0x145: ("Shutdown", 0, 0),
    0x146: ("StirRandom", 0, 0),
    0x147: ("ActivateCredential", 2, 0),
    0x148: ("Certify", 2, 0),
    0x149: ("PolicyNV", 3, 0),
    0x14A: ("CertifyCreation", 2, 0),
    0x14B: ("Duplicate", 2, 0),
    0x14C: ("GetTime", 2, 0),
    0x14D: ("GetSessionAuditDigest", 3, 0),
    0x14E: ("NV_Read", 2, 0),
    0x14F: ("NV_ReadLock", 2, 0),
    0x150: ("ObjectChangeAuth", 2, 0),
    0x151: ("PolicySecret", 2, 0),
    0x152: ("Rewrap", 2, 0),
    0x153: ("Create", 1, 0),
    0x154: ("ECDH_ZGen", 1, 0),
    0x155: ("HMAC", 1, 0),
    0x156: ("Import", 1, 0),
    0x157: ("Load", 1, 1),
    0x158: ("Quote", 1, 0),
    0x159: ("RSA_Decrypt", 1, 0),
    0x15B: ("HMAC_Start", 1, 1),
    0x15C: ("SequenceUpdate", 1, 0),
    0x15D: ("Sign", 1, 0),
    0x15E: ("Unseal", 1, 0),
    0x160: ("PolicySigned", 2, 0),
    0x161: ("ContextLoad", 0, 1),
    0x162: ("ContextSave", 1, 0),
    0x163: ("ECDH_KeyGen", 1, 0),
    0x164: ("EncryptDecrypt", 1, 0),
    0x165: ("FlushContext", 0, 0),
    0x167: ("LoadExternal", 0, 1),
    0x168: ("MakeCredential", 1, 0),
    0x169: ("NV_ReadPublic", 1, 0),
    0x16A: ("PolicyAuthorize", 1, 0),
    0x16B: ("PolicyAuthValue", 1, 0),
    0x16C: ("PolicyCommandCode", 1, 0),
    0x16D: ("PolicyCounterTimer", 1, 0),
    0x16E: ("PolicyCpHash", 1, 0),
    0x16F: ("PolicyLocality", 1, 0),
    0x170: ("PolicyNameHash", 1, 0),
    0x171: ("PolicyOR", 1, 0),
    0x172: ("PolicyTicket", 1, 0),
    0x173: ("ReadPublic", 1, 0),
    0x174: ("RSA_Encrypt", 1, 0),
    0x176: ("StartAuthSession", 2, 1),
    0x177: ("VerifySignature", 1, 0),
    0x178: ("ECC_Parameters", 0, 0),
    0x179: ("FirmwareRead", 0, 0),
    0x17A: ("GetCapability", 0, 0),
    0x17B: ("GetRandom", 0, 0),
    0x17C: ("GetTestResult", 0, 0),
    0x17D: ("Hash", 0, 0),
    0x17E: ("PCR_Read", 0, 0),
    0x17F: ("PolicyPCR", 1, 0),
    0x180: ("PolicyRestart", 1, 0),
    0x181: ("ReadClock", 0, 0),
    0x182: ("PCR_Extend", 1, 0),
    0x183: ("PCR_SetAuthValue", 1, 0),
    0x184: ("NV_Certify", 3, 0),
    0x185: ("EventSequenceComplete", 2, 0),
    0x186: ("HashSequenceStart", 0, 1),
    0x187: ("PolicyPhysicalPresence", 1, 0),
    0x188: ("PolicyDuplicationSelect", 1, 0),
    0x189: ("PolicyGetDigest", 1, 0),
    0x18A: ("TestParms", 0, 0),
    0x18B: ("Commit", 1, 0),
    0x18C: ("PolicyPassword", 1, 0),
    0x18D: ("ZGen_2Phase", 1, 0),
    0x18E: ("EC_Ephemeral", 0, 0),
    0x18F: ("PolicyNvWritten", 1, 0),
    0x190: ("PolicyTemplate", 1, 0),
    0x191: ("CreateLoaded", 1, 1),
    0x192: ("PolicyAuthorizeNV", 3, 0),
    0x193: ("EncryptDecrypt2", 1, 0),
}

RC_NAMES = {
    0x000: "TPM_RC_SUCCESS",
    0x100: "TPM_RC_INITIALIZE",
    0x101: "TPM_RC_FAILURE",
    0x103: "TPM_RC_SEQUENCE",
    0x143: "TPM_RC_COMMAND_CODE",
    0x149: "TPM_RC_REFERENCE_H0",
    0x902: "TPM_RC_OBJECT_MEMORY",
    0x903: "TPM_RC_SESSION_MEMORY",
    0x904: "TPM_RC_MEMORY",
    0x905: "TPM_RC_SESSION_HANDLES",
    0x906: "TPM_RC_OBJECT_HANDLES",
    0x907: "TPM_RC_LOCALITY",
    0x908: "TPM_RC_YIELDED",
    0x909: "TPM_RC_CANCELED",
    0x90A: "TPM_RC_TESTING",
    0x921: "TPM_RC_LOCKOUT",
    0x922: "TPM_RC_RETRY",
    0x923: "TPM_RC_NV_UNAVAILABLE",
}

CAPS = {
    0: "TPM_CAP_ALGS", 1: "TPM_CAP_HANDLES", 2: "TPM_CAP_COMMANDS", 3: "TPM_CAP_PP_COMMANDS",
    4: "TPM_CAP_AUDIT_COMMANDS", 5: "TPM_CAP_PCRS", 6: "TPM_CAP_TPM_PROPERTIES",
    7: "TPM_CAP_PCR_PROPERTIES", 8: "TPM_CAP_ECC_CURVES", 9: "TPM_CAP_AUTH_POLICIES",
}

PT_FIXED = 0x100
PT_NAMES = {
    PT_FIXED + 0: "TPM_PT_FAMILY_INDICATOR", PT_FIXED + 1: "TPM_PT_LEVEL",
    PT_FIXED + 2: "TPM_PT_REVISION", PT_FIXED + 3: "TPM_PT_DAY_OF_YEAR",
    PT_FIXED + 4: "TPM_PT_YEAR", PT_FIXED + 5: "TPM_PT_MANUFACTURER",
    PT_FIXED + 6: "TPM_PT_VENDOR_STRING_1", PT_FIXED + 7: "TPM_PT_VENDOR_STRING_2",
    PT_FIXED + 8: "TPM_PT_VENDOR_STRING_3", PT_FIXED + 9: "TPM_PT_VENDOR_STRING_4",
    PT_FIXED + 10: "TPM_PT_VENDOR_TPM_TYPE", PT_FIXED + 11: "TPM_PT_FIRMWARE_VERSION_1",
    PT_FIXED + 12: "TPM_PT_FIRMWARE_VERSION_2", PT_FIXED + 13: "TPM_PT_INPUT_BUFFER",
    PT_FIXED + 14: "TPM_PT_HR_TRANSIENT_MIN", PT_FIXED + 15: "TPM_PT_HR_PERSISTENT_MIN",
    PT_FIXED + 16: "TPM_PT_HR_LOADED_MIN", PT_FIXED + 17: "TPM_PT_ACTIVE_SESSIONS_MAX",
    PT_FIXED + 18: "TPM_PT_PCR_COUNT", PT_FIXED + 19: "TPM_PT_PCR_SELECT_MIN",
    PT_FIXED + 20: "TPM_PT_CONTEXT_GAP_MAX", PT_FIXED + 22: "TPM_PT_NV_COUNTERS_MAX",
    PT_FIXED + 23: "TPM_PT_NV_INDEX_MAX", PT_FIXED + 24: "TPM_PT_MEMORY",
    PT_FIXED + 25: "TPM_PT_CLOCK_UPDATE", PT_FIXED + 26: "TPM_PT_CONTEXT_HASH",
    PT_FIXED + 27: "TPM_PT_CONTEXT_SYM", PT_FIXED + 28: "TPM_PT_CONTEXT_SYM_SIZE",
    PT_FIXED + 29: "TPM_PT_ORDERLY_COUNT", PT_FIXED + 30: "TPM_PT_MAX_COMMAND_SIZE",
    PT_FIXED + 31: "TPM_PT_MAX_RESPONSE_SIZE", PT_FIXED + 32: "TPM_PT_MAX_DIGEST",
    PT_FIXED + 33: "TPM_PT_MAX_OBJECT_CONTEXT", PT_FIXED + 34: "TPM_PT_MAX_SESSION_CONTEXT",
    PT_FIXED + 35: "TPM_PT_PS_FAMILY_INDICATOR", PT_FIXED + 36: "TPM_PT_PS_LEVEL",
    PT_FIXED + 37: "TPM_PT_PS_REVISION", PT_FIXED + 38: "TPM_PT_PS_DAY_OF_YEAR",
    PT_FIXED + 39: "TPM_PT_PS_YEAR", PT_FIXED + 40: "TPM_PT_SPLIT_MAX",
    PT_FIXED + 41: "TPM_PT_TOTAL_COMMANDS", PT_FIXED + 42: "TPM_PT_LIBRARY_COMMANDS",
    PT_FIXED + 43: "TPM_PT_VENDOR_COMMANDS", PT_FIXED + 44: "TPM_PT_NV_BUFFER_MAX",
    PT_FIXED + 45: "TPM_PT_MODES",
}
PT_VAR = 0x200
PT_NAMES.update({PT_VAR + i: "TPM_PT_" + n for i, n in enumerate([
    "PERMANENT", "STARTUP_CLEAR", "HR_NV_INDEX", "HR_LOADED", "HR_LOADED_AVAIL",
    "HR_ACTIVE", "HR_ACTIVE_AVAIL", "HR_TRANSIENT_AVAIL", "HR_PERSISTENT",
    "HR_PERSISTENT_AVAIL", "NV_COUNTERS", "NV_COUNTERS_AVAIL", "ALGORITHM_SET",
    "LOADED_CURVES", "LOCKOUT_COUNTER", "MAX_AUTH_FAIL", "LOCKOUT_INTERVAL",
    "LOCKOUT_RECOVERY", "NV_WRITE_RECOVERY", "AUDIT_COUNTER_0", "AUDIT_COUNTER_1",
])})
_ASCII_PROPS = {PT_FIXED + 0, PT_FIXED + 5, PT_FIXED + 6, PT_FIXED + 7, PT_FIXED + 8, PT_FIXED + 9}

HANDLE_TYPES = {
    0x00: "PCR", 0x01: "NV", 0x02: "HMAC/loaded-session", 0x03: "policy/saved-session",
    0x40: "permanent", 0x80: "transient", 0x81: "persistent", 0x86: "AC",
}
PERMANENT = {  # TPM 2.0 Part 2, table "TPM_RH constants"
    0x40000001: "TPM_RH_OWNER", 0x40000007: "TPM_RH_NULL", 0x40000009: "TPM_RS_PW",
    0x4000000A: "TPM_RH_LOCKOUT", 0x4000000B: "TPM_RH_ENDORSEMENT", 0x4000000C: "TPM_RH_PLATFORM",
    0x4000000D: "TPM_RH_PLATFORM_NV",
}


def handle_str(h: int) -> str:
    if h in PERMANENT:
        return f"0x{h:08x}({PERMANENT[h]})"
    return f"0x{h:08x}({HANDLE_TYPES.get(h >> 24, '?')})"


def rc_str(rc: int) -> str:
    if rc in RC_NAMES:
        return f"0x{rc:03x} {RC_NAMES[rc]}"
    if rc & 0x80:  # format-one: parameter/handle/session error
        base = rc & 0x3F | 0x80
        n = (rc >> 8) & 0xF
        kind = "parameter" if rc & 0x40 else ("session" if n & 0x8 else "handle")
        return f"0x{rc:03x} (fmt1 error 0x{base:03x} on {kind} {n & 0x7 or n})"
    return f"0x{rc:x}"


def cc_name(cc: int) -> str:
    if cc & 0x20000000:
        return f"Vendor(0x{cc:08x})"
    return CC.get(cc, (f"CC_0x{cc:x}", 0, 0))[0]


class _R:
    def __init__(self, b: bytes):
        self.b, self.i = b, 0

    def left(self) -> int:
        return len(self.b) - self.i

    def take(self, n: int) -> bytes:
        if self.left() < n:
            raise ValueError("short buffer")
        v = self.b[self.i : self.i + n]
        self.i += n
        return v

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def tpm2b(self) -> bytes:
        return self.take(self.u16())

    def rest(self) -> bytes:
        return self.take(self.left())


@dataclass
class Decoded:
    tag: int
    size: int
    code: int  # command code or response code
    name: str
    handles: list[int] = field(default_factory=list)
    fields: list[tuple[str, str]] = field(default_factory=list)
    params: bytes = b""
    error: str | None = None
    random_bytes: bytes | None = None


SESSION_ATTRS = [(0x01, "continueSession"), (0x02, "auditExclusive"), (0x04, "auditReset"),
                 (0x20, "decrypt"), (0x40, "encrypt"), (0x80, "audit")]


def attrs_str(a: int) -> str:
    return "|".join(n for b, n in SESSION_ATTRS if a & b) or "0"


def _sessions_cmd(r: _R, d: Decoded):
    auth_size = r.u32()
    end = r.i + auth_size
    k = 0
    while r.i < end:
        h = r.u32()
        nonce = r.tpm2b()
        attrs = r.u8()
        hmac = r.tpm2b()
        d.fields.append(
            (f"session[{k}]", f"{handle_str(h)} attrs=0x{attrs:02x}({attrs_str(attrs)}) "
                              f"nonce={nonce.hex() or '-'} hmac={hmac.hex() or '-'}")
        )
        k += 1


def decode_command(buf: bytes) -> Decoded:
    r = _R(bytes(buf))
    try:
        tag, size, cc = r.u16(), r.u32(), r.u32()
    except ValueError:
        return Decoded(0, 0, 0, "?", error=f"short command ({len(buf)} B)")
    name, nh, _ = CC.get(cc, (cc_name(cc), 0, 0))
    d = Decoded(tag, size, cc, name)
    try:
        for _ in range(nh):
            d.handles.append(r.u32())
        if tag == 0x8002:
            _sessions_cmd(r, d)
        p = _R(r.rest())
        d.params = p.b
        if cc == 0x17B:  # GetRandom
            d.fields.append(("bytesRequested", str(p.u16())))
        elif cc == 0x165:  # FlushContext
            d.fields.append(("flushHandle", handle_str(p.u32())))
        elif cc == 0x17A:  # GetCapability
            cap, prop, cnt = p.u32(), p.u32(), p.u32()
            pn = PT_NAMES.get(prop, f"0x{prop:x}") if cap == 6 else f"0x{prop:x}"
            d.fields += [("capability", CAPS.get(cap, hex(cap))), ("property", pn), ("propertyCount", str(cnt))]
        elif cc == 0x146:  # StirRandom
            d.fields.append(("inData", p.tpm2b().hex()))
        elif cc == 0x144 or cc == 0x145:
            su = p.u16()
            d.fields.append(("startupType", {0: "TPM_SU_CLEAR", 1: "TPM_SU_STATE"}.get(su, hex(su))))
        elif cc == 0x161:  # ContextLoad
            seq, sh, hier = p.u64(), p.u32(), p.u32()
            blob = p.tpm2b()
            d.fields += [("sequence", str(seq)), ("savedHandle", handle_str(sh)),
                         ("hierarchy", handle_str(hier)), ("contextBlob", f"{len(blob)} B")]
        elif cc == 0x176:  # StartAuthSession
            nonce = p.tpm2b()
            salt = p.tpm2b()
            st = p.u8()
            d.fields += [("tpmKey", handle_str(d.handles[0])), ("bind", handle_str(d.handles[1])),
                         ("nonceCaller", nonce.hex()), ("encryptedSalt", f"{len(salt)} B"),
                         ("sessionType", {0: "HMAC", 1: "POLICY", 3: "TRIAL"}.get(st, hex(st)))]
        elif cc == 0x162:
            pass  # ContextSave: saveHandle is in handle area
    except ValueError as e:
        d.error = str(e)
    return d


def decode_response(buf: bytes, cmd: Decoded | None) -> Decoded:
    r = _R(bytes(buf))
    try:
        tag, size, rc = r.u16(), r.u32(), r.u32()
    except ValueError:
        return Decoded(0, 0, 0, "?", error=f"short response ({len(buf)} B)")
    d = Decoded(tag, size, rc, rc_str(rc))
    if rc != 0 or cmd is None:
        d.params = r.rest()
        return d
    cc = cmd.code
    _, _, nh = CC.get(cc, ("", 0, 0))
    try:
        for _ in range(nh):
            d.handles.append(r.u32())
        if tag == 0x8002:
            psize = r.u32()
            p = _R(r.take(psize))
            k = 0
            while r.left():
                nonce, attrs, hmac = r.tpm2b(), r.u8(), r.tpm2b()
                d.fields.append((f"session[{k}]", f"attrs=0x{attrs:02x}({attrs_str(attrs)}) "
                                                  f"nonceTPM={nonce.hex() or '-'} hmac={hmac.hex() or '-'}"))
                k += 1
        else:
            p = _R(r.rest())
        d.params = p.b
        if cc == 0x17B:  # GetRandom
            rnd = p.tpm2b()
            d.random_bytes = rnd
            d.fields.append(("randomBytes", f"({len(rnd)} B) {rnd.hex()}"))
        elif cc == 0x15E:  # Unseal
            out = p.tpm2b()
            enc = cmd.tag == 0x8002 and "attrs=0x" in str(cmd.fields) and any(
                "encrypt" in v for k, v in cmd.fields if k.startswith("session"))
            d.fields.append(("outData", f"({len(out)} B) {out.hex()}"
                             + ("  [encrypted: a session has the 'encrypt' attribute]" if enc else "")))
        elif cc == 0x17A:  # GetCapability
            more = p.u8()
            cap = p.u32()
            d.fields += [("moreData", str(more)), ("capability", CAPS.get(cap, hex(cap)))]
            if cap == 6:
                for _ in range(p.u32()):
                    prop, val = p.u32(), p.u32()
                    shown = f"0x{val:08x} ({val})"
                    if prop in _ASCII_PROPS and val:
                        shown += " " + repr(struct.pack(">I", val).rstrip(b"\0").decode("ascii", "replace"))
                    d.fields.append((PT_NAMES.get(prop, f"prop 0x{prop:x}"), shown))
        elif cc == 0x162:  # ContextSave
            seq, sh, hier = p.u64(), p.u32(), p.u32()
            blob = p.tpm2b()
            d.fields += [("sequence", str(seq)), ("savedHandle", handle_str(sh)),
                         ("hierarchy", handle_str(hier)), ("contextBlob", f"{len(blob)} B")]
        elif cc == 0x161:
            d.fields.append(("loadedHandle", handle_str(d.handles[0])))
        elif cc == 0x176:
            d.fields += [("sessionHandle", handle_str(d.handles[0])), ("nonceTPM", p.tpm2b().hex())]
    except ValueError as e:
        d.error = str(e)
    return d
