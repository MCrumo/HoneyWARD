"""Philips IntelliVue Data Export protocol over MIB/RS232: encoders and decoders.

Shared by the monitor simulator (intellivue_sim.py) and the client in
phantom_consumer.py. Byte layouts follow OpenICE (mdpnp/mdpnp, BSD-2,
org.mdpnp.devices.philips.intellivue); the association request built here is
byte-identical to VSCaptureMP's, and the frame checksum reproduces OpenICE's
unit-test vectors. See INTELLIVUE_PROTOCOL.md for the specification and the
points marked as inferred. All integers are big-endian.
"""
import datetime as dt
import struct

u16 = lambda x: struct.pack(">H", x)
u32 = lambda x: struct.pack(">I", x)
gu16 = lambda b, o: struct.unpack_from(">H", b, o)[0]
gu32 = lambda b, o: struct.unpack_from(">I", b, o)[0]

# --- RS232 framing ----------------------------------------------------------
BOF, EOF, ESC = 0xC0, 0xC1, 0x7D
_TAB = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ 0x8408 if _c & 1 else _c >> 1
    _TAB.append(_c)


def fcs16(data):
    """PPP FCS-16 (CRC-16/X-25): reflected 0x8408, init 0xFFFF, complemented."""
    f = 0xFFFF
    for b in data:
        f = (f >> 8) ^ _TAB[(f ^ b) & 0xFF]
    return (~f) & 0xFFFF


def frame(payload):
    """BOF | escaped(11 01 LEN payload FCS_lo FCS_hi) | EOF"""
    body = b"\x11\x01" + u16(len(payload)) + payload
    f = fcs16(body)
    body += bytes([f & 0xFF, f >> 8])
    out = bytearray([BOF])
    for c in body:
        out += bytes([ESC, c ^ 0x20]) if c in (BOF, EOF, ESC) else bytes([c])
    out.append(EOF)
    return bytes(out)


class Deframer:
    """Feed raw bytes; get (payload, ok) for every complete frame."""

    def __init__(self):
        self.buf = bytearray()
        self.inframe = False

    def feed(self, data):
        out = []
        for c in data:
            if c == BOF:
                self.buf, self.inframe = bytearray(), True
            elif not self.inframe:
                continue
            elif c == EOF:
                self.inframe = False
                if self.buf and self.buf[-1] == ESC:        # 7D C1 = aborted frame
                    continue
                raw = bytearray()
                it = iter(self.buf)
                for x in it:
                    raw.append(next(it, 0) ^ 0x20 if x == ESC else x)
                if len(raw) < 6:
                    continue
                f = raw[-2] | raw[-1] << 8
                ok = fcs16(raw[:-2]) == f and raw[0] == 0x11 and raw[1] == 0x01
                out.append((bytes(raw[4:-2]), ok))
            else:
                self.buf.append(c)
        return out


# --- association layer --------------------------------------------------------
AARQ, AARE, REFUSE, FINISH, DISCONNECT, ABORT = 0x0D, 0x0E, 0x0C, 0x09, 0x0A, 0x19

_CONNECT_PH = bytes.fromhex(
    "3180a0808001010000a280a003000001a48030800201010604520100013080060251010000000030800201"
    "02060c2a8648ce1402010000000101308006 0c2a8648ce1402010000000201000000000000618030800201"
    "01a0806080a180060c2a8648ce140201000000030100 00be802880060c2a8648ce14020100000001010201"
    "0281".replace(" ", ""))
_ACCEPT_PH = bytes.fromhex(
    "3180a0808001010000a280a003000001a580308080010081025101000030808001 00810c2a8648ce1402"
    "0100000002010000000061803080020101a0806180a180060c2a8648ce14020100000003010000a20302"
    "0100a305a103020100be80288002010281".replace(" ", ""))
_FINISH_PH = bytes.fromhex("6180308002010 1a0806280800100000000 00".replace(" ", ""))
_DISC_PH = bytes.fromhex("61803080020101a080638080010000000000".replace(" ", ""))
_ABORT_PH = bytes.fromhex(
    "a080a08030800201010602510100000000618030800201 01a0806480800101000000000000".replace(" ", ""))
_PIS = {AARQ: [(5, bytes.fromhex("1301001601028000")), (0x14, b"\x00\x02")],
        AARE: [(5, bytes.fromhex("1301001601028000")), (0x14, b"\x00\x02")],
        ABORT: [(0x11, b"\x03")], REFUSE: [(0x32, b"\x00")], FINISH: [], DISCONNECT: []}


def _li(n, prefix=b""):
    return prefix + (bytes([n]) if n < 255 else b"\xff" + u16(n)) if n > 0 else b""


def _asnlen(n):
    if n < 128:
        return bytes([n])
    nb = n.bit_length() // 8 + 1
    return bytes([0x80 | nb]) + n.to_bytes(nb, "big")


def plist(items):
    b = b"".join(items)
    return u16(len(items)) + u16(len(b)) + b


def attr(oid, val):
    return u16(oid) + u16(len(val)) + val


def pref(b):
    return u16(len(b)) + b


def reltime_ms(ms):
    return u32((int(ms) * 8) & 0xFFFFFFFF)         # 125 us ticks


def _assoc(spdu, ph, app, trailer):
    pres_len = len(app) + len(ph) + len(trailer)
    pres_li = _li(pres_len, b"\xc1")
    sess = b"".join(bytes([i]) + _li(len(d)) + d for i, d in _PIS[spdu])
    return bytes([spdu]) + _li(len(pres_li) + len(sess) + pres_len) + sess + pres_li + ph + app + trailer


def _poll_profile(minpoll_ms, mtu):
    ext = u32(0x8E000000) + plist([])
    return (u32(0x80000000) + reltime_ms(minpoll_ms) + u32(mtu) + u32(mtu) + u32(0xFFFFFFFF)
            + u32(0x60000000) + plist([attr(0xF001, ext)]))


def _user_info(systype, minpoll_ms, mtu, classes):
    mdib = plist([u16(1) + u16(c) + u32(n) for c, n in classes])
    ui = (u32(0x80000000) + u32(0x40000000) + u32(0) + u32(systype) + u32(0x20000000) + plist([])
          + plist([attr(0x0001, _poll_profile(minpoll_ms, mtu)), attr(0x0102, mdib)]))
    return _asnlen(len(ui)) + ui


def aarq():
    """Association request as OpenICE's client (and VSCaptureMP) sends it."""
    classes = [(0x21, 1), (6, 0xC9), (9, 0x3C), (5, 0x10), (0x2A, 1), (0x36, 1)]
    return _assoc(AARQ, _CONNECT_PH, _user_info(0x80000000, 500, 1456, classes), bytes(16))


def aare(minpoll_ms=500, mtu=1456):
    """Association response from the monitor (SYST_SERVER)."""
    return _assoc(AARE, _ACCEPT_PH, _user_info(0x00800000, minpoll_ms, mtu, []), bytes(16))


def finish():
    return _assoc(FINISH, _FINISH_PH, b"", bytes(4))


def disconnect():
    return _assoc(DISCONNECT, _DISC_PH, b"", bytes(4))


def abort():
    return _assoc(ABORT, _ABORT_PH, b"", bytes(4))


# --- data export --------------------------------------------------------------
ROIV, RORS, ROER, RORLS = 1, 2, 3, 5
CMD_EVENT, CMD_CONF_EVENT, CMD_GET, CMD_SET, CMD_CONF_SET, CMD_CONF_ACTION = 0, 1, 3, 4, 5, 7
ACT_POLL, ACT_POLL_EXT = 0x0C16, 0xF13B
NOTI_MDS_CREAT = 0x0D06
MOC_MDS, MOC_NU, MOC_PT_DEMOG, MOC_AL_MON = 0x21, 0x06, 0x2A, 0x36
ATTR_TIME_PD_POLL = 0xF13E


def spdu(ctx=2):
    return u16(0xE100) + u16(ctx)


def moi(oc, ctx=0, handle=0):
    return u16(oc) + u16(ctx) + u16(handle)


def roiv(invoke, cmd, body, ctx=2):
    return spdu(ctx) + u16(ROIV) + pref(u16(invoke) + u16(cmd) + pref(body))


def rors(invoke, cmd, body, ctx=2):
    return spdu(ctx) + u16(RORS) + pref(u16(invoke) + u16(cmd) + pref(body))


def bcd_time(t):
    b = lambda v: ((v // 10) << 4) | (v % 10)
    return bytes([b(t.year // 100), b(t.year % 100), b(t.month), b(t.day), b(t.hour),
                  b(t.minute), b(t.second), 0])


def flt(value, exp=0):
    """FLOAT-Type: signed int8 exponent, signed 24-bit mantissa."""
    mant = int(round(value / 10 ** exp))
    return bytes([exp & 0xFF]) + (mant & 0xFFFFFF).to_bytes(3, "big")


def parse_flt(b):
    exp = b[0] - 256 if b[0] > 127 else b[0]
    mant = int.from_bytes(b[1:4], "big")
    if mant >= 0x800000:
        mant -= 0x1000000
    return mant * 10 ** exp


def ustr(s):
    b = s.encode("utf-16-be")
    return u16(len(b)) + b


def vlabel(s):
    b = s.encode("ascii")
    return u16(len(b)) + b


def ext_poll_request(invoke, poll_no, obj_class, group=0, period_ms=None):
    ex = [attr(ATTR_TIME_PD_POLL, reltime_ms(period_ms))] if period_ms else []
    args = u16(poll_no) + u16(1) + u16(obj_class) + u16(group) + plist(ex)
    return roiv(invoke, CMD_CONF_ACTION, moi(MOC_MDS) + u32(0) + u16(ACT_POLL_EXT) + pref(args))


def single_poll_request(invoke, poll_no, obj_class, group):
    args = u16(poll_no) + u16(1) + u16(obj_class) + u16(group)
    return roiv(invoke, CMD_CONF_ACTION, moi(MOC_MDS) + u32(0) + u16(ACT_POLL) + pref(args))


def mds_create_result(invoke, mds_moi):
    return rors(invoke, CMD_CONF_EVENT, mds_moi + u32(0) + u16(NOTI_MDS_CREAT) + u16(0))


def poll_result(invoke, action, poll_no, obj_class, group, rel_ms, now, observations, seq=None):
    """observations: list of (handle, [attr bytes])."""
    obs = [u16(h) + plist(attrs) for h, attrs in observations]
    pinfo = plist([u16(0) + plist(obs)]) if observations else plist([])
    head = u16(poll_no) + (u16(seq) if action == ACT_POLL_EXT else b"")
    body = head + reltime_ms(rel_ms) + bcd_time(now) + u16(1) + u16(obj_class) + u16(group) + pinfo
    return rors(invoke, CMD_CONF_ACTION, moi(MOC_MDS) + u16(action) + pref(body))


# --- parsing --------------------------------------------------------------------
def parse_data_export(p):
    """Return a dict for an E1 payload: ro_type, invoke, cmd, body (bytes)."""
    if len(p) < 8 or p[0] != 0xE1:
        return None
    ro = gu16(p, 4)
    o = 8
    d = {"ro_type": ro}
    if ro == RORLS:
        d["linked_state"], d["linked_count"] = p[o], p[o + 1]
        o += 2
    if len(p) < o + 6:
        return d
    d["invoke"], d["cmd"] = gu16(p, o), gu16(p, o + 2)
    d["body"] = p[o + 6:o + 6 + gu16(p, o + 4)]
    return d


def parse_action(body):
    """ROIV action body: MOI(6) scope(4) type(2) len(2) args."""
    if len(body) < 14:
        return None
    a = {"moi": body[0:6], "action": gu16(body, 10)}
    args = body[14:14 + gu16(body, 12)]
    if len(args) >= 8:
        a["poll_no"], a["obj_class"], a["group"] = gu16(args, 0), gu16(args, 4), gu16(args, 6)
        if a["action"] == ACT_POLL_EXT and len(args) >= 12:
            n, o = gu16(args, 8), 12
            for _ in range(n):
                if o + 4 > len(args):
                    break
                aid, ln = gu16(args, o), gu16(args, o + 2)
                if aid == ATTR_TIME_PD_POLL and ln == 4:
                    a["period_ms"] = gu32(args, o + 4) // 8
                o += 4 + ln
    return a


def parse_poll_result(body):
    """RORS action-result body -> (action, obj_class, [(handle, {attr_id: bytes})])."""
    action = gu16(body, 6)
    data = body[10:10 + gu16(body, 8)]
    o = 2 + (2 if action == ACT_POLL_EXT else 0) + 4 + 8
    obj_class = gu16(data, o + 2)
    o += 6
    out = []
    n_ctx = gu16(data, o)
    o += 4
    for _ in range(n_ctx):
        n_obs = gu16(data, o + 2)
        o += 6
        for _ in range(n_obs):
            h, n_attr = gu16(data, o), gu16(data, o + 2)
            o += 6
            attrs = {}
            for _ in range(n_attr):
                aid, ln = gu16(data, o), gu16(data, o + 2)
                attrs[aid] = data[o + 4:o + 4 + ln]
                o += 4 + ln
            out.append((h, attrs))
    return action, obj_class, out


def parse_attr_list(b, o=0):
    n = gu16(b, o)
    o += 4
    attrs = {}
    for _ in range(n):
        aid, ln = gu16(b, o), gu16(b, o + 2)
        attrs[aid] = b[o + 4:o + 4 + ln]
        o += 4 + ln
    return attrs


def now():
    return dt.datetime.now()
