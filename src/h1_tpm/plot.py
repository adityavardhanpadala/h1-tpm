"""Slide-ready figures of one sniffed TPM 2.0 exchange (GetRandom, Unseal, ...).

Produces three figures (SVG + PNG) built from the real capture data:

1. ``*_fields``   - the TPM2 command and response with every field labelled.
                    Long session blocks are collapsed; the interesting payload
                    (random bytes, unsealed data) is highlighted and zoomed.
2. ``*_ladder``   - AP <-> H1 sequence diagram of the register accesses on the
                    SPI bus that carried that command/response.
3. ``*_waveform`` - the raw SCLK/MOSI/MISO samples of the SPI transaction
                    whose MISO line carries the payload, decoded in place.
"""

from __future__ import annotations

import argparse
import os
import re
import struct
from dataclasses import dataclass, field

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Rectangle  # noqa: E402

from .dsl import DslFile  # noqa: E402
from .spi import assemble_bytes, frame_transactions  # noqa: E402
from .tis import TpmExchange, describe_register, reassemble  # noqa: E402
from .tpm2 import CC, Decoded, attrs_str, decode_command, decode_response  # noqa: E402

# ---------------------------------------------------------------- theme
# Roles: hdr = TPM2 header fields, param = parameters/handles, rnd = the payload
# being shown off, auth = authorization/session data, wait = SPI wait states.
LIGHT = dict(
    surface="#ffffff", ink="#0b0b0b", ink2="#52514e", muted="#8a8984", rule="#d9d8d4",
    hdr="#2a78d6", param="#1baf7a", rnd="#eb6834", wait="#8a8984", auth="#8a8984",
    term_bg="#1a1a19", term_ink="#f0efec",
)
DARK = dict(
    surface="#1a1a19", ink="#f0efec", ink2="#c3c2b7", muted="#8f8e86", rule="#3a3936",
    hdr="#3987e5", param="#199e70", rnd="#d95926", wait="#8f8e86", auth="#8f8e86",
    term_bg="#0b0b0b", term_ink="#f0efec",
)
MONO = "DejaVu Sans Mono"
SANS = "DejaVu Sans"
W, H = 13.333, 7.5  # 16:9 slide
X0, XR = 0.6, W - 0.6  # usable horizontal span


def _fig(T, top=H):
    fig = plt.figure(figsize=(W, top), facecolor=T["surface"])
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W)
    ax.set_ylim(0, top)
    ax.axis("off")
    ax.set_facecolor(T["surface"])
    return fig, ax


def _crop(fig, ax, y_top, y_bottom):
    """Resize the figure to the drawn content band (data units are inches)."""
    fig.set_size_inches(W, y_top - y_bottom)
    ax.set_ylim(y_bottom, y_top)


def _tint(hex_, a, T):
    """Blend a hue toward the surface (for box fills) - keeps text on top legible."""
    c = np.array(matplotlib.colors.to_rgb(hex_))
    s = np.array(matplotlib.colors.to_rgb(T["surface"]))
    return tuple(s + (c - s) * a)


def _title(ax, T, title, sub):
    ax.text(0.5, H - 0.55, title, fontsize=22, fontweight="bold", color=T["ink"], family=SANS, va="center")
    ax.text(0.5, H - 0.98, sub, fontsize=12.5, color=T["ink2"], family=SANS, va="center")


def _byte_row(ax, T, x0, y, data: bytes, roles: list[str], bw=0.4, bh=0.42, fs=11):
    for i, (b, r) in enumerate(zip(data, roles)):
        col = T.get(r, T["muted"])
        ax.add_patch(FancyBboxPatch(
            (x0 + i * bw + 0.02, y), bw - 0.04, bh, boxstyle="round,pad=0,rounding_size=0.05",
            fc=_tint(col, 0.16, T), ec=col, lw=1.2))
        ax.text(x0 + i * bw + bw / 2, y + bh / 2, f"{b:02x}", ha="center", va="center",
                fontsize=fs, family=MONO, color=T["ink"])


def _label_w(s: str, fs: float = 10.5, bold: bool = True) -> float:
    return len(s) * fs * (0.0095 if bold else 0.0085)  # rough width in inches, DejaVu Sans


def _bracket(ax, T, x0, x1, y, label, value, role, mode="below", drop=0.0):
    """mode: 'below' (centred label under the bracket, optionally dropped by
    ``drop`` inches with a leader line) or 'side' (label to the right)."""
    col = T[role]
    d = -0.12
    ax.plot([x0 + 0.04, x0 + 0.04, x1 - 0.04, x1 - 0.04], [y, y + d, y + d, y], color=col, lw=2,
            solid_capstyle="round")
    xm = (x0 + x1) / 2
    if mode == "side":
        ax.plot([x1 - 0.04, x1 + 0.25], [y + d, y + d], color=col, lw=1.2)
        ax.text(x1 + 0.32, y + d, f"{label} = {value}" if value else label, ha="left", va="center",
                fontsize=10.5, color=T["ink"], family=SANS, fontweight="bold")
        return
    if drop:
        ax.plot([xm, xm], [y + d, y + d - drop + 0.05], color=col, lw=1.2)
    ty = y + d * 2.1 - drop
    ax.text(xm, ty, label, ha="center", va="top", fontsize=10.5, color=T["ink"], family=SANS, fontweight="bold")
    if value:
        ax.text(xm, ty - 0.27, value, ha="center", va="top", fontsize=10, color=T["ink2"], family=SANS)


# ================================================================ field layout
@dataclass
class Seg:
    start: int
    end: int
    label: str
    value: str
    role: str
    collapse: bool = False
    short: str = ""  # short label for waveform brackets


@dataclass
class Spec:
    cmd: list[Seg]
    rsp: list[Seg]
    payload: tuple[int, int] | None  # [start, end) in the response
    payload_name: str = "payload"
    wave_title: str = ""
    encrypted: bool = False

    def roles(self, which: str, n: int) -> list[str]:
        out = ["auth"] * n
        for s in self.cmd if which == "cmd" else self.rsp:
            for i in range(s.start, min(s.end, n)):
                out[i] = s.role
        return out


def _sessions(buf: bytes, off: int, cmd_side: bool):
    """Yield (start, end, handle|None, attrs) for each session in an auth area."""
    out = []
    end_all = len(buf)
    if cmd_side:
        size = struct.unpack(">I", buf[off:off + 4])[0]
        off += 4
        end_all = off + size
    while off < end_all:
        s = off
        h = None
        if cmd_side:
            h = struct.unpack(">I", buf[off:off + 4])[0]
            off += 4
        off += 2 + struct.unpack(">H", buf[off:off + 2])[0]
        attrs = buf[off]
        off += 1
        off += 2 + struct.unpack(">H", buf[off:off + 2])[0]
        out.append((s, off, h, attrs))
    return out


def _session_desc(h, attrs):
    kind = ""
    if h is not None:
        kind = {0x02: "HMAC session", 0x03: "policy session", 0x40: "password"}.get(h >> 24, f"0x{h:08x}")
    a = attrs_str(attrs).replace("continueSession", "cont").replace("|", ", ")
    return f"{kind}  ({a})".strip()


def build_spec(e: TpmExchange, cmd: Decoded, rsp: Decoded) -> Spec:
    c, r = bytes(e.cmd), bytes(e.rsp)
    cc = cmd.code
    name, nh_c, nh_r = CC.get(cc, (cmd.name, 0, 0))
    cs = [Seg(0, 2, "tag", "SESSIONS" if cmd.tag == 0x8002 else "NO_SESSIONS", "hdr"),
          Seg(2, 6, "commandSize", f"{len(c)} bytes", "hdr"),
          Seg(6, 10, "commandCode", f"TPM_CC_{name} (0x{cc:X})", "hdr")]
    off = 10
    for k in range(nh_c):
        h = struct.unpack(">I", c[off:off + 4])[0]
        cs.append(Seg(off, off + 4, "handle" if nh_c == 1 else f"handle {k}", f"0x{h:08x}", "param"))
        off += 4
    enc = False
    if cmd.tag == 0x8002:
        cs.append(Seg(off, off + 4, "authSize", f"{struct.unpack('>I', c[off:off + 4])[0]} bytes", "auth"))
        for k, (s, t, h, a) in enumerate(_sessions(c, off, True)):
            enc |= bool(a & 0x40)
            cs.append(Seg(s, t, f"session {k}", _session_desc(h, a), "auth", collapse=True))
        off = cs[-1].end
    if off < len(c):
        p = c[off:]
        if cc == 0x17B:
            cs.append(Seg(off, len(c), "bytesRequested", str(struct.unpack(">H", p[:2])[0]), "param"))
        else:
            cs.append(Seg(off, len(c), "parameters", f"{len(p)} bytes", "param", collapse=len(p) > 8))

    rs = [Seg(0, 2, "tag", "SESSIONS" if rsp.tag == 0x8002 else "NO_SESSIONS", "hdr"),
          Seg(2, 6, "responseSize", f"{len(r)} bytes", "hdr"),
          Seg(6, 10, "responseCode", "TPM_RC_SUCCESS" if rsp.code == 0 else f"0x{rsp.code:x}", "hdr")]
    off = 10
    for _ in range(nh_r):
        rs.append(Seg(off, off + 4, "handle", f"0x{struct.unpack('>I', r[off:off + 4])[0]:08x}", "param"))
        off += 4
    pend = len(r)
    if rsp.tag == 0x8002:
        psize = struct.unpack(">I", r[off:off + 4])[0]
        rs.append(Seg(off, off + 4, "parameterSize", f"{psize} bytes", "auth", short="paramSize"))
        off += 4
        pend = off + psize
    payload = None
    pname, wtitle = "payload", "The raw signal: H1 returns the response on MISO"
    if cc in (0x17B, 0x15E) and off + 2 <= pend:
        n = struct.unpack(">H", r[off:off + 2])[0]
        rs.append(Seg(off, off + 2, "size", str(n), "param", short=f"size\n0x{n:04x}"))
        payload = (off + 2, off + 2 + n)
        if cc == 0x17B:
            pname = "randomBytes"
            rs.append(Seg(*payload, "randomBytes  (TPM2B_DIGEST.buffer)",
                          f"{n} bytes from the H1 hardware RNG", "rnd"))
            wtitle = "The raw signal: H1 returns the random number on MISO"
        else:
            pname = "outData"
            val = (f"{n} bytes, encrypted by the session (attrs: encrypt)" if enc
                   else f"{n} bytes of unsealed data, in the clear")
            rs.append(Seg(*payload, "outData  (TPM2B_SENSITIVE_DATA.buffer)", val, "rnd",
                          collapse=n > 20))
            wtitle = ("The raw signal: H1 returns the unsealed secret on MISO, encrypted" if enc
                      else "The raw signal: H1 returns the unsealed secret on MISO")
        off = payload[1]
    elif off < pend:
        rs.append(Seg(off, pend, "parameters", f"{pend - off} bytes", "param", collapse=pend - off > 8))
        off = pend
    if rsp.tag == 0x8002 and off < len(r):
        sess = _sessions(r, off, False)
        rs.append(Seg(off, len(r), "response auth area",
                      f"{len(sess)} session(s), nonceTPM + HMAC", "auth", collapse=True))
    return Spec(cs, rs, payload, pname, wtitle, encrypted=enc)


# ================================================================ analysis
def analyze(path, clk=None, mosi=None, miso=None):
    f = DslFile(path)
    m = f.decoder_spi_mapping() or {"clk": 1, "mosi": 2, "miso": 0}
    m = {k: v if v is not None else m[k] for k, v in (("clk", clk), ("mosi", mosi), ("miso", miso))}
    edges = f.spi_edges(m["clk"], m["mosi"], m["miso"])
    bs, _ = assemble_bytes(edges)
    txs, _ = frame_transactions(bs)
    return f, m, txs, reassemble(txs)


def _complete(exch):
    out = []
    for n, e in enumerate(exch, 1):
        c = decode_command(e.cmd) if e.cmd else None
        if c and e.rsp_complete:
            out.append((n, e, c, decode_response(e.rsp, c)))
    return out


def _payload_of(t) -> bytes | None:
    n, e, c, r = t
    if r.code != 0:
        return None
    sp = build_spec(e, c, r)
    return bytes(e.rsp)[sp.payload[0]:sp.payload[1]] if sp.payload else None


def pick_exchange(exch, index=None, expect=None, command=None):
    allc = _complete(exch)
    if index is not None:
        for t in allc:
            if t[0] == index:
                return t
        raise SystemExit(f"exchange #{index} not found or incomplete")
    if expect:
        for t in allc:
            p = _payload_of(t)
            if p and p.hex() == expect.lower():
                return t
        raise SystemExit(f"no response payload equals {expect}")
    if command:
        hits = [t for t in allc if t[2].name.lower() == command.lower().removeprefix("tpm2_")]
        if not hits:
            raise SystemExit(f"no complete TPM2_{command} in capture")
        return hits[0]
    # default: a 16-byte GetRandom (tpm2_getrandom --hex 16), else the first Unseal
    for t in reversed(allc):
        if t[2].code == 0x17B and struct.unpack(">H", t[2].params[:2])[0] == 16:
            return t
    for t in allc:
        if t[2].code == 0x15E and t[3].code == 0:
            return t
    for t in reversed(allc):
        if t[2].code == 0x17B:
            return t
    raise SystemExit("no GetRandom/Unseal exchange found; use --exchange N")


# ================================================================ figure 1: fields
def _draw_message(ax, T, y, title, buf: bytes, segs: list[Seg], coll_w=1.9):
    """Draw one message row; returns (y_bottom, {seg_index: (x0, x1)})."""
    ax.text(X0, y, title, fontsize=13, fontweight="bold", color=T["ink"], family=SANS, va="center")
    y_row = y - 0.95
    n_boxes = sum(s.end - s.start for s in segs if not s.collapse)
    n_coll = sum(1 for s in segs if s.collapse)
    bw = min(0.43, (XR - X0 - n_coll * coll_w) / max(n_boxes, 1))
    bh = 0.42
    x = X0
    ext = {}
    for i, s in enumerate(segs):
        col = T[s.role]
        if s.collapse:
            ax.add_patch(FancyBboxPatch((x + 0.02, y_row), coll_w - 0.04, bh,
                                        boxstyle="round,pad=0,rounding_size=0.05",
                                        fc=_tint(col, 0.16, T), ec=col, lw=1.2, ls=(0, (4, 2))))
            ax.text(x + coll_w / 2, y_row + bh / 2, f"‹ {s.end - s.start} bytes ›", ha="center",
                    va="center", fontsize=10.5, family=MONO, color=T["ink2"])
            ext[i] = (x, x + coll_w)
            x += coll_w
        else:
            _byte_row(ax, T, x, y_row, buf[s.start:s.end], [s.role] * (s.end - s.start), bw=bw,
                      fs=11 if bw >= 0.38 else 9.5)
            ext[i] = (x, x + (s.end - s.start) * bw)
            x += (s.end - s.start) * bw
    # labels: centred below; stagger a label down when it would overlap its left neighbour;
    # a narrow last segment with free space to the right gets a side label.
    yb = y_row - 0.06
    prev_right = -1.0
    lowest = yb - 0.75
    for i, s in enumerate(segs):
        x0, x1 = ext[i]
        xm = (x0 + x1) / 2
        half = max(_label_w(s.label), _label_w(s.value, 10, bold=False)) / 2
        if i == len(segs) - 1 and (x1 - x0) < 2 * half and XR - x1 > 2 * half + 0.8:
            _bracket(ax, T, x0, x1, yb, s.label, s.value, s.role, mode="side")
            continue
        drop = 0.0
        if xm - half < prev_right + 0.05:
            drop = 0.62
            lowest = min(lowest, yb - 0.75 - drop)
        else:
            prev_right = xm + half
        _bracket(ax, T, x0, x1, yb, s.label, s.value, s.role, drop=drop)
    return lowest, ext, y_row


def fig_fields(T, exch_all, n, e, cmd, rsp, sp: Spec, tool_line, compare_runs=False):
    top = 20.0
    fig, ax = _fig(T, top=top)
    y = top - 0.4
    c, r = bytes(e.cmd), bytes(e.rsp)
    y_end, _, _ = _draw_message(ax, T, y, "AP  →  H1     command", c, sp.cmd)
    y = y_end - 0.55
    y_end, ext, rsp_row = _draw_message(ax, T, y, "H1  →  AP     response", r, sp.rsp)
    y = y_end - 0.35

    # zoom of a collapsed payload
    pi = next((i for i, s in enumerate(sp.rsp) if s.role == "rnd" and s.collapse), None)
    if pi is not None:
        s = sp.rsp[pi]
        data = r[s.start:s.end]
        bwz = min(0.43, (XR - X0) / len(data))
        zx0, zx1 = X0, X0 + len(data) * bwz
        cx0, cx1 = ext[pi]
        # connector "zoom" lines from the collapsed block down to the zoom row
        yz = y - 0.75
        for xa_, xb_ in ((cx0 + 0.04, zx0 + 0.02), (cx1 - 0.04, zx1 - 0.02)):
            ax.plot([xa_, xb_], [y_end + 0.05, yz + 0.5], color=T["rnd"], lw=1, ls=(0, (2, 2)), zorder=0)
        _byte_row(ax, T, zx0, yz, data, ["rnd"] * len(data), bw=bwz, fs=11 if bwz >= 0.38 else 9.5)
        y = yz - 0.45

    # bottom panel
    if sp.payload_name == "randomBytes":
        ty = y - 1.55
        ax.text(X0, ty + 1.12, "Terminal output on the Chromebook:", fontsize=11, color=T["ink2"], family=SANS)
        ax.add_patch(FancyBboxPatch((X0, ty), XR - X0, 0.95, boxstyle="round,pad=0,rounding_size=0.1",
                                    fc=T["term_bg"], ec=T["rule"], lw=1))
        ax.text(X0 + 0.25, ty + 0.66, tool_line, fontsize=11.5, family=MONO, color=T["term_ink"], va="center")
        ax.text(X0 + 0.25, ty + 0.28, r[sp.payload[0]:sp.payload[1]].hex(), fontsize=13, family=MONO,
                color=T["rnd"], va="center", fontweight="bold")
        y = ty
    elif sp.payload and compare_runs:
        # same command in every run of the capture: show the payload of each
        runs = [t for t in _complete(exch_all) if t[2].code == cmd.code and t[3].code == 0]
        if len(runs) > 1:
            ax.text(X0, y - 0.25, f"{sp.payload_name} on the bus in each run of this capture:",
                    fontsize=11.5, color=T["ink"], family=SANS, fontweight="bold", va="center")
            yy = y - 0.7
            for t in runs:
                p = _payload_of(t)
                me = t[0] == n
                ax.text(X0 + 0.1, yy, f"#{t[0]:<4}", fontsize=11, family=MONO, color=T["ink2"], va="center")
                ax.text(X0 + 0.9, yy, p.hex(), fontsize=11.5, family=MONO, va="center",
                        color=T["rnd"] if me else T["ink"], fontweight="bold" if me else "normal")
                yy -= 0.38
            loads = {bytes(t[1].cmd) for t in _complete(exch_all) if t[2].code == 0x157}
            same = len(loads) == 1
            distinct = len({_payload_of(t) for t in runs}) == len(runs)
            if distinct and sp.encrypted:
                note = ("Every run loads the same sealed object (identical TPM2_Load), yet the bytes on the wire differ:\n"
                        "the session encrypts the response, so the secret never crosses SPI in the clear."
                        if same else
                        "The bytes differ between runs because the session encrypts the response parameter.")
                ax.text(X0, yy - 0.05, note, fontsize=10.5, color=T["ink2"], family=SANS, va="top",
                        linespacing=1.5)
                yy -= 0.75
            y = yy
    _crop(fig, ax, top, y - 0.35)
    return fig


# ================================================================ figure 2: ladder
def _rows_for(txs, e: TpmExchange, prev_end: int):
    end = e.spi[-1].t_end
    sel = [t for t in txs if prev_end < t.t <= end]
    rows = []
    for t in sel:
        if t.is_read and t.offset == 0x018 and rows and rows[-1]["kind"] == "poll":
            rows[-1]["n"] += 1
            rows[-1]["last"] = t
            continue
        if t.is_read and t.offset == 0x018:
            rows.append({"kind": "poll", "n": 1, "first": t, "last": t})
        else:
            rows.append({"kind": "tx", "tx": t})
    return rows


def _fifo_offsets(e: TpmExchange):
    """Map each FIFO transaction to its byte offset inside the command/response."""
    off_c = off_r = 0
    m = {}
    for t in e.spi:
        if t.offset in (0x024, 0x080):
            if t.is_read:
                m[id(t)] = off_r
                off_r += len(t.data)
            else:
                m[id(t)] = off_c
                off_c += len(t.data)
    return m


def fig_ladder(T, n, e, txs, exch, sp: Spec, sr: float):
    idx = exch.index(e)
    prev_end = exch[idx - 1].spi[-1].t_end if idx else -1
    rows = _rows_for(txs, e, prev_end)
    t0 = rows[0]["tx"].t if rows[0]["kind"] == "tx" else rows[0]["first"].t
    offs = _fifo_offsets(e)
    croles = sp.roles("cmd", len(e.cmd))
    rroles = sp.roles("rsp", len(e.rsp))

    fig, ax = _fig(T)
    _title(ax, T, "One TPM command, as register accesses on the SPI bus",
           "TCG PTP “TPM over SPI” FIFO protocol. Each arrow is one SPI transaction: "
           "a 4-byte header, H1 wait states, then data.")
    xa, xh = 1.85, 12.45
    top, bot = H - 1.55, 0.45
    for x, name, sub in ((xa, "AP", "Chromebook CPU\n(tpm_tis_spi driver)"),
                         (xh, "H1", "Google security chip\n(Cr50 firmware)")):
        ax.add_patch(FancyBboxPatch((x - 0.62, top - 0.05), 1.24, 0.46, boxstyle="round,pad=0,rounding_size=0.08",
                                    fc=_tint(T["ink2"], 0.10, T), ec=T["ink2"], lw=1.2))
        ax.text(x, top + 0.18, name, ha="center", va="center", fontsize=14, fontweight="bold",
                color=T["ink"], family=SANS)
        ax.text(x, top - 0.12, sub, ha="center", va="top", fontsize=8.5, color=T["ink2"], family=SANS)
        ax.plot([x, x], [bot, top - 0.55], color=T["rule"], lw=2, zorder=0)

    ystep = min(0.42, (top - 0.85 - bot) / max(len(rows), 1))
    y = top - 0.85
    bw = 0.34
    maxb = 19
    pill = dict(boxstyle="round,pad=0.18,rounding_size=0.12", fc=T["surface"], ec="none")
    xb = xa + 2.75
    fs_row = 10.5 if ystep > 0.3 else 9

    def tstamp(t):
        ax.text(xa - 0.72, y, f"{(t - t0) / sr * 1e3:6.2f} ms", ha="right", va="center",
                fontsize=9 if ystep > 0.3 else 8, family=MONO, color=T["muted"])

    for row in rows:
        if row["kind"] == "poll":
            a, b = row["first"], row["last"]
            ms = (b.t_end - a.t) / sr * 1e3
            st = re.sub(r" ext=\S+", "", describe_register(b))
            txt = f"RD TPM_STS ×{row['n']} (poll)" + (f", {ms:.1f} ms" if row["n"] > 1 else "")
            ax.plot([xa + 0.05, xh - 0.05], [y, y], color=T["muted"], lw=1, ls=(0, (2, 3)), zorder=1)
            ax.text(xa + 0.2, y, txt, ha="left", va="center", fontsize=fs_row - 1, family=MONO,
                    color=T["ink2"], style="italic", bbox=pill, zorder=3)
            ax.text(xb, y, st, ha="left", va="center", fontsize=fs_row - 1, family=MONO, color=T["ink2"],
                    style="italic", bbox=pill, zorder=3)
            tstamp(a.t)
            y -= ystep
            continue
        tx = row["tx"]
        rd = tx.is_read
        fifo = tx.offset in (0x024, 0x080)
        col = T["ink"] if fifo else T["ink2"]
        src, dst = (xh, xa) if rd else (xa, xh)
        ax.add_patch(FancyArrowPatch((src + (-0.05 if rd else 0.05), y), (dst + (0.05 if rd else -0.05), y),
                                     arrowstyle="-|>,head_length=0.35,head_width=0.18", color=col,
                                     lw=2.0 if fifo else 1.2, zorder=1))
        ax.text(xa + 0.2, y, f"{'RD' if rd else 'WR'} {tx.reg}", ha="left", va="center", fontsize=fs_row,
                family=MONO, color=T["ink"], fontweight="bold" if fifo else "normal", bbox=pill, zorder=3)
        tstamp(tx.t)
        if fifo and id(tx) in offs:
            base = offs[id(tx)]
            roles_all = rroles if rd else croles
            data = tx.data
            a, b = 0, len(data)
            if len(data) > maxb:
                # window on the payload if this chunk carries it, else the start
                if rd and sp.payload and base < sp.payload[1] and base + len(data) > sp.payload[0]:
                    a = max(0, sp.payload[0] - base - 2)
                b = min(len(data), a + (maxb - 3 if a else maxb))
            x = xb
            if a:
                ax.text(x, y, f"+{a} B …", ha="left", va="center", fontsize=9, family=MONO,
                        color=T["ink2"], bbox=pill, zorder=3)
                x += 0.8
            roles = [roles_all[base + k] if base + k < len(roles_all) else "auth" for k in range(a, b)]
            bh = min(0.26, ystep * 0.8)
            _byte_row(ax, T, x, y - bh / 2, data[a:b], roles, bw=bw, bh=bh, fs=9 if bh > 0.2 else 7.5)
            if b < len(data):
                ax.text(x + (b - a) * bw + 0.08, y, f"… +{len(data) - b} B", ha="left", va="center",
                        fontsize=9, family=MONO, color=T["ink2"], bbox=pill, zorder=3)
        else:
            if tx.offset == 0x000 and not rd:
                d = {0x20: "relinquish locality", 0x02: "requestUse"}.get(tx.data[0], describe_register(tx))
            else:
                d = re.sub(r" ext=\S+", "", describe_register(tx))
            ax.text(xb, y, f"{tx.data.hex(' ')}" + (f"   {d}" if d else ""), ha="left", va="center",
                    fontsize=fs_row - 1, family=MONO, color=T["ink2"], bbox=pill, zorder=3)
        y -= ystep
    # legend (only roles that appear)
    used = set(croles) | set(rroles)
    lx, ly = 0.5, 0.18
    for role, name in (("hdr", "TPM2 header (tag / size / code)"), ("param", "parameter / handle"),
                       ("auth", "authorization / sessions"), ("rnd", sp.payload_name)):
        if role not in used:
            continue
        ax.add_patch(Rectangle((lx, ly - 0.07), 0.22, 0.16, fc=_tint(T[role], 0.16, T), ec=T[role], lw=1.2))
        ax.text(lx + 0.3, ly, name, va="center", fontsize=10, color=T["ink2"], family=SANS)
        lx += 0.3 + len(name) * 0.085 + 0.4
    ax.text(W - 0.5, ly, f"exchange #{n}; times relative to its first access", ha="right", va="center",
            fontsize=9.5, color=T["muted"], family=SANS)
    return fig


# ================================================================ figure 3: waveform
def fig_waveform(T, f: DslFile, chmap, n, e, sp: Spec):
    sr = f.header.samplerate
    offs = _fifo_offsets(e)
    reads = [t for t in e.spi if t.is_read and t.offset in (0x024, 0x080)]
    ps, pe = sp.payload or (len(e.rsp), len(e.rsp))

    def overlap(t):
        b = offs[id(t)]
        return max(0, min(pe, b + len(t.data)) - max(ps, b))

    tx = max(reads, key=overlap)
    base = offs[id(tx)]
    rroles = sp.roles("rsp", len(e.rsp))
    nh = 4
    nw = len(tx.raw) - tx.size - nh
    # crop the data phase after the payload (+2 bytes) so labels stay readable
    keep = len(tx.data)
    if pe > base and len(tx.data) > 40:
        keep = min(len(tx.data), pe - base)
    raw = tx.raw[: nh + nw + keep]
    cut = len(tx.data) - keep

    bursts: list[list] = []
    for b in raw:
        if b.new_burst or not bursts:
            bursts.append([b])
        else:
            bursts[-1].append(b)
    bit = (raw[0].t_end - raw[0].t) / 7  # samples per bit inside a byte
    gapw = 7.0
    nbytes = len(raw)

    fig, ax0 = _fig(T)
    _title(ax0, T, sp.wave_title,
           f"Real samples from the DSLogic capture ({sr / 1e6:g} MS/s, SPI {sr / bit / 1e6:.1f} MHz, no CS#). "
           f"One SPI transaction: RD TPM_DATA_FIFO, {tx.size} bytes. Idle gaps shortened.")
    ax = fig.add_axes([0.085, 0.12, 0.895, 0.72])
    ax.set_facecolor(T["surface"])
    ax.axis("off")
    lanes = [("SCLK", chmap["clk"], 2.0), ("MOSI", chmap["mosi"], 1.0), ("MISO", chmap["miso"], 0.0)]
    hl = 0.55
    lab_fs = 10 if nbytes <= 28 else (8.5 if nbytes <= 40 else 7.5)

    xs_b = []
    role_b = []
    xoff = 0.0
    k = 0
    for bi, burst in enumerate(bursts):
        s0 = int(burst[0].t - bit * 1.2)
        s1 = int(burst[-1].t_end + bit * 1.2)
        for name, ch, yb in lanes:
            sig = f.read_range(ch, s0, s1)
            idx = np.flatnonzero(np.diff(sig)) + 1
            xs = np.concatenate(([0], np.repeat(idx, 2), [len(sig)])) / bit + xoff
            ys = np.repeat(np.concatenate(([sig[0]], sig[idx])).astype(float), 2)
            ax.plot(xs, yb + ys * hl, color=T["ink"] if name != "SCLK" else T["ink2"],
                    lw=1.0 if nbytes <= 30 or name != "SCLK" else 0.5,
                    solid_joinstyle="miter")
        for b in burst:
            xb0 = (b.t - s0) / bit + xoff - 0.5
            xb1 = (b.t_end - s0) / bit + xoff + 0.5
            if k < nh:
                role, lane_y, val = "hdr", 1.0, b.mosi
            elif k < nh + nw:
                role, lane_y, val = "wait", 0.0, b.miso
            else:
                g = base + k - nh - nw
                role = rroles[g] if g < len(rroles) else "auth"
                lane_y, val = 0.0, b.miso
            ax.add_patch(Rectangle((xb0, lane_y - 0.12), xb1 - xb0, hl + 0.24,
                                   fc=_tint(T[role], 0.13, T), ec="none", zorder=0))
            ax.text((xb0 + xb1) / 2, lane_y + hl + 0.2, f"{val:02x}", ha="center", va="bottom",
                    fontsize=lab_fs if role != "wait" else lab_fs - 1, family=MONO, color=T["ink"],
                    fontweight="bold" if role == "rnd" else "normal")
            xs_b.append((xb0, xb1))
            role_b.append(role)
            k += 1
        xoff += (s1 - s0) / bit
        if bi < len(bursts) - 1:
            gap_us = (bursts[bi + 1][0].t - burst[-1].t_end) / sr * 1e6
            gx = xoff + gapw / 2
            for _, _, yb in lanes:
                ax.text(gx, yb + hl / 2, "∕∕", ha="center", va="center", fontsize=12, color=T["muted"])
            ax.text(gx, 2.0 + hl + 0.1, f"{gap_us:.0f} µs\nidle", ha="center", va="bottom", fontsize=8.5,
                    color=T["muted"], family=SANS)
            xoff += gapw
    if cut:
        ax.text(xoff + 0.8, 0.0 + hl / 2, f"… +{cut} B", ha="left", va="center", fontsize=10,
                family=MONO, color=T["ink2"])
        xoff += max(6.5, 0.06 * xoff)
    for name, ch, yb in lanes:
        ax.text(-1.5, yb + hl / 2, f"{name}\nch{ch}", ha="right", va="center", fontsize=11, family=SANS,
                color=T["ink"], fontweight="bold")
    ax.set_xlim(-1.0, xoff + 0.5)
    ax.set_ylim(-1.0, 3.0)

    def phase(i0, i1, label, role, drop=0.0):
        x0, x1 = xs_b[i0][0], xs_b[i1][1]
        ax.plot([x0, x0, x1, x1], [-0.2, -0.3, -0.3, -0.2], color=T[role], lw=2)
        ax.text((x0 + x1) / 2, -0.4 - drop, label, ha="center", va="top", fontsize=10, color=T["ink"],
                family=SANS, fontweight="bold")

    phase(0, nh - 1, f"header (MOSI)\nRD {tx.size} B @ 0x{tx.addr:06x}", "hdr")
    if nw:
        phase(nh, nh + nw - 1, "wait states\n(MISO 00…01)", "wait")
    # one bracket per response field shown in the data phase
    i = nh + nw
    for s in sp.rsp:
        lo = max(s.start, base) - base + nh + nw
        hi = min(s.end, base + keep) - base + nh + nw - 1
        if hi < lo:
            continue
        if s.role == "rnd":
            lab = f"{sp.payload_name} on MISO" + (" (encrypted)" if sp.encrypted and sp.payload_name == "outData"
                                                  else f": {bytes(e.rsp)[s.start:s.end].hex()}")
        else:
            lab = s.short or s.label
        phase(lo, hi, lab, s.role)
        i = hi + 1
    fig.text(0.5, 0.035,
             f"Exchange #{n}. MOSI/MISO are sampled on rising SCLK (SPI mode 0); bytes are MSB-first. "
             "Chip select was not probed, so framing comes from the TPM SPI header and wait-state handshake.",
             ha="center", fontsize=9.5, color=T["muted"], family=SANS)
    return fig


# ================================================================ CLI
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="h1-tpm-plot", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture")
    ap.add_argument("-o", "--outdir", default="figures")
    ap.add_argument("--exchange", type=int, help="exchange # (as printed by h1-tpm-sniff)")
    ap.add_argument("--command", help="first exchange of this command, e.g. Unseal")
    ap.add_argument("--expect", help="pick the exchange whose payload is this hex string")
    ap.add_argument("--dark", action="store_true", help="dark slide theme")
    ap.add_argument("--compare-runs", action="store_true",
                    help="fields figure: also list this command's payload from every run in the capture")
    ap.add_argument("--dpi", type=int, default=200)
    ap.add_argument("--tool-line", default="$ sudo tpm2_getrandom -T device:/dev/tpmrm0 --hex 16",
                    help="command shown in the terminal box (GetRandom figures)")
    ap.add_argument("--clk", type=int)
    ap.add_argument("--mosi", type=int)
    ap.add_argument("--miso", type=int)
    a = ap.parse_args(argv)
    T = DARK if a.dark else LIGHT
    f, chmap, txs, exch = analyze(a.capture, a.clk, a.mosi, a.miso)
    n, e, cmd, rsp = pick_exchange(exch, a.exchange, a.expect, a.command)
    sp = build_spec(e, cmd, rsp)
    sr = f.header.samplerate
    os.makedirs(a.outdir, exist_ok=True)
    stem = os.path.join(a.outdir, f"{cmd.name.lower()}_{n}" + ("_dark" if a.dark else ""))
    figs = {
        "fields": fig_fields(T, exch, n, e, cmd, rsp, sp, a.tool_line, a.compare_runs),
        "ladder": fig_ladder(T, n, e, txs, exch, sp, sr),
        "waveform": fig_waveform(T, f, chmap, n, e, sp),
    }
    for k, fig in figs.items():
        for ext in ("png", "svg"):
            p = f"{stem}_{k}.{ext}"
            fig.savefig(p, dpi=a.dpi, facecolor=T["surface"])
            print("wrote", p)
        plt.close(fig)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
