"""Interactive, scrollable "serial log" view of the sniffed TPM traffic.

Every SPI transaction is one log line (like a serial monitor); TPM2 commands
are marked with ``▶`` (command sent) / ``◀`` (response received) lines. The
panel at the bottom shows the full decode of the highlighted line.

Keys:  ↑/↓ PgUp/PgDn  scroll     n / N  next / previous TPM command
       p  hide/show TPM_STS polling    c  commands-only view
       enter  on a command line (in commands-only view or a search): open it in the full log
       /  search (hex, register, command name)   esc  clear search
       g / G  top / bottom              q  quit
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.widgets import DataTable, Footer, Header, Input, Static

from .spi import SpiTransaction
from .tis import TpmExchange, describe_register
from .tpm2 import Decoded, decode_command, decode_response, handle_str

MAX_HEX = 24  # bytes shown inline in a log line


@dataclass
class Row:
    kind: str  # "tx" | "cmd" | "rsp"
    t: int
    tx: SpiTransaction | None = None
    ex: int | None = None  # exchange index (0-based)
    search: str = ""


def _hex(b: bytes, limit=MAX_HEX) -> str:
    s = b[:limit].hex(" ")
    return s + (f" …(+{len(b) - limit})" if len(b) > limit else "")


def _hexdump(b: bytes, indent="  ") -> Text:
    out = Text()
    for o in range(0, len(b), 16):
        chunk = b[o:o + 16]
        asc = "".join(chr(x) if 32 <= x < 127 else "." for x in chunk)
        out.append(f"{indent}{o:04x}  ", style="dim")
        out.append(f"{chunk.hex(' '):<48}")
        out.append(f"  {asc}\n", style="dim")
    return out


def _summary(d: Decoded, is_cmd: bool) -> str:
    keep = []
    for k, v in d.fields:
        if k.startswith("session") or k.startswith("TPM_PT") or k.startswith("prop "):
            continue
        keep.append(f"{k}={v}")
    s = " ".join(keep)
    return s if len(s) < 110 else s[:107] + "…"


class TpmLogApp(App):
    CSS = """
    #log { height: 1fr; }
    #detail-wrap { height: 40%; border-top: solid $accent; }
    #detail { padding: 0 1; }
    #search { dock: top; display: none; }
    """
    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("n", "next_cmd", "Next cmd"),
        Binding("N", "prev_cmd", "Prev cmd"),
        Binding("p", "toggle_polls", "STS polls"),
        Binding("c", "toggle_cmds", "Cmds only"),
        Binding("enter", "select_cursor", "Open in log"),
        Binding("slash", "search", "Search"),
        Binding("escape", "clear_search", "Clear", show=False),
        Binding("g", "top", "Top", show=False),
        Binding("G", "bottom", "Bottom", show=False),
    ]

    def __init__(self, title: str, sub: str, txs, exch: list[TpmExchange], samplerate: float,
                 t0: dt.datetime | None):
        super().__init__()
        self.title = title
        self.sub_title = sub
        self.txs, self.exch, self.sr, self.t0 = txs, exch, samplerate, t0
        self.hide_polls = False
        self.cmds_only = False
        self.query_text = ""
        self.dec: list[tuple[Decoded | None, Decoded | None]] = []
        for e in exch:
            c = decode_command(e.cmd) if e.cmd else None
            r = decode_response(e.rsp, c) if e.rsp else None
            self.dec.append((c, r))
        self.all_rows = self._build_rows()
        self.rows: list[Row] = []

    # ------------------------------------------------------------ model
    def _build_rows(self) -> list[Row]:
        owner = {}
        first_fifo_w, last_fifo_r = {}, {}
        for i, e in enumerate(self.exch):
            for t in e.spi:
                owner[id(t)] = i
                if t.offset in (0x024, 0x080):
                    if t.is_read:
                        last_fifo_r[i] = id(t)
                    else:
                        first_fifo_w.setdefault(i, id(t))
        rows: list[Row] = []
        started = set()
        for t in self.txs:
            i = owner.get(id(t))
            if i is not None and first_fifo_w.get(i) == id(t) and i not in started:
                started.add(i)
                rows.append(self._marker("cmd", i, t.t))
            rows.append(Row("tx", t.t, tx=t, ex=i,
                            search=f"{t.reg} {t.data.hex()} {t.data.hex(' ')} {describe_register(t)}".lower()))
            if i is not None and last_fifo_r.get(i) == id(t) and self.exch[i].rsp:
                rows.append(self._marker("rsp", i, t.t_end))
        return rows

    def _marker(self, kind, i, t) -> Row:
        c, r = self.dec[i]
        e = self.exch[i]
        txt = " ".join([c.name if c else "", _summary(c, True) if c else "",
                        r.name if r else "", _summary(r, False) if r else "",
                        e.cmd.hex(), e.rsp.hex()]).lower()
        return Row(kind, t, ex=i, search=txt)

    def _visible(self, r: Row) -> bool:
        if self.cmds_only and r.kind == "tx":
            return False
        if self.hide_polls and r.kind == "tx" and r.tx.offset == 0x018 and r.tx.is_read:
            return False
        if self.query_text:
            q = self.query_text.lower().replace(" ", "")
            return q in r.search.replace(" ", "")
        return True

    # ------------------------------------------------------------ rendering
    def _ts(self, t: int) -> Text:
        rel = t / self.sr
        s = f"{rel:11.6f}"
        if self.t0:
            s = (self.t0 + dt.timedelta(seconds=rel)).strftime("%H:%M:%S.%f") + " " + s
        return Text(s, style="dim")

    def _cells(self, r: Row):
        if r.kind == "tx":
            t = r.tx
            rd = t.is_read
            arrow = Text("H1→AP RD" if rd else "AP→H1 WR", style="cyan" if rd else "yellow")
            ex = Text(f"#{r.ex + 1}" if r.ex is not None else "", style="dim")
            note = describe_register(t)
            if t.offset == 0x000 and not rd and t.data:
                note = {0x20: "relinquish locality", 0x02: "requestUse"}.get(t.data[0], note)
            data = Text(_hex(t.data), style="bold" if t.offset in (0x024, 0x080) else "")
            if note:
                data.append(f"   {note}", style="dim")
            return (self._ts(r.t), ex, arrow, Text(f"{t.reg}"), Text(f"{t.size:>2}"), data)
        c, rr = self.dec[r.ex]
        ex = Text(f"#{r.ex + 1}", style="bold")
        if r.kind == "cmd":
            name = f"▶ TPM2_{c.name}" if c else "▶ (command)"
            return (self._ts(r.t), ex, Text("COMMAND", style="bold magenta"), Text(name, style="bold magenta"),
                    Text(f"{len(self.exch[r.ex].cmd):>3}"), Text(_summary(c, True) if c else "", style="magenta"))
        ok = rr is not None and rr.code == 0
        return (self._ts(r.t), ex, Text("RESPONSE", style="bold green" if ok else "bold red"),
                Text(f"◀ {rr.name if rr else '?'}", style="bold green" if ok else "bold red"),
                Text(f"{len(self.exch[r.ex].rsp):>3}"),
                Text(_summary(rr, False) if rr else "", style="green" if ok else "red"))

    def compose(self) -> ComposeResult:
        yield Header()
        yield Input(placeholder="search: hex bytes, register, command name…  (enter to apply, esc to clear)",
                    id="search")
        yield DataTable(id="log", cursor_type="row", zebra_stripes=False)
        with VerticalScroll(id="detail-wrap"):
            yield Static(id="detail")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#log", DataTable)
        table.add_columns("time", "cmd", "dir", "register / event", "len", "data / decoded")
        self._refresh(keep_t=None)
        table.focus()

    def _refresh(self, keep_t: int | None, keep_row: Row | None = None, to_top: bool = False):
        table = self.query_one("#log", DataTable)
        self.rows = [r for r in self.all_rows if self._visible(r)]
        table.clear()
        table.add_rows([self._cells(r) for r in self.rows])
        mode = []
        if self.hide_polls:
            mode.append("STS polls hidden")
        if self.cmds_only:
            mode.append("commands only")
        if self.query_text:
            mode.append(f"search '{self.query_text}'")
        self.sub_title = f"{len(self.rows):,} / {len(self.all_rows):,} lines" + (
            "  [" + ", ".join(mode) + "]" if mode else "")
        if not self.rows:
            self.query_one("#detail", Static).update("no matching lines")
            return
        idx = 0
        pos = {id(r): k for k, r in enumerate(self.rows)} if keep_row is not None else {}
        if keep_row is not None and id(keep_row) in pos:
            idx = pos[id(keep_row)]
        elif keep_t is not None:
            idx = min(range(len(self.rows)), key=lambda k: abs(self.rows[k].t - keep_t))
        if to_top:  # put the target a few lines below the top, so the traffic after it is visible
            self.call_after_refresh(table.scroll_to, y=max(0, idx - 3), animate=False)
        table.move_cursor(row=idx)
        self._show(idx)

    def on_data_table_row_selected(self, ev: DataTable.RowSelected) -> None:
        """Enter on a command/response line in a filtered view: jump to it in the full log."""
        if not (0 <= ev.cursor_row < len(self.rows)):
            return
        row = self.rows[ev.cursor_row]
        if row.kind == "tx" or not (self.cmds_only or self.query_text):
            return
        self.cmds_only = False
        self.query_text = ""
        self._refresh(row.t, keep_row=row, to_top=True)

    def on_data_table_row_highlighted(self, ev: DataTable.RowHighlighted) -> None:
        self._show(ev.cursor_row)

    def _show(self, idx: int):
        if not (0 <= idx < len(self.rows)):
            return
        r = self.rows[idx]
        out = Text()
        if r.kind == "tx":
            t = r.tx
            out.append(f"SPI transaction  {'READ' if t.is_read else 'WRITE'} {t.reg}", style="bold")
            out.append(f"   addr 0x{t.addr:06x}  locality {t.locality}  len {t.size}  "
                       f"wait states {t.wait_states}\n")
            out.append(f"  header (MOSI): {t.header.hex(' ')}   "
                       f"{(t.t_end - t.t) / self.sr * 1e6:.0f} µs on the wire\n")
            d = describe_register(t)
            if d:
                out.append(f"  decoded: {d}\n", style="cyan")
            out.append(f"  data ({'MISO' if t.is_read else 'MOSI'}):\n")
            out.append_text(_hexdump(t.data, "    "))
            if r.ex is not None:
                out.append("\n")
        if r.ex is not None:
            out.append_text(self._exchange_detail(r.ex))
        self.query_one("#detail", Static).update(out)

    def _exchange_detail(self, i: int) -> Text:
        e = self.exch[i]
        c, r = self.dec[i]
        out = Text()
        out.append(f"TPM exchange #{i + 1}: TPM2_{c.name if c else '?'}", style="bold magenta")
        if e.t_go is not None and e.t_rsp_start is not None:
            out.append(f"   TPM busy {(e.t_rsp_start - e.t_go) / self.sr * 1e3:.2f} ms", style="dim")
        out.append("\n")
        for label, d, buf, is_cmd in (("▶ command  AP→H1", c, e.cmd, True), ("◀ response H1→AP", r, e.rsp, False)):
            if d is None:
                continue
            tag = {0x8001: "NO_SESSIONS", 0x8002: "SESSIONS"}.get(d.tag, hex(d.tag))
            head = (f"cc=0x{d.code:08x} ({d.name})" if is_cmd else f"rc={d.name}")
            out.append(f"\n{label}  tag={tag} size={d.size} {head}\n",
                       style="bold magenta" if is_cmd else ("bold green" if d.code == 0 else "bold red"))
            for h in d.handles:
                out.append(f"    handle {handle_str(h)}\n")
            for k, v in d.fields:
                out.append(f"    {k} = {v}\n")
            if d.error:
                out.append(f"    decode error: {d.error}\n", style="red")
            out.append_text(_hexdump(bytes(buf), "    "))
        return out

    # ------------------------------------------------------------ actions
    def _cur_t(self):
        table = self.query_one("#log", DataTable)
        return self.rows[table.cursor_row].t if self.rows else None

    def action_select_cursor(self):
        self.query_one("#log", DataTable).action_select_cursor()

    def action_toggle_polls(self):
        self.hide_polls = not self.hide_polls
        self._refresh(self._cur_t())

    def action_toggle_cmds(self):
        self.cmds_only = not self.cmds_only
        self._refresh(self._cur_t())

    def _jump(self, step: int):
        table = self.query_one("#log", DataTable)
        k = table.cursor_row + step
        while 0 <= k < len(self.rows):
            if self.rows[k].kind == "cmd":
                table.move_cursor(row=k)
                return
            k += step
        self.bell()

    def action_next_cmd(self):
        self._jump(1)

    def action_prev_cmd(self):
        self._jump(-1)

    def action_top(self):
        self.query_one("#log", DataTable).move_cursor(row=0)

    def action_bottom(self):
        self.query_one("#log", DataTable).move_cursor(row=max(0, len(self.rows) - 1))

    def action_search(self):
        inp = self.query_one("#search", Input)
        inp.display = True
        inp.value = self.query_text
        inp.focus()

    def on_input_submitted(self, ev: Input.Submitted):
        self.query_text = ev.value.strip()
        ev.input.display = False
        self._refresh(self._cur_t())
        self.query_one("#log", DataTable).focus()

    def action_clear_search(self):
        inp = self.query_one("#search", Input)
        inp.display = False
        if self.query_text:
            self.query_text = ""
            self._refresh(self._cur_t())
        self.query_one("#log", DataTable).focus()


def run(title, sub, txs, exch, samplerate, t0):
    TpmLogApp(title, sub, txs, exch, samplerate, t0).run()
