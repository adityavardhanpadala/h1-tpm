"""Command line front-end: DSLogic .dsl -> SPI -> TPM registers -> TPM2 commands."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys

from .dsl import DslFile
from .spi import assemble_bytes, frame_transactions
from .tis import describe_register, reassemble
from .tpm2 import Decoded, decode_command, decode_response, handle_str


class C:
    on = sys.stdout.isatty()

    @classmethod
    def w(cls, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if cls.on else s


def cyan(s): return C.w("36", s)
def green(s): return C.w("32", s)
def red(s): return C.w("31", s)
def yellow(s): return C.w("33", s)
def bold(s): return C.w("1", s)
def dim(s): return C.w("2", s)


def hexdump(b: bytes, indent: str = "      ", width: int = 16) -> str:
    lines = []
    for o in range(0, len(b), width):
        chunk = b[o : o + width]
        asc = "".join(chr(x) if 32 <= x < 127 else "." for x in chunk)
        lines.append(f"{indent}{o:04x}: {chunk.hex(' '):<{width * 3}} {dim(asc)}")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="h1-tpm-sniff",
        description="Decode TPM 2.0 traffic (TCG PTP SPI) from a DSLogic .dsl capture "
        "taken without CS#. Built for the Google H1 (Cr50) but works for any SPI TPM.",
    )
    ap.add_argument("capture", help="DSView .dsl file")
    ap.add_argument("--clk", type=int, help="SCLK channel (default: from embedded decoder, else 1)")
    ap.add_argument("--mosi", type=int, help="MOSI channel (default: from embedded decoder, else 2)")
    ap.add_argument("--miso", type=int, help="MISO channel (default: from embedded decoder, else 0)")
    ap.add_argument("--gap-bits", type=float, default=4.0,
                    help="clock gap (in bit periods) that resets byte alignment (default 4)")
    ap.add_argument("--burst-gap", type=float, default=0.1,
                    help="idle seconds that separate activity bursts / tool invocations (default 0.1)")
    ap.add_argument("-v", "--verbose", action="count", default=0,
                    help="-v: show register accesses under each command, -vv: also STS polls")
    ap.add_argument("--spi", action="store_true", help="dump every SPI transaction (register level)")
    ap.add_argument("-i", "--interactive", action="store_true",
                    help="open a scrollable serial-log viewer (n/N next/prev command, p hide STS polls, "
                         "c commands only, / search, q quit)")
    ap.add_argument("--expect", nargs="*", default=[], metavar="HEX",
                    help="random values printed by tpm2_getrandom --hex to look for")
    ap.add_argument("--json", metavar="FILE", help="write decoded exchanges as JSON")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)
    if args.no_color:
        C.on = False

    f = DslFile(args.capture)
    hdr = f.header
    sr = hdr.samplerate
    m = f.decoder_spi_mapping() or {"clk": 1, "mosi": 2, "miso": 0}
    clk = args.clk if args.clk is not None else m["clk"]
    mosi = args.mosi if args.mosi is not None else m["mosi"]
    miso = args.miso if args.miso is not None else m["miso"]
    t0 = dt.datetime.fromtimestamp(hdr.trigger_time_ms / 1000) if hdr.trigger_time_ms else None

    def ts(sample: int) -> str:
        rel = sample / sr
        s = f"+{rel:10.6f}s"
        if t0:
            s += " " + (t0 + dt.timedelta(seconds=rel)).strftime("%H:%M:%S.%f")
        return s

    print(bold("Capture  ") + args.capture)
    print(f"  {hdr.samplerate / 1e6:g} MHz, {hdr.total_samples:,} samples "
          f"({hdr.total_samples / sr:.3f} s), {hdr.total_blocks} blocks"
          + (f", started {t0.isoformat(sep=' ', timespec='milliseconds')}" if t0 else ""))
    print(f"  channels: SCLK=ch{clk} MOSI=ch{mosi} MISO=ch{miso} (no CS#: framing from protocol)")

    def prog(b, n):
        if sys.stderr.isatty():
            print(f"\r  scanning blocks {b}/{n}", end="" if b < n else "\n", file=sys.stderr)

    edges = f.spi_edges(clk, mosi, miso, progress=prog)
    if len(edges.t) == 0:
        print(red("No SCLK activity found."))
        return 1
    import numpy as np

    d = np.diff(edges.t)
    per = float(np.median(d)) if len(d) else 0
    print(f"  {len(edges.t):,} SCLK edges, SPI clock ~{sr / per / 1e6:.3f} MHz")

    bs, warns = assemble_bytes(edges, gap_bits=args.gap_bits)
    txs, junk = frame_transactions(bs)
    print(f"  {len(bs):,} bytes -> {len(txs):,} TPM SPI transactions"
          + (f", {sum(len(j[1]) for j in junk)} unframed byte(s)" if junk else ""))
    for w in warns[:10]:
        print(yellow("  warn: " + w))
    for t, jb in junk[:10]:
        print(yellow(f"  warn: unframed bytes at {ts(t)}: {jb.hex(' ')}"))
    print()

    if args.interactive:
        from .tui import run

        run(f"TPM SPI log: {args.capture.rsplit('/', 1)[-1]}", "", txs, reassemble(txs), sr, t0)
        return 0

    # ---------------------------------------------------------------- SPI dump
    if args.spi:
        print(bold("=== SPI transactions ==="))
        for tx in txs:
            rw = cyan("RD") if tx.is_read else yellow("WR")
            extra = describe_register(tx)
            print(f"{ts(tx.t)} {rw} loc{tx.locality} {tx.reg:<20} len={tx.size:<2} "
                  f"wait={tx.wait_states:<2} {tx.data.hex(' ')}"
                  + (f"  {dim(extra)}" if extra else "")
                  + (red(" TRUNCATED") if tx.truncated else ""))
        print()

    # ---------------------------------------------------------------- TPM level
    exch = reassemble(txs)
    results = []
    found_random: list[tuple[int, bytes]] = []
    burst_no = 0
    last_end = None
    print(bold(f"=== TPM 2.0 commands ({len(exch)}) ==="))
    for n, e in enumerate(exch, 1):
        start = e.t_cmd_start if e.t_cmd_start is not None else e.spi[0].t
        if last_end is None or (start - last_end) / sr > args.burst_gap:
            burst_no += 1
            print(bold(green(f"\n----- activity burst {burst_no} @ {ts(start)} -----")))
        last_end = e.t_rsp_end or e.spi[-1].t_end

        cmd = decode_command(e.cmd) if e.cmd else None
        rsp = decode_response(e.rsp, cmd) if e.rsp else None
        lat = ""
        if e.t_go is not None and e.t_rsp_start is not None:
            lat = f" (TPM busy {(e.t_rsp_start - e.t_go) / sr * 1e3:.2f} ms)"
        title = f"TPM2_{cmd.name}" if cmd else "(no command seen)"
        print(f"\n{bold(f'[{n}]')} {ts(start)} loc{e.locality}  {bold(cyan(title))}{dim(lat)}")
        if cmd:
            _print_decoded("  -> CMD ", cmd, e.cmd, is_cmd=True)
        if rsp:
            _print_decoded("  <- RSP ", rsp, e.rsp, is_cmd=False)
            if rsp.random_bytes is not None:
                found_random.append((n, rsp.random_bytes))
        if not e.rsp_complete:
            print(yellow("     (response incomplete or missing)"))
        if args.verbose:
            print(dim("     register accesses:"))
            for tx in e.spi:
                if args.verbose < 2 and tx.offset == 0x018 and tx.is_read:
                    continue
                rw = "RD" if tx.is_read else "WR"
                extra = describe_register(tx)
                print(dim(f"       {ts(tx.t)} {rw} {tx.reg:<14} {tx.data.hex(' ')}"
                          + (f"  [{extra}]" if extra else "")))
        results.append({
            "index": n, "burst": burst_no, "time_s": start / sr, "locality": e.locality,
            "command": e.cmd.hex(), "response": e.rsp.hex(),
            "command_name": cmd.name if cmd else None,
            "response_code": rsp.code if rsp else None,
            "command_fields": dict(cmd.fields) if cmd else {},
            "response_fields": dict(rsp.fields) if rsp else {},
        })

    # ---------------------------------------------------------------- summary
    print(bold("\n=== TPM2_GetRandom results ==="))
    if not found_random:
        print(red("  none found"))
    for n, rb in found_random:
        print(f"  [{n}] {green(rb.hex())}")
    if args.expect:
        print(bold("\n=== --expect check ==="))
        got = {rb.hex().lower() for _, rb in found_random}
        ok = True
        for x in args.expect:
            hit = x.lower() in got
            ok &= hit
            print(f"  {x}  {green('FOUND in capture') if hit else red('NOT FOUND')}")
        print()
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(results, fh, indent=2)
        print(f"wrote {args.json}")
    return 0 if not args.expect or ok else 2


def _print_decoded(prefix: str, d: Decoded, raw: bytes, is_cmd: bool):
    tagn = {0x8001: "NO_SESSIONS", 0x8002: "SESSIONS"}.get(d.tag, hex(d.tag))
    if is_cmd:
        head = f"tag={tagn} size={d.size} cc=0x{d.code:08x} ({d.name})"
    else:
        rc = green(d.name) if d.code == 0 else red(d.name)
        head = f"tag={tagn} size={d.size} rc={rc}"
    print(f"{prefix}{head}")
    for h in d.handles:
        print(f"           handle {handle_str(h)}")
    for k, v in d.fields:
        print(f"           {k} = {v}")
    if d.error:
        print(red(f"           decode error: {d.error}"))
    if len(raw) != d.size:
        print(yellow(f"           (captured {len(raw)} B, header says {d.size} B)"))
    print(hexdump(bytes(raw), indent="           "))


if __name__ == "__main__":
    raise SystemExit(main())
