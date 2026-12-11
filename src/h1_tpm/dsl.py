"""Reader for DSLogic / DSView ``.dsl`` capture files.

A ``.dsl`` file is a zip archive containing:

* ``header``   - INI-ish text: samplerate, total samples, number of blocks,
                 trigger time (unix epoch, ms), probe list.
* ``decoders`` - JSON with the protocol decoders the user had configured in
                 DSView (we use it to auto-detect the SPI channel mapping).
* ``session``  - JSON with the DSView UI session.
* ``L-<ch>/<block>`` - raw logic data for channel ``ch``. Each block holds
                 one bit per sample, packed LSB-first (sample ``i`` lives in
                 byte ``i // 8`` bit ``i % 8``). Blocks are 2 MiB (= 16 Mi
                 samples); the last one may be only partially valid.
"""

from __future__ import annotations

import configparser
import json
import zipfile
from dataclasses import dataclass, field

import numpy as np


@dataclass
class DslHeader:
    samplerate: float
    total_samples: int
    total_blocks: int
    total_probes: int
    trigger_time_ms: int | None
    raw: dict = field(default_factory=dict)


def _parse_rate(s: str) -> float:
    s = s.strip()
    mult = {"hz": 1, "khz": 1e3, "mhz": 1e6, "ghz": 1e9}
    num, _, unit = s.partition(" ")
    return float(num) * mult.get(unit.strip().lower() or "hz", 1)


@dataclass
class SpiEdges:
    """Bits sampled on every rising SCLK edge (SPI mode 0)."""

    t: np.ndarray  # sample index of each rising edge (int64)
    mosi: np.ndarray  # uint8 0/1
    miso: np.ndarray  # uint8 0/1


class DslFile:
    def __init__(self, path: str):
        self.path = path
        self.zf = zipfile.ZipFile(path)
        cp = configparser.ConfigParser()
        cp.read_string(self.zf.read("header").decode())
        h = cp["header"]
        tt = h.get("trigger time")
        self.header = DslHeader(
            samplerate=_parse_rate(h["samplerate"]),
            total_samples=int(h["total samples"]),
            total_blocks=int(h["total blocks"]),
            total_probes=int(h["total probes"]),
            trigger_time_ms=int(tt) if tt else None,
            raw=dict(h),
        )
        names = set(self.zf.namelist())
        if "L-0/0" not in names:
            raise ValueError("no L-0/* logic blocks in file (analog capture?)")
        self.block_samples = self.zf.getinfo("L-0/0").file_size * 8

    # ------------------------------------------------------------------ #
    def decoder_spi_mapping(self) -> dict[str, int] | None:
        """Return {'clk':n,'mosi':n,'miso':n} from the embedded DSView SPI decoder."""
        try:
            decs = json.loads(self.zf.read("decoders"))
        except (KeyError, json.JSONDecodeError):
            return None
        for d in decs:
            if "spi" in d.get("id", ""):
                m = {}
                for c in d.get("channel", []):
                    m.update(c)
                if {"clk", "mosi", "miso"} <= m.keys():
                    return {k: int(m[k]) for k in ("clk", "mosi", "miso")}
        return None

    def _block(self, ch: int, b: int) -> np.ndarray:
        return np.frombuffer(self.zf.read(f"L-{ch}/{b}"), dtype=np.uint8)

    def _block_bits(self, ch: int, b: int) -> np.ndarray:
        bits = np.unpackbits(self._block(ch, b), bitorder="little")
        end = self.header.total_samples - b * self.block_samples
        return bits[:end] if end < len(bits) else bits

    # ------------------------------------------------------------------ #
    def spi_edges(self, clk: int, mosi: int, miso: int, cpol: int = 0, progress=None) -> SpiEdges:
        """Sample MOSI/MISO on each active (rising for CPOL=0) SCLK edge.

        Blocks in which SCLK never toggles are skipped without unpacking.
        """
        ts, mos, mis = [], [], []
        prev = None
        nblk = self.header.total_blocks
        for b in range(nblk):
            if progress:
                progress(b, nblk)
            raw = self._block(clk, b)
            first = raw[0]
            if first in (0x00, 0xFF) and not np.any(raw != first):
                lvl = int(first & 1) ^ cpol
                # idle block - only an edge exactly at its first sample matters
                if prev == 0 and lvl == 1:
                    ts.append(np.array([b * self.block_samples], dtype=np.int64))
                    mos.append(self._block_bits(mosi, b)[:1])
                    mis.append(self._block_bits(miso, b)[:1])
                prev = lvl
                continue
            c = self._block_bits(clk, b)
            if cpol:
                c = 1 - c
            p = c[0] if prev is None else prev
            ext = np.concatenate(([p], c)).astype(np.int8)
            r = np.flatnonzero((ext[1:] == 1) & (ext[:-1] == 0))
            prev = int(c[-1])
            if len(r) == 0:
                continue
            ts.append(r.astype(np.int64) + b * self.block_samples)
            mos.append(self._block_bits(mosi, b)[r])
            mis.append(self._block_bits(miso, b)[r])
        if progress:
            progress(nblk, nblk)
        if not ts:
            e = np.zeros(0, dtype=np.int64)
            return SpiEdges(e, e.astype(np.uint8), e.astype(np.uint8))
        return SpiEdges(np.concatenate(ts), np.concatenate(mos), np.concatenate(mis))

    def read_range(self, ch: int, start: int, end: int) -> np.ndarray:
        """Raw 0/1 samples of channel ``ch`` for sample indices [start, end)."""
        bs = self.block_samples
        parts = []
        for b in range(start // bs, (end - 1) // bs + 1):
            bits = self._block_bits(ch, b)
            lo = max(start - b * bs, 0)
            hi = min(end - b * bs, len(bits))
            parts.append(bits[lo:hi])
        return np.concatenate(parts)
