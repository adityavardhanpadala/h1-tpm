"""SPI bit -> byte assembly and TCG PTP "TPM over SPI" transaction framing.

No chip-select was captured, so we cannot rely on CS# to delimit bytes or
transactions. Instead:

1. **Byte alignment** comes from clock gaps. The host SPI controller pauses
   between bytes/transfers far longer than one bit period, so whenever the gap
   between two SCLK edges exceeds ``gap_bits`` bit-periods we restart the bit
   counter. Every gap-delimited burst should then be a multiple of 8 bits.

2. **Transaction framing** comes from the protocol itself (TCG PC Client
   Platform TPM Profile, section 6.4 "SPI Hardware Protocol")::

       MOSI: [R/W|0|size-1] [0xD4] [addr_hi] [addr_lo] (wait...) data...
       MISO:  ......          ...     ...      [bit0=0 -> wait] [00..01] data...

   * byte0 bit7 = 1 read / 0 write, bits 5:0 = transfer length - 1 (1..64)
   * bytes1..3 = 24-bit register address; TPM registers live at 0xD4_xxxx
     (0xFED4_xxxx on LPC), bits 15:12 select the locality.
   * If MISO bit0 of the *last header byte* is 0, the TPM inserts wait
     states: the host clocks single bytes until MISO returns bit0 = 1.
     The Google H1 (Cr50/Ti50 firmware) always inserts at least one wait.
   * Then ``size`` data bytes follow (MOSI for writes, MISO for reads).

   We walk the byte stream with this state machine and resynchronise on the
   next byte that looks like a valid header if anything does not fit.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

from .dsl import SpiEdges


@dataclass
class SpiByte:
    t: int  # sample index of first bit
    t_end: int  # sample index of last bit
    mosi: int
    miso: int
    new_burst: bool  # preceded by a clock gap


def assemble_bytes(e: SpiEdges, gap_bits: float = 4.0, msb_first: bool = True):
    """Return (bytes, warnings)."""
    warnings: list[str] = []
    if len(e.t) == 0:
        return [], warnings
    d = np.diff(e.t)
    period = float(np.median(d)) if len(d) else 1.0
    starts = np.concatenate(([0], np.flatnonzero(d > gap_bits * period) + 1, [len(e.t)]))
    out: list[SpiByte] = []
    weights = (1 << np.arange(7, -1, -1)) if msb_first else (1 << np.arange(8))
    for a, b in zip(starts[:-1], starts[1:]):
        n = (b - a) // 8
        if (b - a) % 8:
            warnings.append(
                f"burst at sample {e.t[a]} has {b - a} bits (not a multiple of 8); "
                f"dropping {(b - a) % 8} trailing bit(s)"
            )
        if n == 0:
            continue
        mo = e.mosi[a : a + n * 8].reshape(n, 8) @ weights
        mi = e.miso[a : a + n * 8].reshape(n, 8) @ weights
        tt = e.t[a : a + n * 8].reshape(n, 8)
        for k in range(n):
            out.append(SpiByte(int(tt[k, 0]), int(tt[k, 7]), int(mo[k]), int(mi[k]), k == 0))
    return out, warnings


# --------------------------------------------------------------------------- #
# TPM register map (TCG PTP, FIFO interface) + Google H1/Cr50 vendor registers
# --------------------------------------------------------------------------- #
REGISTERS = {
    0x000: ("TPM_ACCESS", 1),
    0x008: ("TPM_INT_ENABLE", 4),
    0x00C: ("TPM_INT_VECTOR", 1),
    0x010: ("TPM_INT_STATUS", 4),
    0x014: ("TPM_INTF_CAPABILITY", 4),
    0x018: ("TPM_STS", 4),
    0x024: ("TPM_DATA_FIFO", None),
    0x030: ("TPM_INTERFACE_ID", 4),
    0x080: ("TPM_XDATA_FIFO", None),
    0xF00: ("TPM_DID_VID", 4),
    0xF04: ("TPM_RID", 1),
    # Google Cr50 vendor-defined register (firmware version string, see coreboot
    # src/drivers/tpm/cr50.c).
    0xF90: ("CR50_FW_VER", None),
}


def reg_name(addr: int) -> str:
    off = addr & 0xFFF
    if off in REGISTERS:
        return REGISTERS[off][0]
    # Accesses inside a multi-byte register (e.g. STS+1 = burstCount)
    for base, (name, ln) in REGISTERS.items():
        if ln and base < off < base + ln:
            return f"{name}+{off - base}"
    return f"REG_0x{off:03X}"


@dataclass
class SpiTransaction:
    t: int
    t_end: int
    is_read: bool
    addr: int
    size: int
    wait_states: int
    data: bytes
    header: bytes
    truncated: bool = False
    notes: list[str] = field(default_factory=list)
    raw: list[SpiByte] = field(default_factory=list, repr=False)  # header+waits+data

    @property
    def locality(self) -> int:
        return (self.addr >> 12) & 0xF

    @property
    def offset(self) -> int:
        return self.addr & 0xFFF

    @property
    def reg(self) -> str:
        return reg_name(self.addr)


def _valid_header(b0: int, b1: int, b2: int) -> bool:
    # bit6 of byte0 is reserved (0); address must be in the 0xD4xxxx window,
    # locality 0..4.
    return (b0 & 0x40) == 0 and b1 == 0xD4 and (b2 >> 4) <= 4


def frame_transactions(bs: list[SpiByte], max_wait: int = 4096):
    """Walk the byte stream and yield (SpiTransaction | junk-bytes) records.

    Returns (transactions, junk) where junk is a list of (t, mosi_bytes)
    that could not be matched to a header.
    """
    txs: list[SpiTransaction] = []
    junk: list[tuple[int, bytes]] = []
    pending_junk: list[SpiByte] = []

    def flush_junk():
        if pending_junk:
            junk.append((pending_junk[0].t, bytes(x.mosi for x in pending_junk)))
            pending_junk.clear()

    i, n = 0, len(bs)
    while i < n:
        if i + 4 > n or not _valid_header(bs[i].mosi, bs[i + 1].mosi, bs[i + 2].mosi):
            pending_junk.append(bs[i])
            i += 1
            continue
        flush_junk()
        h = bs[i : i + 4]
        is_read = bool(h[0].mosi & 0x80)
        size = (h[0].mosi & 0x3F) + 1
        addr = (h[1].mosi << 16) | (h[2].mosi << 8) | h[3].mosi
        j = i + 4
        waits = 0
        if (h[3].miso & 1) == 0:
            # wait-state polling: clock single bytes until MISO bit0 == 1
            while j < n and (bs[j].miso & 1) == 0 and waits < max_wait:
                waits += 1
                j += 1
            if j < n:
                waits += 1  # the byte that returned 0x01 ends the wait
                j += 1
        body = bs[j : j + size]
        data = bytes((x.miso if is_read else x.mosi) for x in body)
        tx = SpiTransaction(
            t=h[0].t,
            t_end=(body[-1].t_end if body else bs[min(j, n) - 1].t_end),
            is_read=is_read,
            addr=addr,
            size=size,
            wait_states=waits,
            data=data,
            header=bytes(x.mosi for x in h),
            truncated=len(body) < size,
            raw=bs[i : j + len(body)],
        )
        if waits >= max_wait:
            tx.notes.append("wait-state limit hit; framing may be lost")
        txs.append(tx)
        i = j + len(body)
    flush_junk()
    return txs, junk
