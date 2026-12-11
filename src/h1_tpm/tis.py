"""FIFO-interface (TIS) layer: rebuild whole TPM2 command/response buffers.

The Linux ``tpm_tis_spi`` driver (with the ``cr50`` variant used for Google
H1) drives a command roughly like this::

    write TPM_STS   = commandReady (0x40)        # make TPM ready
    read  TPM_STS   -> burstCount                 # how many bytes it accepts
    write TPM_DATA_FIFO  <command bytes ...>     # in <=64 byte chunks
    read  TPM_STS   -> Expect bit                 # (before last byte)
    write TPM_DATA_FIFO  <last byte>
    write TPM_STS   = tpmGo (0x20)                # execute
    poll  TPM_STS   until dataAvail (0x10)
    read  TPM_DATA_FIFO  <response header 10 B>
    read  TPM_DATA_FIFO  <rest of response>
    write TPM_STS   = commandReady (0x40)        # release

We follow that state machine over the SPI transactions.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .spi import SpiTransaction

STS_BITS = [
    (0x80, "stsValid"),
    (0x40, "commandReady"),
    (0x20, "tpmGo"),
    (0x10, "dataAvail"),
    (0x08, "Expect"),
    (0x04, "selfTestDone"),
    (0x02, "responseRetry"),
]

ACCESS_BITS = [
    (0x80, "tpmRegValidSts"),
    (0x20, "activeLocality"),
    (0x10, "beenSeized"),
    (0x08, "Seize"),
    (0x04, "pendingRequest"),
    (0x02, "requestUse"),
    (0x01, "tpmEstablishment"),
]


def _bits(v: int, table) -> str:
    s = [name for bit, name in table if v & bit]
    return "|".join(s) if s else "0"


def describe_register(tx: SpiTransaction) -> str:
    """Human readable decoding of a register value, if known."""
    off, d = tx.offset, tx.data
    if not d:
        return ""
    if off == 0x018:  # TPM_STS
        s = _bits(d[0], STS_BITS)
        if len(d) >= 3:
            burst = d[1] | (d[2] << 8)
            s += f" burstCount={burst}"
        if len(d) >= 4 and d[3]:
            fam = (d[3] >> 2) & 3
            s += f" ext=0x{d[3]:02x}(family={'2.0' if fam == 1 else fam})"
        return s
    if off == 0x000:
        return _bits(d[0], ACCESS_BITS)
    if off == 0xF00 and len(d) >= 4:
        vid, did = struct.unpack("<HH", d[:4])
        vend = {0x1AE0: "Google", 0x15D1: "Infineon", 0x104A: "STMicro", 0x1050: "Nuvoton"}
        return f"VID=0x{vid:04x}({vend.get(vid, '?')}) DID=0x{did:04x}"
    if off == 0xF90:
        return repr(d.rstrip(b"\0").decode("ascii", "replace"))
    return ""


@dataclass
class TpmExchange:
    """One complete TPM2 command and its response."""

    locality: int
    cmd: bytearray = field(default_factory=bytearray)
    rsp: bytearray = field(default_factory=bytearray)
    t_cmd_start: int | None = None
    t_go: int | None = None
    t_rsp_start: int | None = None
    t_rsp_end: int | None = None
    spi: list[SpiTransaction] = field(default_factory=list)

    @staticmethod
    def _expected(buf: bytes) -> int | None:
        if len(buf) >= 6:
            return struct.unpack(">I", buf[2:6])[0]
        return None

    @property
    def cmd_complete(self) -> bool:
        e = self._expected(self.cmd)
        return e is not None and len(self.cmd) >= e

    @property
    def rsp_complete(self) -> bool:
        e = self._expected(self.rsp)
        return e is not None and len(self.rsp) >= e


def reassemble(txs: list[SpiTransaction]) -> list[TpmExchange]:
    out: list[TpmExchange] = []
    cur: TpmExchange | None = None

    def finish():
        nonlocal cur
        if cur and (cur.cmd or cur.rsp):
            out.append(cur)
        cur = None

    for tx in txs:
        off = tx.offset
        if off == 0x018 and not tx.is_read and tx.data:
            sts = tx.data[0]
            if sts & 0x40:  # commandReady: aborts/ends any previous command
                if cur and cur.rsp_complete:
                    cur.spi.append(tx)
                    finish()
                    continue
                if cur and (cur.cmd or cur.rsp):
                    finish()
            if sts & 0x20 and cur:  # tpmGo
                cur.t_go = tx.t
            if cur:
                cur.spi.append(tx)
            continue

        if off in (0x024, 0x080):  # DATA_FIFO / XDATA_FIFO
            if not tx.is_read:
                if cur is None or cur.rsp:
                    finish()
                    cur = TpmExchange(locality=tx.locality, t_cmd_start=tx.t)
                cur.cmd += tx.data
            else:
                if cur is None:
                    cur = TpmExchange(locality=tx.locality)
                if cur.t_rsp_start is None:
                    cur.t_rsp_start = tx.t
                # Only keep as many bytes as the response header says
                need = cur._expected(cur.rsp)
                chunk = tx.data if need is None else tx.data[: max(0, need - len(cur.rsp))]
                cur.rsp += chunk
                cur.t_rsp_end = tx.t_end
            cur.spi.append(tx)
            continue

        if cur:
            cur.spi.append(tx)
    finish()
    return out
