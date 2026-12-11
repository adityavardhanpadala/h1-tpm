# h1-tpm

Decode TPM 2.0 SPI traffic (Google H1 / Cr50) from DSLogic `.dsl` captures. No CS# line needed.

```
uv run h1-tpm-sniff capture.dsl              # decoded TPM2 commands/responses
uv run h1-tpm-sniff capture.dsl -i           # interactive log viewer
uv run h1-tpm-plot  capture.dsl -o figures   # slide figures (PNG + SVG)
```

`h1-tpm-sniff` options: `-v`/`-vv` register accesses, `--spi` raw SPI transactions,
`--expect HEX...` check for GetRandom output, `--json FILE`, `--clk/--mosi/--miso N`.

`h1-tpm-plot` options: `--exchange N`, `--command NAME`, `--expect HEX`, `--dark`, `--compare-runs`.

Viewer keys: `n`/`N` next/prev command, `p` hide STS polls, `c` commands only,
`Enter` open command in full log, `/` search, `q` quit.
