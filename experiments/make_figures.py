"""Generate publication-grade vector figures for the JISA manuscript:
  - fig_benchmark.pdf (+ fig_benchmark.png): Two-panel benchmark comparing Web Crypto (AES-256-GCM),
    WASM v3 (AES-256-GCM-SIV, prefLen=0 and prefLen=3), @noble/ciphers (audited JS),
    and Reference Pure JS across batch sizes and payload lengths.
  - fig_architecture.pdf (+ fig_architecture.png): Clean vector diagram of the client-encdec v3.0
    cryptographic architecture (per-user pepper, Argon2id in Web Worker, X25519 envelope slots +
    Shamir escrow, HKDF-SHA256 subkey separation, canonical recordId-bound AAD, 32 B padding, and
    bucketed HMAC search labels).

Run: python experiments/make_figures.py --out-dir "D:/Dati offline/Mega sync/Articoli/Cifratura/cmpb"
"""
import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch
import numpy as np

HERE = Path(__file__).resolve().parent


def make_fig1(bench: dict, out_dir: Path) -> None:
    """Two-panel benchmark figure with clean log ticks and IQR error bars."""
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.sans-serif": ["DejaVu Sans", "Arial", "Helvetica"],
        "font.size": 9,
        "axes.titlesize": 10,
        "axes.labelsize": 9,
        "legend.fontsize": 8,
    })

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(10.5, 4.3), gridspec_kw={"width_ratios": [1.35, 1.0]}
    )

    # --- Panel (a): Batch size vs median time per name (log scale, clean ticks) ---
    batch = bench["batch_encdec"]
    ns = [50, 100, 150, 200, 250]
    series_spec = [
        ("webcrypto_gcm_us", "Web Crypto (AES-GCM, HW)", "#2e7d32", "o"),
        ("wasm_pref0_us", "WASM v3 (GCM-SIV, prefLen=0)", "#1565c0", "s"),
        ("wasm_pref3_us", "WASM v3 (GCM-SIV, prefLen=3)", "#0288d1", "^"),
        ("noble_gcmsiv_us", "@noble/ciphers (JS GCM-SIV)", "#ef6c00", "D"),
        ("pure_js_gcmsiv_us", "Reference Pure JS (GCM-SIV)", "#c62828", "v"),
    ]

    x_base = np.arange(len(ns))
    active = [s for s in series_spec if batch[str(ns[0])].get(s[0]) is not None]
    offsets = np.linspace(-0.26, 0.26, len(active))

    for (key, label, color, marker), off in zip(active, offsets):
        meds = [batch[str(n)][key]["median"] for n in ns]
        lows = [batch[str(n)][key]["median"] - batch[str(n)][key]["q25"] for n in ns]
        highs = [batch[str(n)][key]["q75"] - batch[str(n)][key]["median"] for n in ns]
        ax1.errorbar(
            x_base + off,
            meds,
            yerr=[lows, highs],
            fmt=marker + "-",
            color=color,
            label=label,
            capsize=3,
            markersize=5,
            linewidth=1.3,
        )
    # end for

    ax1.set_yscale("log")
    ax1.set_xticks(x_base)
    ax1.set_xticklabels([str(n) for n in ns])
    ax1.set_xlabel("Batch size $N$ (patient names)")
    ax1.set_ylabel("Median time per name ($\\mu$s, log scale)")
    ax1.set_title("(a) Encrypt + decrypt latency per name (30 runs, IQR)")
    ax1.set_yticks([5, 10, 20, 50, 100, 200, 500, 1000, 2000])
    ax1.get_yaxis().set_major_formatter(matplotlib.ticker.ScalarFormatter())
    ax1.set_ylim(bottom=max(3.0, ax1.get_ylim()[0] * 0.8))
    ax1.grid(True, which="major", axis="y", linestyle="--", alpha=0.45)
    ax1.legend(loc="best", frameon=True, framealpha=0.92)

    # --- Panel (b): Payload size scaling (16 B, 256 B, 4096 B) ---
    payload = bench["payload_scaling"]
    sizes = [16, 256, 4096]
    size_labels = ["16 B\n(name)", "256 B\n(address)", "4096 B\n(clinical note)"]
    p_series = [
        ("webcrypto_gcm_us", "Web Crypto (AES-GCM)", "#2e7d32"),
        ("wasm_pref0_us", "WASM v3 (GCM-SIV)", "#1565c0"),
        ("noble_gcmsiv_us", "@noble/ciphers (JS)", "#ef6c00"),
    ]
    p_active = [s for s in p_series if payload[str(sizes[0])].get(s[0]) is not None]
    x_p = np.arange(len(sizes))
    width = 0.25

    for idx, (key, label, color) in enumerate(p_active):
        pos = x_p + (idx - (len(p_active) - 1) / 2.0) * width
        meds = [payload[str(sz)][key]["median"] for sz in sizes]
        lows = [payload[str(sz)][key]["median"] - payload[str(sz)][key]["q25"] for sz in sizes]
        highs = [payload[str(sz)][key]["q75"] - payload[str(sz)][key]["median"] for sz in sizes]
        bars = ax2.bar(pos, meds, width=width * 0.9, color=color, alpha=0.85, label=label)
        ax2.errorbar(pos, meds, yerr=[lows, highs], fmt="none", ecolor="#222", capsize=2.5, linewidth=1.0)
        for bar, val, hi in zip(bars, meds, [payload[str(sz)][key]["q75"] for sz in sizes]):
            ax2.text(
                bar.get_x() + bar.get_width() / 2.0,
                max(val, hi) * 1.14,
                f"{val:.0f}",
                ha="center",
                va="bottom",
                fontsize=7.5,
                color="#222",
            )
        # end for
    # end for

    ax2.set_yscale("log")
    ax2.set_xticks(x_p)
    ax2.set_xticklabels(size_labels)
    ax2.set_xlabel("Plaintext payload size")
    ax2.set_ylabel("Median time per operation ($\\mu$s, log scale)")
    ax2.set_title("(b) Payload scaling (HW AES-NI vs. fixsliced WASM)")
    ax2.set_yticks([5, 10, 20, 50, 100, 200, 500, 1000, 2000])
    ax2.get_yaxis().set_major_formatter(matplotlib.ticker.ScalarFormatter())
    ax2.set_ylim(top=ax2.get_ylim()[1] * 1.55)
    ax2.grid(True, which="major", axis="y", linestyle="--", alpha=0.45)
    ax2.legend(loc="upper left", frameon=True, framealpha=0.92)

    fig.tight_layout()
    fig.savefig(out_dir / "fig_benchmark.pdf", bbox_inches="tight")
    fig.savefig(out_dir / "fig_benchmark.png", dpi=220, bbox_inches="tight")
    plt.close(fig)
    print(f"Wrote {out_dir / 'fig_benchmark.pdf'} and {out_dir / 'fig_benchmark.png'}")
# end def make_fig1


def draw_box(ax, x, y, w, h, text, fc="#ede7f6", ec="#333333", lw=1.2, fontsize=8.0, bold=False):
    """Draw a rounded box centered at (x, y)."""
    box = FancyBboxPatch(
        (x - w / 2, y - h / 2),
        w,
        h,
        boxstyle="round,pad=0.06,rounding_size=0.14",
        facecolor=fc,
        edgecolor=ec,
        linewidth=lw,
        zorder=3,
    )
    ax.add_patch(box)
    ax.text(
        x,
        y,
        text,
        ha="center",
        va="center",
        fontsize=fontsize,
        fontweight="bold" if bold else "normal",
        color="#111111",
        zorder=4,
    )
# end def draw_box


def draw_arrow(ax, x1, y1, x2, y2, label="", style="-|>", ls="-", color="#333333", lw=1.1, lx_off=0.0, ly_off=0.0, rad=0.0):
    """Draw an arrow between two points with optional label."""
    ax.annotate(
        "",
        xy=(x2, y2),
        xytext=(x1, y1),
        arrowprops=dict(
            arrowstyle=style,
            linestyle=ls,
            color=color,
            linewidth=lw,
            connectionstyle=f"arc3,rad={rad}",
            shrinkA=2,
            shrinkB=2,
        ),
        zorder=2,
    )
    if label:
        mx = (x1 + x2) / 2 + lx_off
        my = (y1 + y2) / 2 + ly_off
        ax.text(
            mx,
            my,
            label,
            ha="center",
            va="center",
            fontsize=7.0,
            color=color,
            bbox=dict(boxstyle="round,pad=0.12", fc="white", ec="none", alpha=0.85),
            zorder=5,
        )
    # end if
# end def draw_arrow


def make_fig3(out_dir: Path) -> None:
    """Publication-grade vector diagram of client-encdec v3.0 cryptographic schema."""
    fig, ax = plt.subplots(figsize=(11.5, 6.8))
    ax.set_xlim(0, 12.0)
    ax.set_ylim(0, 7.6)
    ax.axis("off")

    # Background zone boxes
    # Left zone: Key Hierarchy & Envelope Unwrapping (Web Worker)
    ax.add_patch(FancyBboxPatch((0.15, 0.25), 5.05, 7.1, boxstyle="round,pad=0.08,rounding_size=0.2",
                                facecolor="#f7f9fc", edgecolor="#90a4ae", linestyle="--", linewidth=1.0, zorder=1))
    ax.text(2.67, 7.18, "Key Hierarchy & Multi-User Envelope (Web Worker)", ha="center", va="center",
            fontsize=9.0, fontweight="bold", color="#37474f")

    # Right zone: Field Encryption & Search Primitives
    ax.add_patch(FancyBboxPatch((5.45, 0.25), 6.4, 7.1, boxstyle="round,pad=0.08,rounding_size=0.2",
                                facecolor="#fcfaf7", edgecolor="#bcaaa4", linestyle="--", linewidth=1.0, zorder=1))
    ax.text(8.65, 7.18, "Field Encryption & Searchable Modes (WASM Fixsliced AES)", ha="center", va="center",
            fontsize=9.0, fontweight="bold", color="#4e342e")

    # --- Left side: Key Hierarchy ---
    draw_box(ax, 1.35, 6.45, 2.0, 0.62, "Server Master Secret\n(stays on server)", fc="#fff3e0", ec="#e65100")
    draw_box(ax, 3.85, 6.45, 1.9, 0.62, "User Passphrase\n(distinct from login)", fc="#e3f2fd", ec="#1565c0")

    draw_box(ax, 1.35, 5.35, 2.05, 0.62, "HMAC-SHA256(userId)\nPer-user pepper", fc="#ffe0b2", ec="#e65100")
    draw_box(ax, 3.85, 5.35, 2.0, 0.62, "Argon2id (64 MiB, t=10)\n+ 16 B salt (zeroized)", fc="#bbdefb", ec="#1565c0")

    draw_box(ax, 3.85, 4.25, 1.95, 0.56, "KEK_u (256-bit)\nAES-GCM-SIV unwrap", fc="#c5cae9", ec="#283593")
    draw_box(ax, 1.35, 4.25, 2.15, 0.62, "uslot2 (in DB):\nwrapped X25519 sk_u\n+ nonce + userId AAD", fc="#f3e5f5", ec="#6a1b9a")

    draw_box(ax, 2.65, 3.15, 2.35, 0.60, "X25519 ECDH(sk_u, eph_pk)\n+ HKDF-SHA256 unwrap", fc="#d1c4e9", ec="#4527a0")
    draw_box(ax, 1.25, 2.05, 1.95, 0.62, "wrap2 (in DB):\neph_pk + wrapped DEK\n(revocation via pk_u)", fc="#f3e5f5", ec="#6a1b9a")
    draw_box(ax, 3.85, 2.05, 2.1, 0.62, "Escrow X25519 pk\n(t-of-n Shamir shares)", fc="#e8f5e9", ec="#2e7d32")

    draw_box(ax, 2.65, 0.90, 2.5, 0.64, "DEK (256-bit, zeroized)\nHeld in Worker closure only", fc="#e8eaf6", ec="#1a237e", lw=1.6, bold=True)

    # Arrows on left
    draw_arrow(ax, 1.35, 6.14, 1.35, 5.66)
    draw_arrow(ax, 2.38, 5.35, 2.85, 5.35, label="pepper_u", ly_off=0.18)
    draw_arrow(ax, 3.85, 6.14, 3.85, 5.66)
    draw_arrow(ax, 3.85, 5.04, 3.85, 4.53)
    draw_arrow(ax, 2.43, 4.25, 2.87, 4.25)
    draw_arrow(ax, 3.85, 3.97, 3.25, 3.45, label="sk_u", lx_off=0.28)
    draw_arrow(ax, 1.80, 2.36, 2.30, 2.85)
    draw_arrow(ax, 3.30, 2.36, 2.95, 2.85, ls=":", color="#2e7d32")
    draw_arrow(ax, 2.65, 2.85, 2.65, 1.22, lw=1.5, color="#1a237e")

    # --- Center/Right: HKDF Subkeys ---
    draw_box(ax, 6.65, 6.40, 2.0, 0.60, "Plaintext Field\n(optional split at n chars)", fc="#e3f2fd", ec="#1565c0")
    draw_box(ax, 9.85, 6.40, 2.9, 0.60, "Canonical Length-Prefixed AAD\n(version, field, recordId)", fc="#ffebee", ec="#b71c1c")

    draw_box(ax, 6.55, 4.70, 1.85, 0.64, "HKDF-SHA256\nDomain-Separated\nSubkeys", fc="#ede7f6", ec="#4527a0", lw=1.4, bold=True)

    # Three subkey branches
    draw_box(ax, 6.55, 3.15, 1.85, 0.66, "K_prefix\nAES-256-GCM-SIV\nfixed nonce (legacy)", fc="#fff8e1", ec="#f57f17")
    draw_box(ax, 8.75, 3.15, 2.15, 0.66, "K_suffix\nAES-256-GCM-SIV\nrand 96-bit nonce + 32B pad", fc="#e8f5e9", ec="#1b5e20", lw=1.4)
    draw_box(ax, 10.90, 3.15, 1.65, 0.66, "K_tag / K_index\nHMAC-SHA256\n(b bits) or Local Idx", fc="#e0f7fa", ec="#006064")

    # Normalization + Padding nodes
    draw_box(ax, 8.75, 4.70, 1.85, 0.56, "ISO/IEC 7816-4\n32 B block pad", fc="#f1f8e9", ec="#558b2f")
    draw_box(ax, 10.90, 4.70, 1.65, 0.56, "NFKD Normalise\n(no accents/spaces)", fc="#e0f2f1", ec="#00695c")

    # Output wire formats (well-separated horizontally)
    draw_box(ax, 7.62, 1.00, 4.10, 0.72, "Wire Format (lowercase hex, SQL- & SMW-safe):\nv3.<prefix_ct>.<nonce>.<suffix_ct>\n(prefLen = 0 omits prefix_ct -> v3..<nonce>.<suffix_ct>)", fc="#ffffff", ec="#212121", lw=1.6, fontsize=7.4)
    draw_box(ax, 10.95, 1.00, 1.62, 0.72, "Separate Column:\nSearch Label\n(b-bit hex) or\nLocal IndexedDB", fc="#ffffff", ec="#006064", lw=1.4, fontsize=7.3)

    # Arrows from DEK to HKDF (routed cleanly through central corridor without crossing Escrow)
    draw_arrow(ax, 3.90, 0.90, 5.62, 4.55, label="DEK", color="#1a237e", lw=1.5, rad=0.22, lx_off=0.32, ly_off=-0.35)

    # Arrows from HKDF to subkeys
    draw_arrow(ax, 6.55, 4.38, 6.55, 3.48, color="#4527a0", lw=1.3)
    draw_arrow(ax, 7.15, 4.38, 8.35, 3.48, color="#4527a0", lw=1.3)
    draw_arrow(ax, 7.48, 4.45, 10.15, 3.48, color="#4527a0", lw=1.3, rad=-0.08)

    # Plaintext to branches
    draw_arrow(ax, 6.10, 6.10, 6.10, 3.48, label="prefix\n(if n>0)", lx_off=-0.45, ly_off=0.6)
    draw_arrow(ax, 7.25, 6.10, 8.35, 4.98, label="suffix / full", lx_off=0.35, ly_off=0.18)
    draw_arrow(ax, 7.65, 6.20, 10.55, 4.98, label="prefix", ly_off=0.22, rad=-0.05)

    # Pad & Norm into crypto boxes
    draw_arrow(ax, 8.75, 4.42, 8.75, 3.48)
    draw_arrow(ax, 10.90, 4.42, 10.90, 3.48)

    # Canonical AAD arrows (red dashed)
    draw_arrow(ax, 9.65, 6.10, 8.95, 3.48, label="recordId + field\n+ prefix_ct AAD", ls="--", color="#b71c1c", rad=-0.14, lx_off=0.45, ly_off=0.4)
    draw_arrow(ax, 8.85, 6.10, 6.85, 3.48, ls="--", color="#b71c1c", rad=0.12)
    draw_arrow(ax, 7.48, 3.15, 7.68, 3.15, ls="--", color="#b71c1c")

    # Outputs
    draw_arrow(ax, 6.55, 2.82, 7.05, 1.36, lw=1.3)
    draw_arrow(ax, 8.75, 2.82, 8.45, 1.36, lw=1.4)
    draw_arrow(ax, 10.90, 2.82, 10.90, 1.36, lw=1.3, color="#006064")

    fig.tight_layout()
    fig.savefig(out_dir / "fig_architecture.pdf", bbox_inches="tight")
    fig.savefig(out_dir / "fig_architecture.png", dpi=220, bbox_inches="tight")
    plt.close(fig)
    print(f"Wrote {out_dir / 'fig_architecture.pdf'} and {out_dir / 'fig_architecture.png'}")
# end def make_fig3


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bench", default=str(HERE / "bench_results.json"))
    ap.add_argument("--out-dir", default=str(HERE))
    a = ap.parse_args()
    out_dir = Path(a.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    bench = json.loads(Path(a.bench).read_text(encoding="utf-8"))
    make_fig1(bench, out_dir)
    make_fig3(out_dir)
# end def main


if __name__ == "__main__":
    main()
# end if
