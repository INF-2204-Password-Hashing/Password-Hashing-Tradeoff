import sys
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

CSV = sys.argv[1] if len(sys.argv) > 1 else "results.csv"
KEYSPACE = 95 ** 8         


d = pd.read_csv(CSV)
d.columns = [c.strip() for c in d.columns]
d = d.rename(columns={"hash_median_s": "t_s", "mean_guesses_per_sec": "G"})
d["label"] = d["label"].str.strip()
d["G"] = pd.to_numeric(d["G"], errors="coerce")
d["algo"] = d["label"].str.split("_").str[0]
d["ms"] = d["t_s"] * 1e3                       
d["A"] = d["G"] * d["t_s"]                      
d["T_years"] = KEYSPACE / d["G"] / (365.25 * 86400)

ar = d[d.algo == "argon2id"].copy()
ar["m"] = ar["label"].str.extract(r"m2e(\d+)").astype(int)
ar["tc"] = ar["label"].str.extract(r"_t(\d)").astype(int)
pb = d[d.algo == "pbkdf2"]
bc = d[d.algo == "bcrypt"]
sc = d[(d.algo == "scrypt") & d.G.notna()]
sh = d[d.algo == "sha256"]


plt.rcParams.update({
    "font.family": "serif", "font.serif": ["STIXGeneral", "DejaVu Serif"],
    "mathtext.fontset": "stix", "font.size": 8, "axes.labelsize": 8,
    "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 7,
    "pdf.fonttype": 42, "axes.spines.top": False, "axes.spines.right": False,
    "axes.edgecolor": "#555", "axes.linewidth": 0.6,
    "grid.color": "#e3e3e0", "grid.linewidth": 0.5,
})
MUTED = "#777"
C = {"argon2id": "#2a78d6", "bcrypt": "#eb6834", "pbkdf2": "#1baf7a"}
RAMP = {12: "#86b6ef", 14: "#3987e5", 16: "#1c5cab", 18: "#0d366b"}
MEM = {12: "4 MiB", 14: "16 MiB", 16: "64 MiB", 18: "256 MiB"}
W = 3.45                                         
mk = dict(mec="white", mew=0.6)


fig, ax = plt.subplots(figsize=(W, 2.7))
xs = np.logspace(-4, 3.6, 50)
for A, x in [(1, 3e-4), (10, 3e-3), (100, 3e-2), (1000, 3e-1)]:
    ax.plot(xs, A / (xs / 1e3), ls=(0, (4, 3)), lw=0.6, color="#b5b4ae", zorder=1)
    ax.text(x, A / (x / 1e3), f"$A={A}$", fontsize=6.5, color=MUTED, rotation=-34,
            rotation_mode="anchor", va="bottom",
            bbox=dict(fc="white", ec="none", pad=0.3))
ax.plot(pb.ms, pb.G, "-o", color=C["pbkdf2"], lw=1.2, ms=3.8, label="PBKDF2-SHA256", **mk)
ax.plot(bc.ms, bc.G, "-s", color=C["bcrypt"], lw=1.2, ms=3.6, label="bcrypt", **mk)
for i, (m, g) in enumerate(ar.groupby("m")):
    g = g.sort_values("tc")
    ax.plot(g.ms, g.G, "-^", color=C["argon2id"], lw=1.2, ms=4,
            label="Argon2id" if i == 0 else None, **mk)
ax.plot(sc.ms, sc.G, "D", color="#555", ms=4, label="scrypt ($N=2^{14}$)", **mk)
ax.plot(sh.ms, sh.G, "P", color="#555", ms=5, label="SHA-256", **mk)
ax.set(xscale="log", yscale="log", xlim=(2e-4, 3e3), ylim=(3, 5e9),
       xlabel="Hashing latency $t$ (ms, median, log scale)",
       ylabel="Attacker throughput $G$ (guesses/s, log)")
ax.grid(True)
ax.legend(loc="upper right", frameon=False, handlelength=1.6)
fig.tight_layout(pad=0.3)
fig.savefig("fig_throughput_latency.pdf"); fig.savefig("fig_throughput_latency.png", dpi=220)


fig, ax = plt.subplots(figsize=(W, 2.9))
thr = pb.A.mean() / 10                         
ax.axhline(thr, ls=(0, (4, 3)), lw=0.8, color="#8a8983", zorder=1)
ax.text(0.33, thr * 1.07, f"H1 threshold: 10$\\times$ below PBKDF2 ($A={thr:.1f}$)",
        fontsize=6.5, color=MUTED, va="bottom")
ax.plot(pb.ms, pb.A, "-o", color=C["pbkdf2"], lw=1.2, ms=3.8, label="PBKDF2-SHA256", **mk)
ax.plot(bc.ms, bc.A, "-s", color=C["bcrypt"], lw=1.2, ms=3.6, label="bcrypt", **mk)
for m, g in ar.groupby("m"):
    g = g.sort_values("tc")
    ax.plot(g.ms, g.A, "-^", color=RAMP[m], lw=1.2, ms=4,
            label=f"Argon2id, $m$ = {MEM[m]}", **mk)
ax.plot(sc.ms, sc.A, "D", color="#555", ms=4, label="scrypt ($N=2^{14}$)", **mk)
ax.set(xscale="log", yscale="log", xlim=(0.3, 1500), ylim=(3, 3000),
       xlabel="Hashing latency $t$ (ms, median, log scale)",
       ylabel="Attacker advantage $A = G\\cdot t$ (log)")
ax.grid(True)
ax.legend(loc="upper center", ncol=2, frameon=False, handlelength=1.6,
          columnspacing=1.0, fontsize=6.5)
fig.tight_layout(pad=0.3)
fig.savefig("fig_advantage.pdf"); fig.savefig("fig_advantage.png", dpi=220)

print(d[["label", "ms", "G", "A", "T_years"]].round(3).to_string(index=False))
