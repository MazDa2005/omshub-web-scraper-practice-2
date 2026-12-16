"""ТОЛЬКО для проверки пайплайна: синтетические данные в формате edges_private.csv."""
import random
from pathlib import Path

import pandas as pd
r = random.Random(1); rows = []
users = [f"dev{i}" for i in range(260)]
groups = [users[i::5] for i in range(5)]
t0 = pd.Timestamp("2026-01-01", tz="UTC")
for th in range(500):
    g = r.choice(groups); owner = r.choice(g)
    for _ in range(r.randint(1, 6)):
        src = r.choice(g if r.random() < .85 else users)
        if src == owner: continue
        ts = t0 + pd.Timedelta(hours=th * 7 + r.random() * 50)
        rows.append((src, owner, "reply", ts.isoformat(), f"issues#{th}", "User", "User", f"h{r.randint(0,999):03d}"))
        if r.random() < .2:
            rows.append((src, r.choice(g), "mention", ts.isoformat(), f"issues#{th}", "User", "", f"h{r.randint(0,999):03d}"))
for k in range(150):   # «бот»: рассылка в узком окне, один шаблон
    ts = t0 + pd.Timedelta(days=30, seconds=k * 20)
    rows.append(("stale-bot", r.choice(users), "reply", ts.isoformat(), f"pullRequests#{k}", "Bot", "User", "hbot000"))
pd.DataFrame(rows, columns=["source","target","type","timestamp","thread","source_type","target_type","body_hash"]).to_csv(Path(__file__).resolve().with_name("edges_private.csv"), index=False)
