<!-- space-project:archived -->
# ПЗ5 — граф взаимодействий (GitHub issues/PR)
1. `pip install -r requirements.txt`; в `.env` положи `GITHUB_TOKEN` (тот же PAT, что в ПЗ3, scope не нужны)
2. `python graph_collector.py --repo networkx/networkx --max-pages 20` → `edges_private.csv`, `graph_collect.log`
   (если рёбер < ~500 или узлов < 150 — увеличь `--max-pages` или возьми более активный репозиторий)
3. `python analyze_graph.py` → папка `out/`: edges_anon.csv, graph.png, top10_*.csv, communities.csv,
   top_nodes_audit.csv, summary.json, graph_anon.gexf
НЕ сдавать: `edges_private.csv`, `checkpoint_graph.jsonl`, `out/private/`, `.env`.
`make_synthetic.py` — только для проверки пайплайна без токена.
