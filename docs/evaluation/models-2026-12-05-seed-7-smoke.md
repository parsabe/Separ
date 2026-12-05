# Separ local model smoke check, 2026-12-05

Seed 7. Repeats 1. Requested workload tier `laptop`. The available machine was a shared CPU server.
This run used four inference threads and the default 30 s response deadline.

Hardware: `{"cpu": "Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz", "cpu_threads": 80, "gpu": [], "ram_bytes": 810233491456, "os": "Linux 4.18.0-553.189.1.el8_10.x86_64", "ollama": "0.40.11"}`.

RAM and VRAM are Ollama loaded-model allocations. Energy and a separate process peak were unavailable.

| Model | Quantisation | Agent | Think | Calls | Accepted schema and citations | Contradiction | p50 (s) | p95 (s) |
|---|---|---|---|---:|---:|---:|---:|---:|
| qwen3.5:0.8b | Q8_0 | explainer | False | 6 | 0.0% | 33.3% | 24.930 | 30.103 |
| granite4.1:3b | Q4_K_M | explainer | False | 6 | 16.7% | 0.0% | 30.075 | 30.084 |

This reduced run is excluded from recommendation selection.
