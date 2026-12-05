# Third-party notices

Separ is distributed under GPL-3.0-or-later. The desktop and assistant use the following
direct components. Package archives and package metadata carry their upstream notices.

| Component | License |
|---|---|
| [Ollama](https://github.com/ollama/ollama) | MIT |
| [Qwen3.5](https://huggingface.co/Qwen/Qwen3.5-4B), [Gemma 4](https://gemma.ai/models/gemma-4/model-card/), [IBM Granite 4.1](https://huggingface.co/ibm-granite/granite-4.1-3b), [gpt-oss](https://openai.com/index/introducing-gpt-oss/) | Apache-2.0 |
| [Tauri 2](https://github.com/tauri-apps/tauri) and its CLI and JavaScript API | MIT or Apache-2.0 |
| [React and React DOM](https://github.com/facebook/react), [Vite](https://github.com/vitejs/vite), [Tailwind CSS](https://github.com/tailwindlabs/tailwindcss), [PostCSS](https://github.com/postcss/postcss), [Autoprefixer](https://github.com/postcss/autoprefixer) | MIT |
| [TypeScript](https://github.com/microsoft/TypeScript), [Apache ECharts](https://github.com/apache/echarts) | Apache-2.0 |
| [Inter](https://github.com/rsms/inter), [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono), distributed through Fontsource | SIL Open Font License 1.1 |
| [Lucide](https://github.com/lucide-icons/lucide) | ISC, with MIT notices for inherited Feather artwork |
| [Serde and serde_json](https://serde.rs), [Rust libc](https://github.com/rust-lang/libc) | MIT or Apache-2.0 |
| [Pydantic](https://github.com/pydantic/pydantic), [PyYAML](https://github.com/yaml/pyyaml) | MIT |
| [cryptography](https://github.com/pyca/cryptography) | Apache-2.0 or BSD-3-Clause |
| [SQLite](https://sqlite.org/copyright.html) | Public domain, provided by the system Python runtime |

The catalog lists exact Ollama tags, manifests, license declarations and published download sizes.
Models are fetched separately from the installers. See [the catalog](src/refmon/assistant/catalog.yaml).

Development and packaging tools include Vitest (MIT), Testing Library (MIT), jsdom (MIT),
Playwright (Apache-2.0), Ruff (MIT), pytest (MIT), Hypothesis (MPL-2.0), Matplotlib
(PSF-style license), and PyInstaller (GPL-2.0-or-later with a bootloader exception).
The Windows sidecar includes the Python runtime under the Python Software Foundation license.
Platform webviews, the compiler toolchain and the Python runtime have their own licensing terms.
