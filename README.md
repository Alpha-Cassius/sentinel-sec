<div align="center">

<img src="docs/assets/logo.svg" width="136" alt="cassiusstudio/sentinel-sec Logo" />

<h1>cassiusstudio/sentinel-sec</h1>

<p><strong>An air-gapped, deterministic SecOps AI agent for vulnerability triage, OWASP Top 10 &amp; bug auditing, Dockerfile sandboxing, IaC checks, and Linux kernel hardening — built by <a href="https://cassiusstudio.in">Cassius Studio</a> under its <em>Deterministic AI Architecture</em> pillar.</strong></p>

<p>
  <img src="https://img.shields.io/badge/FOUNDER-VAIBHAV_PANDEY-7c3aed?style=for-the-badge&amp;labelColor=0d1117" alt="Founder Vaibhav Pandey" />
  <img src="https://img.shields.io/badge/STUDIO-CASSIUS_STUDIO_(EST._2026)-22d3ee?style=for-the-badge&amp;labelColor=0d1117" alt="Cassius Studio" />
  <img src="https://img.shields.io/badge/AIR_GAPPED-127.0.0.1_ONLY-10b981?style=for-the-badge&amp;labelColor=0d1117" alt="Air-Gapped Loopback Only" />
  <img src="https://img.shields.io/badge/PLATFORM-LINUX_%7C_MACOS_%7C_WINDOWS_%7C_TERMUX-3b82f6?style=for-the-badge&amp;labelColor=0d1117" alt="Cross-Platform" />
  <img src="https://img.shields.io/badge/LICENSE-SOURCE_AVAILABLE-f59e0b?style=for-the-badge&amp;labelColor=0d1117" alt="Cassius Studio Source-Available License" />
</p>

<p>
  <a href="https://cassiusstudio.in">
    <img src="https://img.shields.io/badge/CASSIUSSTUDIO.IN-0ea5e9?style=for-the-badge&amp;labelColor=0d1117" alt="Cassius Studio Website" />
  </a>
  <a href="https://cassiusstudio.in/store.html">
    <img src="https://img.shields.io/badge/STORE_%26_SERVICES-7c3aed?style=for-the-badge&amp;labelColor=0d1117" alt="Cassius Studio Store" />
  </a>
  <a href="#verified-benchmarks--graphical-proof">
    <img src="https://img.shields.io/badge/BENCHMARKS_(100%25_HYBRID)-10b981?style=for-the-badge&amp;labelColor=0d1117" alt="Benchmarks" />
  </a>
  <a href="#modelfiles--weights">
    <img src="https://img.shields.io/badge/MODELFILES_%26_WEIGHTS-8b5cf6?style=for-the-badge&amp;labelColor=0d1117" alt="Modelfiles and Weights" />
  </a>
  <a href="audit_cheatsheet.md">
    <img src="https://img.shields.io/badge/AUDIT_CHEATSHEET-181717?style=for-the-badge&amp;labelColor=0d1117" alt="Audit Cheatsheet" />
  </a>
</p>

</div>

---

## Why It Was Built &amp; Problems Solved

Standalone local LLMs look impressive in chat, yet consistently fail real SecOps audits when run offline on a developer laptop:

<table>
  <thead>
    <tr>
      <th>Problem in Standalone Local Models</th>
      <th>How <code>cassiusstudio/sentinel-sec</code> Fixes It</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><strong>Stale CVE &amp; Package Blindness</strong><br/>Static weights cannot know current CISA KEV flags, EPSS exploit probabilities, or exact OSV version ranges.</td>
      <td><strong>Global Offline Knowledge DB</strong><br/>Indexes <strong>434,330</strong> FIRST EPSS scores, <strong>282,055</strong> OSV advisories (PyPI, npm, Go, crates.io), <strong>1,867</strong> CISA KEVs, <strong>985</strong> CWEs, and <strong>615</strong> CAPEC patterns locally.</td>
    </tr>
    <tr>
      <td><strong>Rookie LLM Patch Hallucinations</strong><br/>Raw 4B–7B models frequently suggest <code>chmod 644 /app</code> on directories, <code>kptr_restrict=1</code>, or copying secrets into layers.</td>
      <td><strong>Closed-Loop Patch Verifier</strong><br/>Deterministic analyzers (<code>patch_verifier.py</code>) and hardeners re-scan generated Dockerfiles, <code>sysctl</code> drop-ins, and Python blocks before accepting fixes.</td>
    </tr>
    <tr>
      <td><strong>Cross-Function Taint &amp; False Positives</strong><br/>Regex-only tools and small LLMs miss helper-function SQLi/CMDi or false-alarm on parameterized queries.</td>
      <td><strong>Python AST Inter-Procedural Taint + Sanitizer Engine</strong><br/>Tracks sources (<code>request.*</code>, <code>input()</code>) across calls and clears taint on <code>int()</code>, <code>escape()</code>, and parameterized binds.</td>
    </tr>
    <tr>
      <td><strong>Data Exfiltration &amp; Compliance Risk</strong><br/>Cloud coding tools transmit proprietary repos, keys, and infrastructure configs outside the network.</td>
      <td><strong>Strict Loopback Air-Gap Guard</strong><br/><code>config.py</code> refuses any non-loopback <code>OLLAMA_HOST</code> (<code>127.0.0.1</code> / <code>localhost</code> / <code>::1</code> only).</td>
    </tr>
    <tr>
      <td><strong>Rambling Chat Prose</strong><br/>Normal LLMs write long conversational paragraphs instead of CI-ready output.</td>
      <td><strong>Schema-Enforced Structured Output (7 Formats)</strong><br/>Exports crisp cards in <code>md</code>, <code>json</code>, <code>sarif</code> (v2.1.0), <code>yaml</code>, <code>csv</code>, <code>html</code>, and <code>compact</code>.</td>
    </tr>
  </tbody>
</table>

### Five-Mindset Defensive Audit Lens
- **Hacker Mindset:** Maps trust boundaries, chained misconfigurations, SSRF, IDOR, deserialization, and exposed admin surfaces.
- **Cracker Mindset:** Catches client-side trust, hardcoded keys, weak PRNGs (`random.*`), and `assert`-based auth checks stripped under `python -O`.
- **Programmer Mindset:** Enforces parameterized queries, explicit exceptions, HTTP timeouts, clean types, and CI regression tests.
- **Vibe Coder Mindset:** Flags common AI-generated shortcuts (`verify=False`, `shell=True`, `chmod 777`, `:latest` base images, `DEBUG=True`, unpinned deps).
- **Common Man Mindset:** Translates technical findings into plain-English real-world impact and verifiable steps.

---

## Architecture

<div align="center">
  <img src="docs/assets/architecture.svg" alt="cassiusstudio/sentinel-sec Architecture" />
</div>

---

## Verified Benchmarks &amp; Graphical Proof

All numbers below were measured directly on this test machine and recorded in [`benchmarks/results.json`](benchmarks/results.json) via [`scripts/run_head_to_head_benchmark.py`](scripts/run_head_to_head_benchmark.py).

- **Test Host:** Windows 11 (`10.0.26300`), Snapdragon X (`ARM64`), 8 CPU cores, `15.61 GB` unified RAM, CPU-only (`llama.cpp` via Ollama `0.40.25`).
- **Evaluation Suite (21 Ground-Truth Checks across 5 SecOps Fixtures):**
  1. `triage` (`cve_advisory.txt` + `requirements.vuln.txt`, 4 checks): CISA KEV detection, EPSS probability accuracy, `urllib3` &amp; `PyYAML` OSV advisories.
  2. `taint` (`taint_app.py`, 3 checks): cross-function SQLi, CMDi, and zero false positives on sanitized `safe_user()`.
  3. `docker` (`Dockerfile.insecure`, 4 checks): secret leak, root user, `chmod 777`/`curl|bash`, plus **verified** clean patched Dockerfile (`0` Critical/High findings).
  4. `kernel` (`sysctl.insecure.conf`, 5 checks): strict KSPP values (`kptr_restrict=2`, `ptrace_scope=2`, `unprivileged_bpf_disabled=1`, `protected_symlinks=1`, `suid_dumpable=0`).
  5. `bugs` (`buggy_app.py`, 5 checks): `assert` auth bypass, SSRF, mutable default, missing HTTP `timeout=`, bare `except:` + weak PRNG.

<div align="center">
  <img src="docs/assets/benchmark_accuracy.svg" alt="Measured Accuracy and Latency Comparison" />
  <br/><br/>
  <img src="docs/assets/benchmark_domains.svg" alt="Per-Domain Score Breakdown" />
</div>

<table>
  <thead>
    <tr>
      <th>System / Model</th>
      <th>Architecture</th>
      <th>Score</th>
      <th>Accuracy</th>
      <th>Total Time</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><strong><code>cassiusstudio/sentinel-sec:fast</code></strong></td>
      <td>Neuro-Symbolic (Analyzers + RAG + 4B Schema LLM + Verifier)</td>
      <td><strong>21 / 21</strong></td>
      <td><strong>100.0%</strong></td>
      <td>915.96s</td>
    </tr>
    <tr>
      <td><strong><code>sentinel-sec --no-llm</code></strong></td>
      <td>Deterministic Analyzers + Global Offline KB</td>
      <td><strong>20 / 21</strong></td>
      <td><strong>95.2%</strong></td>
      <td><strong>0.049s</strong></td>
    </tr>
    <tr>
      <td><code>qwen2.5-coder:7b</code> (Standalone)</td>
      <td>Raw Local Ollama 7B</td>
      <td>17 / 21</td>
      <td>81.0%</td>
      <td>397.77s</td>
    </tr>
    <tr>
      <td><code>gemma3:4b</code> (Standalone)</td>
      <td>Raw Local Ollama 4B</td>
      <td>13 / 21</td>
      <td>61.9%</td>
      <td>260.34s</td>
    </tr>
  </tbody>
</table>

> **Transparent Limitations &amp; Scope Note:**
> - Results reflect the 5-domain SecOps benchmark fixtures above (`21` checks), not general-purpose programming benchmarks or cloud frontier models.
> - On the `15.61 GB` CPU-only ARM64 laptop, the 7B hybrid pass (`cassiusstudio/sentinel-sec` with `num_ctx 8192`) exceeded the 300s per-request HTTP read timeout when loaded after 4B, which is why `sentinel-sec env` automatically recommends the `fast` (4B) tier or `--no-llm` mode on `&le;16 GB` CPU-only devices.

---

## Modelfiles &amp; Weights

<table>
  <thead>
    <tr>
      <th>Tag / File</th>
      <th>Base Weights</th>
      <th>Params / Quant</th>
      <th>Context</th>
      <th>Best Hardware</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><a href="Modelfile.fast"><code>Modelfile.fast</code></a> (<code>cassiusstudio/sentinel-sec:fast</code>)</td>
      <td><code>gemma3:4b</code> (Text + Vision)</td>
      <td>4.3B (~3.3 GB RAM)</td>
      <td>8,192</td>
      <td>16 GB laptops, ARM64 CPU, Android Termux, screenshot audits</td>
    </tr>
    <tr>
      <td><a href="Modelfile"><code>Modelfile</code></a> (<code>cassiusstudio/sentinel-sec</code>)</td>
      <td><code>qwen2.5-coder:7b</code></td>
      <td>7B (~4.7 GB RAM)</td>
      <td>8,192</td>
      <td>Desktop CPU / 8–16 GB GPU</td>
    </tr>
    <tr>
      <td><a href="Modelfile.nemo-12b"><code>Modelfile.nemo-12b</code></a></td>
      <td>Mistral NeMo Core (Q4_K_M GGUF)</td>
      <td>12.2B (~7.6 GB VRAM)</td>
      <td>32,768</td>
      <td>Dedicated 12–24 GB GPU / Apple Silicon</td>
    </tr>
  </tbody>
</table>

```powershell
# Register locally in Ollama
ollama create cassiusstudio/sentinel-sec -f Modelfile
ollama create cassiusstudio/sentinel-sec:fast -f Modelfile.fast

# Interactive chat directly in Ollama
ollama run cassiusstudio/sentinel-sec:fast
```

---

## How to Use

### 1. Cross-Platform Installation

<details open>
<summary><strong>Windows (PowerShell) / Linux / macOS / Android Termux</strong></summary>

```powershell
# Windows (x64 & ARM64)
.\install.ps1
```

```bash
# Linux, macOS (Apple Silicon / Intel), or Android Termux
chmod +x install.sh && ./install.sh
```

</details>

### 2. Core Commands

```powershell
# Check detected OS, architecture, RAM, creator metadata, and KB status
python -m sentinel_sec env
python -m sentinel_sec status

# Full-App Audit (Code + Taint + Bugs + Secrets + IaC + Docker + OSV/KEV/EPSS + Kernel)
python -m sentinel_sec audit-app . --no-llm --format md --sarif audit.sarif --out report.md

# Domain Audits (7 formats: md | json | sarif | yaml | csv | html | compact)
python -m sentinel_sec audit-code path/to/app.py --no-llm --format json
python -m sentinel_sec audit-docker Dockerfile --fast
python -m sentinel_sec audit-kernel /etc/sysctl.conf --no-llm
python -m sentinel_sec triage -f requirements.txt --no-llm

# Autonomous Air-Gapped ReAct Agent (dry-run by default; --apply writes verified patches + .sentinel.bak)
python -m sentinel_sec agent path/to/repo --fast
python -m sentinel_sec agent path/to/repo --apply --fast

# Baseline Regression Gate (fail CI only on new findings)
python -m sentinel_sec audit-app . --no-llm --save-baseline .sentinel-baseline.json
python -m sentinel_sec audit-app . --no-llm --baseline .sentinel-baseline.json

# Dynamic Skill Learning (teach from any GitHub repo or offline Markdown file)
python -m sentinel_sec learn https://github.com/org/repo --skill custom-sec --domain custom
python -m sentinel_sec learn ./internal-playbooks.md --skill soc-ops --domain triage --no-embed
python -m sentinel_sec skills list
python -m sentinel_sec ask --skill soc-ops "How should we isolate a compromised pod?" --fast
# Ask with screenshot/image vision analysis (runs offline via :fast Gemma 3 4B vision)
python -m sentinel_sec ask --fast --image screenshot.png "Audit this config screenshot"

# Extras: Deny-by-default OCI seccomp profile, pre-commit git hook, accessible menu
python -m sentinel_sec gen-seccomp --out seccomp.json
python -m sentinel_sec install-hook
python -m sentinel_sec shell
```

---

## Audit Cheatsheets

Full reference available in [`audit_cheatsheet.md`](audit_cheatsheet.md) or via `python -m sentinel_sec cheatsheet`:
- **Severity & SLA Matrix:** P0 (CISA KEV / EPSS &ge; 50%), P1 (SQLi/CMDi/SSRF/Privileged container), P2 (`sysctl`/KSPP/timeouts), P3 (defense-in-depth).
- **Suppressions:** Add `# sentinel-sec: ignore` inline or glob patterns in `.sentinelignore`.
- **Docker Runtime Isolation:** `--cap-drop=ALL --security-opt=no-new-privileges:true --security-opt seccomp=seccomp.json --read-only`.

---

## About Cassius Studio &amp; Founder

**[Cassius Studio](https://cassiusstudio.in)** (*Est. 2026 • Boutique Digital Laboratory*) is founded and directed by **Vaibhav Pandey**, a creative technologist and distributed systems architect bridging obsessive 3D visual aesthetics, GPU shaders, low-latency cross-platform applications, and autonomous enterprise AI models.

- **Three Core Pillars:**
  1. **3D &amp; Spatial Web Platforms:** Custom WebGL/GLSL shaders, Three.js scenes, Next.js 15, and sub-50ms edge performance (*Zero-Jank Spatial Craft*).
  2. **Autonomous AI Models &amp; Deterministic AI Architecture:** Fine-tuned open weights, multi-agent swarms, hybrid dense/sparse RAG, and private on-premise deployments with rigorous validation loops that eliminate hallucinations — the exact philosophy behind `cassiusstudio/sentinel-sec`.
  3. **Native Android &amp; Desktop Apps:** Native Jetpack Compose / Kotlin Coroutines for mobile alongside lightweight Rust/Tauri desktop runtimes (*Native Native Native*).
- **Ecosystem &amp; Links:** [cassiusstudio.in](https://cassiusstudio.in) • [Store &amp; Services](https://cassiusstudio.in/store.html) • [Achievements](https://cassiusstudio.in/achievements.html) • [Programs &amp; Fellowships](https://cassiusstudio.in/programs.html) • [Verify Certificates](https://cassiusstudio.in/verify.html) • [Contact](https://cassiusstudio.in/contact.html) • [GitHub @Alpha-Cassius](https://github.com/Alpha-Cassius) • [LinkedIn](https://www.linkedin.com/in/vaibhav-pandey-vp) • [Instagram @cassiusstudioofficial](https://instagram.com/cassiusstudioofficial) • [Buy Me a Coffee](https://buymeacoffee.com/alphacassius)

---

## License &amp; Attributions

- **License:** [`LICENSE`](LICENSE) — **Cassius Studio Source-Available Usage License** (`Copyright (c) 2026 Vaibhav Pandey — Cassius Studio. All Rights Reserved.`). Anyone may read, inspect, and run this software locally for internal air-gapped security auditing; proprietary dataset curation &amp; fine-tuning pipelines (`train/`, `data/`) are excluded from this repository, and commercial resale, rebranding, or competing redistribution is prohibited without written permission.
- **Open Standards &amp; Upstream Credits:** OWASP CheatSheetSeries, ASVS &amp; WSTG; MITRE CWE &amp; CAPEC; CISA KEV; FIRST EPSS; OSV.dev; Semgrep Community Rules; Aqua Trivy Checks; Docker Bench for Security; Hadolint; `kconfig-hardened-check` (KSPP); CISOfy Lynis; GTFOBins.
