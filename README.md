<div align="center">

<img src="web/public/logo.svg" width="96" alt="BOUNTEX logo" />

# BOUNTEX

**Autonomous, role-aware bug-bounty testing that keeps its receipts.**

Self-hosted multi-agent offensive security for authorized bug-bounty. A planner explores,
workers run real tools **as distinct user identities**, and every finding stays bound to the
assets and HTTP traffic that prove it.

<sub>An evolution of ARTEX — adding a native identity / role-aware layer: first-class accounts,
per-role browser sessions, and cross-identity replay to surface broken access control (BOLA/BFLA).</sub>

[![Release](https://img.shields.io/github/v/release/BaaRai/ARTEX?label=release&color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![License](https://img.shields.io/github/license/BaaRai/ARTEX?color=6b34db)](LICENSE)
[![CI](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/BaaRai/ARTEX?color=6b34db)](go.mod)
[![Discord](https://img.shields.io/badge/Discord-join%20the%20server-5865F2?logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh)

**[Quick start](#quick-start) · [Full guide →](docs/guide.md) · [First install →](INSTALL.md)**

</div>

---

## What is BOUNTEX

BOUNTEX is a self-hosted, LLM-driven pentest platform for authorized bug-bounty — **not a chat
wrapper around a scanner**. A planner splits a goal into intents, workers run real tools, and
results are written back into **two linked graphs**: what you know about the target, and how the
test is progressing. Every finding carries the request/response that proves it, and every
autonomous action passes through scope, approval gates and budgets.

**Why it's different**

- 🧠 **It explores, it doesn't chat** — a closed planner → worker → write-back loop that advances until the goal is proven.
- 🪪 **Role-aware by design** — first-class identities, per-role browser sessions, and cross-identity replay to prove BOLA / BFLA.
- 🧾 **Findings with evidence** — a recording MITM proxy and a browser extension bind the exact request/response to each finding.
- 🛑 **Autonomy with brakes** — approvals, scope / deny gates, argv rules, token / turn budgets, a noise governor, prompt-injection framing.
- 📦 **Self-hosted & model-agnostic** — one Go binary with the UI embedded, PostgreSQL, and your Anthropic / OpenAI endpoint or local Ollama.

## Quick start

> Requires **PostgreSQL**; exploration needs an **LLM** key (`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`, or set it in the UI).

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # set POSTGRES_PASSWORD (and optionally an LLM key)
docker compose up -d --build    # builds from this checkout, starts PostgreSQL
```

Open **http://localhost:8787** and enter the one-time setup token:

```bash
docker compose logs artex | grep "Setup token"
```

> On Docker Desktop (Windows / macOS) add the overlay so agent isolation holds:
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d --build`.
> Other install paths (script, prebuilt image, binaries, source) → **[Installation](docs/guide.md#installation)**.

## How it works

Two linked graphs: a **shared asset graph** (what exists — domains / services / endpoints, deduped by
the program) and a **per-task exploration graph** (goals → intents → facts → findings, joined by lineage
edges). The **planner** reads the graph and dispatches an intent only when there's an uncovered direction;
a **worker** claims it, runs real tools through a recording proxy, writes assets / facts / findings back,
then stops. The loop repeats until `prove_goal` closes the task.

→ Diagrams and the engine loop: **[How it works](docs/guide.md#how-it-works)**.

## Features at a glance

| Area | What you get |
| --- | --- |
| **Evidence** | Recording MITM proxy + browser extension; verified findings with proof-of-exploitation; replay; a retest loop; snapshots encrypted at rest. |
| **Identities** | Role accounts, per-role browser sessions, headless re-login, and cross-identity replay to surface broken access control (BOLA / BFLA). |
| **Control** | Approval gate (string / regex / argv-prefix), scope + target gate, per-task / per-intent budgets, noise governor, untrusted-output boundary. |
| **Assets** | Coverage ledger + graph, company-scoped deduped asset graph, ScopeSentry sync, task templates / relations / archives. |
| **Platform** | LLM profiles with failover (Anthropic / OpenAI / Ollama), token accounting, MCP + skills + memory, optional Ghidra, web search, single binary. |

→ Full feature detail and screenshots: **[Features](docs/guide.md#features)** · **[Screenshots](docs/guide.md#screenshots)**.

## Docs

| | |
| --- | --- |
| 🚀 **[Installation](docs/guide.md#installation)** | script, Docker, prebuilt GHCR image, binaries, source |
| ⚙️ **[Configuration](docs/guide.md#configuration)** | database, LLM, multi-provider rotation, external PostgreSQL, reverse proxy |
| 🛠️ **[Operations](docs/guide.md#operations)** | troubleshooting, backups, updating & upgrading |
| 🧩 **[Architecture](docs/guide.md#architecture)** · **[Development](docs/guide.md#development)** | internals and building from source |
| 🔒 **[Security](SECURITY.md)** · **[Full guide](docs/guide.md)** | reporting, and the complete reference |

## About & license

BOUNTEX is the actively maintained continuation of **ARTEX**, originally by
[Autumn-27](https://github.com/Autumn-27) — diverging with its own features (tracked in
[CHANGELOG.md](CHANGELOG.md)) under the **AGPL-3.0** license.

> ⚠️ **BOUNTEX is an offensive-security tool.** Use it only against systems you own or are explicitly
> authorized to test (your own lab, your organization's assets, or a bug-bounty / vulnerability
> disclosure program's targets within its published scope). Any unauthorized use violates these terms.
> Full terms → **[License & disclaimer](docs/guide.md#license-and-disclaimer)**.
