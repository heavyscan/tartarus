<p align="center">
  <img src="assets/heavyscan-logo.png" alt="HeavyScan Official Logo" width="260" />
</p>

<h1 align="center">🔥 HeavyScan Tartarus — Air-Gapped Malware Detonation &amp; Reverse Engineering Sandbox</h1>

<p align="center">
  <img src="https://img.shields.io/badge/Containment-Air--Gapped_Docker_%2B_FakeNet_PCAP-ef4444?style=for-the-badge" alt="Air-Gapped Containment" />
  <img src="https://img.shields.io/badge/Reverse_Engineering-FLOSS_%7C_capa_%7C_Speakeasy_%7C_Rizin-00d2ff?style=for-the-badge" alt="Reverse Engineering" />
  <img src="https://img.shields.io/badge/Multi--OS-Windows_%7C_Linux_%7C_Android_%7C_Office_%7C_URL-0b223f?style=for-the-badge" alt="Multi-OS" />
  <img src="https://img.shields.io/badge/AI_%26_MCP-Ollama_Evidence--First_%7C_MCP_Server-8b5cf6?style=for-the-badge" alt="AI and MCP" />
  <img src="https://img.shields.io/badge/License-MIT-10b981?style=for-the-badge" alt="MIT License" />
</p>

**HeavyScan Tartarus** é uma plataforma 100% open-source e self-hosted de **Detonação Interativa de Malware, Engenharia Reversa Multi-Arquitetura e Resposta a Incidentes (DFIR/SOC)**. Combina contenção efêmera *air-gapped* (`docker run --rm --network none`) com sinkhole multiprotocolo **FakeNet-NG** e captura real `.pcap`, controle interativo ao vivo de sessão virtual X11 (`Xvfb` + gravação `.mp4`), dissecação estática profunda (**FLARE FLOSS**, **FLARE capa**, **Speakeasy**, **Rizin Call Graph**, desempacotamento **UPX/Overlays**, **AutoIt3**, **Office VBA/XLM**, **.NET**), correlação fuzzy (**ssdeep / TLSH / imphash / BSim**), servidor **MCP**, integração **Zero Trust** e geração automatizada de relatórios técnicos executivos em **PDF** com metodologia *Evidence-First*.

---

## 🖼️ Demonstração Visual (Exemplos)

### 1. Arena de Detonação Interativa, Sessão Gravada em Vídeo (`.mp4`) & Parecer Evidence-First por IA
![Dashboard HeavyScan Tartarus](docs/images/01_dashboard_detonation.png)

### 2. Inteligência Profunda Tartarus, Sinkhole FakeNet-NG (`.pcap`), Phishing `.EML` & Arquivos Dropados
![Inteligência Tartarus & FakeNet PCAP](docs/images/02_tartarus_deep_forensics.png)

### 3. Grafo Interativo de Chamadas de Função (`Cytoscape.js` Call Graph) & Triagem de Binários Nativos
![Call Graph & Function Explorer](docs/images/03_callgraph_and_sections.png)

### 4. Relatório Técnico Forense Automatizado em PDF (300 DPI + Regras YARA & Sigma)
![Relatório Forense PDF Tartarus](docs/images/04_forensic_pdf_report.png)

---

## 🚀 Principais Recursos / Módulos

1. **Contenção Efêmera Air-Gapped (`--network none`) + Sinkhole FakeNet-NG & Captura `.pcap`**
   - Cada amostra é detonada dentro de um container descartável totalmente isolado da rede externa (`--rm --network none`), com limites estritos de CPU, RAM e PIDs (`--pids-limit 128`).
   - Simulador **FakeNet-NG** embarcado intercepta consultas DNS (`UDP/53`), beacons HTTP (`80, 443, 8080, 8443`) e sockets TCP brutos (`4444, 1337, 6667, 9001`), gravando todo o tráfego em arquivo **`.pcap`** compatível com Wireshark.
2. **Controle Remoto Interativo ao Vivo no Navegador + Jitter Humano Anti-Evasão**
   - Streaming ao vivo do display virtual isolado (`Xvfb :90..:230` — **jamais** toca no display `:0` do host) com injeção real de cliques e teclado via `libX11` / `libXtst` e movimentação orgânica do cursor para derrotar verificações anti-sandbox (`GetCursorPos`).
3. **Ingestão Avançada: Arquivos `.ZIP/.7z/.RAR` com Senha, Phishing `.EML/.MSG` & Detonação de URLs**
   - Desbloqueio automático de pacotes cifrados (testa senha informada + 22 senhas clássicas de laboratório como `infected`, `malware`, `quarantine`, com proteção anti-*Zip Bomb*).
   - Forense de e-mails de phishing (`.eml` / `.msg`) com auditoria `SPF / DKIM / DMARC`, detecção de *Display-Name / Reply-To Spoofing*, extração de links e detonação recursiva do anexo mais suspeito.
   - Detonação de URLs suspeitas com rastreamento de cadeia de redirecionamento HTTP, inspeção de certificado TLS e detecção DOM de *Credential Harvesting*.
4. **Engenharia Reversa Profunda & Desempacotamento em Cascata (*Unpack Before Analysing*)**
   - Auditoria pré-parse de integridade estrutural, entropia multi-região (`Binary Padding T1027.001`), mapa de seções `W+X` (`RWX`), extração de esteganografia EOF / PE Overlays e desempacotamento automático **UPX**.
   - Execução integrada de **FLARE FLOSS** (strings *stack*, *tight* e *decoded*), **FLARE capa** (capacidades comportamentais mapeadas ao MITRE ATT&CK / MBC) e ranqueamento analítico **StringSifter** (`0.0–10.0`).
   - Resolução de **API Hashing** (`ROR13`, `DJB2`, `CRC32`, `FNV-1a`), detecção de constantes criptográficas (`AES`, `ChaCha20`, `RC4`, `Salsa20`, `TEA`), heurísticas **DGA** e drivers **BYOVD**.
5. **Emulação Windows Speakeasy, Decompilação AutoIt3, Macros VBA/XLM, `.NET` & Extração de Config C2**
   - Emulação de binários Windows PE/DLL/Drivers via **Speakeasy** com captura de APIs dinâmicas e alocações `RWX`, além de auditoria de vetores Anti-VM/Anti-Debug.
   - Decompilador **AutoIt3** dual-PRNG (`MT19937` + `RanRot`), inspeção de macros **Office VBA / Excel 4.0 XLM** (`oletools`) e detecção de 10 ofuscadores **.NET** (`dnfile` + heap `#US`).
   - Decifragem automatizada de configurações C2 ocultas em `Base64`, `UTF-16LE`, `XOR` de byte único, blocos `RC4`, tokens de bots Telegram, webhooks Discord e atribuição de família via base YAML.
6. **Process Tree Sincronizada com o Vídeo, Coleta de Dropped Files & Comparador Diff (`BinDiff`)**
   - Árvore hierárquica de processos (`PID → PPID` via `strace -f -ttt`) com clique direto para saltar ao segundo exato no player `.mp4`, além de coleta de arquivos filhos criados em runtime (quarentena `.zip` com senha `infected` ou re-detonação em 1 clique).
   - Comparador lado a lado (`/api/diff`) entre duas submissões exibindo similaridade `ssdeep / TLSH / BSim`, delta de Threat Score e diferenças de IOCs, seções, técnicas MITRE e capacidades `capa`.
7. **Exportação SOC (STIX 2.1, Sigma, YARA Resiliente, MITRE Navigator), Zero Trust & MCP Server**
   - Consulta externa *Hash-Only* de privacidade estrita (**MalwareBazaar**, **ThreatFox**, **URLhaus** e **VirusTotal v3** opcional — zero upload de bytes da amostra).
   - Bloqueio/homologação por hash SHA-256 em 1 clique no **ThreatLocker Zero Trust Control Plane**, alertas executivos com PDF anexo via **Telegram / Webhook** e servidor **Model Context Protocol (MCP)** (`stdio` e `/api/mcp`) com 6 ferramentas nativas para agentes de IA.

---

## 🏗️ Arquitetura do Projeto

```text
tartarus/
├── assets/
│   ├── heavyscan-logo.png               # Logo Oficial Padrão HeavyScan (Banner / Capa / README)
│   ├── heavyscan-logo-badge.png         # Emblema Oficial HeavyScan (Navbar / Cabeçalho e Rodapé PDF)
│   ├── heavyscan-logo-pdf.png           # Versão otimizada 300-DPI para capa dos laudos PDF
│   └── heavyscan-logo-badge-pdf.png     # Emblema 300-DPI para cabeçalhos/rodapés dos laudos PDF
├── docs/
│   └── images/                          # Capturas de tela reais e sanitizadas da plataforma em execução
│       ├── 01_dashboard_detonation.png
│       ├── 02_tartarus_deep_forensics.png
│       ├── 03_callgraph_and_sections.png
│       └── 04_forensic_pdf_report.png
├── engine/
│   ├── __init__.py
│   ├── detonator.py                     # Orquestrador Multi-OS + IA Evidence-First + Gerador PDF ReportLab
│   ├── intake_unpacker.py               # Extrator ZIP/7z/RAR c/ senha, Forense Phishing .EML/.MSG & URL Detonation
│   ├── sandbox_runtime.py               # Container Efêmero Air-Gapped, FakeNet-NG PCAP, Xvfb Ao Vivo & Process Tree
│   ├── soc_integrations.py              # Threat Intel Hash-Only, Zero Trust Enforcement, Telegram/Webhook & Diff
│   ├── tartarus_integrity.py            # Integridade Pré-Parse, Entropia Multi-Região, Seções W+X, Stego & UPX
│   ├── tartarus_intel.py                # API Hash Scanner, Constantes Cripto, DGA/BYOVD, Config C2 & Famílias
│   ├── tartarus_deep_inspectors.py      # FLARE FLOSS, capa, StringSifter, Speakeasy, VBA/XLM, AutoIt3, .NET & Rizin
│   ├── tartarus_similarity_and_exports.py # ssdeep/TLSH/imphash/BSim, Cache SHA-256, STIX 2.1, Sigma, YARA & Navigator
│   └── data/
│       └── malware_signatures.yaml      # Base de conhecimento de assinaturas e famílias de malware
├── examples/                            # Pacotes forenses completos gerados (JSON, Markdown, PDF, Keyframe e Vídeo)
│   ├── 01_cobalt_beacon_simulator_py/
│   ├── 02_suspicious_installer_dropper_sh/
│   └── 03_pdf_document_forensics/
├── server/
│   ├── app.py                           # API REST, SSE Tempo Real, Fila ThreadPool & Endpoint HTTP MCP (Flask/Gunicorn)
│   └── static/
│       ├── index.html                   # Portal Web Interativo HeavyScan Tartarus (Cytoscape.js, Hex Viewer, Live X11)
│       ├── assets/                      # Logos oficiais servidas na interface web
│       └── vendor/                      # Bundles locais offline (Cytoscape.js + Dagre)
├── scripts/
│   ├── install.sh                       # Instalador automatizado systemd + proteção needrestart + hook APT self-healing
│   └── prestart_healthcheck.sh          # Verificação pré-boot de sockets X11, permissões e container sandbox
├── mcp_server.py                        # Servidor MCP (stdio & JSON-RPC 2.0) com 6 ferramentas `tartarus_*`
├── requirements.txt
├── .gitignore
└── LICENSE
```

---

## 💻 Requisitos de Sistema / System Requirements

### 🇧🇷 Português (BR) — Configuração Mínima & Recomendada

A arquitetura do **HeavyScan Tartarus** permite operar em três perfis de hardware, dependendo do volume diário de detonações simultâneas e do uso de inferência de IA local (**Ollama**) versus API externa compatível com OpenAI:

| Recurso | 🟢 Mínimo (Triagem Leve + IA via API Externa) | 🟡 Intermediário (Sandbox Multi-OS + Container Air-Gapped, sem GPU) | 🔵 Recomendado (SOC / DFIR Completo + LLM Local GPU) |
| :--- | :--- | :--- | :--- |
| **CPU** | **2 vCPUs** (`x86_64` / `amd64`) | **4 vCPUs** (`x86_64` c/ suporte a Docker & AVX2) | **8 a 16+ vCPUs** (`x86_64` alta frequência p/ FLOSS/capa/FFmpeg) |
| **Memória RAM** | **4 GB RAM** (+ 2 GB Swap) | **8 GB RAM** | **16 GB a 32 GB+ RAM** |
| **Armazenamento (SSD)** | **20 GB livres** (SO + Python + vídeos/PDFs básicos) | **45 GB livres SSD** (imagem Docker Kali + cache SHA-256 + PCAPs) | **100 GB+ SSD NVMe** (histórico contínuo de submissões + modelos Ollama) |
| **GPU (Opcional)** | Não necessária (usa API OpenAI-compatible ou laudo determinístico) | Não necessária (inferência CPU ou LLM remoto) | **NVIDIA 6 GB a 12 GB+ VRAM** (CUDA p/ `qwen3-hermes` / `deepseek` local) |
| **Sistema Operacional** | Ubuntu 22.04 / 24.04 LTS ou Debian 12+ (`x86_64`) | Ubuntu 24.04 LTS, Debian 12+ ou Kali Linux (`x86_64`) | Ubuntu 24.04 LTS Server/Desktop (`x86_64`) com Docker Engine ativo |

#### 📦 Consumo por Componente da Arquitetura
- **Servidor Web, API REST, SSE & Fila de Workers (`tartarus.service` — Gunicorn 2 workers × 8 threads na porta `9550` + SQLite WAL)**: ~140 MB a 320 MB de RAM.
- **Sessão Visual Isolada & Codificador de Vídeo (`Xvfb` `:90..:230` + `fluxbox` + `xterm` + `FFmpeg libx264` + `libX11/libXtst`)**: ~90 MB a 220 MB de RAM (apenas durante os segundos ativos da gravação).
- **Container Efêmero Air-Gapped + FakeNet-NG + `tcpdump` + Motores Estáticos (`FLARE FLOSS`, `FLARE capa`, `Speakeasy`, `Rizin`)**: ~350 MB a 1.4 GB de RAM temporária por detonação ativa.
- **Motor de Parecer Forense IA (`Ollama` em `127.0.0.1:11434`)**:
  - **Modo API Remota / Fallback Determinístico**: ~0 MB de VRAM/CPU adicional no host.
  - **Modo LLM Local (`qwen3-hermes:latest` / modelos 7B–9B)**: ~5.0 GB a 6.8 GB de VRAM (ou RAM em modo CPU).

#### 🛠️ Dependências de Software
- **Runtime & Sistema**: `Python 3.10+`, `Docker Engine` (container `kali-sandbox` / imagem `kalilinux/kali-rolling:headless-full`), `systemd`
- **Pacotes de Captura, Desempacotamento & Forense (Linux)**: `ffmpeg`, `xvfb`, `xterm`, `fluxbox`, `imagemagick`, `poppler-utils` (`pdftoppm`/`pdfinfo`), `strace`, `tcpdump`, `upx-ucl`, `p7zip-full`, `file`, `binutils`
- **Bibliotecas Python (`requirements.txt`)**: `flask>=3.0.0`, `gunicorn>=21.2.0`, `reportlab>=4.0.0`, `requests>=2.31.0`, `PyYAML>=6.0`, `pefile>=2024.8.26`, `oletools>=0.60.2`, `ppdeep>=20200401`, `py-tlsh>=4.7.2`, `dnfile>=0.15.0`, `pyelftools>=0.31`, `yara-python>=4.5.0`, `autoit-ripper>=1.1.0`
- **IA Local (Opcional)**: `Ollama` (`qwen3-hermes:latest` ou qualquer endpoint compatível com `/v1/chat/completions`)

---

### 🇺🇸 English — Minimum & Recommended Configuration

The **HeavyScan Tartarus** architecture supports three hardware tiers depending on concurrent daily detonations and whether AI forensic reporting runs on a local **Ollama** model or a remote OpenAI-compatible API:

| Resource | 🟢 Minimum (Light Triage + External AI API) | 🟡 Intermediate (Multi-OS Air-Gapped Sandbox, No GPU) | 🔵 Recommended (Full SOC / DFIR Lab + Local GPU LLM) |
| :--- | :--- | :--- | :--- |
| **CPU** | **2 vCPUs** (`x86_64` / `amd64`) | **4 vCPUs** (`x86_64` w/ Docker & AVX2 support) | **8 to 16+ vCPUs** (`x86_64` high clock for FLOSS/capa/FFmpeg) |
| **RAM** | **4 GB RAM** (+ 2 GB Swap) | **8 GB RAM** | **16 GB to 32 GB+ RAM** |
| **Storage (SSD)** | **20 GB free** (OS + Python + baseline videos/PDFs) | **45 GB free SSD** (Kali Docker image + SHA-256 cache + PCAPs) | **100 GB+ NVMe SSD** (long-term artifact retention + local Ollama models) |
| **GPU (Optional)** | Not required (uses OpenAI-compatible API or deterministic engine) | Not required (CPU inference or remote LLM) | **NVIDIA 6 GB to 12 GB+ VRAM** (CUDA for local `qwen3-hermes` / `deepseek`) |
| **Operating System** | Ubuntu 22.04 / 24.04 LTS or Debian 12+ (`x86_64`) | Ubuntu 24.04 LTS, Debian 12+, or Kali Linux (`x86_64`) | Ubuntu 24.04 LTS Server/Desktop (`x86_64`) with Docker Engine |

#### 📦 Resource Usage by Architecture Component
- **Web Portal, REST API, SSE & Worker Queue (`tartarus.service` — Gunicorn 2 workers × 8 threads on port `9550` + SQLite WAL)**: ~140 MB to 320 MB RAM.
- **Isolated Visual Session & Video Recorder (`Xvfb` `:90..:230` + `fluxbox` + `xterm` + `FFmpeg libx264` + `libX11/libXtst`)**: ~90 MB to 220 MB RAM (active only during detonation capture).
- **Air-Gapped Ephemeral Container + FakeNet-NG + `tcpdump` + Deep Static Engines (`FLARE FLOSS`, `FLARE capa`, `Speakeasy`, `Rizin`)**: ~350 MB to 1.4 GB transient RAM per active analysis job.
- **Evidence-First AI Reporting Engine (`Ollama` on `127.0.0.1:11434`)**:
  - **Remote API / Deterministic Fallback Mode**: ~0 MB extra local VRAM/CPU.
  - **Local LLM Mode (`qwen3-hermes:latest` / 7B–9B models)**: ~5.0 GB to 6.8 GB VRAM (or system RAM in CPU mode).

#### 🛠️ Software Dependencies
- **Runtime & Host Platform**: `Python 3.10+`, `Docker Engine` (`kalilinux/kali-rolling:headless-full` sandbox image), `systemd`
- **System Capture, Unpacking & Forensics Packages**: `ffmpeg`, `xvfb`, `xterm`, `fluxbox`, `imagemagick`, `poppler-utils`, `strace`, `tcpdump`, `upx-ucl`, `p7zip-full`, `file`, `binutils`
- **Python Packages (`requirements.txt`)**: `flask>=3.0.0`, `gunicorn>=21.2.0`, `reportlab>=4.0.0`, `requests>=2.31.0`, `PyYAML>=6.0`, `pefile>=2024.8.26`, `oletools>=0.60.2`, `ppdeep>=20200401`, `py-tlsh>=4.7.2`, `dnfile>=0.15.0`, `pyelftools>=0.31`, `yara-python>=4.5.0`, `autoit-ripper>=1.1.0`
- **Local AI (Optional)**: `Ollama` (`qwen3-hermes:latest` or any OpenAI-compatible `/v1/chat/completions` endpoint)

---

## ⚡ Instalação e Execução

```bash
# 1. Clonar o repositório oficial HeavyScan Tartarus
git clone https://github.com/heavyscan/tartarus.git
cd tartarus

# 2. Instalar dependências, serviço systemd (tartarus.service) e autoproteção APT
chmod +x scripts/install.sh
./scripts/install.sh

# (Opcional) Configurar interativamente o provedor/modelo de IA durante a instalação:
./scripts/install.sh --interactive
```

Após a instalação, acesse o portal interativo em **`http://127.0.0.1:9550`**.

### Integração com Agentes de IA via MCP (`mcp_server.py`)

Para conectar o **HeavyScan Tartarus** diretamente a agentes compatíveis com **Model Context Protocol** (Claude Code, Antigravity, Hermes Agent, pipelines SOAR):

```json
{
  "mcpServers": {
    "heavyscan-tartarus": {
      "command": "python3",
      "args": ["/opt/tartarus/mcp_server.py"],
      "env": {
        "TARTARUS_API_URL": "http://127.0.0.1:9550"
      }
    }
  }
}
```

---

## 🔌 Principais Endpoints REST & Ferramentas MCP

### API REST (`http://127.0.0.1:9550`)
- `POST /api/submit-raw?filename=<nome>&password=<opcional>` — Upload em streaming binário sem limite de tamanho (`.exe`, `.dll`, `.sys`, `.elf`, `.apk`, `.pdf`, `.docm`, `.eml`, `.msg`, `.zip/.7z/.rar`).
- `POST /api/submit-url` — Detonação e inspeção forense de URLs suspeitas (`{"url": "https://example.com"}`).
- `GET /api/events` — Stream `Server-Sent Events (SSE)` com progresso em tempo real da fila de detonação.
- `GET /api/submission/<task_id>/live-frame` & `POST /api/submission/<task_id>/interact` — Streaming de tela ao vivo e injeção remota de mouse/teclado na sessão `Xvfb` isolada.
- `GET /api/submission/<task_id>/pdf` — Download do Relatório Técnico Forense em PDF (300 DPI).
- `GET /api/submission/<task_id>/pcap` — Download da captura de tráfego Wireshark `.pcap` do FakeNet-NG.
- `GET /api/submission/<task_id>/video` — Streaming/download da gravação em vídeo `.mp4` da detonação.
- `GET /api/submission/<task_id>/dropped/<arquivo>` — Download em quarentena `.zip` (`password: infected`) de arquivos criados em runtime.
- `GET /api/submission/<task_id>/stix` | `/navigator` | `/sigma` | `/yara` | `/unified` | `/json` — Exportadores CTI/SIEM/SOAR.
- `GET /api/diff?task_a=<id1>&task_b=<id2>` — Comparação estrutural e comportamental lado a lado entre duas amostras.
- `POST /api/submission/<task_id>/threatlocker` — Aplicação imediata de política `blocked` / `allowed` / `ringfenced` por SHA-256 no Zero Trust Control Plane.
- `POST /api/mcp` — Endpoint HTTP JSON-RPC 2.0 do servidor MCP.

### Ferramentas MCP (`heavyscan-tartarus`)
- `tartarus_submit_file` • `tartarus_submit_url` • `tartarus_get_report` • `tartarus_compare_submissions` • `tartarus_list_submissions` • `tartarus_enforce_zero_trust`

---

## 📄 Licença

Distribuído sob a licença **MIT**. Consulte o arquivo [LICENSE](LICENSE) para mais informações.
