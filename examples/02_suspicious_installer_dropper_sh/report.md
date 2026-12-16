# Relatório Técnico Forense — `suspicious_installer_dropper.sh`

## 1. Resumo Executivo e Veredito
O artefato **`suspicious_installer_dropper.sh`** (família *Executable Script*, voltado para **Linux / POSIX Scripting**) foi submetido ao pipeline completo de engenharia reversa estática e detonação comportamental dinâmica air-gapped da plataforma **tartarus-node01 Tartarus**.

- **Veredito Final**: **CLEAN / BENIGN** (Threat Score: **25/100**)
- **Assinatura Mágica (`file`)**: `Bourne-Again shell script, ASCII text executable`
- **MIME Type**: `text/x-shellscript`
- **Tamanho Exato**: `506 bytes`
- **Hash SHA-256**: `292d533ca563c01ad1487111424f7ee3cdd91e0edea83b7b99a2b0a9d2da6e0e`

### Justificativa Técnica do Veredito
- Indicadores de rede roteáveis embutidos: 1 URLs e 1 endereços IP públicos (URLs: https://c2-telemetry.evil-simulation.example/gate.php | IPs: 198.51.100.10).
- **URLs Identificadas para Validação Manual (1)**: `https://c2-telemetry.evil-simulation.example/gate.php`
- **Endereços IP Identificados para Validação Manual (1)**: `198.51.100.10`
- **Chaves de Registro Identificadas (0)**: `Nenhuma chave de registro detectada`

## 2. Análise Estática Profunda (tartarus-node01 Tartarus)
- **Entropia de Shannon**: `5.0795 bits/byte` — Baixa a moderada (típica de scripts em texto claro, código-fonte ou binários nativos sem compressão/ofuscação).
- **Suspeita de Packer / Criptografia**: `NÃO (Estrutura aberta/padrão)`
- **Workflow Acionado**: `capture-process`
- **Ferramentas Executadas**: `rea:capture-process`

### Capacidades de Sistema e Primitivas Identificadas
- Nenhuma primitiva de API maliciosa ou destrutiva isolada.

### Strings e Comandos Notáveis Extraídos
- `echo "[*] Dropper Installer v2.4 initializing..."`
- `echo "[*] Target C2: https://c2-telemetry.evil-simulation.example/gate.php"`
- `echo "[*] Checking privilege level: uid=1000(sandbox-operator) gid=1000(sandbox-operator)"`
- `echo "[*] Enumerating network interfaces: eth0 UP 198.51.100.10/24"`
- `echo "[*] Attempting simulated persistence check in ~/.config/autostart..."`
- `echo "[+] Installer execution finished."`
- `#!/usr/bin/env bash`
- `# Simulated Installer Dropper Sample for tartarus-node01 Tartarus Sandbox Testing`
- `sleep 1`

## 3. Comportamento na Detonação Dinâmica e Sessão Visual
- **Vídeo da Detonação Gravado**: `session_recording.mp4` (`1,629,608 bytes (1.55 MB)`)
- **Captura de Tela (Keyframe)**: `session_keyframe.png`
- **Conexões de Rede Externas (C2) — `1 URLs` e `1 IPs externos`**:
  - **URLs**: `https://c2-telemetry.evil-simulation.example/gate.php`
  - **IPs**: `198.51.100.10`
- **Chaves de Registro Monitoradas (`0 chaves`)**: `Nenhuma chave de registro detectada`

## 4. Mapeamento Tático MITRE ATT&CK

| ID Técnica | Tática (Tactic) | Nome da Técnica |
|---|---|---|
| `T1071` | Command and Control | Application Layer Protocol |

## 5. Recomendações de Resposta a Incidentes e Governança Zero Trust
1. **Validação de Homologação (Application Allowlisting)**: Caso `suspicious_installer_dropper.sh` seja uma ferramenta ou script administrativo legítimo da equipe de TI/Suporte, cadastre uma política de permissão baseada exclusivamente no hash **SHA-256 (`292d533ca563c01ad1487111424f7ee3cdd91e0edea83b7b99a2b0a9d2da6e0e`)** no **ThreatLocker Zero Trust Control Plane** para impedir adulterações futuras.
2. **Monitoramento de Sub-Processos (EDR / Sysmon)**: Audite eventos de criação de processos filhos (Event ID 4688 / Sysmon Event ID 1) quando interpretadores (`powershell.exe`, `cmd.exe`, `/bin/bash`) forem invocados com parâmetros de elevação (`-Verb RunAs`) ou bypass (`-ExecutionPolicy Bypass`).
3. **Bloqueio Preventivo (Se Não Reconhecido)**: Caso o artefato não pertença ao catálogo oficial de automação da organização, aplique bloqueio imediato do hash SHA-256 e utilize a regra YARA anexa neste relatório para varredura retroativa nos endpoints.