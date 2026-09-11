## Why

O `fwbull` atua diretamente no subsistema de rede do Linux (`nftables`) e monitora logs do sistema em tempo real (`auth.log`, `syslog`). Testar essas operações na máquina de desenvolvimento real é arriscado (risco de fechar portas em uso ou conflitar com regras locais do host).

Esta mudança cria um **Laboratório de Testes Automatizado em Docker** (`tests/docker-lab/`), simulando um ambiente de servidor VPS real com `CAP_NET_ADMIN`, serviços ativos (OpenSSH, Nginx), um container atacante/cliente e uma suíte de testes de integração ponta a ponta (liberação/bloqueio de portas, força bruta SSH capturada pelo LFD, port scan prevention e medição de consumo de recursos).

## What Changes

- **Infraestrutura Docker Compose (`tests/docker-lab/docker-compose.yml`)**:
  - Rede isolada bridge `172.28.0.0/16`.
  - Container `fwbull-server` (`172.28.0.10`): Debian/Ubuntu com `nftables`, `openssh-server`, `nginx`, `rsyslog` e `fwbull`.
  - Container `fwbull-client` (`172.28.0.100`): Ferramentas de teste e ataque (`curl`, `nmap`, `hping3`, `iperf3`, `sshpass`).
- **Suíte de Testes Automatizados (`tests/docker-lab/run_tests.sh`)**:
  - **Cenário 1 (Port Filtering)**: Validação de tráfego aceito em porta aberta (80) e descartado em porta fechada (8080).
  - **Cenário 2 (LFD Brute Force Ban)**: Simulação de 5 logins falhos no SSH e verificação de bloqueio temporário imediato no `temp_deny_ipv4`.
  - **Cenário 3 (Portscan Ban)**: Varredura Nmap de portas fechadas e verificação de auto-ban pelo detector de port scan.
  - **Cenário 4 (Auditoria de Portas)**: Validação do comando `fwbull audit` dentro do container.
  - **Cenário 5 (Benchmark de Memória & Performance)**: Medição de RSS (memória física) e CPU do `fwbull daemon`.

## Capabilities

### New Capabilities
- `testing/docker-lab`: Laboratório de integração e teste de ataque em containers isolados com medição de desempenho e integridade de rede.

### Modified Capabilities
<!-- Nenhuma capacidade de produção modificada (ferramenta de teste e validação) -->

## Impact

- **Qualidade & Confiabilidade**: Permite testes contínuos e reprodutíveis sem necessidade de VM dedicada ou risco ao host.
- **Desenvolvimento**: Facilita validação de novos recursos com um único comando (`./tests/docker-lab/run_tests.sh`).
