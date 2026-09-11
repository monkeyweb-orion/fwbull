## 1. Docker Environment Definition

- [x] 1.1 Criar `tests/docker-lab/Dockerfile.server` com Debian, `nftables`, `openssh-server`, `nginx`, `rsyslog` e `fwbull`.
- [x] 1.2 Criar `tests/docker-lab/Dockerfile.client` com `curl`, `nmap`, `iperf3`, `sshpass`, `hping3`.
- [x] 1.3 Criar `tests/docker-lab/docker-compose.yml` com rede dedicada e `cap_add: [NET_ADMIN]`.

## 2. Automated Test Script & Scenarios

- [x] 2.1 Criar `tests/docker-lab/run_tests.sh` implementando testes de liberação de portas (HTTP 80 vs 8080).
- [x] 2.2 Implementar teste de LFD brute force ban contra OpenSSH no container.
- [x] 2.3 Implementar teste de auditoria `fwbull audit` e medição de uso de memória RSS.

## 3. Validation & Documentation

- [x] 3.1 Executar a suíte de testes no Docker e verificar todos os cenários passando.
- [x] 3.2 Adicionar instruções de execução de testes no `README.md`.

