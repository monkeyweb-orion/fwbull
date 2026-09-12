## Purpose

Gerencia conjuntos e regras de bloqueio direcionados a portas ou serviços específicos, permitindo isolar o banimento de um IP apenas nas portas atacadas.

## ADDED Requirements

### Requirement: Bloqueio seletivo de IP por porta de destino
O firewall DEVE suportar conjuntos de bloqueio (`ipsets` ou sets `nftables`) associados a portas ou listas de portas específicas quando o bloqueio seletivo (`selective_ban`) estiver habilitado para o detector ou watcher que disparou o banimento.

#### Scenario: Banimento de IP apenas na porta SSH
- **WHEN** um banimento seletivo é emitido para o IP `198.51.100.40` com portas alvo `[22]`
- **THEN** o firewall bloqueia pacotes originários de `198.51.100.40` destinados à porta 22 TCP, enquanto mantém o tráfego do mesmo IP liberado para outras portas (ex: 80, 443).

#### Scenario: Banimento de IP em múltiplos serviços de e-mail
- **WHEN** um banimento seletivo é emitido para o serviço de correio com portas `[110, 143, 993, 995]`
- **THEN** o firewall descarta o tráfego do IP nas portas POP3/IMAP especificadas, sem impactar o tráfego em outros serviços não relacionados.
