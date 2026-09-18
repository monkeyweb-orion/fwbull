## Context

See `proposal.md` para motivação e problemas identificados no Linux Mint e distribuições Debian/Ubuntu.

Atualmente:
- `Cargo.toml` (`[package.metadata.deb]` e `[package.metadata.generate-rpm]`) instala os binários em `/usr/sbin/`.
- `systemd/fwbull.service` e `systemd/fwbull-api.service` invocam `/usr/local/sbin/fwbull` e `/usr/local/sbin/fwbull-api`.
- `scripts/install.sh` instala em `/usr/local/sbin/` e não executa `systemctl enable --now`.
- `packaging/debian/postinst` apenas executa `daemon-reload`, sem registrar nem iniciar o serviço.

## Goals / Non-Goals

**Goals:**
- Unificar e padronizar o local de instalação primário em `/usr/sbin/` em todos os métodos de instalação (scripts e pacotes .deb/.rpm).
- Manter links simbólicos ou compatibilidade em `/usr/local/sbin/` para instalações legadas ou scripts manuais.
- Adicionar `RuntimeDirectory=fwbull` nos units systemd para isolamento e garantia do diretório de sockets `/run/fwbull`.
- Garantir que o serviço seja automaticamente habilitado e iniciado no boot pelo instalador e pacotes.

**Non-Goals:**
- Mudar a arquitetura de IPC ou comunicação interna do daemon.
- Reescrever a lógica de inicialização de regras nftables.

## Decisions

### 1. Padronização de Caminhos em `/usr/sbin`
- **Decisão**: Alterar as units do systemd para apontar para `/usr/sbin/fwbull` e `/usr/sbin/fwbull-api`. No `scripts/install.sh`, instalar em `/usr/sbin` e criar symlink em `/usr/local/sbin` para total compatibilidade retroativa.
- **Alternativa considerada**: Manter `/usr/local/sbin` nos arquivos `.service`. Descartada porque o padrão para empacotamento FHS em Debian/Ubuntu/RHEL exige `/usr/sbin`.

### 2. Automação de Habilitação do Serviço
- **Decisão**: 
  - Em `scripts/install.sh`: Adicionar chamada explícita `systemctl enable --now fwbull.service` caso o systemd esteja ativo.
  - Em `packaging/debian/postinst`: Adicionar suporte a `deb-systemd-helper enable fwbull.service` / `systemctl enable --now fwbull.service`.
  - Em `packaging/debian/prerm` e `postrm`: Parar e desabilitar o serviço antes da remoção dos binários.

### 3. Diretivas de Resiliência no `fwbull.service`
- **Decisão**: Incluir `RuntimeDirectory=fwbull` e `RuntimeDirectoryMode=0755` para que o systemd gerencie o diretório `/run/fwbull` no boot.

## Risks / Trade-offs

- [Risco] Ambientes em contêineres sem systemd ao rodar `install.sh` → **Mitigação**: Verificar se `/run/systemd/system` existe antes de invocar `systemctl`.
- [Risco] Atualização de pacote reiniciando o firewall e derrubando conexões existentes → **Mitigação**: O `fwbull` usa nftables com regras stateful (`ct state established,related accept`), logo reiniciar o daemon não interrompe conexões já estabelecidas.
