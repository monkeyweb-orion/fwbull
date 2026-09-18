## MODIFIED Requirements

### Requirement: Arquivo de unidade systemd nativo
O sistema DEVE fornecer um arquivo `fwbull.service` configurado com `Restart=always`, caminho padronizado `/usr/sbin/fwbull`, diretório de runtime `RuntimeDirectory=fwbull`, controle seguro de sinais de parada e dependências de rede adequadas (`network.target network-online.target`).

#### Scenario: Inicialização automática do serviço pelo systemd
- **WHEN** o administrador executa `systemctl start fwbull` ou o sistema inicializa durante o boot
- **THEN** o daemon `fwbull daemon` é iniciado usando `/usr/sbin/fwbull`, o diretório `/run/fwbull` é criado e o daemon monitora conexões e eventos em segundo plano.

#### Scenario: Instalação com inicialização imediata
- **WHEN** o administrador executa `scripts/install.sh`
- **THEN** os binários são instalados em `/usr/sbin/` (com compatibilidade em `/usr/local/sbin/`), o serviço é instalado em `/etc/systemd/system/` e habilitado e iniciado automaticamente com `systemctl enable --now fwbull`.
