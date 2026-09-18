## Why

No Linux Mint e outras distribuições baseadas em Debian/Ubuntu, o serviço `fwbull.service` falha ou não inicia automaticamente no boot após instalação via pacote `.deb` ou `install.sh`. 
Os motivos são:
1. Divergência no caminho do binário entre pacotes (`/usr/sbin/fwbull`) e as units do systemd (`ExecStart=/usr/local/sbin/fwbull`).
2. Falta de habilitação automática (`systemctl enable`) durante a execução de `scripts/install.sh` e no script de pós-instalação de pacotes (`postinst`).
3. Ausência de `RuntimeDirectory=fwbull` no systemd para inicialização limpa do diretório de sockets IPC (`/run/fwbull`).

## What Changes

- Padronizar caminhos dos binários executáveis para `/usr/sbin/fwbull` e `/usr/sbin/fwbull-api` nos arquivos de serviço systemd (`systemd/fwbull.service` e `systemd/fwbull-api.service`).
- Adicionar `RuntimeDirectory=fwbull` e diretivas de robustez de inicialização nas units do systemd.
- Atualizar `scripts/install.sh` para instalar em `/usr/sbin` (com fallback/symlink em `/usr/local/sbin`) e habilitar/iniciar automaticamente o serviço com `systemctl enable --now fwbull`.
- Atualizar `packaging/debian/postinst` para registrar e habilitar o serviço systemd via `deb-systemd-helper` / `systemctl enable`.
- Atualizar `scripts/uninstall.sh` e `packaging/debian/prerm`/`postrm` para desabilitar e limpar unidades corretamente.

## Capabilities

### Modified Capabilities
- `service/systemd`: Ajustar requisitos de paths de execução do serviço, inicialização automática no instalador e garantia de diretório de runtime.
- `packaging/deb-rpm`: Ajustar scripts de pós-instalação do pacote Debian para registro e inicialização do serviço no boot do sistema operacional.

## Impact

- `systemd/fwbull.service` e `systemd/fwbull-api.service`: Caminho de execução ajustado para `/usr/sbin/`.
- `scripts/install.sh` e `scripts/uninstall.sh`: Instalação em `/usr/sbin/` e controle do ciclo de vida com `systemctl enable/disable`.
- `packaging/debian/postinst`, `packaging/debian/prerm`, `packaging/debian/postrm`: Automação completa do ciclo de vida no systemd.
