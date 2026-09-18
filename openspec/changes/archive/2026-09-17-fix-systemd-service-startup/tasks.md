## 1. Systemd Service Units

- [x] 1.1 Atualizar `systemd/fwbull.service` com caminho `/usr/sbin/fwbull` e diretiva `RuntimeDirectory=fwbull`
- [x] 1.2 Atualizar `systemd/fwbull-api.service` com caminho `/usr/sbin/fwbull-api`

## 2. Installation and Uninstallation Scripts

- [x] 2.1 Atualizar `scripts/install.sh` para instalar binários em `/usr/sbin/` (com symlinks opcionais em `/usr/local/sbin/`) e executar `systemctl enable --now fwbull` se o systemd estiver ativo
- [x] 2.2 Atualizar `scripts/uninstall.sh` para garantir parada e desabilitação correta do serviço em `/usr/sbin/` e `/usr/local/sbin/`

## 3. Debian/RPM Packaging Scripts

- [x] 3.1 Atualizar `packaging/debian/postinst` para habilitar e iniciar automaticamente o `fwbull.service`
- [x] 3.2 Atualizar `packaging/debian/prerm` e `packaging/debian/postrm` para desligamento e desabilitação graciosa do systemd
- [x] 3.3 Validar arquivos de configuração de pacotes em `Cargo.toml` (`[package.metadata.deb]` e `[package.metadata.generate-rpm]`)

## 4. Arch Linux Packaging

- [x] 4.1 Atualizar `packaging/arch/PKGBUILD` com suporte aos binários `fwbull`, `fwbulltop`, `fwbull-api`, serviços systemd e diretórios de estado

## 5. Docker Packaging Test Matrix

- [x] 5.1 Criar Dockerfiles de validação de empacotamento e caminhos em `tests/docker-lab/packaging/` para Debian (`Dockerfile.deb`), Fedora/RPM (`Dockerfile.rpm`) e Arch Linux (`Dockerfile.arch`)
- [x] 5.2 Criar script automatizado `tests/docker-lab/packaging/test_packages.sh` para teste de instalação e verificação de paths
