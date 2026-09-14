Name:           fwbull
Version:        0.1.0
Release:        1%{?dist}
Summary:        High-performance, resource-efficient host firewall for Linux using nftables
License:        GPL-3.0 OR MIT
URL:            https://github.com/your-org/fwbull
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  rust
BuildRequires:  cargo
Requires:       nftables
Requires:       systemd

%description
fwbull is an ultra-fast host-based Linux firewall written in Rust, inspired by CSF (ConfigServer Security & Firewall). It leverages native Linux nftables for atomic rule updates, O(1) set lookups, dynamic port auditing, and asynchronous login failure daemon (LFD) monitoring.

%prep
%autosetup

%build
cargo build --release

%install
rm -rf $RPM_BUILD_ROOT
install -D -m 0755 target/release/fwbull %{buildroot}%{_sbindir}/fwbull
install -D -m 0644 fwbull.toml %{buildroot}%{_sysconfdir}/fwbull/fwbull.toml
install -D -m 0644 systemd/fwbull.service %{buildroot}%{_unitdir}/fwbull.service
install -D -m 0644 man/fwbull.8 %{buildroot}%{_mandir}/man8/fwbull.8
install -D -m 0644 man/fwbull.toml.5 %{buildroot}%{_mandir}/man5/fwbull.toml.5

# Completions
install -d %{buildroot}%{_datadir}/bash-completion/completions
%{buildroot}%{_sbindir}/fwbull completions bash > %{buildroot}%{_datadir}/bash-completion/completions/fwbull || true

install -d %{buildroot}%{_datadir}/zsh/site-functions
%{buildroot}%{_sbindir}/fwbull completions zsh > %{buildroot}%{_datadir}/zsh/site-functions/_fwbull || true

install -d %{buildroot}%{_datadir}/fish/vendor_completions.d
%{buildroot}%{_sbindir}/fwbull completions fish > %{buildroot}%{_datadir}/fish/vendor_completions.d/fwbull.fish || true

%files
%license LICENSE
%doc README.md
%{_sbindir}/fwbull
%config(noreplace) %{_sysconfdir}/fwbull/fwbull.toml
%{_unitdir}/fwbull.service
%{_mandir}/man8/fwbull.8*
%{_mandir}/man5/fwbull.toml.5*
%{_datadir}/bash-completion/completions/fwbull
%{_datadir}/zsh/site-functions/_fwbull
%{_datadir}/fish/vendor_completions.d/fwbull.fish

%post
%systemd_post fwbull.service

%preun
%systemd_preun fwbull.service

%postun
%systemd_postun_with_restart fwbull.service

%changelog
* Sun Sep 13 2026 fwbull team <info@fwbull.org> - 0.1.0-1
- Initial release with shell completions, manpages, and CSF importer
