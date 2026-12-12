# Source RPM recipe for COPR / OBS / Koji. For prebuilt binary RPMs use
# packaging/build_packages.sh (cargo-generate-rpm) instead.
%global debug_package %{nil}

Name:           fwbull
Version:        0.1.0
Release:        1%{?dist}
Summary:        High-performance host firewall and LFD daemon using nftables
License:        GPL-3.0-or-later OR MIT
URL:            https://github.com/monkeyweb-orion/fwbull
Source0:        %{url}/archive/v%{version}/%{name}-%{version}.tar.gz

BuildRequires:  cargo >= 1.75
BuildRequires:  rust >= 1.75
BuildRequires:  gcc
BuildRequires:  systemd-rpm-macros
Requires:       nftables
%{?systemd_requires}

%description
fwbull is a host firewall and login-failure daemon written in Rust. It drives
nftables with atomic rule updates and O(1) set lookups, and adds port auditing,
GeoIP and threat-intel blocking, scheduled reports and a REST API.

%prep
%autosetup -n %{name}-%{version}

%build
cargo build --release --locked --features tui

%check
cargo test --release --locked

%install
for b in fwbull fwbulltop fwbull-api fwbull-report; do
    install -D -m 0755 target/release/$b %{buildroot}%{_sbindir}/$b
done
install -D -m 0600 fwbull.toml %{buildroot}%{_sysconfdir}/fwbull/fwbull.toml
install -d -m 0700 %{buildroot}%{_sysconfdir}/fwbull/conf.d
install -d -m 0700 %{buildroot}%{_sharedstatedir}/fwbull
install -d -m 0700 %{buildroot}%{_localstatedir}/log/fwbull
install -d -m 0755 %{buildroot}%{_unitdir}
install -m 0644 systemd/*.service systemd/*.timer %{buildroot}%{_unitdir}/
install -D -m 0644 man/fwbull.8 %{buildroot}%{_mandir}/man8/fwbull.8
install -D -m 0644 man/fwbull-report.8 %{buildroot}%{_mandir}/man8/fwbull-report.8
install -D -m 0644 man/fwbull.toml.5 %{buildroot}%{_mandir}/man5/fwbull.toml.5

install -d %{buildroot}%{_datadir}/bash-completion/completions \
           %{buildroot}%{_datadir}/zsh/site-functions \
           %{buildroot}%{_datadir}/fish/vendor_completions.d
target/release/fwbull completions bash > %{buildroot}%{_datadir}/bash-completion/completions/fwbull
target/release/fwbull completions zsh  > %{buildroot}%{_datadir}/zsh/site-functions/_fwbull
target/release/fwbull completions fish > %{buildroot}%{_datadir}/fish/vendor_completions.d/fwbull.fish

%post
%systemd_post fwbull.service fwbull-api.service

%preun
%systemd_preun fwbull.service fwbull-api.service fwbull-report-daily.timer fwbull-report-weekly.timer fwbull-report-monthly.timer fwbull-report-semiannual.timer fwbull-report-annual.timer

%postun
%systemd_postun_with_restart fwbull.service fwbull-api.service

%files
%license LICENSE
%doc README.md examples
%{_sbindir}/fwbull
%{_sbindir}/fwbulltop
%{_sbindir}/fwbull-api
%{_sbindir}/fwbull-report
%dir %attr(0700,root,root) %{_sysconfdir}/fwbull
%dir %attr(0700,root,root) %{_sysconfdir}/fwbull/conf.d
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/fwbull/fwbull.toml
%dir %attr(0700,root,root) %{_sharedstatedir}/fwbull
%dir %attr(0700,root,root) %{_localstatedir}/log/fwbull
%{_unitdir}/fwbull.service
%{_unitdir}/fwbull-api.service
%{_unitdir}/fwbull-report@.service
%{_unitdir}/fwbull-report-*.timer
%{_mandir}/man8/fwbull.8*
%{_mandir}/man8/fwbull-report.8*
%{_mandir}/man5/fwbull.toml.5*
%{_datadir}/bash-completion/completions/fwbull
%{_datadir}/zsh/site-functions/_fwbull
%{_datadir}/fish/vendor_completions.d/fwbull.fish

%changelog
* Fri Dec 11 2026 fwbull team <info@fwbull.org> - 0.1.0-1
- Ship fwbull-report with its systemd timers and man page
- Do not start the firewall automatically on install
