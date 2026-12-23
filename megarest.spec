%define debug_package %{nil}

Name:		megarest
Version:	0.1.0
Release:	1%{?dist}
Summary:	Multi-group restic/rustic REST backup server with disposable redb index and S3 support
License:	MIT
URL:		https://stingr.net
Source0:	%{name}-%{version}.tar.gz
Source1:	%{name}.sysusers

BuildRequires:	cargo
BuildRequires:	gcc
BuildRequires:	rust
BuildRequires:	systemd-rpm-macros
%{?sysusers_requires_compat}
Requires(pre):	shadow-utils
%{?systemd_requires}

%description
megarest is a standalone zero-C-dependency Rust restic/rustic REST backup
server supporting multi-group local pack storage (.mrpk + deletes.log with
disposable redb index, configurable 1 MiB..1 TiB pack segments, and optional
hole-punched compaction), S3-compatible object storage backends, HTTP/1.1 +
HTTP/2 + TLS + systemd socket activation, embedded Admin Web UI, and unified
CLI tooling (copy, hash, config, migrate-config, reindex, verify).

%pre
%sysusers_create_compat %{SOURCE1}

%post
%systemd_post %{name}.socket %{name}-ui.socket %{name}-portal.socket %{name}.service

%preun
%systemd_preun %{name}.service %{name}.socket %{name}-ui.socket %{name}-portal.socket

%postun
%systemd_postun_with_restart %{name}.service

%prep
%setup -q

%build
cargo build --release --locked --bins

%install
install -D -m 0755 target/release/megarest %{buildroot}%{_bindir}/megarest
install -D -m 0644 systemd/megarest.service %{buildroot}%{_unitdir}/megarest.service
install -D -m 0644 systemd/megarest.socket %{buildroot}%{_unitdir}/megarest.socket
install -D -m 0644 systemd/megarest-ui.socket %{buildroot}%{_unitdir}/megarest-ui.socket
install -D -m 0644 systemd/megarest-portal.socket %{buildroot}%{_unitdir}/megarest-portal.socket
install -D -m 0644 systemd/megarest-tcp@.socket %{buildroot}%{_unitdir}/megarest-tcp@.socket
install -D -m 0644 systemd/megarest-peer@.socket %{buildroot}%{_unitdir}/megarest-peer@.socket
install -D -m 0644 -T %{SOURCE1} %{buildroot}%{_sysusersdir}/%{name}.conf
install -D -m 0640 -T megarest.sysconfig %{buildroot}%{_sysconfdir}/sysconfig/megarest
install -D -m 0640 -T megarest.config.toml %{buildroot}%{_sysconfdir}/%{name}/config.toml
install -D -m 0640 -T megarest.peers.toml %{buildroot}%{_sysconfdir}/%{name}/peers.toml
install -D -m 0640 -T megarest.ui-users.toml %{buildroot}%{_sysconfdir}/%{name}/ui-users.toml
install -d -m 0750 %{buildroot}%{_sharedstatedir}/%{name}

%files
%doc README.md SPEC.md DESIGN.md REPLICATION.md MULTI_PEER_REPLICATION.md
%{_bindir}/megarest
%{_unitdir}/megarest.service
%{_unitdir}/megarest.socket
%{_unitdir}/megarest-ui.socket
%{_unitdir}/megarest-portal.socket
%{_unitdir}/megarest-tcp@.socket
%{_unitdir}/megarest-peer@.socket
%{_sysusersdir}/%{name}.conf
%attr(0640,root,megarest) %config(noreplace) %{_sysconfdir}/sysconfig/megarest
%dir %attr(0750,megarest,megarest) %{_sysconfdir}/%{name}
%attr(0640,megarest,megarest) %config(noreplace) %{_sysconfdir}/%{name}/config.toml
%attr(0640,megarest,megarest) %config(noreplace) %{_sysconfdir}/%{name}/peers.toml
%attr(0640,megarest,megarest) %config(noreplace) %{_sysconfdir}/%{name}/ui-users.toml
%dir %attr(0750,megarest,megarest) %{_sharedstatedir}/%{name}

%changelog
* Sun Dec 06 2026 Paul Komkoff <i@stingr.net> 0.1.0-1
- Initial Rust rewrite package of megarest
