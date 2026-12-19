%{!?bastion_version: %global bastion_version 0.1.0}
%{!?_unitdir: %global _unitdir /usr/lib/systemd/system}

Name:           bastion
Version:        %{bastion_version}
Release:        1%{?dist}
Summary:        Cold Turkey-style distraction blocker for Linux
License:        LicenseRef-TBD
URL:            https://github.com/dhaiiryar/bastion

Requires:       systemd
Requires:       nftables
Requires:       pam
BuildRequires:  systemd-rpm-macros

%if 0%{!?_bastion_prebuilt_dir:1}
Source0:        %{name}-v%{version}.tar.gz
BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  nodejs
BuildRequires:  pnpm
%endif

%description
Bastion blocks distracting websites and applications on a weekly schedule
with tamper-resistant locks, browser enforcement, and Frozen Turkey mode.

%prep
%if 0%{!?_bastion_prebuilt_dir:1}
%setup -q -n %{name}-%{version}
%endif

%build
%if 0%{!?_bastion_prebuilt_dir:1}
cargo build --release --locked
cd extension
pnpm install --frozen-lockfile
pnpm run build
cd ..
%endif

%install
rm -rf %{buildroot}

%if 0%{?_bastion_prebuilt_dir:1}
BIN_DIR="%{_bastion_prebuilt_dir}"
%else
BIN_DIR="target/release"
%endif

PKG_DIR="%{?_bastion_packaging_dir}%{!?_bastion_packaging_dir:packaging}"

for bin in bastiond bastionctl bastion-nmh bastion-gui; do
    install -D -m 0755 "${BIN_DIR}/${bin}" "%{buildroot}%{_bindir}/${bin}"
done

install -D -m 0644 "${BIN_DIR}/libpam_bastion.so" "%{buildroot}%{_libdir}/security/pam_bastion.so"
install -D -m 0644 "${PKG_DIR}/systemd/bastiond.service" "%{buildroot}%{_unitdir}/bastiond.service"
install -D -m 0644 "${PKG_DIR}/desktop/bastion.desktop" "%{buildroot}%{_datadir}/applications/bastion.desktop"
install -D -m 0644 "${PKG_DIR}/desktop/bastion.svg" "%{buildroot}%{_datadir}/icons/hicolor/scalable/apps/bastion.svg"
install -D -m 0644 "${PKG_DIR}/pam/bastion.conf" "%{buildroot}%{_docdir}/bastion/pam/bastion.conf"
install -D -m 0644 "${PKG_DIR}/nmh/com.bastion.nmh.chromium.json" "%{buildroot}%{_datadir}/bastion/nmh/com.bastion.nmh.chromium.json"
install -D -m 0644 "${PKG_DIR}/nmh/com.bastion.nmh.firefox.json" "%{buildroot}%{_datadir}/bastion/nmh/com.bastion.nmh.firefox.json"

%if 0%{!?_bastion_prebuilt_dir:1} || 0%{?_bastion_extension_dir:1}
EXT_DIR="%{?_bastion_extension_dir}%{!?_bastion_extension_dir:extension/dist}"
if [ -d "${EXT_DIR}/chrome" ] && [ -d "${EXT_DIR}/firefox" ]; then
    mkdir -p "%{buildroot}%{_datadir}/bastion/extension"
    cp -a "${EXT_DIR}/chrome" "%{buildroot}%{_datadir}/bastion/extension/chrome"
    cp -a "${EXT_DIR}/firefox" "%{buildroot}%{_datadir}/bastion/extension/firefox"
    find "%{buildroot}%{_datadir}/bastion/extension" -type d -exec chmod 0755 {} +
    find "%{buildroot}%{_datadir}/bastion/extension" -type f -exec chmod 0644 {} +
fi
%endif

%preun
if [ "$1" -eq 0 ]; then
    if [ -x /usr/bin/bastiond ] && ! /usr/bin/bastiond --check-locks; then
        echo "bastion preun: active Bastion locks prevent package removal; unlock or wait for expiry before removing." >&2
        exit 1
    fi
fi

%post
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
    systemctl enable bastiond.service || true
    if systemctl is-active --quiet bastiond.service; then
        systemctl kill --kill-who=main -s SIGTERM bastiond.service || true
    else
        systemctl start bastiond.service || true
    fi
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d /usr/share/icons/hicolor ]; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi

%postun
if [ "$1" -eq 0 ]; then
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl stop bastiond.service || true
        systemctl disable bastiond.service || true
        systemctl daemon-reload || true
    fi
elif [ "$1" -ge 1 ]; then
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
    fi
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d /usr/share/icons/hicolor ]; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi

%files
%attr(0755,root,root) %{_bindir}/bastiond
%attr(0755,root,root) %{_bindir}/bastionctl
%attr(0755,root,root) %{_bindir}/bastion-nmh
%attr(0755,root,root) %{_bindir}/bastion-gui
%attr(0644,root,root) %{_libdir}/security/pam_bastion.so
%attr(0644,root,root) %{_unitdir}/bastiond.service
%attr(0644,root,root) %{_datadir}/applications/bastion.desktop
%attr(0644,root,root) %{_datadir}/icons/hicolor/scalable/apps/bastion.svg
%dir %{_docdir}/bastion
%dir %{_docdir}/bastion/pam
%attr(0644,root,root) %{_docdir}/bastion/pam/bastion.conf
%dir %{_datadir}/bastion
%dir %{_datadir}/bastion/nmh
%attr(0644,root,root) %{_datadir}/bastion/nmh/com.bastion.nmh.chromium.json
%attr(0644,root,root) %{_datadir}/bastion/nmh/com.bastion.nmh.firefox.json
%if 0%{!?_bastion_prebuilt_dir:1} || 0%{?_bastion_extension_dir:1}
%{_datadir}/bastion/extension
%endif
