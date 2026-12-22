# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# One spec for Amazon Linux, RHEL, CentOS Stream and other RPM distributions
# that ship rust-toolset. Crates are bundled from a vendor tarball (Source1),
# so the build needs no network.
#
# How sshd is pointed at the agent, by distribution:
#   Amazon Linux, RHEL 8  two lines in /etc/ssh/sshd_config, added and removed
#                         by the scriptlets, as Amazon Linux's earlier packages
#                         do. RHEL 8's sshd does not read sshd_config.d.
#   others                the drop-in sshd_config.d/60-ec2-instance-connect.conf,
#                         a configuration file of this package
# docs/packaging.md lists when the package leaves sshd unchanged.

%if 0%{?amzn} || 0%{?rhel} == 8
%global sshd_in_main_config 1
%else
%global sshd_in_main_config 0
%endif

# rpm creates sysusers.d users itself, or provides a macro that does, on every
# release except RHEL 8.
%if 0%{?rhel} == 8
%global useradd_in_pre 1
%else
%global useradd_in_pre 0
%endif

%global agent_path /opt/aws/bin/eic_run_authorized_keys
%global dropin %{_sysconfdir}/ssh/sshd_config.d/60-ec2-instance-connect.conf
# A line of sshd_config that includes the files in sshd_config.d.
%global sshd_d_include ^[[:space:]]*Include[[:space:]=]+([^[:space:]]+[[:space:]]+)*(/etc/ssh/)?sshd_config[.]d/

Name:           ec2-instance-connect
Version:        !VERSION!
Release:        1%{?dist}
Summary:        EC2 Instance Connect agent for sshd
# The agent, and the crates linked into it (LICENSE.dependencies).
License:        Apache-2.0 AND BSD-3-Clause AND ISC AND MIT
Source0:        %{name}-%{version}.tar.gz
Source1:        %{name}-%{version}-vendor.tar.xz
Source2:        %{name}.sysusers

ExclusiveArch:  x86_64 aarch64
BuildRequires:  rust-toolset
BuildRequires:  openssh-server
BuildRequires:  ca-certificates
BuildRequires:  systemd-rpm-macros

Requires:       openssh-server
Requires:       ca-certificates
%if %{useradd_in_pre}
Requires(pre):  glibc-common, shadow-utils
%else
%{?sysusers_requires_compat}
%endif
# Packages, not paths: where /usr/sbin is merged into /usr/bin, packages list
# their files under /usr/bin only.
%if %{sshd_in_main_config}
Requires(posttrans): openssh-server, openssh, grep, gawk, coreutils, diffutils, glibc-common
Requires(preun): openssh-server, openssh, grep, gawk, coreutils, diffutils
%else
Requires(post): grep, coreutils, diffutils
Requires(posttrans): openssh-server, grep, gawk
Requires(preun): grep, gawk, coreutils
Requires(postun): openssh-server, gawk
%endif
# With SELinux enforcing, sshd may not reach the metadata service without the
# policy module, and EC2 Instance Connect logins fail. Each agent version
# needs its own policy, so the two are installed, upgraded and reverted
# together; systems without the SELinux policy do not need the module.
%if 0%{?amzn} || 0%{?rhel}
Requires:       (%{name}-selinux = %{version}-%{release} if selinux-policy-targeted)
%endif

%description
EC2 Instance Connect publishes temporary SSH public keys to an instance's
metadata service. This package installs the agent that sshd runs as its
AuthorizedKeysCommand: it fetches the keys published for the user, checks that
AWS signed them for this instance, and gives sshd only the keys that pass.

%prep
%autosetup -a1
%cargo_prep -v vendor

%build
%cargo_build
%cargo_license_summary
%{cargo_license} > LICENSE.dependencies
%cargo_vendor_manifest

%install
install -D -m 0755 target/rpm/eic_run_authorized_keys %{buildroot}%{agent_path}
install -D -m 0644 %{SOURCE2} %{buildroot}%{_sysusersdir}/%{name}.conf
%if %{sshd_in_main_config} == 0
install -D -m 0600 rpmsrc/60-ec2-instance-connect.conf %{buildroot}%{dropin}
%endif

%check
export EIC_REQUIRE_SSH_KEYGEN=1
%cargo_test

%pre
# The user is declared in sysusers.d. Where rpm does not create such users
# itself, this macro does. Uninstalling leaves the user, so its ID is never
# reused for another account.
%if %{useradd_in_pre}
# The same user as the sysusers.d file declares.
/usr/bin/getent group ec2-instance-connect >/dev/null || /usr/sbin/groupadd -r ec2-instance-connect || :
/usr/bin/getent passwd ec2-instance-connect >/dev/null || \
    /usr/sbin/useradd -r -g ec2-instance-connect -d /nonexistent -s /sbin/nologin \
        -c "EC2 Instance Connect" ec2-instance-connect || :
%else
%sysusers_create_compat %{SOURCE2}
%endif
exit 0

%if %{sshd_in_main_config} == 0
%post
# On a fresh install, sshd is left to a site AuthorizedKeysCommand
# or AuthorizedKeysCommandUser: the drop-in goes while it is unchanged, and
# missingok keeps it absent on later upgrades.
if [ "$1" -eq 1 ] && [ -f %{dropin} ] && [ ! -L %{dropin} ] &&
        printf 'AuthorizedKeysCommand %s\nAuthorizedKeysCommandUser ec2-instance-connect\n' '%{agent_path} %%u %%f' |
        /usr/bin/cmp -s - %{dropin}; then
    # The user line an earlier removal kept is the package's own.
    keep=/etc/ssh/sshd_config.d/61-ec2-instance-connect-user.conf
    kept=0
    [ -f "$keep" ] && [ ! -L "$keep" ] &&
        printf 'AuthorizedKeysCommandUser ec2-instance-connect\n' | /usr/bin/cmp -s - "$keep" && kept=1
    site=
    # Drop-ins count only where sshd_config includes them.
    inc=0
    /usr/bin/grep -qiE '%{sshd_d_include}' /etc/ssh/sshd_config && inc=1
    for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
        [ "$f" != %{dropin} ] || continue
        [ "$f" = /etc/ssh/sshd_config ] || [ "$inc" = 1 ] || continue
        [ "$f" = "$keep" ] && [ "$kept" = 1 ] && continue
        /usr/bin/grep -qsiE '^[[:space:]]*AuthorizedKeysCommand(User)?[[:space:]=]' "$f" && { site=$f; break; }
    done
    # OPTIONS in the options file: its last assignment, as systemd reads it.
    if [ -z "$site" ] && /usr/bin/grep -sE '^[[:space:]]*OPTIONS[[:space:]]*=' /etc/sysconfig/sshd | /usr/bin/tail -n 1 |
            /usr/bin/grep -qi AuthorizedKeysCommand; then
        site=/etc/sysconfig/sshd
    fi
    if [ -n "$site" ]; then
        rm -f %{dropin}
        echo "ec2-instance-connect: $site sets AuthorizedKeysCommand or AuthorizedKeysCommandUser; removed %{dropin}." >&2
    elif [ "$kept" = 1 ]; then
        # The drop-in gives the user again.
        rm -f "$keep"
    fi
fi
exit 0
%endif

%posttrans
# The value an environment file sets for <name>, after "=", read as systemd
# does; empty when the file does not set it.
env_value() { # env_value <file> <name>
    /usr/bin/awk -v k="$2" '
        { sub(/^[ \t]+/, "") }
        substr($0, 1, length(k)) == k && substr($0, length(k) + 1) ~ /^[ \t]*=/ {
            v = substr($0, length(k) + 1); sub(/^[ \t]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v); q = substr(v, 1, 1)
            if (length(v) > 1 && (q == "\"" || q == "\047") && substr(v, length(v)) == q) v = substr(v, 2, length(v) - 2)
            last = "=" v
        }
        END { print last }' "$1" 2>/dev/null
}
# The options the stock sshd.service passes: $OPTIONS, and $CRYPTO_POLICY
# where its ExecStart uses it, as on RHEL 8.
launch_opts() {
    o=$(env_value /etc/sysconfig/sshd OPTIONS)
    c=
    if /usr/bin/grep -qs '^ExecStart=.*\$CRYPTO_POLICY' /usr/lib/systemd/system/sshd.service; then
        c=$(env_value /etc/crypto-policies/back-ends/opensshserver.config CRYPTO_POLICY)
        v=$(env_value /etc/sysconfig/sshd CRYPTO_POLICY)
        [ -z "$v" ] || c=$v
    fi
    printf '%s %s\n' "${o#=}" "${c#=}"
}
# Whether sshd -t passes with those options and the host's own keys.
stock_ok() {
    # shellcheck disable=SC2046
    /usr/sbin/sshd -t $(launch_opts) >/dev/null 2>&1
}
sshd_running() {
    command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sshd 2>/dev/null
}
# Reload or restart a running sshd, once it passes stock_ok.
reload_sshd() { # reload_sshd <reload|try-restart>
    sshd_running || return 0
    if stock_ok; then
        systemctl "$1" sshd || :
    else
        echo "ec2-instance-connect: sshd -t fails with the options of sshd.service; not reloading sshd." >&2
    fi
}
%if %{sshd_in_main_config} == 0
[ -f %{dropin} ] && reload_sshd reload
%else
cfg=/etc/ssh/sshd_config
cmd='AuthorizedKeysCommand %{agent_path} %%u %%f'
usr='AuthorizedKeysCommandUser ec2-instance-connect'
# sshd's test modes need a host key, which may not exist yet, as on an image
# being built. ECDSA P-256 works with and without FIPS mode.
key=
if keydir=$(/usr/bin/mktemp -d); then
    trap 'rm -rf "$keydir"' EXIT
    /usr/bin/ssh-keygen -q -t ecdsa -b 256 -N '' -f "$keydir/key" >/dev/null 2>&1 && key=$keydir/key
fi
# Whether sshd, with this configuration and the stock options, runs the agent
# as its user.
runs_ours() { # runs_ours <sshd_config>
    # shellcheck disable=SC2046
    t=$(/usr/sbin/sshd -T -f "$1" -h "$key" $(launch_opts) 2>/dev/null) &&
        printf '%s\n' "$t" | /usr/bin/grep -qxF 'authorizedkeyscommand %{agent_path} %%u %%f' &&
        printf '%s\n' "$t" | /usr/bin/grep -qxF 'authorizedkeyscommanduser ec2-instance-connect'
}
# A drop-in, or OPTIONS in the options file, that sets the command or its user.
# Drop-ins count only where sshd_config includes them, as RHEL 8's does not.
site_setting() {
    if /usr/bin/grep -qiE '%{sshd_d_include}' "$cfg"; then
        for f in /etc/ssh/sshd_config.d/*.conf; do
            /usr/bin/grep -qsiE '^[[:space:]]*AuthorizedKeysCommand(User)?[[:space:]=]' "$f" && { echo "$f"; return 0; }
        done
    fi
    f=/etc/sysconfig/sshd
    /usr/bin/grep -sE '^[[:space:]]*OPTIONS[[:space:]]*=' "$f" | /usr/bin/tail -n 1 |
        /usr/bin/grep -qi AuthorizedKeysCommand && { echo "$f"; return 0; }
    return 1
}
# As Amazon Linux's earlier packages do, any line of sshd_config that names the
# command, its user or AuthorizedKeysCommandRunAs, commented out or not, keeps
# the agent off, apart from the stock pair of placeholders. So does a setting
# of them in any spelling.
mentioned() {
    /usr/bin/awk '
        /AuthorizedKeysCommandRunAs[ \t]/ { runas = 1 }
        /^#AuthorizedKeysCommand[ \t]none$/ { pc = 1; next }
        /^#AuthorizedKeysCommandUser[ \t]nobody$/ { pu = 1; next }
        /AuthorizedKeysCommand(User|RunAs)?[ \t]/ { other = 1 }
        tolower($0) ~ /^[ \t]*authorizedkeyscommand(user|runas)?[ \t=]/ { other = 1 }
        END { exit !(other || runas || pc != pu) }' "$cfg"
}
%if 0%{?rhel} == 8
# The systemd override that the earlier RHEL 8 package wrote, byte for byte.
legacy=/usr/lib/systemd/system/sshd.service.d/ec2-instance-connect.conf
legacy_exact() {
    printf '%s\n' '[Service]' 'ExecStart=' \
        'ExecStart=/usr/sbin/sshd -D -o "AuthorizedKeysCommand %{agent_path} %%%%u %%%%f" -o "AuthorizedKeysCommandUser ec2-instance-connect" $SSHD_OPTS' |
        /usr/bin/cmp -s - "$legacy"
}
%else
legacy=
legacy_exact() { return 1; }
%endif
# A systemd file of sshd.service, other than the stock unit and that override,
# that sets ExecStart.
site_launch() {
    for f in /etc/systemd/system/sshd.service /run/systemd/system/sshd.service \
            /etc/systemd/system/sshd.service.d/*.conf /run/systemd/system/sshd.service.d/*.conf \
            /usr/lib/systemd/system/sshd.service.d/*.conf; do
        [ -f "$f" ] || continue
        [ "$f" = "$legacy" ] && legacy_exact && continue
        /usr/bin/grep -qsE '^[[:space:]]*ExecStart[[:space:]]*=' "$f" && { echo "$f"; return 0; }
    done
    return 1
}
changed=0
action=reload
if /usr/bin/grep -qxF "$cmd" "$cfg" && /usr/bin/grep -qxF "$usr" "$cfg"; then
    :
elif [ -z "$key" ]; then
    echo "ec2-instance-connect: could not make a host key to check sshd's configuration; not changing it." >&2
elif ! /usr/bin/getent passwd ec2-instance-connect >/dev/null; then
    echo "ec2-instance-connect: the ec2-instance-connect user does not exist; not changing sshd." >&2
elif site=$(site_setting); then
    echo "ec2-instance-connect: $site sets AuthorizedKeysCommand or AuthorizedKeysCommandUser; not changing sshd." >&2
elif mentioned; then
    echo "ec2-instance-connect: $cfg names AuthorizedKeysCommand, AuthorizedKeysCommandUser or AuthorizedKeysCommandRunAs; not changing it." >&2
elif launch=$(site_launch); then
    echo "ec2-instance-connect: $launch sets the ExecStart of sshd.service; not changing sshd." >&2
else
    # Settings after a Match line apply only to connections that match it, so
    # put the two lines before the first one, or at the end.
    tmp=
    if tmp=$(/usr/bin/mktemp /etc/ssh/.sshd_config.eic.XXXXXX) && cp -p "$cfg" "$tmp" &&
            /usr/bin/awk -v cmd="$cmd" -v usr="$usr" '
                !done && tolower($0) ~ /^[ \t]*match([ \t=]|$)/ { print cmd; print usr; done = 1 }
                { print }
                END { if (!done) { print cmd; print usr } }' "$cfg" > "$tmp" &&
            /usr/sbin/sshd -t -f "$tmp" -h "$key" >/dev/null 2>&1 && runs_ours "$tmp" && mv -f "$tmp" "$cfg"; then
        changed=1
        command -v restorecon >/dev/null 2>&1 && restorecon -F "$cfg" >/dev/null 2>&1
    else
        [ -z "$tmp" ] || rm -f "$tmp"
        echo "ec2-instance-connect: sshd_config with the agent's lines does not pass sshd -t or does not run the agent; not changing it." >&2
    fi
fi
%if 0%{?rhel} == 8
# With the agent in sshd_config, the earlier override goes, unless sshd's
# options would change sshd's command line, such as its port.
if legacy_exact && /usr/bin/grep -qxF "$cmd" "$cfg" && /usr/bin/grep -qxF "$usr" "$cfg"; then
    o=$(env_value /etc/sysconfig/sshd OPTIONS)
    s=$(env_value /etc/sysconfig/sshd SSHD_OPTS)
    if [ -n "${o#=}" ] || [ -n "${s#=}" ]; then
        echo "ec2-instance-connect: /etc/sysconfig/sshd sets OPTIONS or SSHD_OPTS; leaving $legacy in place." >&2
    elif [ -z "$key" ] || ! runs_ours "$cfg"; then
        echo "ec2-instance-connect: sshd would not run the agent without $legacy; leaving it in place." >&2
    elif sshd_running && ! stock_ok; then
        echo "ec2-instance-connect: sshd -t fails with the options of sshd.service; leaving $legacy in place." >&2
    else
        rm -f "$legacy"
        rmdir --ignore-fail-on-non-empty /usr/lib/systemd/system/sshd.service.d 2>/dev/null || :
        command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload >/dev/null 2>&1 || :
        changed=1
        action=try-restart
    fi
fi
%endif
[ "$changed" = 0 ] || reload_sshd "$action"
%endif
exit 0

%preun
if [ "$1" -eq 0 ]; then
    cmd='AuthorizedKeysCommand %{agent_path} %%u %%f'
    usr='AuthorizedKeysCommandUser ec2-instance-connect'
    # Site settings other than the agent's own lines, each with its file: "site"
    # for an AuthorizedKeysCommand other than none, in any block, and "user" for
    # an AuthorizedKeysCommandUser outside Match blocks, which every login gets.
    # Drop-ins count only where sshd_config includes them, as RHEL 8's does not.
    site_scan() {
        inc=0
        /usr/bin/grep -qiE '%{sshd_d_include}' /etc/ssh/sshd_config && inc=1
        for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
            [ -f "$f" ] && [ "$f" != %{dropin} ] || continue
            [ "$f" = /etc/ssh/sshd_config ] || [ "$inc" = 1 ] || continue
            # The package's own lines are in sshd_config only.
            o=0; [ "$f" = /etc/ssh/sshd_config ] && o=1
            /usr/bin/awk -v cmd="$cmd" -v usr="$usr" -v f="$f" -v o="$o" '
                { l = tolower($0) }
                l ~ /^[ \t]*match([ \t=]|$)/ { m = 1 }
                o && !m && ($0 == cmd || $0 == usr) { next }
                l ~ /^[ \t]*authorizedkeyscommanduser[ \t=]/ { if (!m) print "user\t" f; next }
                l ~ /^[ \t]*authorizedkeyscommand[ \t=]/ && l !~ /^[ \t]*authorizedkeyscommand[ \t=]+none[ \t]*$/ { print "site\t" f }' "$f"
        done
        # OPTIONS in the options file: the -o options of its last assignment,
        # as systemd reads it, spelled "Keyword=value" or "Keyword value".
        o=$(/usr/bin/grep -sE '^[[:space:]]*OPTIONS[[:space:]]*=' /etc/sysconfig/sshd | /usr/bin/tail -n 1)
        printf '%s\n' "${o#*=}" | /usr/bin/awk '{
            n = split($0, w, /[ \t"\047]+/)
            for (i = 1; i <= n; i++) {
                a = tolower(w[i])
                if (a == "-o") a = tolower(w[++i]); else if (substr(a, 1, 2) == "-o") a = substr(a, 3); else continue
                k = a; v = ""
                if ((e = index(a, "=")) > 0) { k = substr(a, 1, e - 1); v = substr(a, e + 1) }
                for (j = i; (v == "" || v == "=") && j < n; ) v = tolower(w[++j])
                sub(/^=/, "", v)
                if (k == "authorizedkeyscommanduser") print "user\t/etc/sysconfig/sshd"
                else if (k == "authorizedkeyscommand" && v != "none") print "site\t/etc/sysconfig/sshd"
            }
        }'
    }
    scan=$(site_scan)
    site=$(printf '%s\n' "$scan" | /usr/bin/awk -F '\t' '$1 == "site" { print $2; exit }')
    user=$(printf '%s\n' "$scan" | /usr/bin/awk -F '\t' '$1 == "user" { print $2; exit }')
%if %{sshd_in_main_config}
    cfg=/etc/ssh/sshd_config
    # The value an environment file sets for <name>, after "=", read as
    # systemd does; empty when the file does not set it.
    env_value() { # env_value <file> <name>
        /usr/bin/awk -v k="$2" '
            { sub(/^[ \t]+/, "") }
            substr($0, 1, length(k)) == k && substr($0, length(k) + 1) ~ /^[ \t]*=/ {
                v = substr($0, length(k) + 1); sub(/^[ \t]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v); q = substr(v, 1, 1)
                if (length(v) > 1 && (q == "\"" || q == "\047") && substr(v, length(v)) == q) v = substr(v, 2, length(v) - 2)
                last = "=" v
            }
            END { print last }' "$1" 2>/dev/null
    }
    # The options the stock sshd.service passes: $OPTIONS, and $CRYPTO_POLICY
    # where its ExecStart uses it, as on RHEL 8.
    launch_opts() {
        o=$(env_value /etc/sysconfig/sshd OPTIONS)
        c=
        if /usr/bin/grep -qs '^ExecStart=.*\$CRYPTO_POLICY' /usr/lib/systemd/system/sshd.service; then
            c=$(env_value /etc/crypto-policies/back-ends/opensshserver.config CRYPTO_POLICY)
            v=$(env_value /etc/sysconfig/sshd CRYPTO_POLICY)
            [ -z "$v" ] || c=$v
        fi
        printf '%s %s\n' "${o#=}" "${c#=}"
    }
    changed=0
    action=reload
    key=
    if keydir=$(/usr/bin/mktemp -d); then
        trap 'rm -rf "$keydir"' EXIT
        /usr/bin/ssh-keygen -q -t ecdsa -b 256 -N '' -f "$keydir/key" >/dev/null 2>&1 && key=$keydir/key
    fi
    # Whether sshd -t passes with the stock options: with the host's own keys
    # while sshd runs, else with the temporary one.
    stock_ok() {
        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sshd 2>/dev/null; then
            # shellcheck disable=SC2046
            /usr/sbin/sshd -t $(launch_opts) >/dev/null 2>&1
        else
            # shellcheck disable=SC2046
            /usr/sbin/sshd -t ${key:+-h "$key"} $(launch_opts) >/dev/null 2>&1
        fi
    }
    # The agent's command goes, and with it its user, unless a site command
    # has no user that every login gets. Both stay unless sshd -t passes.
    keep_usr=0
    [ -n "$site" ] && [ -z "$user" ] && keep_usr=1
    # Whether sshd_config has this line before its first Match.
    own() { # own <line>
        /usr/bin/awk -v l="$1" 'tolower($0) ~ /^[ \t]*match([ \t=]|$)/ { exit } $0 == l { f = 1; exit } END { exit !f }' "$cfg"
    }
    if own "$cmd"; then
        tmp=
        # shellcheck disable=SC2046
        if [ -n "$key" ] && tmp=$(/usr/bin/mktemp /etc/ssh/.sshd_config.eic.XXXXXX) && cp -p "$cfg" "$tmp" &&
                /usr/bin/awk -v cmd="$cmd" -v usr="$usr" -v k="$keep_usr" '
                    tolower($0) ~ /^[ \t]*match([ \t=]|$)/ { m = 1 }
                    !m && $0 == cmd { next }
                    !m && $0 == usr && !k { next }
                    { print }' "$cfg" > "$tmp" &&
                /usr/sbin/sshd -t -f "$tmp" -h "$key" $(launch_opts) >/dev/null 2>&1 && mv -f "$tmp" "$cfg"; then
            changed=1
            command -v restorecon >/dev/null 2>&1 && restorecon -F "$cfg" >/dev/null 2>&1
            [ "$keep_usr" = 0 ] || echo "ec2-instance-connect: the AuthorizedKeysCommand in $site has no user of its own; kept the agent's user in $cfg." >&2
        else
            [ -z "$tmp" ] || rm -f "$tmp"
            echo "ec2-instance-connect: sshd_config does not pass sshd -t without the agent's lines; leaving them in place." >&2
        fi
    fi
%if 0%{?rhel} == 8
    # The override that the earlier RHEL 8 package wrote, if it is still in
    # place, goes too, unless sshd's options would change sshd's command line,
    # or sshd would not start without it.
    legacy=/usr/lib/systemd/system/sshd.service.d/ec2-instance-connect.conf
    if printf '%s\n' '[Service]' 'ExecStart=' \
            'ExecStart=/usr/sbin/sshd -D -o "AuthorizedKeysCommand %{agent_path} %%%%u %%%%f" -o "AuthorizedKeysCommandUser ec2-instance-connect" $SSHD_OPTS' |
            /usr/bin/cmp -s - "$legacy"; then
        o=$(env_value /etc/sysconfig/sshd OPTIONS)
        s=$(env_value /etc/sysconfig/sshd SSHD_OPTS)
        if [ -n "${o#=}" ] || [ -n "${s#=}" ]; then
            echo "ec2-instance-connect: /etc/sysconfig/sshd sets OPTIONS or SSHD_OPTS; leaving $legacy in place." >&2
        elif ! stock_ok; then
            echo "ec2-instance-connect: sshd -t fails with the options of sshd.service; leaving $legacy in place." >&2
        else
            rm -f "$legacy"
            rmdir --ignore-fail-on-non-empty /usr/lib/systemd/system/sshd.service.d 2>/dev/null || :
            command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload >/dev/null 2>&1 || :
            changed=1
            action=try-restart
        fi
    fi
%endif
    if [ "$changed" = 1 ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sshd 2>/dev/null; then
        # shellcheck disable=SC2046
        if /usr/sbin/sshd -t $(launch_opts) >/dev/null 2>&1; then
            systemctl "$action" sshd || :
        else
            echo "ec2-instance-connect: sshd -t fails with the options of sshd.service; not reloading sshd." >&2
        fi
    fi
%else
    # A site AuthorizedKeysCommand with no user of its own runs as the agent's
    # user, and sshd does not start without one, so keep that line in a file
    # of its own.
    keep=/etc/ssh/sshd_config.d/61-ec2-instance-connect-user.conf
    if /usr/bin/grep -qsiE '^[[:space:]]*AuthorizedKeysCommandUser[[:space:]=]+ec2-instance-connect[[:space:]]*$' %{dropin}; then
        if [ -n "$site" ] && [ -z "$user" ] && [ ! -e "$keep" ] && [ ! -L "$keep" ] &&
                printf 'AuthorizedKeysCommandUser ec2-instance-connect\n' > "$keep" && chmod 0600 "$keep"; then
            command -v restorecon >/dev/null 2>&1 && restorecon -F "$keep" >/dev/null 2>&1
            echo "ec2-instance-connect: the AuthorizedKeysCommand in $site has no user of its own; kept the agent's user in $keep." >&2
        fi
    fi
%endif
fi
exit 0

%if %{sshd_in_main_config} == 0
%postun
# With the drop-in gone, reload a running sshd once sshd -t passes with the
# options the stock sshd.service passes. From RHEL 9 on, that is only $OPTIONS.
if [ "$1" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sshd 2>/dev/null; then
    o=$(/usr/bin/awk '
        { sub(/^[ \t]+/, "") }
        substr($0, 1, 7) == "OPTIONS" && substr($0, 8) ~ /^[ \t]*=/ {
            v = substr($0, 8); sub(/^[ \t]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v); q = substr(v, 1, 1)
            if (length(v) > 1 && (q == "\"" || q == "\047") && substr(v, length(v)) == q) v = substr(v, 2, length(v) - 2)
            last = v
        }
        END { print last }' /etc/sysconfig/sshd 2>/dev/null)
    # shellcheck disable=SC2086
    if /usr/sbin/sshd -t $o >/dev/null 2>&1; then
        systemctl reload sshd || :
    else
        echo "ec2-instance-connect: sshd -t fails with the options of sshd.service; not reloading sshd." >&2
    fi
fi
exit 0
%endif

%files
%license LICENSE NOTICE LICENSE.dependencies cargo-vendor.txt THIRD-PARTY-LICENSES
%doc README.md docs
%dir /opt/aws
%dir /opt/aws/bin
%{agent_path}
%{_sysusersdir}/%{name}.conf
%if %{sshd_in_main_config} == 0
%config(noreplace,missingok) %attr(0600,root,root) %{dropin}
%endif

%changelog
* Mon Dec 21 2026 Amazon EC2 Instance Connect <ec2-instance-connect-open-source@amazon.com> - 3.0.0-1
- Rewrite the agent in Rust.
