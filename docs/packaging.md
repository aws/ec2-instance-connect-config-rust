# Packages

This guide says what each package changes on a host, when its install stops or leaves `sshd`
unchanged, and how to turn the agent off or remove it. The [README](../README.md#installing) has the
install commands and the steps to take first.

Each package builds from the two tarballs that `bin/make_sources.sh` writes, and the SELinux policy
RPM from the source tarball alone; see [Building](../README.md#building).

## RPM packages

`bin/make_rpm.sh` and `bin/make_selinux_rpm.sh` build the agent and SELinux policy RPMs from the
two tarballs, in the build hosts under `docker/`.

The agent RPM points `sshd` at the agent. On Amazon Linux and RHEL 8 it adds two lines to
`/etc/ssh/sshd_config`. On RHEL 9 and later and CentOS Stream it installs
`/etc/ssh/sshd_config.d/60-ec2-instance-connect.conf`; edit that file to change or turn off the
agent.

The install leaves `sshd` unchanged, and prints why, when `sshd`'s configuration or `OPTIONS` in
`/etc/sysconfig/sshd` already sets `AuthorizedKeysCommand` or `AuthorizedKeysCommandUser`. On
Amazon Linux and RHEL 8 it also leaves `sshd` unchanged when `sshd_config` has a commented-out
`AuthorizedKeysCommand` line other than the stock placeholder, or when a systemd override sets the
`ExecStart` of `sshd.service`.

Before removing the package, give any site `AuthorizedKeysCommand` its own
`AuthorizedKeysCommandUser`. Otherwise removal keeps the agent's user for it, and on Amazon Linux
and RHEL 8 a later install then leaves `sshd` unchanged.

Before upgrading from the earlier packages on RHEL 9 and 10 and CentOS Stream, run `sudo sshd -t`
with any options that `OPTIONS` in `/etc/sysconfig/sshd` sets, and fix any error it reports. Those
packages restart `sshd` during the upgrade without checking it.

## Debian package

`bin/make_deb.sh` builds the package for Ubuntu 22.04, 24.04 and 26.04 from the two tarballs, in
the build host under `docker/ubuntu`.

The package supports stock Ubuntu 22.04, 24.04 and 26.04 on `amd64` and `arm64`, with
`ssh.service` or the stock `ssh.socket` activation, and the upgrade from the earlier package in
Ubuntu's archive with its stock override. Custom `sshd` and systemd setups are not supported:
options that `ssh.service` passes on `sshd`'s command line, from `SSHD_OPTS` in `/etc/default/ssh`
or a drop-in of the unit, win over the drop-in, and the package does not read them.

The package ships the `sshd` drop-in `/etc/ssh/sshd_config.d/60-ec2-instance-connect.conf`. `sshd`
reads it through the `Include` of `/etc/ssh/sshd_config.d/*.conf` in Ubuntu's `sshd_config`, and
`sudo sshd -T` then shows:

```
authorizedkeyscommand /usr/share/ec2-instance-connect/eic_run_authorized_keys %u %f
authorizedkeyscommanduser ec2-instance-connect
```

A running `sshd` uses them once it restarts. With systemd running, a fresh install, an install
after purge and an upgrade from the earlier package ask for one restart, with
`deb-systemd-invoke try-restart ssh.service`, so a `policy-rc.d` can deny it. They ask only when
`systemctl daemon-reload` succeeds, `sshd -T` shows the two lines above,
`/etc/ssh/sshd_not_to_be_run` is absent and `sshd -t` passes with the host's keys. Otherwise the
install says why and finishes without the restart. Without systemd running, as in an image being
built, the install restarts nothing. Like any restart of `sshd`, such as the one the
`openssh-server` package makes on its upgrades, it applies everything `sshd` reads, including edits
that `sshd` has not loaded yet.

The install stops before dpkg unpacks anything when:

- The `ec2-instance-connect` account does not have a UID from 1 to 999 and exactly one non-root
  group, its own or `nogroup`, as `adduser --system` makes it.
- A line that is not a comment, in `sshd_config`, a drop-in in `/etc/ssh/sshd_config.d` or another
  file that `sshd` reads, names `AuthorizedKeysCommand`, `AuthorizedKeysCommandUser` or
  `AuthorizedKeysCommandRunAs`, in any block. The install names the file and line to inspect. It
  checks this when the drop-in first goes in, on a fresh install, an install after purge and an
  upgrade from the earlier packages.
- `sshd -T` fails at that check, as on an error in `sshd`'s configuration. The install prints
  `sshd`'s error, and still names a file with such a line.
- On an upgrade from the earlier packages, their override
  `/lib/systemd/system/ssh.service.d/ec2-instance-connect.conf` has edits or was deleted, since the
  upgrade would drop the edits or turn the agent back on.
- On an upgrade from the earlier packages, the package cannot verify the stock `Include` of
  `/etc/ssh/sshd_config.d/*.conf` in `sshd`'s log. The stock and the relative spelling count.
  Another spelling stops the upgrade, even one that would read the drop-in.

So the install does not change an `AuthorizedKeysCommand` or `AuthorizedKeysCommandUser` that you
set: it stops instead.

The drop-in is a configuration file: dpkg keeps your edits, and keeps it deleted if you delete it.
To turn the agent off, delete it: `sshd` stops running the agent once it restarts. Removal keeps
the drop-in and takes the agent away, so EC2 Instance Connect logins fail while other logins work.
An install after removal keeps the drop-in as it was. Purge deletes the drop-in and leaves the
`ec2-instance-connect` account as it is, so its ID is not given to another account. Neither removal
nor purge restarts `sshd`.

Before upgrading from the earlier packages, if a drop-in of yours for `ssh.service` runs
`eic_curl_authorized_keys` or `eic_parse_authorized_keys`, which this package drops, change it to
run `/usr/share/ec2-instance-connect/eic_run_authorized_keys %%u %%f`, as systemd reads `%%` as
`%`.

## macOS package

`bin/make_pkg.sh` builds the installer package from the two tarballs, on a Mac with the Xcode
Command Line Tools and rustup with both targets added, as [Building](../README.md#building) shows.
The agent in it is a universal binary. To distribute it, set both `CODESIGN_IDENTITY` and
`INSTALLER_IDENTITY` to Developer ID Application and Installer identities, so the agent and the
package are signed, then notarize the package.

The package supports the stock `sshd` of the EC2 macOS AMIs, macOS 15, 26 and 27, on the startup
volume. Install it with `sudo installer -pkg <package> -target /`, also over the earlier package
that the AMIs ship. The `ec2-instance-connect` Homebrew cask installs it from cask version 3.0.0
on; an earlier cask version installs the earlier package. Custom `sshd` setups are not supported.

It installs the agent at `/opt/aws/bin/eic_run_authorized_keys`, under the receipt
`com.amazon.ec2-instance-connect.pkg`, and the drop-in
`/etc/ssh/sshd_config.d/60-ec2-instance-connect.conf`. On macOS 15, `sudo sshd -G` prints the lines
below with lowercase keywords. On macOS 26 and later, it prints the same lines with mixed-case
keywords such as `AuthorizedKeysCommand`.

```
authorizedkeyscommand /opt/aws/bin/eic_run_authorized_keys %u %f
authorizedkeyscommanduser ec2-instance-connect
```

The drop-in applies from the next login, and nothing is restarted. The agent runs as the hidden
system user `ec2-instance-connect`, with the primary group `nobody` and no shell. A direct `.pkg`
install over the earlier package keeps that package's user ID 1001 and changes its primary group
from `staff` to `nobody`.

The install stops before the payload when the target is not the startup volume, or when an existing
`ec2-instance-connect` user is neither this package's nor the earlier package's, is in the `admin`
or `wheel` group, or is listed by a local group.

The install leaves `sshd` unchanged, and says why, when `sshd_config` or a file in
`/etc/ssh/sshd_config.d` already sets `AuthorizedKeysCommand` or `AuthorizedKeysCommandUser`
(when it would write the drop-in, it names the file and line), when another file is at the
drop-in's path, or when `sshd` would not run the agent.

A `brew upgrade` from the earlier package first runs its cask's uninstall steps, which delete the
`ec2-instance-connect` user and the drop-in, even an edited one. The new install then creates the
user with a new user ID and writes the drop-in again. Before upgrading, save any edits to the
drop-in, and give any site `AuthorizedKeysCommand` its own `AuthorizedKeysCommandUser`: if a
global `AuthorizedKeysCommand` loses its user setting, `sshd` rejects the configuration and new SSH
connections fail. After upgrading, check `sudo sshd -G`: a site
`AuthorizedKeysCommandUser` line then leaves the agent off.

To turn the agent off, comment out the drop-in's `AuthorizedKeysCommand` line, and keep its
`AuthorizedKeysCommandUser` line, which a site command may use: a later install keeps an edited
drop-in, but writes a deleted one again.

To remove the package, run `sudo /opt/aws/bin/ec2-instance-connect-uninstall`. Use
`brew uninstall --cask ec2-instance-connect` only when Homebrew installed this release: the earlier
cask's uninstall steps delete the drop-in, even an edited one, and the user. The helper deletes the
package's drop-in, the agent, its documents, the receipt and itself, and keeps the
`ec2-instance-connect` user and an edited drop-in. It stops without changing anything when a site
`AuthorizedKeysCommand` may run as the drop-in's user: give that command its own
`AuthorizedKeysCommandUser`, delete the drop-in, then run the helper again.
