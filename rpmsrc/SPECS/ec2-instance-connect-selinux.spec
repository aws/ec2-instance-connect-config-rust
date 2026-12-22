# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# SELinux policy module for ec2-instance-connect, built from selinux/ in the
# same source tarball as the agent.

%global selinuxtype targeted
%global modulename ec2-instance-connect

Name:           ec2-instance-connect-selinux
Version:        !VERSION!
Release:        1%{?dist}
Summary:        SELinux policy module for ec2-instance-connect
License:        Apache-2.0
Source0:        ec2-instance-connect-%{version}.tar.gz
BuildArch:      noarch

BuildRequires:  make, bzip2, selinux-policy-devel, pkgconfig(systemd)
%if 0%{?rhel} == 8
BuildRequires:  git
%endif
Requires:       selinux-policy-%{selinuxtype}
# Agents before 3.0.0 need their own, broader policy, so reverting the agent
# reverts this package too.
Conflicts:      ec2-instance-connect < 3.0.0
Requires(post): selinux-policy-%{selinuxtype}
%{?selinux_requires}

%description
SELinux policy module that lets sshd run the EC2 Instance Connect agent as its
AuthorizedKeysCommand.

%prep
%autosetup -n ec2-instance-connect-%{version}

%build
make -C selinux

%install
install -D -m 0644 selinux/%{modulename}.pp.bz2 \
    %{buildroot}%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2

%pre
%selinux_relabel_pre -s %{selinuxtype}
exit 0

%post
%selinux_modules_install -s %{selinuxtype} %{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2
exit 0

%postun
if [ "$1" -eq 0 ]; then
    %selinux_modules_uninstall -s %{selinuxtype} %{modulename}
fi
exit 0

%posttrans
%selinux_relabel_post -s %{selinuxtype}
exit 0

%files
%license LICENSE NOTICE
%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2
%ghost %verify(not md5 size mode mtime) %{_sharedstatedir}/selinux/%{selinuxtype}/active/modules/200/%{modulename}

%changelog
* Mon Dec 21 2026 Amazon EC2 Instance Connect <ec2-instance-connect-open-source@amazon.com> - 3.0.0-1
- Build with the 3.0.0 agent.
