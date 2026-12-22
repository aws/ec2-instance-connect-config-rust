# EC2 Instance Connect Agent

This package contains the on-instance agent that enables
[Amazon EC2 Instance Connect](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-linux-inst-eic.html).

EC2 Instance Connect provides a simple and secure way to connect to your instances using SSH. With
EC2 Instance Connect, you use AWS Identity and Access Management (IAM) policies and principals to
control SSH access to your instances, removing the need to share and manage SSH keys. When you connect,
the EC2 Instance Connect API pushes a one-time-use SSH public key to the instance metadata, where it
remains for 60 seconds. This agent, installed on the instance, retrieves that key and makes it available
to the SSH daemon.

It is a Rust reimplementation of the shell scripts in
[aws-ec2-instance-connect-config](https://github.com/aws/aws-ec2-instance-connect-config), and
replaces their external tool invocations with a single binary. Most of its log messages match the
scripts. It also logs messages where the scripts log nothing, for example:

- Metadata service and certificate verification failures log a message. The scripts exit without
  one on most of these paths.
- When the active keys request returns a status other than 200 or 404, the agent exits 0, as the
  scripts do, and logs the status. A redirect, or a reply the agent rejects, such as a compressed
  one, exits 255 instead.

## Status

Version 3.0.0 is the first release of this agent. It replaces the shell scripts in
[aws-ec2-instance-connect-config](https://github.com/aws/aws-ec2-instance-connect-config) and the
earlier `ec2-instance-connect` packages on the platforms below.

## Supported platforms

| Operating system | Releases | Architectures | Package |
|---|---|---|---|
| Amazon Linux | 2023, 2027 | `x86_64`, `aarch64` | RPM |
| Red Hat Enterprise Linux | 8, 9, 10 | `x86_64`, `aarch64` | RPM |
| CentOS Stream | 9, 10 | `x86_64`, `aarch64` | RPM |
| Ubuntu | 22.04, 24.04, 26.04 | `amd64`, `arm64` | DEB |
| macOS, on the EC2 macOS AMIs | 15 | `arm64`, `x86_64` | PKG, universal binary |
| macOS, on the EC2 macOS AMIs | 26, 27 | `arm64` | PKG, universal binary |

Other platforms, Windows included, are not supported.

## Installing

This repository publishes no binary packages. Build the package for your platform, as described
under [Building](#building).

Read your platform's section of [docs/packaging.md](docs/packaging.md) first, and take these steps
before you install, upgrade or remove a package:

- Keep your SSH session open until a new login works. To check that an install or upgrade turned
  EC2 Instance Connect on, make that login with a newly pushed key that is not in
  `authorized_keys`: a key that is there logs in whether or not `sshd` runs the agent.
- **RHEL 9 and 10 and CentOS Stream, upgrading from the earlier packages:** run `sudo sshd -t`
  with any options that `OPTIONS` in `/etc/sysconfig/sshd` sets, and fix any error it reports.
  Those packages restart `sshd` during the upgrade without checking it.
- **Ubuntu:** the install can restart `ssh.service`, which applies everything `sshd` reads,
  including edits that `sshd` has not loaded yet. Before upgrading from the earlier packages, change
  any drop-in of yours for `ssh.service` that runs `eic_curl_authorized_keys` or
  `eic_parse_authorized_keys`, which this package drops.
- **macOS, `brew upgrade` from the earlier package:** save any edits to the drop-in, and give any
  site `AuthorizedKeysCommand` its own `AuthorizedKeysCommandUser`. The earlier cask's uninstall
  steps delete the drop-in and the `ec2-instance-connect` user, and `sshd` rejects a global
  `AuthorizedKeysCommand` that has lost its user setting, so new SSH connections fail.
- **Removing the RPM or the PKG:** give any site `AuthorizedKeysCommand` its own
  `AuthorizedKeysCommandUser` first.

Then install the package:

| Platform | Command |
|---|---|
| Amazon Linux, RHEL, CentOS Stream | `sudo dnf install <agent RPM> <SELinux policy RPM>` |
| The same, without `selinux-policy-targeted` | `sudo dnf install <agent RPM>` |
| Ubuntu | `sudo apt-get install ./ec2-instance-connect_<version>_<architecture>.deb` |
| macOS | `sudo installer -pkg ec2-instance-connect-<version>.pkg -target /` |

`rpm -q selinux-policy-targeted` shows whether that policy is installed. The agent RPM needs the
matching SELinux policy RPM only where it is.

A finished install does not show that `sshd` runs the agent. When `sshd` already sets an
`AuthorizedKeysCommand`, for example, the RPM and the PKG finish, leave `sshd` unchanged and say
why. The Ubuntu package stops instead, before dpkg unpacks anything, when it finds that setting as
its drop-in first goes in: on a fresh install, an install after purge and an upgrade from the
earlier packages.

An AMI or an operating system's repository may already provide `ec2-instance-connect`; the
[Amazon EC2 User Guide](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-connect-set-up.html)
lists which do. A version before 3.0.0 is an earlier agent, not this one.

## AuthorizedKeysCommand

`sshd` invokes the agent as its `AuthorizedKeysCommand` on each SSH login attempt, passing the
username and the fingerprint of the key the client offered. The agent:

1. Verifies that it is running on an EC2 instance: on Linux, from the hypervisor UUID or the board
   asset tag. macOS has neither, so it relies on the checks below.
2. Retrieves the signing certificate, its revocation information, and the keys pushed for the user
   from the EC2 instance metadata service.
3. Verifies the certificate and each key.
4. Returns only the keys that pass every check and match the offered fingerprint.

If any step cannot complete within five seconds, the agent exits 124 so that it never blocks the SSH
daemon. `sshd` accepts no key from a timed-out invocation and continues with its other configured
authentication methods.

The agent needs both arguments, so the `AuthorizedKeysCommand` line must end in `%u %f`. With only
`%u`, the agent exits 1 and returns no keys. `%f` must be a SHA-256 fingerprint, the OpenSSH default
(`FingerprintHash sha256`). A `-verbose` first argument is for running the agent by hand: it sends
every message, the audit line included, to standard error instead of the system log.

### Certificate validation

The core idea behind EC2 Instance Connect is that every key vended has been trusted by AWS. This is
verified by checking each key's signature and vetting the signing certificate used.

The signing certificate goes through a verification flow that checks:

- The certificate identifies the EC2 Instance Connect service for this instance's region.
- The certificate trust chain can be verified up through a certificate authority trusted by the
  operating system.
- The entire certificate chain is valid; that is, none of the certificates have been revoked.

The revocation check does not query certificate authorities at login time, which would add a network
call to every SSH connection. Instead, signed revocation responses (OCSP staples) are provided through
the instance metadata service and verified locally.

### Key processing

Each key is presented together with metadata identifying its expiry, the target instance, the IAM
caller, and the request, followed by a signature over the whole record.

Once this data has been loaded, the following checks are run:

- Has the expiration timestamp passed?
- Is the instance ID correct?
- Is the OS user correct, if the key names one?
- Does the signature match the provided data?
- Does this key match the fingerprint provided by `sshd`?

The signature is expected to cover the entire key record, all metadata plus the SSH key, and to have
been generated by the EC2 Instance Connect service, which is verified using the vetted signing
certificate.

If all of these checks pass, the key is presented to the SSH daemon. Otherwise, it is ignored and the
next key is processed.

Each key is logged for auditing before it is given to the SSH daemon: to the `authpriv` syslog
facility on Linux, and to the unified log on macOS.

## Building

A stock Rust toolchain is all that is required; no C code is compiled. Cargo still needs the
system's C linker: `gcc` or `clang` on Linux, and the Xcode Command Line Tools on macOS. The minimum
Rust version is the `rust-version` in `Cargo.toml`.

```
cargo build --locked --release
```

On Linux the binary links the system's glibc. It runs on the glibc version it was built against or a
later one, so build it on the oldest release it must run on.

macOS binaries must be built on Apple hardware. Build both architectures and join them into one
universal binary:

```
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo build --locked --release --target aarch64-apple-darwin
cargo build --locked --release --target x86_64-apple-darwin
lipo -create -output eic_run_authorized_keys \
    target/aarch64-apple-darwin/release/eic_run_authorized_keys \
    target/x86_64-apple-darwin/release/eic_run_authorized_keys
```

`bin/make_sources.sh <output directory>` writes a source tarball and a vendor tarball with every
crate in `Cargo.lock`. Run it in a Git checkout at the release to build: it archives the commit
at `HEAD`, so it fails in an extracted source archive. It needs network access, GNU tar and
`cargo-about` (`cargo install --locked --features cli cargo-about@0.9.3`). To build from the
tarballs without network access, set `version` to their version, then, in the directory that holds
them, extract both and point Cargo at the vendored crates:

```
version=3.0.0
tar -xzf "ec2-instance-connect-${version}.tar.gz"
cd "ec2-instance-connect-${version}"
tar -xJf "../ec2-instance-connect-${version}-vendor.tar.xz"
cargo build --locked --offline --release \
    --config 'source.crates-io.replace-with="vendored-sources"' \
    --config 'source.vendored-sources.directory="vendor"'
```

### Packages

Each package builds from those two tarballs; the SELinux policy RPM needs only the source tarball.
Each build script takes the directory that holds them as its argument, and writes its packages
there:

| Package | Build script | Build host |
|---|---|---|
| Agent RPM | `bin/make_rpm.sh` | `docker/amazonlinux`, `docker/rhel` |
| SELinux policy RPM | `bin/make_selinux_rpm.sh` | `docker/selinux`; for RHEL, a RHEL host |
| DEB | `bin/make_deb.sh` | `docker/ubuntu` |
| PKG | `bin/make_pkg.sh` | A Mac with the Xcode Command Line Tools and rustup |

RHEL's Universal Base Image does not carry `selinux-policy-devel`, so build RHEL's policy RPM on a
RHEL host of the same release.

For example, to build the DEB, write the tarballs from the top of the checkout, then run the build
script on the Ubuntu build host, with the checkout available there:

```
bin/make_sources.sh out
bin/make_deb.sh out
```

[docs/packaging.md](docs/packaging.md) says what each package changes on a host, when its install
stops or leaves `sshd` unchanged, and how to turn the agent off or remove it.

## Testing

```
cargo test --locked
scripts/check.sh
```

`scripts/check.sh` runs the checks of the CI `lint`, `test`, `advisories` and `coverage` jobs:
formatting, lints, unit tests, dependency advisories and coverage. It also fails on an advisory
suppression past its review date, and runs a release build with a fresh `CARGO_HOME`.

The CI `secrets` job scans every commit with a pinned `gitleaks` release.

The CI `msrv` job runs the unit tests with the minimum Rust version, the one the DEB package
builds with.

The CI `fuzz` job checks that the fuzz targets in `fuzz/` are formatted and type-check, without
running them. The type-check starts from `Cargo.lock`, so Cargo keeps the agent's locked crate
versions where it can. To run its checks:

```
cargo fmt --manifest-path fuzz/Cargo.toml --check
cp Cargo.lock fuzz/Cargo.lock
RUSTFLAGS='-D warnings' cargo check --manifest-path fuzz/Cargo.toml
```

End-to-end testing requires running the agent on an actual EC2 instance.

## Getting help

For questions about using EC2 Instance Connect, see the
[Amazon EC2 User Guide](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-linux-inst-eic.html).

For bugs or feature requests in this agent, open a GitHub issue. Please do not open a public issue for
a suspected security vulnerability; see below.

## Security

If you discover a potential security issue in this project, please notify AWS Security through the
[vulnerability reporting page](https://aws.amazon.com/security/vulnerability-reporting/). Please do
not create a public GitHub issue.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute. This project has adopted the
[Amazon Open Source Code of Conduct](CODE_OF_CONDUCT.md).

## License

This project is licensed under the Apache 2.0 License. See [LICENSE](LICENSE).

`bin/make_sources.sh` writes `THIRD-PARTY-LICENSES`, the licenses of the vendored crates, into the
vendor tarball, and the agent RPM, DEB and PKG install it.
