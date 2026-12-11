---
date: 2026-12-11
authors:
    - aetherinox
categories:
    - build:stable
    - changelog
    - ver:16.x
    - service:blog
    - security:pt
tags:
    - critical
    - security
description: >
    Details regarding CSF release v16.02
title: >
    Release v16.02
comments: true
---

# Release: v16.02

The **v16.02** release addresses a very important bug in LFD's **Suspicious Process** tracking. Connections to or from roughly 40% of all IPs were being ignored, and on certain servers, all connections were ignored by LFD. This meant that suspicious activity could potentially go unreported.

This bug has existed in CSF since `v12.06`.

We recommend updating to `v16.02` as soon as possible.

<!-- more -->

<br />

---

<br />

## Changelog

### <!-- md:version stable- --> 16.02 <small>Dec 11 2026</small> { id="16.02" }

- `fix(lfd)`: Process tracking ignored IPs whose hexadecimal notation starts with a letter, or with one or more zeros followed by a letter

<br />
<br />

## Details

A list of the most important changes are outlined below.

<br />

### Bug: Process Tracking Ignored IPs

A bug was recently found which causes process tracking detection to silently skip roughly 40% of all IP addresses connecting to your server.

<br />

#### About Feature

**Process Tracking** is a feature of the LFD service, which looks for programs on your server that may have been planted by an attacker, such as backdoors, spam bots, or a script that is quietly connecting to a remote server.

Every `PT_INTERVAL` seconds, LFD checks each running process. It will flag a process as suspicious IF:

- Process has been running for longer than `PT_LIMIT` seconds, AND;
- Process has an active network connection (incoming OR outgoing)

<br />

If `PT_DELETED` is enabled, LFD can also flag a processes' binary file if it has been deleted from the disk after the process started. This can happen after a software update, but can also be a sign of an attacker who is deleting their program to hide it.

<br />

When a process is flagged, LFD writes a **Suspicious Process** entry in `/var/log/lfd.log`, and sends an alert with details about the process, including network info and any open files. LFD does not kill or block the process, this is up to you to intervene.

By design, certain processes are **skipped** by LFD:

- **cPanel**: Processes owned by system accounts, other than `nobody` (eg: `mysql`)
    - You can force processes by all users to be checked by enabling `PT_ALL_USERS` within `/etc/csf/csf.conf`
    - Processes owned by the `cpanel` user, and `nobody` are always checked
- Processes owned by `root`.
- Processes listed in `/etc/csf/csf.pignore`.

<br />

<br />

#### The Bug

To see a process's network connections, LFD reads the list of open connections, which are stored by Linux in:

- `/proc/net/tcp`
- `/proc/net/tcp6`
- `/proc/net/udp`
- `/proc/net/udp6`

<br />

IPs written to the files listed above, are stored in hexadecimal notation. On most servers, the kernel stores this IP in the same byte order that the CPU uses internally. For IPv4 addresses, this means that an IPs hexadecimal value is flipped; the order of each pair is backward so that the last number comes first.

An example of the process:

| Raw IP                | Hexadecimal IP            | /proc/net/tcp (Hex reversed)  | Ignored               |
| --------------------- | ------------------------- | -------------------------     | --------------------- |
| `127.0.0.1`           | `7F000001`                | `010000F7`                    | No                    |
| `169.254.0.0`         | `A9FE0000`                | `0000FEA9`                    | Yes                   |
| `192.168.1.50`        | `C0A80132`                | `3201A8C0`                    | No                    |
| `192.168.1.200`       | `C0A801C8`                | `C801A8C0`                    | Yes                   |

<br />

Before looking at a connection, LFD skips entries with an empty address; such as `0.0.0.0`. 

In versions of CSF affected by this bug, LFD made this check in a way which incorrectly identified real IP addresses as empty. Any IP address with a hex value in `/proc/net/tcp` starting with a letter, or with zeros followed by a letter, was incorrectly seen as empty, and LFD failed to see the activity for that connection completely. This means:

- If the connecting client IP ended in `10 - 15` or `160 - 255`, the connection was skipped.
    - (Nearly 40% of all IPs).
- If your server IP ended in `10 - 15` or `160 - 255`, every connection on that IP was skipped.
- IPv4 connections to services that listen on both v4 and v6 were always skipped.

<br />

#### Affected Versions

- All versions going back to CSF `v12.06`.
- Users who have **Process Tracking** enabled.

<br />

#### Solution

- Upgrade your existing installed copy of CSF to `v16.02`.

<br />

#### Enable

Process Tracking is enabled by opening `/etc/csf/csf.conf` and setting `PT_LIMIT` to any value above `0`:

```
# Enabled
PT_LIMIT = "60"
PT_INTERVAL = "60"


# Disabled
PT_LIMIT = "60"
PT_INTERVAL = "60"
```















<br />
<br />

### Bug: Global symbol `$config_obj` requires explicit package name

Fixed a variable name mismatch in `ConfigServer/Packages.pm`. The object was declared as `$config`, but later used as `$config_obj`, so the module failed to compile. 

This affected anything that loads `ConfigServer::Packages`, such as dependency checks ran by CSF to confirm that your server meets the requirements to run CSF.

If you were affected, you would have received the error:

```shell
Global symbol "$config_obj" requires explicit package name ... at /usr/local/csf/lib/ConfigServer/Packages.pm line 49.
```

<br />

???+ note "Changes to Github Workflow (CI)"

    This issue was not detected by our automated pre-release checks (CI). We have since updated the GitHub CI workflow to catch similar issues before future releases.

<br />

---

<br />

## Full Changelog

The full changelog is available [here](../../about/changelog.md).

<br />
<br />