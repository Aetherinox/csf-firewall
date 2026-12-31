---
date: 2026-12-15
authors:
    - aetherinox
categories:
    - build:stable
    - changelog
    - ver:16.x
    - service:blog
    - security:pt
    - security:token
tags:
    - critical
    - security
links:
  - about/changelog.md
description: >
    Details regarding CSF release v16.02
title: >
    Release v16.02
comments: true
---

# Release: v16.02

The **v16.02** release fixes three security vulnerabilities, along with several long standing bugs, some of which have existed in CSF for years. Users are strongly advised to update as soon as possible.

<br />

## Security Notices

More information is available in the full blog post. However, certain details about these are not fully disclosed, in
order to give users time to update.

**Recommendation:** All users update to the latest version.

- :aetherx-axs-triangle-exclamation:{ .icon-clr-yellow .icon-sm title="Important" } [Security: Prevent exposure of restricted content](#fix-prevent-exposure-of-restricted-content)
- :aetherx-axs-triangle-exclamation:{ .icon-clr-yellow .icon-sm title="Important" } [Security: Prevent unauthorized actions in the web interface](#fix-prevent-unauthorized-actions-in-the-web-interface)
- :aetherx-axs-triangle-exclamation:{ .icon-clr-yellow .icon-sm title="Important" } [Security: Prevent LFD from blocking the wrong login IP](#fix-prevent-lfd-from-blocking-the-wrong-login-ip)

<!-- more -->

<br />

---

<br />

## Changelog

### <!-- md:version stable- --> 16.02 <small>Dec 15 2026</small> { id="16.02" }

- `feat(ui)`: Redesign **ServerCheck** security checks and reporting
- `feat(ui)`: Add **ServerCheck** shutdown confirmation
- `feat(ui)`: Add tag highlighting
- `refactor(ui)`: Use fully qualified names for package `DisplayUI.pm`
- `fix(security)`: Prevent exposure of restricted content
- `fix(security)`: Prevent unauthorized actions in the web interface
- `fix(security)`: Prevent LFD from blocking the wrong login IP
- `fix(security)`: Escape version and log values
- `fix(security)`: Sanitize log search input in web ui
- `fix(lfd)`: Process tracking ignored IPs whose hexadecimal notation starts with a letter, or with one or more zeros followed by a letter
- `fix(ui)`: Encode Cloudflare request params
- `fix(ui)`: Prevent false success if `csf.ignore` can't be opened
- `fix(ui)`: Preserve missing settings from web ui forms instead of emptying the value
- `fix(ui)`: Require valid ip or cidr for quick ignore
- `fix(ui)`: Reset the match count for each log file (`$total`)
- `fix(ui)`: Escape logs grep output
- `fix(ui)`: Tabs break `SECTION:` marker with no body panel
- `docs(ui)`: Improve docs navigation and design
- `ci(release)`: Test modules and Perl syntax before release

<br />
<br />

## Details

A list of the most important changes are outlined below.



<br /><br />

---

<br /><br />


### Feature: Redesign **ServerCheck** Security Checks

This release introduces a complete redesign of the **Server Security** interface. The updated `ServerCheck` module provides clearer results, broader security coverage, improved scoring, and more in-depth instructions for how to solve any issues listed within the security report.

<br />

<figure markdown="span">
    ![CSF › ServerCheck › Old Design](../../assets/images/blog/release-1602/servercheck-menu.png){ width="700" }
    <figcaption>CSF › Web UI › Check Server Security</figcaption>
</figure>

<br />

<figure markdown="span">
    ![CSF › ServerCheck › Old Design](../../assets/images/blog/release-1602/servercheck-redesign-old-02.png){ width="350" }
    ![CSF › ServerCheck › New Design](../../assets/images/blog/release-1602/servercheck-redesign-new-02.png){ width="350" }
    <figcaption>Server Check › Design › Header</figcaption>
</figure>


<figure markdown="span">
    ![CSF › ServerCheck › Old Design](../../assets/images/blog/release-1602/servercheck-redesign-old-01.png){ width="350" }
    ![CSF › ServerCheck › New Design](../../assets/images/blog/release-1602/servercheck-redesign-new-01.png){ width="350" }
    <figcaption>Server Check › Design › Footer</figcaption>
</figure>

<br />

- Redesigned all server security checks
- Added more than 30 new tests, including support for:
    - [Nginx Web Server](https://nginx.org/)
    - [PowerDNS](https://powerdns.com/downloads)
    - Compatibility for **[PHP](https://www.php.net/downloads.php)** `v8.6+`
    - Temp directory ownership and permissions
    - Missing server SWAP space
    - IPv6 support and configuration
    - Syslog and kernel logging configuration
    - Static IP configuration for DHCP interfaces
    - Unexpected accounts with superuser privileges
    - Mail server auth, logging, and cipher security
    - FTP anonymous access, root logins, and ciphers
    - Apache modules, headers, protocols, and version support
    - DirectAdmin login, nameserver, mail, and FTP security
    - CloudLinux CageFS, ptrace, symlink, and proc protections
- Package lifecycle system for [Apache](https://httpd.apache.org/), [Nginx Web Server](https://nginx.org/), [Perl](https://www.perl.org/get.html), and [PHP](https://www.php.net/downloads.php):
    - Detects supported, EOL, and unknown versions.
    - Shows the installed version.
    - Shows the most recently expired release.
    - Recommends the minimum supported release.
- New CSF Web Interface checks:
    - `UI_BLOCK_PRIVATE_NET`
    - `UI_RETRY`
    - `UI_CHILDREN`
    - `UI_CSRF`
- Redesigned security scoring system
- Added service restart controls with a confirmation prompt
- Removed tests for discontinued product [cPAddons])https://docs.cpanel.net/whm/cpanel/install-cpaddons-site-software/:
    - cPAddons removed from in cPanel in version 126
    - Tests removed:
        - **"Check cPAddons update email to resellers"**
        - **"Check cPAddons update email to root"**
- Added location and action tags that help users find and correct each issue
- Revised the ServerCheck security policy to reflect current security standards and upstream support lifecycles. The following protocols and packages are now flagged as **security risks**:

    - `TLS 1.1`
    - `SSLv3`
    - `PHP <= v8.1` and older
    - `Perl <= v5.38` and older
    - `Apache <= v2.2` and older
    - `Nginx <= v1.29` and older

<br />

Prior to the release of this update, CSF had the ability to notify you of optional services that may be running on your server. The web interface also gave the user the ability to shut down and disable all of these optional services by pressing a button.

In this update, the redesigned `ServerCheck` now separates detected services into two lists:

#### :aetherx-axs-block-brick-fire: **Optional Services**
:   Services that CSF can stop and disable from the admin web interface after you review and confirm the action. These services are typically unnecessary for normal server operation.

#### :aetherx-axs-block-brick-fire: **Review-only Services**
:   Services that CSF reports but never stops or disables automatically, as they may be important on some servers. Review each detected service and manually disable it only if you determine that it is unnecessary.

<br />

When you click the button to disable the optional services; a confirmation step will stop you, and confirm that you really want to perform the action. Review the list of services, and then click **Yes, Stop and Disable** to continue:

???+ quote "Shut Down Services?"

    Some optional services have been detected as running on your server.
    Typically, unnecessary services should be stopped and disabled unless
    they are explicitly required so that you can decrease your attack
    surface.

    - avahi-daemon
    - bluetooth
    - cups
    - rpcbind (manual review)

    [Yes, Stop and Disable](#){ .md-button .md-button--darkred } [Cancel](#){ .md-button .md-button--blue }

<br />

Services marked **Manual Review** can't be stopped or disabled automatically by CSF. Because these services may be required for normal operation on some servers, you must review and disable them manually when appropriate.

<figure markdown="span">
    ![CSF › ServerCheck › Shutdown Service › Step 1](../../assets/images/blog/release-1602/servercheck-restart-step-01.png){ width="350" }
    ![CSF › ServerCheck › Shutdown Service › Step 2](../../assets/images/blog/release-1602/servercheck-restart-step-02.png){ width="350" }
    <figcaption>Server Check › Services › Shutdown</figcaption>
</figure>



<br /><br />

---

<br /><br />



### Feature: Add **ServerCheck** Shutdown Confirmation

The **Server Security** page of the CSF web ui runs a series of checks for outdated software, insecure settings, and configuration problems. Running these checks does not stop or disable any services.

The report can also identify optional services and allow an administrator to stop and disable them. Previously, clicking **Disable Listed Services** performed these actions immediately.

CSF now displays a confirmation dialog so the administrator can review the affected services before continuing.

<figure markdown="span">
    ![CSF › ServerCheck › Shutdown Service › Step 1](../../assets/images/blog/release-1602/servercheck-restart-step-01.png){ width="350" }
    ![CSF › ServerCheck › Shutdown Service › Step 2](../../assets/images/blog/release-1602/servercheck-restart-step-02.png){ width="350" }
    <figcaption>Server Check › Services › Shutdown</figcaption>
</figure>



<br /><br /><br />



### Feature: Add Tag Highlighting

This new feature can be viewed by logging into the CSF admin web interface, and navigating to the **Firewall Configuration** page, where you can modify most of the settings available to CSF through the file `/etc/csf/csf.conf`

<figure markdown="span">
    ![CSF › ServerCheck › Shutdown Service › Step 1](../../assets/images/blog/release-1602/firewall-config-tag-highlights_01.png){ width="700" }
    <figcaption>Firewall Configuration › Setting › Shutdown</figcaption>
</figure>

<br />

Highlighted tags will now appear throughout the CSF configuration page to indicate important information about specific settings:

<figure markdown="span">
    ![CSF › ServerCheck › Shutdown Service › Step 1](../../assets/images/blog/release-1602/firewall-config-tag-highlights_02.png){ width="700" }
    <figcaption>Firewall Configuration › Setting › Shutdown</figcaption>
</figure>

<br />

The following is a list of the added tags:

- <!-- md:control color #1CAE65 --> `(recommended)`: The suggested value for this setting.
- <!-- md:control color #F55555 --> `(danger)`: This value may introduce a security or stability risk.
- <!-- md:control color #C18E47 --> `(warning)`: The value description contains notes that you must read.
- <!-- md:control color #7B3FA2 --> `(required)`: This setting must be configured and cannot be left empty.
- <!-- md:control color #3862B0 --> `(optional)`: This setting may be left empty or unconfigured.
- <!-- md:control color #9C9C9C --> `(default)`: The value used when no custom value is configured.


<br /><br />

---

<br /><br />



### Refactor: Use Fully Qualified Names

As part of modernizing CSF, `DisplayUI.pm` now calls functions and constants using their complete package names. This does not change how CSF works for users. It improves code consistency, and establishes coding standards across the project.

=== ":aetherx-axs-file: Old"

    ```perl title="/usr/local/csf/lib/ConfigServer/DisplayUI.pm"
    use ConfigServer::Sanitize qw( html_escape );

    my $safe = html_escape( $text );
    ```

=== ":aetherx-axs-file-pen: New"

    ```perl title="/usr/local/csf/lib/ConfigServer/DisplayUI.pm"
    use ConfigServer::Sanitize ( );

    my $safe = ConfigServer::Sanitize::html_escape( $text );
    ```



<br /><br /><br />



### Fix: Prevent exposure of restricted content

This update fixes a vulnerability in the CSF web interface which could allow a logged in user to access restricted areas of CSF's web interface. All users are advised to update.

<br />

!!! bug "Important Security Notice"

    <div class="security-severity security-severity--urgent" role="group" aria-label="Security update severity">
        <span class="security-severity__label">Priority</span>
        <strong class="security-severity__value">High</strong>
        <span class="security-severity__divider"></span>
        <span class="security-severity__label">Severity</span>
        <strong class="security-severity__score security-severity__score--3" aria-label="3 out of 5">
            <span class="security-severity-score">
                <span class="security-severity-score__current">3</span>
                <span class="security-severity-score__separator">/</span>
                <span class="security-severity-score__maximum">5</span>
            </span>
        </strong>
    </div>

    A **security vulnerability** affecting ConfigServer Security & Firewall has
    been identified and resolved in the update outlined on this page. All users
    are strongly advised to update as soon as possible to ensure their systems
    receive the required security fix.

    Technical details have been intentionally limited at this time to reduce
    the risk of exploitation while users apply the update.


<br /><br />

---

<br /><br />



### Fix: Prevent unauthorized actions in the web interface

This update fixes a vulnerability in the CSF web interface which could allow actions to be performed on behalf of a logged in administrator without their knowledge. All users are advised to update.

<br />

!!! bug "Important Security Notice"

    <div class="security-severity security-severity--urgent" role="group" aria-label="Security update severity">
        <span class="security-severity__label">Priority</span>
        <strong class="security-severity__value">Urgent</strong>
        <span class="security-severity__divider"></span>
        <span class="security-severity__label">Severity</span>
        <strong class="security-severity__score security-severity__score--4" aria-label="4 out of 5">
            <span class="security-severity-score">
                <span class="security-severity-score__current">4</span>
                <span class="security-severity-score__separator">/</span>
                <span class="security-severity-score__maximum">5</span>
            </span>
        </strong>
    </div>

    A **security vulnerability** affecting ConfigServer Security & Firewall has
    been identified and resolved in the update outlined on this page. All users
    are strongly advised to update as soon as possible to ensure their systems
    receive the required security fix.

    Technical details have been intentionally limited at this time to reduce
    the risk of exploitation while users apply the update.



<br /><br />

---

<br /><br />



### Fix: Prevent LFD from blocking the wrong login IP

This update fixes a vulnerability in LFD which could cause a failed login to be blocked using the wrong IP address. This could allow an attacker to avoid being blocked, or cause a different IP address to be blocked instead. This affects login failures detected for SSH, Webmin, Roundcube, vsftpd, and nginx. All users are advised to update.

<br />

!!! bug "Important Security Notice"

    <div class="security-severity security-severity--urgent" role="group" aria-label="Security update severity">
        <span class="security-severity__label">Priority</span>
        <strong class="security-severity__value">High</strong>
        <span class="security-severity__divider"></span>
        <span class="security-severity__label">Severity</span>
        <strong class="security-severity__score security-severity__score--3" aria-label="3 out of 5">
            <span class="security-severity-score">
                <span class="security-severity-score__current">3</span>
                <span class="security-severity-score__separator">/</span>
                <span class="security-severity-score__maximum">5</span>
            </span>
        </strong>
    </div>

    A **security vulnerability** affecting ConfigServer Security & Firewall has
    been identified and resolved in the update outlined on this page. All users
    are strongly advised to update as soon as possible to ensure their systems
    receive the required security fix.

    Technical details have been intentionally limited at this time to reduce
    the risk of exploitation while users apply the update.



<br /><br />

---

<br /><br />



### Fix: Escape Version and Log Values

This version goes back into older code of CSF, and ensure that values are now HTML escaped before being displayed in the CSF web interface, including:

- Version check responses
- Log filenames and file paths
- Log search terms and results
- Firewall log values, such as interfaces, addresses, ports, and protocols
- Cloudflare form values, including domains, targets, and rule types

This prevents filenames, log content, or user supplied values containing HTML sensitive characters from being interpreted as page markup or executable code.



<br /><br />

---

<br /><br />



### Bug: Process Tracking Ignored IPs

A bug was recently found which causes process tracking detection to silently skip roughly 40% of all IP addresses connecting to your server.

??? note "Already Disclosed"

    This is not considered a vulnerability. It cannot be used to gain access to a server; it only affects what LFD reports after an attacker already has access. The details of this bug are also already public, so disclosing them here does not put anyone at additional risk.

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

#### Bug Description

To see a process's network connections, LFD reads the list of open connections, which are stored by Linux in:

- `/proc/net/tcp`
- `/proc/net/tcp6`
- `/proc/net/udp`
- `/proc/net/udp6`

<br />

IPs written to the files listed above, are stored in hexadecimal notation. On most servers, the kernel stores this IP in the same byte order that the CPU uses internally. For IPv4 addresses, this means the hex value is stored byte-by-byte in reverse order, so the last number of the IP comes first.

An example of the process:

| Raw IP                | Hexadecimal IP            | /proc/net/tcp (Hex reversed)  | Ignored               |
| --------------------- | ------------------------- | -------------------------     | --------------------- |
| `127.0.0.1`           | `7F000001`                | `0100007F`                    | No                    |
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

=== ":aetherx-axd-toggle-on: Enabled"

    ``` ini
    PT_LIMIT = "60"
    PT_INTERVAL = "60"
    ```

=== ":aetherx-axd-toggle-off: Disabled"

    ``` ini
    PT_LIMIT = "0"
    PT_INTERVAL = "60"
    ```



<br /><br />

---

<br /><br />


### CI: Test Modules and Perl Syntax Before Release

As part of modernizing CSF, we have developed a thorough test suite for any of the modules we have re-written on this repository.

This test suite is now part of the GitHub release workflow. Before a release is published, the workflow runs the module tests and checks the Perl syntax. If any check fails, the release is stopped until the problem is corrected.

<figure markdown="span">
    ![Github › Release › CI / Workflow](../../assets/images/blog/release-1602/ci-github-tests.png){ width="700" }
    <figcaption>CSF › Release › CI / Workflow</figcaption>
</figure>

<br />

---

<br />

## Full Changelog

The full changelog is available [here](../../about/changelog.md).

<br />
<br />