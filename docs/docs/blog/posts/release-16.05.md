---
date: 2026-12-31
authors:
    - aetherinox
categories:
    - build:stable
    - changelog
    - ver:16.x
    - component:install
    - component:lfd
    - component:urlget
    - 3p:dovecot
tags:
    - critical
    - security
    - install
links:
  - about/changelog.md
description: >
    Details regarding CSF release v16.05
title: >
    Release v16.05
comments: true
---

# Release: v16.05

The **v16.05** release fixes an important bug introduced in `v16.02`, when we changed how CSF runs curl and wget.
In certain circumstances, LFD could not read the exit code from curl or wget, which resulted in lfd treating
successful downloads as failed. This could stop blocklists, country lists, and global lists from updating on the server.

This issue affects servers with `URLGET = "3"`, or servers where LFD falls back to curl or wget.

This release also includes important security fixes. We recommend that all users update, especially if you give other 
people access to the CSF web interface.

We have also added support for the environment variable `NO_COLOR`, so that color codes are not included in email alerts.

<br />

## Security Notices

More information is available in the full blog post. However, certain details about these are not fully disclosed, in
order to give users time to update.

**Recommendation:** All users update to the latest version.

- :aetherx-axs-triangle-exclamation:{ .icon-clr-yellow .icon-sm title="Important" } [Fix: Security Vulnerability in `csf.conf` Settings](#fix-security-vulnerability-in-csfconf-settings)

<!-- more -->

<br /><br />

---

<br /><br />

## Changelog

### <!-- md:version stable- --> 16.05 <small>Dec 31 2026</small> { id="16.05" }

- `feat(get.sh)`: new script `get.sh`; download / install csf from one script 
    - Download & install using:
        - `bash <(curl -fsSL https://get.configserver.dev)`
        - `bash <(wget -qO- https://get.configserver.dev)`
- `feat(extras)`: add script `dns-whitelist.sh`, allow whitelisted IPs access to DNS / Pihole server (Docker support)
    - Download at: [dns-whitelist.sh](https://github.com/Aetherinox/csf-firewall/blob/main/extras/scripts/dns-whitelist.sh)
- `feat(package)`: add package `Colors`
- `feat(package)`: add support for `NO_COLOR` env var for all output by csf/lfd <!-- md:github issue-157 right -->
- `feat(install)`: add support for `NO_COLOR` env var in csf installer, can exclude color codes in output <!-- md:github issue-157 right -->
- `feat(lfd)`: detect more failed **Dovecot** logins from all versions
- `feat(csf)`: add rollback feature; new setting `ROLLBACK_ENABLE`, restore last working firewall rules if restart fails
- `feat(csf)`: log all ssh actions to `/var/log/lfd.log`
- `feat(conf)`: validate and log bad settings defined in `/etc/csf/csf.conf`
- `fix(security)`: run firewall commands in csf/lfd without shell <!-- md:version bug-9.xx right -->
- `fix(security)`: security vulnerability in `csf.conf` settings <!-- md:version bug-9.xx right -->
- `fix(urlget)`: read correct exit code from curl / wget in lfd, good queries no longer report as failed <!-- md:version bug-16.02 right -->
- `fix(alerts)`: prevent color codes in alerts, emails, logs
- `fix(csf)`: stop comments from changing temp rules <!-- md:version bug-12.xx right --> <!-- md:github issue-166 right -->
- `fix(csget)`: run `GET` downloads without shell, prevent quotes in `SPONSOR_LICENSE` running commands as root
- `fix(csget)`: url encode `SPONSOR_LICENSE`, special characters in license can't break insiders update checks
- `fix(csget)`: stop `csget` from crashing if bad version file downloaded; stop comparing `cxs`/`cmm` versions against csf
- `fix(csget)`: write download errors to `.error` files; previously left empty, tells why update check failed
- `fix(csget)`: remove large gap in terminal output when color output disabled
- `fix(displayui)`: ignore blank logfile lines shown on csf web ui page "**View Iptables Log**" <!-- md:version bug-12.xx right -->
- `fix(displayui)`: show date/time on "**View Iptables Log**" page <!-- md:version bug-14.xx right -->
- `fix(displayui)`: support newer date/time log format `2026-12-21T14:07:36` <!-- md:version bug-12.xx right -->
- `fix(sanity)`: support Windows line endings in `sanity.txt`
- `fix(sanity)`: sanity check detected incorrect "out of range" values in `csf.conf`
- `fix(sanity)`: reject text in number only settings, use default value instead
- `fix(resellers)`: resellers can only allow, deny, unblock single IPs; restrict blocking massive ranges (eg: `1.0.0.0/1`)
- `fix(lookupip)`: show hostnames for IPv6 addresses without needing `Socket6` on servers where CSF can't use `host` cmd
- `fix(lfd)`: use real IP when Dovecot username has fake `rip=`; prevent attackers from getting someone else's IP blocked
- `fix(lfd)`: detect missed logins and denied requests missed in Postfix, BIND, Apache, ModSecurity (nginx) logs
- `fix(lfd)`: ignore IPs copied inside ICMP error logs; no longer count toward port scan blocks
- `fix(sendmail)`: improve security of alert emails, and how they are sent
- `fix(ui)`: improve security of iptables status checks in web interface
- `fix(config)`: check `csf.conf` values when config is loaded; replace bad values with default
- `fix(csf)`: show startup warnings when csf is restarted from web interface
- `fix(lfd)`: write `csf.conf` warnings to `lfd.log` when lfd starts
- `fix(csf)`: start CSF normally if `FASTSTART` fails to restore firewall rules after reboot; server isn't left without a firewall
- `fix(pre.d)`: csf loader `pre.d` not properly listing all loaded scripts for user
- `fix(post.d)`: csf loader `post.d` not properly listing all loaded scripts for user
- `fix(urlget)`: ensure urlget checks new setting `URLGET_SSL_DISABLED` <!-- md:version bug-16.04 right -->
- `docs(install)`: add instructions for activating install with `NO_COLOR` <!-- md:github issue-157 right -->

<br /><br />

---

<br /><br />

## Details

A list of the most important changes are outlined below.

<br /><br />

### Feat: New Script Get.sh 

CSF has often provided numerous ways to install CSF onto your server, which includes:

- Download `csf.tgz` or `csf.zip` from https://download.configserver.dev, extract, and run `install.sh`
- Manually clone using `git clone https://github.com/Aetherinox/csf-firewall` to a local folder and run the `install.sh`
- Existing users can perform automatic updates via the CSF web interface
- Existing users can run the command `sudo csf -u, --update` in terminal

<br />

The new `get.sh` script is fully automated and handles all of the work without any interaction from the end-user.

To use this new installation method, call the `curl` or `wget` command to download the single script. Once the script
is downloaded, it will automatically start the installation process and configure ConfigServer Security & Firewall on
your server.

Multiple examples have been provided below. This new method works for both new and existing installations.

<br />

#### Using Curl

To download and install CSF using `curl`, run the following command in terminal:

=== ":aetherx-axb-bash: Command"

    ``` shell
    bash <(curl -fsSL https://get.configserver.dev)
    ```

=== ":aetherx-axs-square-terminal: Output"

      ```shell
      $ bash <(curl -fsSL https://get.configserver.dev)

        ――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――
        App          ConfigServer Firewall & Security › Quick Installer
        Source       https://download.configserver.dev/csf.tgz
        Mode         install
        Version      v16.04
        ――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――

        INFO     downloading checksums https://download.configserver.dev/sha256.asc
        INFO     using release key from https://github.com/Aetherinox.gpg
        PASS     checksum file signed by 6921C2D3F6AE1188B7721C72F397BC89486A29A6
        PASS     latest release v16.04 (csf-firewall-v16.04.tgz)
        INFO     downloading https://download.configserver.dev/csf.tgz?ver=16.04
                ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━  100% 5.5 MB / 5.5 MB   
        PASS     sha256 matches d0056744240375ef008572eb58768d95d1239af823b67451e04d8bea2c9c8493
        PASS     archive is valid
        INFO     extracting to /tmp/csf-install.RY8Pyb/extract
        PASS     found csf v16.04
        INFO     running /tmp/csf-install.RY8Pyb/extract/csf/install.sh
      ```

<br />

#### Using Wget

To download and install CSF using `wget`, run the following command in terminal:

=== ":aetherx-axb-bash: Command"

    ``` shell
    bash <(wget -qO- https://get.configserver.dev)
    ```

=== ":aetherx-axs-square-terminal: Output"

      ```shell
      $ bash <(wget -qO- https://get.configserver.dev)

        ――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――
        App          ConfigServer Firewall & Security › Quick Installer
        Source       https://download.configserver.dev/csf.tgz
        Mode         install
        Version      v16.04
        ――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――

        INFO     downloading checksums https://download.configserver.dev/sha256.asc
        INFO     using release key from https://github.com/Aetherinox.gpg
        PASS     checksum file signed by 6921C2D3F6AE1188B7721C72F397BC89486A29A6
        PASS     latest release v16.04 (csf-firewall-v16.04.tgz)
        INFO     downloading https://download.configserver.dev/csf.tgz?ver=16.04
                ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━  100% 5.5 MB / 5.5 MB   
        PASS     sha256 matches d0056744240375ef008572eb58768d95d1239af823b67451e04d8bea2c9c8493
        PASS     archive is valid
        INFO     extracting to /tmp/csf-install.ksmYQ7/extract
        PASS     found csf v16.04
        INFO     running /tmp/csf-install.ksmYQ7/extract/csf/install.sh
      ```


<br /><br />

---

<br /><br />

### Feat: Add Script `dns-whitelist.sh`

A new script, :aetherx-axd-file: `dns-whitelist.sh`, is now available within the **:aetherx-axd-folder: extras** folder of our repository.

Add the script in either your CSF :aetherx-axd-folder: `pre.d` or :aetherx-axd-folder: `post.d` folder. CSF automatically runs
all scripts in these folders each time it is restarted; it ensures that your DNS whitelist rules are reapplied on each restart.

The script itself restricts access to your DNS server (eg: Pihole), by the IPs listed in the script.
All other connection attempts are dropped. By default, the script protects port `53`, however, you can configure
it to protect one or multiple ports of your choice.

<br />

To install, download the `dns-whitelist.sh` script from our repo:

- :aetherx-axb-github: https://github.com/Aetherinox/csf-firewall/blob/main/extras/scripts/dns-whitelist.sh

<br />

Place the script in one of the two locations:

- :aetherx-axd-folder: `/usr/local/include/csf/pre.d/` — scripts are ran **before** CSF adds its own firewall rules to iptables.
- :aetherx-axd-folder: `/usr/local/include/csf/post.d/` — scripts are ran **after** CSF adds its own firewall rules to iptables.

<br />

Open the file and configure the settings near the top:

|                   |                                                                                   |
|                   |                                                                                   |
| `DNS_IPS_ALLOW`   | One or multiple IPs that are to be whitelisted and can access your DNS server(s)  |
| `DNS_PORT`        | One or muliple ports that are assigned to your DNS server(s)                      |

<br />

The example below will allow a single IP `173.55.108.60` access to DNS port `53`:

=== ":aetherx-axd-file: /usr/local/include/csf/post.d/dns-whitelist.sh"

    ```bash
    DNS_IPS_ALLOW="
        173.55.108.60
    "
    DNS_PORT="53"
    ```

<br />

The example below will allow two IP addresses access to two different DNS ports:

=== ":aetherx-axd-file: /usr/local/include/csf/post.d/dns-whitelist.sh"

    ```bash
    DNS_IPS_ALLOW="
        173.55.108.60
        210.10.100.10
    "
    DNS_PORT="53, 5353"
    ```

<br />

Once you put the `dns-whitelist.sh` script in the correct location, and configure it, 
save your changes and restart CSF so that it will load up your new firewall settings:

```shell
sudo csf -ra
```

<br />

Once CSF has restarted, you can take a look in your terminal and you should see something similar to the following
output:

```
    INFO               Initializing csfpost script /usr/local/csf/bin/csfpost.sh
    INFO               Script /usr/local/csf/bin/csfpost.sh loading all post.d scripts in dir: /usr/local/include/csf/post.d/
                           DNS whitelist: port(s) 53 5353 on eth0 only open to 173.55.108.60 173.55.108.61
    PASS               Loaded post.d script: dns-whitelist.sh 
    PASS               Loaded post.d scripts: 1 
    INFO               CSF web interface disabled; skipping.
```

<br /><br />

---

<br /><br />

### Feat: Add Support for `NO_COLOR`

<!-- md:github issue-157 left -->

CSF, LFD, and the installer now support the [`NO_COLOR`](https://no-color.org) environment variable, which disables
colored text in your terminal. This is useful if your terminal doesn't display colors correctly, if you want plain
text that's easier to read and copy.

To use it, set `NO_COLOR` to any value before the command:

=== ":aetherx-axd-command: CSF"

    Restarts CSF, with no colored output.

    ```shell
    sudo env NO_COLOR=1 csf -r
    ```

=== ":aetherx-axd-command: Installer"

    Run CSF installer without color codes.

    ```shell
    sudo env NO_COLOR=1 sh install.sh
    ```

<br />

This only affects the command you append `env NO_COLOR=1` with. If you are logged in as root, and want to disable
colored output for the entire session; define the environment variable in your terminal:

```shell
export NO_COLOR=1
```

<br />

Setting `NO_COLOR` is not required for things such as cron emails, log files, or output that is piped to another command.
CSF now detects any color codes in the output and removes it.

<br /><br />

---

<br /><br />


### Feat: Detect More Failed **Dovecot** Logins

**Dovecot** is a mail server that lets users sign in to read and send email. LFD watches Dovecot's logs for failed login
attempts, and then blocks an IP address after too many failed attempts.

In previous versions, LFD detected most failed logins for **IMAP** and **POP3**, but could miss failed logins for older
Dovecot versions and other services. This can allow an attacker to keep guessing passwords on those services without
being blocked.

LFD now also detects failed logins from:

- [x] **Submission**: used to send email
- [x] **ManageSieve**: used to manage email filters
- [x] **Dovecot Proxy**: used to pass logins to another mail server
- [x] Older versions of Dovecot, which use differing log formats

<br />

CSF will use the settings you have defined in `/etc/csf/csf.conf`:

| Setting       | Detects failed logins for |
| ------------- | ------------------------- |
| `LF_IMAPD`    | IMAP, ManageSieve         |
| `LF_POP3D`    | POP3                      |
| `LF_SMTPAUTH` | Sending email             |

<br />

???+ note "Make sure settings are enabled"

    `LF_IMAPD` and `LF_POP3D` are set to `0` (disabled) by default on most control panels. 
    
    To enable them, set a number of how many failed logins are allowed before an IP address is blocked:

    ```ini title="/etc/csf/csf.conf"
    LF_IMAPD = "10"
    LF_POP3D = "10"
    ```

    <br />

    Also check that `IMAPD_LOG` and `POP3D_LOG` are set to the correct log file that Dovecot uses on your server,
    then restart CSF and LFD:

    ```ini title="/etc/csf/csf.conf"
    POP3D_LOG = "/var/log/maillog"
    IMAPD_LOG = "/var/log/maillog"
    ```

    <br />

    After setting these values; restart CSF:

    ```shell
    sudo csf -ra
    ```

<br /><br />

---

<br /><br />

### Feat: Add Rollback Feature

In all previous versions of CSF; if you attempt to start up the CSF or LFD service, and either one fails, then no firewall
rules will be applied to your server. At the moment of failure, all existing firewall rules are removed, and your 
server will be open and unprotected.

Failures can occur for any reason, including a single bad value in your `/etc/csf/csf.conf`. This can
potentially cause CSF or LFD to fail starting up, and your server can become unprotected without you noticing it.

If CSF or LFD fail to start, they will not attempt to automatically start themselves back up unless you specifically
resolve the error that caused the failure in the first place.

CSF now includes a **Rollback** feature.

<br />

!!! note "Rollback is disabled by default"

    The **Rollback** feature is disabled by default in `/etc/csf/csf.conf`.

    It has been a long-standing practice that we do not enable any new features out-of-box. This is
    to ensure that the end-user is not faced with any unexpected surprises, or CSF behaves differently
    than what the user expects.

    With rollback disabled by default, CSF will behave the way that it always has. Anytime CSF or
    LFD fails, all firewall rules are wiped, and the rules will be re-applied until you correct any
    issues that caused CSF or LFD to fail starting / restarting.

<br />

Before each restart, CSF will save a copy of your last set of successful firewall rules into memory. If you attempt to 
restart CSF and the service fails for any reason, CSF will re-apply your last known good set of rules so that your server
remains protected. LFD will also continue to run as long as the error is not critical.

The only exception to this rule is on the first start-up a user performs where CSF has not previously had a successful run.
This means that if you reboot your server and CSF fails to start, you will have no previous firewall rules to fall back on.
In this scenario, CSF will behave as it previously did, and no firewall rules will be applied until a full successful start
of CSF occurs.

To enable the rollback feature, open `/etc/csf/csf.conf` and set:

```ini title="/etc/csf/csf.conf"
ROLLBACK_ENABLE = "1"
```

<br />

Then restart CSF:

```shell
sudo csf -ra
```

<br />

If a restart fails, CSF will throw an error:

```console
WARN    Your changes were NOT applied. Previous firewall rules have been restored.
WARN    Fix the error above, then restart csf.
```

<br />

Any failures will also force CSF to write the error to `/var/log/lfd.log`. Once you have fixed any issues and restart
CSF, your new changes will be applied.

To ensure that you don't get locked out of your server, a rollback ensures the following are true until the next time
CSF is restarted:

- [x] If you restarted CSF using SSH, your own IP will be whitelisted; AND
- [x] Any existing IPs in `/etc/csf/csf.allow` will remain; AND
- [x] Any existing TCP ports defined in `TCP_IN` and `TCP6_IN` will remain.

<br />

`FASTSTART` should not be confused with the new [Rollback](#feat-add-rollback-feature) feature. Both save a copy of your
firewall rules, but they are used for different purposes:

|                           | FASTSTART                               | ROLLBACK_ENABLE                               |
| ------------------------- | --------------------------------------- | --------------------------------------------- |
| **Purpose**               | Start the firewall faster               | Keep your server protected if a restart fails |
| **When it is used**       | Server reboots, and loading large lists | CSF fails to start or restart                 |
| **When rules are saved**  | When the server shuts down              | Before each restart of CSF                    |
| **Where rules are saved** | On disk; kept after a reboot            | In memory; lost after a reboot                |
| **Default**               | Enabled                                 | Disabled                                      |

<br /><br />

---

<br /><br />

### Feat: Log All SSH Actions to lfd.log

Any time a user attempts to execute specific terminal commands for CSF or LFD while using a connection through SSH,
their activity will be logged to `/var/log/lfd.log`. Such commands include:

- `sudo csf -s`, `--start`
- `sudo csf -r`, `--restart`
- `sudo csf -ra`, `--restartall`
- `sudo csf -f`, `--stop`
- `sudo csf -e`, `--enable`
- `sudo csf -x`, `--disable`

<br />

```ini title="/var/log/lfd.log" hl_lines="1 10 13 20" linenums="1"
csf lfd[ 391545 ] [ csf::global:330 ] [ info ]: [SSH] CSF detected command [ -ra ] ran over SSH by user [ root ] by ip [ 173.55.123.10 ]
csf lfd[ 390947 ] [ lfd::shutdown():10517 ] [ info ]: [SHUTDOWN] Main Process: TERM
csf lfd[ 390947 ] [ lfd::shutdown():10525 ] [ ok ]: [SHUTDOWN] Closed out /var/run/lfd.pid
csf lfd[ 390947 ] [ lfd::shutdown():10528 ] [ ok ]: [SHUTDOWN] Daemon stopping; terminating process group [390947]
csf lfd[ 391744 ] [ lfd::global:257 ] [ info ]: [STARTUP] LF_DAEMON enabled; starting LFD service
csf lfd[ 391758 ] [ lfd::global:472 ] [ info ]: [STARTUP] Registering Process ID (PID) 391758
csf lfd[ 391758 ] [ lfd::global:511 ] [ info ]: [STARTUP] Session ID (SID): [ 391758 ], Process ID (PID): [ 391758 ]
csf lfd[ 391758 ] [ lfd::global:576 ] [ info ]: [STARTUP] Fetching hostname ConfigServer [ csf ] ( 192.168.0.2 )
csf lfd[ 391758 ] [ lfd::global:789 ] [ ok ]: [STARTUP] Daemon started on csf - v16.04 (webmin)
csf lfd[ 391925 ] [ csf::global:330 ] [ info ]: [SSH] CSF detected command [ -x ] ran over SSH by user [ root ] by ip [ 173.55.123.10 ]
csf lfd[ 391769 ] [ lfd::shutdown():10528 ] [ ok ]: [SHUTDOWN] Daemon stopping; terminating process group [391769]
csf lfd[ 391758 ] [ lfd::shutdown():10528 ] [ ok ]: [SHUTDOWN] Daemon stopping; terminating process group [391758]
csf lfd[ 392031 ] [ csf::global:330 ] [ info ]: [SSH] CSF detected command [ -e ] ran over SSH by user [ root ] by ip [ 173.55.123.10 ]
csf lfd[ 392206 ] [ lfd::global:257 ] [ info ]: [STARTUP] LF_DAEMON enabled; starting LFD service
csf lfd[ 392221 ] [ lfd::global:472 ] [ info ]: [STARTUP] Registering Process ID (PID) 392221
csf lfd[ 392221 ] [ lfd::global:511 ] [ info ]: [STARTUP] Session ID (SID): [ 392221 ], Process ID (PID): [ 392221 ]
csf lfd[ 392221 ] [ lfd::global:576 ] [ info ]: [STARTUP] Fetching hostname ConfigServer [ csf ] ( 192.168.0.2 )
csf lfd[ 392221 ] [ lfd::global:789 ] [ ok ]: [STARTUP] Daemon started on csf - v16.04 (webmin)
csf lfd[ 392221 ] [ lfd::global:825 ] [ info ]: [STARTUP] SSH Tracking [Enabled]
csf lfd[ 392494 ] [ csf::global:330 ] [ info ]: [SSH] CSF detected command [ -r ] ran over SSH by user [ root ] by ip [ 173.55.123.10 ]
```

<br />

SSH logging is always enabled and cannot be disabled. Commands that are not run directly from an SSH session
will not be logged; which includes cron jobs, the web interface, and terminals running inside `tmux` or `screen`.

<br /><br />

---

<br /><br />

### Feat: Validate and Log Bad Settings

CSF now checks your settings each time it loads your config. If a value is not valid, CSF uses a safe default instead,
and shows a warning when you restart:

```console
WARN    *WARNING* SETTING_NAME in /etc/csf/csf.conf is not valid - set to DEFAULT_VALUE
```

<br />

These warnings also display when you restart CSF from the web interface. LFD writes these logs 
to `/var/log/lfd.log` each time it starts.

If you see one of these warnings after you update, open `/etc/csf/csf.conf`, correct the setting, and restart CSF.
If you did not add the bad value yourself, check who has access to your server and the CSF web interface.

<br /><br />

---

<br /><br />

### Fix: Security Vulnerability in `csf.conf` Settings

<!-- md:version bug-9.xx left -->

<br />

This update fixes a moderately important vulnerability in CSF, dating back to ConfigServer version `9.x`. It fixes
how LFD handles settings provided by the user within the config file `/etc/csf/csf.conf`.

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

### Fix: Prevent Color Codes in Alerts, Emails, Logs

Over the last few releases, we have been adding colors to CSF terminal output so that important information is
easier to spot. In short, we have attempted to "prettify" what you see in your terminal.

Unfortunately, some of these color codes also ended up in places that can't display them, such as alert emails and log
files. Instead of colored text, you would see extra characters such as `[33m` mixed in with the message.

This has been fixed. CSF and LFD now remove color codes before sending an alert or email, or writing to a log file.
Colors will still show in your terminal as normal.

Additionally, we also added support for the environment variable `NO_COLOR`, which is an alternative way to
keep color codes from showing in your terminal at all.

Read more about `NO_COLOR` support [here](#feat-add-support-for-no_color).

<br /><br />

---

<br /><br />

### Fix: Stop Comments from Changing Temp Rules

<!-- md:github issue-166 left --> <!-- md:version bug-12.xx left -->

<br />

When you temporarily allow or block an IP, you can add a comment to explain why that IP is being added to one
of your lists. 

In previous versions, CSF would search through the entire comment for `-p` _port_ and `-d` _direction_, even if they
were in the middle of a word. This meant that a comment could actually erroneously alter the firewall rule itself.

For example, the following command _should_ block an IP on all ports for one hour:

```shell
sudo csf -td 203.0.113.5 1h "123123-plll"
```

<br />

However in reality, CSF would find `-p` inside the comment `123123-plll`, and read the rest of the command as the
actual port:

|            | Port      | Comment       |
| ---------- | --------- | ------------- |
| **Before** | `lll`     | `123123`      |
| **Now**    | All ports | `123123-plll` |

<br />

As of this update, CSF now only treats `-p` and `-d` as options if they are at the start of an argument. Anything else
stays separate within the comment you provide.

This is important if you have scripts that generate comments automatically.

This bug has existed in CSF since `v12.x`, and affects the following commands:

| Command                        | Description                                         |
| ------------------------------ | --------------------------------------------------- |
| `csf -td`, `csf --tempdeny`    | Temporarily block an IP                             |
| `csf -ta`, `csf --tempallow`   | Temporarily allow an IP                             |
| `csf -ctd`, `csf --ctempdeny`  | Temporarily block an IP on all servers in a cluster |
| `csf -cta`, `csf --ctempallow` | Temporarily allow an IP on all servers in a cluster |

<br />

!!! tip "Put quotes around your comments"

    If you are adding a comment to your command, and that comment starts with `-p` or `-d`, place quotes around the
    entire comment so that CSF does not read that word as an option:

    ```shell
    sudo csf -td 203.0.113.5 1h "blocked by -proxy rule"
    ```

<br />

Thanks to [DEMON-ULTRA](https://github.com/DEMON-ULTRA) for reporting this in
[issue #166](https://github.com/Aetherinox/csf-firewall/issues/166).

<br /><br />

---

<br /><br />

### Fix: Support Newer Date/Time Log Format

<!-- md:version bug-12.xx left -->

<br />

Some Linux distros now write the date and time in log files using a newer format:

| Format  | Example               |
| ------- | --------------------- |
| **Old** | `Dec 21 14:07:36`     |
| **New** | `2026-12-21T14:07:36` |

<br />

CSF only recognized the old format. On servers using the new one, the **View Iptables Log** page in the web interface
would show an empty **Time** column, and the **latest** and **oldest** dates at the top of the page would also be blank:

<br />

<p align="center">
    <img src="../../../assets/images/blog/release-1605/datetime_logs_missing.jpg" alt="Missing log date/time">
</p>

<br />

CSF now supports both formats, and the date / time show correctly. There are no settings you need to change.

<br /><br />

---

<br /><br />

### Fix: Sanity Check Detected Incorrect "out of range" Values

When you restart CSF or save your settings while in the web interface, CSF performs a **sanity check**. This check looks
at each setting in `/etc/csf/csf.conf`, and warns you if a value is outside of the recommended range, or contains a 
bad value that it does not expect.

In previous versions, you could get this warning even if your setting was correct.

As an example, changing the setting `DENY_TEMP_IP_LIMIT` to `0` is a valid way to turn off the limit for
temporary IP blocks, but CSF would still show:

```console
WARN               DENY_TEMP_IP_LIMIT sanity check. DENY_TEMP_IP_LIMIT = 0
                   Recommended range: 10-1000 (Default: 100)
```

<br />

We have fixed the following:

- `DENY_TEMP_IP_LIMIT` can now be set to `0` without a warning.
- `DENY_IP_LIMIT` was never being checked. It is now checked, and can be set to `0`.
- Settings with a list of values, such as `DROP` and `PT_LOAD_AVG`, no longer show a warning if they are checked more
  than once.
- Several settings listed the wrong default value in the warning output. These now match `csf.conf`.

<br />

These warnings did not change your settings or how your firewall worked. If you have ever changed one of your settings
to a value because of received this sanity check, you can now safely change it back.

You can use the following perl code to test your settings against the file `/usr/local/csf/lib/sanity.txt` file.
The "**:aetherx-axs-square-terminal: Output**" tab is what you should see if you run the test on your server:


=== ":aetherx-axb-perl: Command"

    ``` perl
    sudo perl -I/usr/local/csf/lib -MConfigServer::Sanity -e '
    for my $t ( ["DENY_TEMP_IP_LIMIT","0"], ["DROP","DROP"], ["DROP","DROP"], ["PT_LOAD_AVG","5"], ["PT_LOAD_AVG","5"], ["LF_SSHD","5abc"] )
    {
        my ( $bad ) = ConfigServer::Sanity::sanity( @$t );
        printf "%-20s %-6s %s\n", @$t, $bad ? "WARNING" : "ok";
    }'
    ```

=== ":aetherx-axs-square-terminal: Output"

    ```shell
    DENY_TEMP_IP_LIMIT   0      ok
    DROP                 DROP   ok
    DROP                 DROP   ok
    PT_LOAD_AVG          5      ok
    PT_LOAD_AVG          5      ok
    LF_SSHD              5abc   WARNING
    ```

<br /><br />

---

<br /><br />

### Fix: Reject Text in Number-Only Settings

Many settings in `/etc/csf/csf.conf` only accept a number value. If one of those settings has alphabetical characters 
in it, CSF now ignores the bad value, uses the default number instead, and shows a warning.

In previous versions, you did not receive a warning about the bad value. Specifying invalid values could potentially 
change how your firewall worked.

<br />

As an example, `LF_SSHD` defines how many failed SSH logins are allowed before an IP address is blocked:

=== "✅ Correct"

    !!! success ""

        ```ini title="/etc/csf/csf.conf"
        LF_SSHD = "10"
        ```

=== "❌ Incorrect"

    !!! failure ""

        ```ini title="/etc/csf/csf.conf"
        LF_SSHD = "abc"
        ```

<br />

With the incorrect value, previous versions would block an IP address after only `1` failed login. CSF now uses the default
value of `5`, and shows the following warning when you restart CSF:

```console
WARN               *WARNING* LF_SSHD in /etc/csf/csf.conf is not valid - set to 5
```

<br />

The table below shows what happens with different values:

| Value               | CSF Uses | Shows Warning                      |
| ------------------- | -------- | ---------------------------------- |
| `LF_SSHD = "10"`    | `10`     | No                                 |
| `LF_SSHD = "abc"`   | `5`      | Yes                                |
| `LF_SSHD = "10abc"` | `5`      | Yes                                |
| `LF_SSHD = "500"`   | `500`    | Yes, outside the recommended range |

<br />

!!! note "Your config file is not changed"

    CSF does not edit your `/etc/csf/csf.conf`. The warning will show each time you restart CSF, or save your settings
    in the web interface, until you change the setting to a number.

    LFD also writes the warning to `/var/log/lfd.log` each time the services start.

<br /><br />

---

<br /><br />

### Fix: Use Real IP When Dovecot Username Has Fake `rip=`

When someone fails to log in to **Dovecot**, it writes the username they typed and their IP address to the log. The IP
address is listed after `rip=` (remote IP):

```console
imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<aetherinox>, method=PLAIN, rip=203.0.113.5, lip=173.55.123.10
```

<br />

The username can be anything the person wants, including text that looks like another `rip=`. In previous versions, an
attacker could use this to trick LFD into reading the wrong IP address. This meant that:

- An attacker could get someone else's IP blocked, such as yours or one of your customers.
- The attacker's own IP would not be blocked; they could keep guessing passwords.

<br />

LFD now ignores anything inside the username, and only uses the real IP address that Dovecot adds to the end of the entry.

This affects servers that use Dovecot and has `LF_IMAPD` or `LF_POP3D` enabled in `/etc/csf/csf.conf`.

<br /><br />

---

<br /><br />

### Fix: Detect Missed Logins and Denied Requests

LFD searches your log files for failed logins and denied requests, and will then block the IP after too many
attempts. Some programs write these log entries in more than one format, and LFD did not recognize all of them. 
These attempts were not counted, which allowed an attacker to continue without being blocked.

LFD now detects the following:

| Service         | What was missed                                                                                 | Setting         |
| --------------- | ----------------------------------------------------------------------------------------------- | --------------- |
| **Postfix**     | Failed logins on port `465`                                                                     | `LF_SMTPAUTH`   |
| **BIND**        | Denied DNS requests from newer versions of BIND, which add a reason to the end of the log entry | `LF_BIND`       |
| **Apache**      | Failed logins for most page addresses, and usernames with symbols such as `-` or `@`            | `LF_APACHE_401` |
| **ModSecurity** | Requests blocked by ModSecurity on **nginx**                                                    | `LF_MODSEC`     |

<br />

??? note "Check your settings"

    `LF_BIND` and `LF_APACHE_401` are disabled by default. 
    
    If you want to use these settings, set how many attempts are allowed before an IP is blocked:

    ```ini title="/etc/csf/csf.conf"
    LF_BIND = "100"
    LF_APACHE_401 = "10"
    ```

    Be careful with `LF_BIND`. A blocked IP can no longer look up any domains hosted on your server; it is reocmmended 
    to use a high number.

    If you use nginx, set `MODSEC_LOG` to your nginx error log, such as `/var/log/nginx/error.log`.

<br /><br />

---

<br /><br />

### Fix: Ignore IPs Copied Inside ICMP Error Logs

**Port Scan Tracking** watches your firewall log, and blocks an IP address that tries too many blocked ports in a short
period of time.

When a network packet can't be delivered, an **ICMP error** is sent back, which includes a copy of the packet that failed.
If CSF blocks one of these errors, the log entry will have two sets of IP addresses. The copy is inside the brackets:

```console
Firewall: *ICMP_IN Blocked* IN=eth0 SRC=203.0.113.5 DST=192.0.2.10 PROTO=ICMP TYPE=3 CODE=3 [SRC=198.51.100.7 DST=192.0.2.10 PROTO=UDP SPT=53 DPT=44000 ]
```

<br />

In previous versions, LFD read the IP address and port from the copy, and counted it as a port scan. This could cause LFD
to block an IP address that never scanned your server. An attacker could also send fake ICMP errors to get someone else's
IP address blocked.

LFD now ignores these log entries when it checks for port scans. Normal port scans and pings are still counted.

<br />

This only affects servers with **Port Scan Tracking** enabled. It is disabled by default, and is controlled by the setting
`PS_INTERVAL` in `/etc/csf/csf.conf`.

<br /><br />

---

<br /><br />

### Fix: Improve Security of Alert Emails

CSF and LFD send alert emails using the **sendmail** program on your server. This update improves the security of how these
emails are sent.

The risk to most servers is low, and there are no settings that you need to change.

This also fixes alert emails not being sent if a template in `/usr/local/csf/tpl/` used a name and address together:

```text
From: CSF Alerts <csf@configserver.dev>
```

<br /><br />

---

<br /><br />

### Fix: Improve Security of Iptables

The CSF web interface runs `iptables` to check if your firewall is currently running. This happens on two pages:

- The main CSF page
- The **Check Server Security** page

<br />

This update improves the security of these checks. The risk to most servers is low, and there are no settings that you need
to change.

<br /><br />

---

<br /><br />

### Fix: Start CSF Normally if `FASTSTART` Fails to Restore Firewall Rules

The setting `FASTSTART` is enabled by default in `/etc/csf/csf.conf`. When you reboot your server, CSF saves a copy of your
firewall rules to disk. Once the server is back online, CSF loads the saved copy instead of building every rule again, which
allows the firewall to start almost instantly.

In previous versions, CSF did not check if the saved rules loaded correctly. If they failed to load, CSF would continue as
if nothing was wrong, and your server could be left without a firewall after a reboot.

CSF now checks if the saved rules were loaded. If they fail, CSF will do a normal start, and build your firewall rules from
your config files. You do not need to change any settings.

<br />

`FASTSTART` should not be confused with the new [Rollback](#feat-add-rollback-feature) feature. Both save a copy of your
firewall rules, but they are used for different purposes:

|                           | FASTSTART                               | ROLLBACK_ENABLE                               |
| ------------------------- | --------------------------------------- | --------------------------------------------- |
| **Purpose**               | Start the firewall faster               | Keep your server protected if a restart fails |
| **When it is used**       | Server reboots, and loading large lists | CSF fails to start or restart                 |
| **When rules are saved**  | When the server shuts down              | Before each restart of CSF                    |
| **Where rules are saved** | On disk; kept after a reboot            | In memory; lost after a reboot                |
| **Default**               | Enabled                                 | Disabled                                      |

<br /><br />

---

<br /><br />

### Fix: CSF Pre/Post Loader Not Listing Loaded Files

This version fixes a small issue where CSF would not inform you in terminal of which `pre.d` and `post.d` files were being
loaded within CSF at startup.

Now when you start CSF, you should get a list in terminal:

```
    INFO               Initializing csfpost script /usr/local/csf/bin/csfpost.sh
    INFO               Script /usr/local/csf/bin/csfpost.sh loading post.d initialization scripts in folder /usr/local/include/csf/post.d 
                           DNS whitelist: port(s) 53 5353 on eth0 only open to 173.55.108.60 173.55.108.61
    PASS               Loaded post.d script dns-whitelist.sh 
    PASS               Loaded 1 post.d initialization scripts 
```

<br />
<br />