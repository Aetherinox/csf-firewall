---
title: Changelog
tags:
  - changelog
  - releases
  - history
---

# Changelog

<p align="center" markdown="1">

![Version](https://img.shields.io/github/v/tag/Aetherinox/csf-firewall?logo=GitHub&label=version&color=ba5225)
![Downloads](https://img.shields.io/github/downloads/Aetherinox/csf-firewall/total)
![Repo Size](https://img.shields.io/github/repo-size/Aetherinox/csf-firewall?label=size&color=59702a)
![Last Commit)](https://img.shields.io/github/last-commit/Aetherinox/csf-firewall?color=b43bcc)

</p>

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
- `fix(security)`: run firewall commands in csf/lfd without shell <!-- md:version bug-9.xx right -->
- `fix(security)`: fix security vulnerability in `csf.conf` settings <!-- md:version bug-9.xx right -->
- `fix(csf)`: show startup warnings when csf is restarted from web interface
- `fix(lfd)`: write `csf.conf` warnings to `lfd.log` when lfd starts
- `fix(csf)`: start CSF normally if `FASTSTART` fails to restore firewall rules after reboot; server isn't left without a firewall
- `fix(pre.d)`: csf loader `pre.d` not properly listing all loaded scripts for user
- `fix(post.d)`: csf loader `post.d` not properly listing all loaded scripts for user
- `fix(urlget)`: ensure urlget checks new setting `URLGET_SSL_DISABLED` <!-- md:version bug-16.04 right -->
- `docs(install)`: add instructions for activating install with `NO_COLOR` <!-- md:github issue-157 right -->

<br />

### <!-- md:version stable- --> 16.04 <small>Dec 20 2026</small> { id="16.04" }

- `feat(conf)`: Add new setting `URLGET_SSL_DISABLED`
- `fix(webui)`: Add new **"Portal"** button for sponsors in footer
- `feat(csf)`: Profile command now accepts `--profile` and `-P` as flags
- `feat(csget)`: Enforce ssl / https for all future CSF updates
- `feat(webui)`: On **"Firewall Configuration"** page; text starting with "https" within the user's csf.conf for setting descriptions, now turns into an html href when they view those settings in the CSF web ui
- `fix(webui)`: On **"Firewall Configuration"** page; exact indentation used by a setting within csf.conf, is how it will now show in the web ui. Indents now properly calculated.
- `refactor(lfd)`: Rewrite lfd service 
- `chore(conf)`: Update description for setting **"URLGET"**
- `chore(conf)`: Update all control panel config files "csf.conf" to now contain new descriptions, add link to new docs page for default config
- `fix(lfd)`: Undefined import method with arguments `("abuseip")` via package `"ConfigServer::AbuseIP"`
- `fix(security)`: Cluster config in web ui now rejects values that has quotes or newlines
- `fix(security)`: Cluster config in web ui now rejects attempts to pass unknown setting names
- `fix(servercheck)`: Incorrectly reported the wrong deprecated ciphers for TLS
- `docs(usage)`: Add new docs sub-category **"Default Configs"**; provides a copy of all `csf.conf` configs in their default state

<br />

### <!-- md:version stable- --> 16.03 <small>Dec 19 2026</small> { id="16.03" }

- `feat(cloudflare)`: Add Cloudflare 'Global Token' validation before `"csf.cloudflare"` is processed
- `feat(packages)`: Detect missing dependencies on server
- `refactor(cloudflare)`: Revise `"csf.cloudflare"` header with better instructions
- `refactor(modules)`: Call imported subs by fully qualified name 
- `fix(cloudflare)`: Failed requests logged an empty message <!-- md:version bug-14.xx right --> <!-- md:github issue-154 right -->
- `fix(cloudflare)`: CLI joined domain args with no separator <!-- md:version bug-14.xx right --> <!-- md:github issue-154 right -->
- `fix(cloudflare)`: Automatic blocks never sent to Cloudflare <!-- md:github issue-154 right -->
- `fix(security)`: HTTPS requests now verify certificates
- `fix(install)`: Certain folders allow transverse permission for owner
- `fix(cpanel)`: Remove deprecated `"icon.gif"`; error "No such file or directory" <!-- md:version bug-12.xx right -->
- `fix(webmin)`: Authentic theme not showing confirmation dialog for service shutdown
- `refactor(install)`: Revised installation process and better output to the user
- `fix(lfd)`: Process tracking checks raw socket hex instead of calling `addr_parse` for every socket <!-- md:github issue-153 right -->
- `fix(killssh)`: Match blocked IP on raw `/proc` hex <!-- md:github issue-153 -->
- `perf(checkip)`: `addr_parse` no longer uses `Net::IP` or `Math::BigInt`; perf boost <!-- md:version bug-15.02 right --> <!-- md:github issue-153 right -->
- `fix(getethdev)`: Passing binary without exec bit to getethdev can cause lfd to crash <!-- md:version bug-14.xx right -->
- `fix(blocklists)`: Update url for ciarmy.com => https://cinsscore.com in `csf.blocklist`

<br />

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

### <!-- md:version stable- --> 16.01 <small>Dec 08 2026</small> { id="16.01" }

- `fix(csf)`: Undefined subroutine `Packages::getcommand` (ref: [#150](https://github.com/Aetherinox/csf-firewall/issues/150))
- `fix(packages)`: Global symbol `$config_obj` requires explicit package name (ref: [#150](https://github.com/Aetherinox/csf-firewall/issues/150))

<br />

### <!-- md:version stable- --> 16.00 <small>Dec 07 2026</small> { id="16.00" }

- `feat(ui)`: Reintroduce the CSF upgrade interface in the web UI.
- `feat(secrets)`: Add new package **Secrets**; provides redaction of sensitive values in urls, logs, and other output.
- `feat(debug)`: Add new package **DebugLocal**; provides terminal only debugging and diagnostics.
- `feat(lfd)`: Add new package **LineFilter**; parses and validates advanced firewall rules.
- `feat(logger)`: Rebuilt package **Logger**; structured logs, debug levels, secret redaction.
- `feat(logger)`: Harden log file handling; log ownership, permissions, symlink and hard link checks before writing.
- `feat(messenger)`: Restrict Messenger to `MESSENGER_USER` and prevent root privilege recovery.
- `feat(messenger)`: Preserve required sockets, close unapproved file descriptors, and redirect standard streams to `/dev/null`.
- `feat(messenger)`: New **Messenger** logging system with restricted access; logs stored in `/var/log/lfd_messenger.log`.
- `feat(aegis)`: Require a single threaded root process before restricting privileges to package Messenger.
- `feat(lfd)`: Add setting `LFD_PROCESS_BIND`; restrict full daemon shutdowns to only parent process (if enabled).
- `feat(install)`: Add installer logging; records and writes progress of CSF install to `/var/log/lfd_install.log`
- `feat(install)`: Installing CSF now shows a summary of the installation, including paths, urls, and next steps.
- `feat(checkip)`: IP addresses can now be processed as text, binary, hexadecimal, and decimal values.
- `feat(debug)`: Re-write `DEBUG` setting in csf.conf; added levels `0 - 5`, provide more informative feedback to user.
- `feat(servercheck)`: Add new test; throws warning when cPanel allows user `nobody` to send email.
- `perf(checkip)`: Add `fastpath` validation; improved performance for large zone/ASN lists [#127](https://github.com/Aetherinox/csf-firewall/pull/127)
- `refactor(install)`: Merge duplicated control panel sub-installer functions to `global.sh`.
- `refactor(install)`: Perl module `os.pl` failed with no explanation; improve Perl module `os.pl` error output.
- `fix(stats)`: Add file size validation, timeout, and error reporting for `ST_IPTABLES`.
- `fix(messenger)`: Prevent Messenger from running under `root` UID / GID.
- `fix(messenger)`: Reject root UID and GID values for `MESSENGER_USER`.
- `fix(messenger)`: Prevent blank hostnames; migrate from `/proc/sys/kernel/hostname` to Perl `Sys::Hostname`.
- `fix(messenger)`: Avoid restart loops; disable services after repeated failures.
- `fix(install)`: Verify ownership and permission of CSF files after install complete.
- `fix(ci)`: Set release archive contents to `root` ownership instead of ci build user.
- `fix(webui)`: Web ui `Refresh Now` button failed to immediately update logs
- `fix(checkip)`: Identify and reject all loopback addresses instead of only 127.0.0.1.
- `fix(checkip)`: Identify and reject all IPv6 / IPv4 mapped IPv6 loopback addresses.
- `fix(checkip)`: Identify and reject IPs with `/0` CIDR prefix unless explicitly allowed.
- `fix(checkip)`: Incorrect handling of `0.0.0.0`, `::`, and reverse DNS for IPv4 addresses ending in zero.
- `fix(recaptcha)`: Secure `reCAPTCHA.php` config file permissions from `644` => `0600`.
- `fix(recaptcha)`: Validate and log reCAPTCHA unblock requests before processing.
- `fix(lfd)`: Enforce minimum `LF_GLOBAL` interval of `300` seconds.
- `fix(sanity)`: Incorrect result from sanity checker for setting `ST_ENABLE` in csf.conf.
- `fix(csf)`: Add `setenv()` header, corrected `main()` function declaration in `csf.c`.
- `fix(lfd)`: Report `LF_DIST_INTERVAL` for FTP and SMTP login checks [#149](https://github.com/Aetherinox/csf-firewall/pull/149)
- `fix(regexmain)`: LFD did not capture Dovecot **"Inactivity during authentication"** login failures
- `fix(ui)`: Terminal output to CSF web ui no longer renders double spaced newlines.
- `fix(csget)`: Prevent unquoted urls with `&` from being treated as a shell operator.
- `fix(urlget)`: Preserve `$proxy` setting between requests passed to URLGet.
- `fix(config)`: Update TCP and UDP port descriptions above csf.conf settings `TCP_IN` and `UDP_IN`.
- `fix(cpanel)`: Assign `root:root` to whostmgr `/usr/local/cpanel/whostmgr/docroot/cgi/configserver`.
- `fix(cpanel)`: Resolve valid Apache status url, redact WHM status key for `/whm-server-status`.
- `fix(cyberpanel)`: Rename **CyberPanel** CSF menu from `Firewall > Manage rules` to `ConfigServer Firewall > Manage CSF`.
- `fix(cyberpanel)`: Prevent the CSF logo from reloading the interface inside a nested frame.
- `fix(interworx)`: Update **Interworx** menu labels `ConfigServer Plugins` => `ConfigServer Firewall`.
- `fix(cwp)`: Update **CWP** menu entry for CSF to load the `csfofficial` module instead of `csf`.
- `fix(servercheck)`: Detect php 8.6 `php -i` output.
- `refactor(servercheck)`: Remove tests for discontinued product **cPAddons**.
- `fix(servercheck)`: Remove duplicate subroutine `servicescheck`, replaced with newer version.
- `fix(csget)`: **[CVE-2026-65638](https://cve.org/CVERecord?id=CVE-2026-65638)**
- `fix(csf)`: **[CVE-2026-65639](https://cve.org/CVERecord?id=CVE-2026-65639)**
- `fix(messenger)`: **[CVE-2026-67402](https://cve.org/CVERecord?id=CVE-2026-67402)**
- `test(csf/lfd)`: Add env var for running ci/tests against `source` or `installed` modules.
- `docs(usage)`: Revise list of common service ports for [Cheatsheet: Ports](https://docs.configserver.dev/usage/cheatsheet/ports/)

<br />

### <!-- md:version stable- --> 15.10 <small>Feb 28 2026</small> { id="15.10" }

- `feat(conf)`: preserve custom user comments in config files across CSF updates
- `feat(cyberpanel)`: footer theme toggle now syncs CyberPanel and CSF WebUI themes
- `feat(webui)`: add new **RBLCheck** interface with `info` and `warning` message types during tests
- `feat(cpanel)`: implement new header layout
- `build(deps)`: remove external Perl dependency `URI::Escape`
- `refactor(core)`: consolidate codename detection into a single Perl subroutine
- `refactor(webui)`: use lookup table for **RBLCheck** processing
- `fix(cpanel)`: correct alternating table row colors in dark theme
- `fix(webui)`: hide **Cloudflare Integration** button when `CF_ENABLE = "0"`
- `fix(webui)`: hide **Statistics** buttons when `GD::Graph` dependency is missing
- `fix(webui)`: fix **Sponsor** container class causing excessive padding
- `fix(webui)`: fix main navigation text alignment in Chromium / Edge browsers
- `fix(webui)`: remove unsafe `innerHTML` usage to prevent potential XSS
- `fix(webui)`: strip ANSI SGR sequences from exec command output
- `fix(webui)`: enforce monospace font in config editor inputs
- `fix(cpanel)`: add Ace Editor support for light and dark themes
- `fix(core)`: properly escape and encode form input values
- `fix(messenger)`: prevent reCAPTCHA response truncation by increasing HTTP limit to `4096`
- `feat(communication)`: created Mattermost server https://mm.configserver.dev
    - Add Bridge between Discord and Mattermost servers
    - Discord server will remain online.
    - Mattermost server is for users wishing to not give their personal info to discord.

<br />

### <!-- md:version stable- --> 15.09 <small>Feb 23 2026</small> { id="15.09" }

- `feat(webui)`: added **dark theme**
- `feat(webui)`: urls in `/etc/csf/csf.conf` are now clickable in the **Firewall Configuration** web interface.
- `feat(webui)`: page **Firewall Configuration** now supports `SECTION:` tags as independent element.
- `feat(csf)`: correctly detect interactive `--version` input in the CLI.
- `feat(sponsor)`: sponsor icon updates:
    - new setting `SPONSOR_ICON_HIDE` in `/etc/csf/csf.conf`; hides sponsor icon in web footer.
    - new setting `SPONSOR_ICON_ANIM` in `/etc/csf/csf.conf`; enable/disable beating heart icon.
    - sponsor icon automatically hidden if user provides licensekey.
    - removed the beating animation for the sponsor icon.
- `feat(csf)`: added **AbuseIPDB** service template to the blocklist file `/etc/csf/csf.blocklists`.
- `feat(sponsor)`: added timeout functionality to ensure csf does not wait on sponsor confirmation.
- `feat(webmin)`: added setting `UI_WEBMIN_SHOW_BUTTON_CONFIG` to restore **Firewall Configuration** button in Webmin.
- `chore(directadmin)`: updated `plugin.conf` for CSF:
    - added `update_url` and `version_url` so DirectAdmin can fetch the latest version.
- `chore(cwp)`: re-brand `CentOS Web Panel` to `Control Web Panel` to reflect correct app name.
- `docs(install)`: added DirectAdmin instructions to the [Install](https://docs.configserver.dev/install/install/#install-directadmin) chapter in the documentation.
- `docs(integration)`: added AbuseIPDB integration to the documentation.
- `refactor(sponsor)`: re-wrote and migrated sponsorship functionality.
- `refactor(blocklists)`: CSF blocklist service files migrated to new Github repository:
    - https://github.com/ConfigServerApps/service-blocklists
- `refactor(repo)`: CSF repo size compressed after migrating blocklist service to seperate github repository.
- `refactor(docker)`: re-wrote POSIX compliant docker integration script in `extras/docker.sh`
    - added caching for docker container list generation.
    - added optional `--flags` such as `--help`, `--dryrun`, etc.
- `refactor(openvpn)`: re-wrote POSIX compliant openvpn integration script in `extras/openvpn.sh`.
- `refactor(install)`: added optional `--flags` such as `--help`, `--dryrun`, etc.
- `refactor(integration)`: added AbuseIPDB template to `/etc/csf/csf.blocklists` for improved integration.
- `security(csf)`: re-wrote backend after initial transition from CSF old developer to new
- `fix(directadmin)`: corrected an install script error:
    - fixed an improperly closed `if` condition in the `install.directadmin` script.
- `fix(cwp)`: segregate formatted `--version` output with no ANSI colors.
- `fix(cwp)`: properly sanitize version information sent between CSF and **Control Web Panel**.
    - XSS injection exists in Control Web Panel which could potentially allow for commands to be ran.
    - Ensure CSF itself cannot be part of the potential risk.
- `fix(webmin)`: support for almalinux, redhat, rocky10 based distros.
    - Debian, Ubuntu, ZorinOS: `/usr/share/webmin`
    - Redhat, AlmaLinux, Rocky 10: `/usr/libexec/webmin`
- `fix(webmin)`: descriptions for settings in interface now render correctly on the page with proper structure.
- `fix(webmin)`: correct numerous interface issues related to the **authentic** theme.
- `fix(regex)`: update ssh regex patterns to match changes in openssh >= 9.8 @Wolfgangasdf
- `fix(webui)`: bare-metal wallpaper positioning.
- `fix(webui)`: footer positioning issue.

<br />

### <!-- md:version stable- --> 15.08 <small>Dec 12 2025</small> { id="15.08" }

- `feat(cron)`: Perl cron `csget` re-written
    - Now compatible with all distros
    - Utilizes tertiary redundancy system for fetching updates:
        - `/usr/bin/wget`
        - `/usr/bin/curl`
        - `/usr/bin/GET`
    - New flags added:
        - `-r, --response `
        - `-n, --nosleep`
        - `-k, --kill`
        - `-l, --list`
        - `-d, --diag`
        - `-D, --debug`
        - `-v, --version`
        - `-h, --help`
- `feat(cli)`: new port management console commands via PR https://github.com/Aetherinox/csf-firewall/issues/57
    - `--addport`, `-ap`: Add a new port to your whitelist
    - `--removeport`, `-rp`: Remove an existing whitelisted port
    - `--listports`, `-lp`: List all ports that are whitelisted within your `/etc/csf/csf.conf`
- `feat(install)`: install scripts `install.*.sh` now detailed and proper output to user
- `feat(cwp)`: add logic to mitigate immutable flag +i on cwp installs; restore flag after install complete
- `feat(webmin)`: automatically install `webmin` module `/usr/local/csf/csfwebmin.tgz`
    - No longer requires webmin module to be manually imported
- `pref(blocklist)`: optimize blocklist generation [scripts](https://github.com/Aetherinox/csf-firewall/tree/main/.github/scripts)
- `refactor(cwp)`: centos web panel nav menu label for CSF changed
    - Renamed from `ConfigServer Scripts` to `ConfigServer Firewall`
- `refactor(license)`: update json response structure for license / insiders service
- `refactor(scripts)`: bash script `protect.sh` now POSIX compliant
- `refactor(install)`: make all bash `install.*.sh` installation scripts POSIX compliant
- `feat(core)`: add warning message if `LF_MODSEC_PERM` threshold below `3600` seconds (1 hour)
- `chore(core)`: add comment to `csf.conf` files to specifyinput value type for `LF_MODSEC_PERM`
- `chore(core)`: update config description for `LF_MODSEC`
- `chore(webmin)`: add property `longdesc` to `module.info` in CSF webmin module
- `chore(general)`: clean up files no longer used by application
- `chore(general)`: revise `csf.blocklists` with updated urls to the various blocklist services 
- `fix(cwp)`: centos control panel menu link `csfofficial` returned blank page
- `fix(core)`: prevent output if latest version and no terminal present, stops unnecessary update notifications; adds `#no critic`
- `fix(blocklist)`: remove duplicate entries from [highrisk](https://github.com/Aetherinox/csf-firewall/blob/main/.github/blocks/highrisk/01.ipset)  static blocklist
- `fix(scripts)`: add shellcheck directive to [extras/scripts/protect.sh](https://github.com/Aetherinox/csf-firewall/blob/main/extras/scripts/protect.sh)
- `fix(cron)`: cron `csget` incorrectly assigned wrong user:group to file; triggered SELinux security error
    - update `install.*.sh` scripts to assign `root:root`
- `docs(mkdocs)`: add new chapter [Advanced](https://docs.configserver.dev/advanced/)

<br />

### <!-- md:version stable- --> 15.07 <small>Oct 24 2025</small> { id="15.07" }

- `feat(webui)`: new "Resources" tab interface.
- `feat(webui)`: new release type "Insiders".
- `docs`: add Privacy Policy to CSF.
- `chore`: add Discord server
    - https://discord.configserver.dev
- `chore`: Remove spamhaus edrop list, merged with drop.
- `refactor`: Cyberpanel installation script to ensure POSIX compliant.
- `refactor`: Update functionality to support both numerical and tagged releases.
- `perf`: optimized logic to make restarts faster when using resource intense pre/post scripts
- `fix`: Cyberpanel integration error: 
    - `"address form post error Data supplied is not accepted"`
- `fix(webui)`: Dark-reader causing login page to not render properly.
- `fix(blocklists)`: Whitespace in ipset blocklist definitions causing entire blocklist to not load.

<br />

### <!-- md:version stable- --> 15.06 <small>Oct 16 2025</small> { id="15.06" }

- `fix(webmin)`: restore compatibility with Webmin v2.111 / Authentic v21.10
- `fix(webui)`: prevent misdetection as **Generic**, missing header icon, and generic footer

<br />

---

<br />

### <!-- md:version stable- --> 15.05 <small>Oct 16 2025</small> { id="15.05" }

- `fix`: Correct HTML escaping in the **Firewall Configuration** page to ensure settings are processed safely and correctly.
- `refactor`: Refactored `csf.sh` init.d script; POSIX compliant.

<br />

---

<br />

### <!-- md:version stable- --> 15.04 <small>Oct 15 2025</small> { id="15.04" }

- `feat`: Added new setting `UI_LOGS_REFRESH_TIME`
    - How frequently CSF automatically refreshes the displayed logs
- `feat`: Added new setting `UI_LOGS_START_PAUSED`
    - Define if automatic log refreshing on page load starts off running ++0++ or paused ++1++
- `fix`: Corrected an issue in the Webmin control panel where the log textbox height was set incorrectly on page load
- `docs`: Update Webmin installation

<br />

---

<br />

### <!-- md:version stable- --> 15.03 <small>Oct 15 2025</small> { id="15.03" }

- `feat`: Reduced the minimum font size allowed for FontMinus / FontPlus from 12px to `10px`
- `refactor`: Rewrote the JavaScript library `csfajaxtail.js` for improved optimization and maintainability
- `fix`: Restored missing **Module Config** and **Help** buttons in the Webmin header
- `docs`: Release blogs now support comments integrated from Github

<br />

---

<br />

### <!-- md:version stable- --> 15.02 <small>Oct 14 2025</small> { id="15.02" }

- `feat`: New login page for **Generic** installations
    - Light & Dark theme
    - New **csf.conf** setting:
        - `UI_RETRY_SHOW_REMAINING`
- `feat`: New footer design for improved consistency and navigation
    - Added logout button to footer for **Generic** installations
- `feat`: Integrated `csfpre.sh` and `csfpost.sh` directly into CSF for native pre/post script support
- `feat`: Configuration files now include headers visible in the GUI for easier file identification; called with `HEADER:`
- `feat`: New codename detection helper func for conditional statements depending on the installer used by end-user
- `feat`: Added an official help page to the download service
    - https://download.configserver.dev/help
- `feat`: Implemented Light/Dark mode toggle in the footer for better theme control
- `feat`: Added optional `Content Security Policy (CSP)` protection to web interface
    - New **csf.conf** settings:
        - `UI_CSP_ENABLED`
        - `UI_CSP_ADVANCED_ENABLED`
        - `UI_CSP_ADVANCED_RULE`
- `style`: Rewrote configuration file comments for clarity; now more descriptive, organized, and include practical examples
- `refactor`: re-write `ports-blacklist` to be POSIX compliant
- `refactor`: Download service now fetches version from Github repo; no longer requires manual bumps
- `refactor`: Overhauled the base `install.sh` script
    - Ensured full POSIX compliance
    - Added support for both absolute and relative execution paths
    - Introduced new flags: `--dryrun`, `--detect`, `--help`, `--version`
- `chore`: Update CSF SSL certificate and key
- `perf`: Implement CSS optimization to pre-load required stylesheets
- `docs`: Completed several pages, including:
    - Installation instructions for: vestacp, cyberpanel, cpanel, interworx, centos web panel (cwp)
    - Revised package / depenency commands to fix inconsistencies
- `fix`: Resolved missing VestaCP header on the `/list/csf` admin page
- `fix`: Restored CyberPanel integration functionality
- `fix`: Resolved regex pattern issues when dealing with strict conditions

<br />

---

<br />

### <!-- md:version stable- --> 15.01 <small>Oct 06 2025</small> { id="15.01" }

- `feat`: Register new domain https://configserver.dev
- `feat`: New blocklist service at https://blocklist.configserver.dev
- `chore`: Bring new update server online at https://download.configserver.dev
- `refactor`: Changed csf update server code to point to new csf domain
- `fix`: Invalid sessions still being able to access backend web interface assets

<br />

---

<br />

### <!-- md:version stable- --> 15.00 <small>Aug 28 2025</small> { id="15.00" }

- `chore`: Download and update servers taken offline
- `chore`: Disabled automatic updates within csf
- `chore`: Added country code validation and warning output
- `refactor`: Updated regex to extract client ip from logs
- `docs`: Changed license to GPLv3

<br />

---

<br />

### <!-- md:version stable- --> 14.24 <small>Aug 02 2025</small> { id="14.24" }

- `fix`: regression bug in v14.23 "Modified UI HTTP header checks to be case agnostic"

<br />

---

<br />

### <!-- md:version stable- --> 14.23 <small>July 21 2025</small> { id="14.23" }

- `change`: Modify Apache regex to detect "remote" or "client" as the IP trigger
- `change`: Mdified UI HTTP header checks to be case agnostic

<br />

---

<br />

### <!-- md:version stable- --> 14.22 <small>Sep 20 2024</small> { id="14.22" }

- `build`: Updates ConfigServer Firewall to v14.22
  - `remove`: session IP match check from DA login
  - `added`: example spamassassin temp file regex to csf.fignore for new installations

<br />

---

<br />

### <!-- md:version stable- --> 14.21 <small>Aug 30 2024</small> { id="14.21" }

- `change`: add header animations, app name returns user home
- `change`: clicking app logo or name now returns user to home page
- `change`: add favicon
- `change`: silence curl in openvpn patch
- `change`: removal of `NETWORK_MANUAL_MODE`, `NETWORK_ADAPT_NAME`
- `change`: new animated checkbox input for firewall profiles
- `change`: clicking logo in header now re-directs user to home
- `change`: enhanced login screen animations
- `change`: enhanced mobile view
- `build`: update main source release to CSF v14.21
- `build`: dark theme now compatible with CSF v14.21
- `fix`: docker inspect error when container has more than one network [#1](https://github.com/Aetherinox/csf-firewall/issues/1)
- `fix`: extended sized buttons with text cutting off
- `docs`: removal of manual mode values no longer needed

<br />

---

<br />

### <!-- md:version stable- --> 14.20 <small>Aug 28 2024</small> { id="14.20" }

- `feat`: add new patch `openvpn`
- `feat`: add new command-line arguments:
    - add `-d, --dev` for advanced logging
    - add `-f, --flush` to completely remove iptable rules
    - add `-r, --report` to display dependency stats, app information, etc.
    - add `-v, --version` to display patcher version
- `feat`: added new login page to dark theme
- `feat`: add dark theme
- `feat`: add traefik integration
- `feat`: add authentik integration
- `change`: docker patch now allows for multiple ip blocks to be whitelisted
- `change`: optimizations to load order
- `change`: updated toggle switches for various setting pages
- `change`: start migration of in-line style properties over to stylesheet
- `change`: new ruleset for openvpn integration
- `change`: auto disable csf TESTING mode when patch ran
- `change`: add `-r, --report` to display status of dependencies and setup
- `refactor`: re-write of script
- `refactor`: merge all scripts into one
- `fix`: interface bug which existed in light theme which caused certain divs to break
- `fix`: openvpn ip detection
- `fix`: issue with manual mode being disabled - #1
- `fix`: error `"docker network inspect" requires at least 1 argument.` - #1
- `fix`: error `invalid port/service '-j' error`
- `ci`: dark theme now included with all releases as .zip
- `ci`: auto-update /docs/ on push to repo
- `ci`: add workflow to automatically grab latest version of ConfigServer Firewall and append to each release
- `docs`: update to include traefik and authentic integration
- `docs`: rewrite documentation to include better instructions

<br />

---

<br />

### <!-- md:version stable- --> 14.19 <small>May 06 2024</small> { id="14.19" }

- `change`: switch to using iptables-nft if it exists in `/usr/sbin/iptables-nft`
- `added`: `IO::Handle::clearerr()` call before reading data from a log file
- `added`: "Require all granted" to the MESSENGER .htaccess file
- `added` UID/GID rules to IPv6 if enabled
- `modified`: dovecot regex to look for "failed: Connection reset by peer"

<br />

---

<br />