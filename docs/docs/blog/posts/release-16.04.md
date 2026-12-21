---
date: 2026-12-20
authors:
    - aetherinox
categories:
    - build:stable
    - changelog
    - ver:16.x
    - component:install
tags:
    - install
    - performance
links:
  - about/changelog.md
description: >
    Details regarding CSF release v16.04
title: >
    Release v16.04
comments: true
---

# Release: v16.04

The **v16.04** release addresses several bugs within CSF, including a recent **AbuseIP** module bug that appears in v16.03.

This release also adds the new **Sponsor Portal** button to the footer of the CSF web interface.

<!-- more -->

<br />

---

<br />

## Changelog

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
- `fix(lfd)`: Undefined import method with arguments `("abuseip")` via package `"ConfigServer::AbuseIP"` <!-- md:version bug-16.03 right -->
- `fix(security)`: Cluster config in web ui now rejects values that has quotes or newlines
- `fix(security)`: Cluster config in web ui now rejects attempts to pass unknown setting names
- `fix(servercheck)`: Incorrectly reported the wrong deprecated ciphers for TLS
- `docs(usage)`: Add new docs sub-category **"Default Configs"**; provides a copy of all `csf.conf` configs in their default state

<br /><br />

---

<br /><br />

## Details

A list of the most important changes are outlined below.

<br /><br />

### Feat: New setting URLGET_SSL_DISABLED

Log currently being built


<br /><br />

---

<br /><br />

### Fix: Undefined import ConfigServer::AbuseIP

This update fixes a bug which surfaced in CSF v16.03. You would receive this error in instances of restarting LFD, such
as the following:

=== ":aetherx-axs-square-terminal: Terminal"

    ```console
    $ sudo systemctl restart lfd
    lfd[44789]: Attempt to call undefined import method with arguments ("abuseip") via package "ConfigServer::AbuseIP" (Perhaps you forgot to load the package?) at /usr/sbin/lfd line 79.
    ```

<br /><br />

---

<br /><br />


## Full Changelog

The full changelog is available [here](../../about/changelog.md).

<br />
<br />