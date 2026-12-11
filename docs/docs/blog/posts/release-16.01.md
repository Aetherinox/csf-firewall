---
date: 2026-12-10
authors:
    - aetherinox
categories:
    - build:stable
    - changelog
    - ver:16.x
description: >
    Details regarding CSF release v16.01
title: >
    Release v16.01
comments: true
---

# Release: v16.01

The **v16.01** release is a very small update to address a few bugs / oversights in the initial v16.00 release.

<!-- more -->

<br />

---

<br />

## Changelog

### <!-- md:version stable- --> 16.01 <small>Dec 08 2026</small> { id="16.01" }

- `fix(csf)`: Undefined subroutine `Packages::getcommand` (ref: [#150](https://github.com/Aetherinox/csf-firewall/issues/150))
- `fix(packages)`: Global symbol `$config_obj` requires explicit package name (ref: [#150](https://github.com/Aetherinox/csf-firewall/issues/150))

<br />
<br />

## Details

A list of the most important changes are outlined below.

<br />

### Bug: Undefined subroutine `Packages::getcommand`

Fixed `csf.pl` calling `ConfigServer::Packages::getcommand()` without loading module `ConfigServer::Packages`. 

If you were affected by this bug, you would receive an error any time you ran a CSF command:

```shell
$ sudo csf -ra

Undefined subroutine ConfigServer::Packages::getcommand called at /usr/sbin/csf line 851.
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