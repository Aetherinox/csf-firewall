---
title: "Updates › Getting Started"
tags:
  - update
  - legacy
---

This section provides guidance on updating your CSF installation. The update process you should follow
depends on the version of CSF you are currently running on your server.

Before proceeding, review the [Versioning](#versioning) section below to understand how CSF
releases are divided into different eras and to determine the correct update path for your installation.

<br />

---

<br />

## Versioning

This documentation breaks CSF up into **two** distinct development eras. This is explained below in the
section [About Legacy CSF](#about-legacy-csf).

| Version Range                                                                       | Reference             | Developer           | Coverage                          |
| ----------------------------------------------------------------------------------- | --------------------- | ------------------- | --------------------------------- |
| :aetherx-axb-csf-fill-stable:{ .csf-logo } [v15.01 and Newer](#v1501-to-newer)      | Modern                | Aetherinox          | Maintained after August 2025      |
| :aetherx-axb-csf-legacy-02:{ .csf-logo } [v15.00 and Older](#v1500-to-newer)        | Legacy                | Way to the Web      | Maintained before August 2025     |

<br />

### About Legacy CSF

In **August 2025**, the original developer of ConfigServer Security & Firewall, known as **Way to the Web Ltd.** 
officially closed their doors and ceased developing CSF, CXS, and all of their other in-house software.

Before shutting down, Way to the Web released one final version of CSF, tagged as 
:aetherx-axb-csf-legacy-02:{ .csf-logo } [**v15.00**](https://github.com/Aetherinox/csf-firewall/releases/tag/15.01).
This last version disabled all automatic updates to CSF, and rendered all previous versions of CSF prior to August 2025
(_v15.00 and older_) as unable to perform automatic updates any longer.

In late August 2025, we decided to continue support for CSF, and released our first version tagged 
:aetherx-axb-csf-fill-stable:{ .csf-logo } [**v15.01**](https://github.com/Aetherinox/csf-firewall/releases/tag/15.01)
on our [:aetherx-axb-github: repository](https://github.com/Aetherinox/csf-firewall/releases/), which re-enabled
automatic updates and brought all services back online.

Any server running CSF **v15.00 and older**, should migrate to this repository's maintained version of CSF
:aetherx-axb-csf-fill-stable:{ .csf-logo } [**v16.00**](https://github.com/Aetherinox/csf-firewall/releases/tag/16.00)
or newer, if you want automatic updates to function again.

<br />

---

<br />

## v15.01 to Newer

Use the guide below if all of the following apply to your setup:

- [x] You are currently running **modern CSF v15.01 or newer**, released by _Aetherinox_.
- [x] You want to update your existing CSF installation to a newer version.

<div class="grid cards" markdown>

-   :aetherx-axb-csf-fill-stable:{ .csf-logo } &nbsp; __[Update from v15.01 to Newer](../../install/update/v1501-to-newer.md)__

    ---

    Explains how to update CSF if you are running **CSF v15.01 or newer** by Aetherinox. This is for
    users who have already migrated their installation over from the legacy version by **Way to the Web Ltd**
    _(August 2025)_.

</div>

<br />
<br />

## v15.00 to Newer

Use the guide below if all of the following apply to your setup:

- [x] You are currently running **legacy CSF v15.00 or older**, released by _Way to the Web Ltd_.
- [x] You want to migrate from the legacy version to this maintained (modern) version.
- [x] You want **automatic updates** restored.

<div class="grid cards" markdown>

-   :aetherx-axb-csf-legacy-02:{ .csf-logo } &nbsp; __[Update from v15.00 legacy to Newer](../../install/update/v1500-to-newer.md)__

    ---

    Explains how to migrate your legacy version of CSF developed by **Way to the Web**, over to the modern version by
    Aetherinox. This includes all versions developed before August 2025 (15.00, 14.xx, 13.xx, etc.)

</div>

<br />

<br />
