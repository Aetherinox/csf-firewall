---
title: "Update › 15.00 to Newer"
tags:
  - waytotheweb
  - update
  - legacy
  - codename-legacy
---

This page explains how to update ConfigServer Firewall from any legacy version (v15.00 and older) by 
**Way to the Web Ltd** _(before August 2025)_ to the _modern_ **v15.01+**, maintained by our new repository.

<br />

These instructions are for users who fit the following criteria:

- [x] You are currently running _legacy_ **CSF v15.00 or older**, released by _Way to the Web Ltd_.
- [x] You want to migrate from the _legacy_ version to this maintained _modern_ version.
- [x] You want **automatic updates** restored.

<br />
<br />

---

<br />
<br />

## Versioning <!-- omit from toc -->

This documentation breaks CSF up into **two** distinct development eras. This is explained below in the
section [About Legacy CSF](#about-legacy-csf).

| Version Range                                                                                         | Reference | Developer      | Coverage                      | User Coming From              |
| ----------------------------------------------------------------------------------------------------- | --------- | -------------- | ----------------------------- | ----------------------------- |
| :aetherx-axb-csf-fill-stable:{ .csf-logo } [v15.01 and Newer](../../install/update/v1501-to-newer.md) | Modern    | Aetherinox     | Maintained after August 2025  | :aetherx-axd-square:          |
| :aetherx-axb-csf-legacy-02:{ .csf-logo } [v15.00 and Older](#perform-update)                          | Legacy    | Way to the Web | Maintained before August 2025 | :aetherx-axs-square-check:    |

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

## Perform Update <!-- omit from toc -->

To update CSF from **legacy** v15.00 and older, over to 
:aetherx-axb-csf-fill-stable:{ .csf-logo } [**v16.04**](https://github.com/Aetherinox/csf-firewall/releases/tag/16.04), 
download the latest version and run the installation script.

???+ Important "Before You Update"

    Make sure to back up any important configuration files located in :aetherx-axd-folder: `/etc/csf/`.

    Although existing files are never overwritten during the update process, it is strongly recommended
    to create backups before proceeding, as a general best practice.

<br />

If you don't have the latest version of CSF downloaded, grab it using one of the commands below:

=== ":aetherx-axs-file-zipper: .tgz"

    ```shell
    # Using wget (tgz)
    wget https://download.configserver.dev/csf.tgz

    # Using curl (tgz)
    curl -O https://download.configserver.dev/csf.tgz
    ```

=== ":aetherx-axs-file-zip: .zip"

    ```shell
    # Using wget (zip)
    wget https://download.configserver.dev/csf.zip

    # Using curl (zip)
    curl -O https://download.configserver.dev/csf.zip
    ```

<br />

Decompress / unzip the downloaded file:

=== ":aetherx-axs-file-zipper: .tgz"

    ```bash
    tar -xzf csf.tgz -C /tmp
    ```

=== ":aetherx-axs-file-zip: .zip"

    ```bash
    unzip csf.zip -d /tmp
    ```

<br />

Run the CSF install script:

=== ":aetherx-axd-command: Command"

      ```bash
      sudo sh /tmp/csf/install.sh
      ```

<br />

Once the install is complete, confirm that CSF is installed and running by accessing your server via
SSH. Run the CSF `version` command to confirm:

=== ":aetherx-axd-command: Command"

      ```shell
      sudo csf -v
      ```

=== ":aetherx-axs-square-terminal: Output"

      ```shell
      csf: v16.04 (generic)
      ```

<br />

The final required step, open :aetherx-axd-file:{ .icon-clr-tree-file } `/etc/csf/csf.conf` and make sure to set 
:aetherx-axd-gear: `TESTING` to `0`.

??? warning "Testing Mode Disables LFD"

    If you do not disable **testing mode** in :aetherx-axd-file:{ .icon-clr-tree-file } `/etc/csf/csf.conf`, 
    LFD will not start.

=== ":aetherx-axs-file-magnifying-glass: Find"

    ``` bash title="/etc/csf/csf.conf"
    # #
    #   SECTION:Initial Settings
    # #
    #   Testing flag - enables a cron job that clears iptables if there are
    #   configuration problems when csf starts. Keep this enabled until you are
    #   confident the firewall is working correctly. This helps prevent getting
    #   locked out of your server.
    #   
    #   Once confirmed, set this flag to 0 and restart csf. Stopping csf will
    #   remove the cron job from /etc/crontab.
    #   
    #   Note:       lfd will not start while this flag is enabled.
    # #

    TESTING = "1"
    ```

=== ":aetherx-axs-file-pen: Change To"

    ``` bash title="/etc/csf/csf.conf"
    # #
    #   SECTION:Initial Settings
    # #
    #   Testing flag - enables a cron job that clears iptables if there are
    #   configuration problems when csf starts. Keep this enabled until you are
    #   confident the firewall is working correctly. This helps prevent getting
    #   locked out of your server.
    #   
    #   Once confirmed, set this flag to 0 and restart csf. Stopping csf will
    #   remove the cron job from /etc/crontab.
    #   
    #   Note:       lfd will not start while this flag is enabled.
    # #

    TESTING = "0"
    ```

<br />

After you have modified the above setting, restart the `csf` and `lfd` services:

=== ":aetherx-axs-command: Command"

    ``` shell
    sudo csf -ra
    ```

<br />

Confirm the status of `csf` by running:

=== ":aetherx-axd-command: Command"

      ```shell
      sudo systemctl status csf
      ```

=== ":aetherx-axs-square-terminal: Output"

      ```shell
      ● csf.service - ConfigServer Security & Firewall - csf
          Loaded: loaded (/lib/systemd/system/csf.service; enabled; vendor preset: enabled)
          Active: active (exited) since Mon 2025-11-19 23:45:04 UTC; 14 seconds ago
        Main PID: 597 (code=exited, status=0/SUCCESS)
              CPU: 0min 14.956s

      Notice: journal has been rotated since unit was started, output may be incomplete.
      ```

<br />

If you see the status of CSF listed as `Active`, you are ready to go.

<br />
<br />

---

<br />
<br />

## Future Updates

After you have migrated from Way to the Web's v15.00 to v15.01 or newer, this will give you the ability to utilize 
CSF's automatic update functionality for any future updates you wish to apply.

From this point forward, follow the update instructions located on the page 
[v15.01 to Newer](../../install/update/v1501-to-newer.md).

<br />
<br />

---

<br />
<br />

## Troubleshooting

The following is a list of questions a user may have regarding updates to CSF, and information about certain 
issues that may arise:

<br />

??? faq "Why do I need to perform a manual update from legacy v15.00 _(Way to the Web)_ to v15.01+ _(Aetherinox)_?"

    <div class="details-content">

    The last release of CSF from the original developer, _Way to the Web_, was **v15.00**. In the last release, 
    all connectivity was completely removed from the code, including the update servers.

    As a result, the update functionality within CSF can no longer locate active update servers and will simply
    time out when checking for updates.

    The modern version :aetherx-axb-csf-fill-stable:{ .csf-logo } v15.01+ by Aetherinox implemented new update
    servers, however, anyone running the :aetherx-axb-csf-legacy-02:{ .csf-logo } legacy version will not be
    able to connect to these servers until the code itself is updated.

    When migrating to :aetherx-axb-csf-fill-stable:{ .csf-logo } CSF **v15.01**, a manual upgrade is required
    in order to configure the software to use the new update servers provided by this repository.

    After completing this one-time manual upgrade, CSF will then resume running automatic updates and install
    future releases.

    </div>

??? faq "Is the update process the same as the original?"

    <div class="details-content">

    Yes. This version of CSF was designed to maintain familiarity for existing users.

    All update procedures, including first-time installs and subsequent updates, follow the same steps 
    used in legacy :aetherx-axb-csf-legacy-02:{ .csf-logo } **v15.00**.

    </div>

??? faq "Browser says **access restricted** when I access the CSF web ui using port `6666`"

    <div class="details-content">

    Out-of-box, Firefox and Chromium-based browsers block access to port `6666`.

    To access the CSF web interface, you either need to configure your browser to allow access
    to port `6666`; OR you must change the port assigned to the CSF web interface.

    To allow port `6666` in your browser, follow the instructions on the page 
    [Troubleshooting › Address Restricted](../../usage/troubleshooting/webui.md#browser-this-address-is-restricted)

    To change the port assigned to the CSF web interface, follow the instructions on the page 
    [Install › Web Interface › Setup](../../install/webui.md#step-2-enable-web-ui).

    </div>

<br />
<br />

---

<br />
<br />

## Next Steps <!-- omit from toc -->

{==

Select what documentation you would like to proceed with next ...

==}

<div class="grid cards" markdown>

-   :aetherx-axs-gear-complex: &nbsp; __[Start System Services](../../install/services.md)__

    ---

    Starting CSF requires disabling testing mode and enabling the firewall so it
    runs normally.  

    This chapter explains how to start both CSF and LFD services and ensure they
    launch on boot.  

    You'll also find troubleshooting tips for common startup errors and how to
    fix them quickly.  

-   :aetherx-axs-browser: &nbsp; __[Enable Web Interface](../../install/webui.md)__

    ---

    The web interface lets you manage your firewall through a browser instead
    of a command line.  

    This chapter covers installation of dependencies, enabling the interface,
    and whitelisting your IP for security.  

</div>

[^1]:
    Modern web browsers will not let you directly access anything using port `6666`. You must force 
    Firefox and Chomium based browsers to accept connections to this port by following the instructions
    described in the chapter 
    [Troubleshooting › Address Restricted](../../usage/troubleshooting/webui.md#browser-this-address-is-restricted).

<br />
<br />
