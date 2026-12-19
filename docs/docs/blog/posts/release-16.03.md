---
date: 2026-12-19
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
    Details regarding CSF release v16.03
title: >
    Release v16.03
comments: true
---

# Release: v16.03

The **v16.03** release streamlines CSF installation across all supported control panels and provides clearer and more detailed output, making installation problems easier to identify and resolve.

This release also fixes a major performance bottleneck regarding lfd's process tracking, introduced in v16.02 (#153). On busy servers, lfd spent up to 50 seconds of every 60 second interval checking open connections, keeping a CPU core busy almost constantly. v16.03 brings those times back down to about one tenth of a second, and adds benchmark tests to catch slowdowns like this before release.

<!-- more -->

<br />

---

<br />

## Changelog

### <!-- md:version stable- --> 16.03 <small>Dec 19 2026</small> { id="16.03" }

- `feat(cloudflare)`: Add Cloudflare 'Global Token' validation before `"csf.cloudflare"` is processed
- `feat(packages)`: Detect missing dependencies on server
- `refactor(cloudflare)`: Revise `"csf.cloudflare"` header with better instructions
- `refactor(modules)`: Call imported subs by fully qualified name 
- `fix(cloudflare)`: Failed requests logged an empty message <!-- md:github issue-154 right --> <!-- md:version bug-14.x right -->
- `fix(cloudflare)`: CLI joined domain args with no separator <!-- md:github issue-154 right --> <!-- md:version bug-14.x right -->
- `fix(cloudflare)`: Automatic blocks never sent to Cloudflare <!-- md:github issue-154 right -->
- `fix(security)`: HTTPS requests now verify certificates
- `fix(install)`: Certain folders allow transverse permission for owner
- `fix(cpanel)`: Remove deprecated `"icon.gif"`; error "No such file or directory" <!-- md:version bug-12.x right -->
- `fix(webmin)`: Authentic theme not showing confirmation dialog for service shutdown
- `refactor(install)`: Revised installation process and better output to the user
- `fix(lfd)`: Process tracking checks raw socket hex instead of calling `addr_parse` for every socket <!-- md:github issue-153 right -->
- `fix(killssh)`: Match blocked IP on raw `/proc` hex <!-- md:github issue-153 -->
- `perf(checkip)`: `addr_parse` no longer uses `Net::IP` or `Math::BigInt`; perf boost <!-- md:github issue-153 right --> <!-- md:version bug-15.02 right -->
- `fix(getethdev)`: Passing binary without exec bit to getethdev can cause lfd to crash <!-- md:version bug-14.x right -->
- `fix(blocklists)`: Update url for ciarmy.com => https://cinsscore.com in `csf.blocklist`

<br /><br />

---

<br /><br />

## Details

A list of the most important changes are outlined below.
<br /><br />


### Feat: Add Cloudflare API Credential Validation

All information added to `/etc/csf/csf.cloudflare` will now be validated before the request is sent on to Cloudflare.
This includes providing a valid Cloudflare **global token**. Cloudflare credentials are checked against the formats
documented in the [Cloudflare API documentation](https://developers.cloudflare.com/fundamentals/api/get-started/token-formats/):

| Credential type   | Description                                             | Format                           |
|-------------------|---------------------------------------------------------|----------------------------------|
| Global API Key    | Global key tied to a user account with full access      | `cfk_[40 characters][checksum]`  |
| User API Token    | User-created token limited to selected permissions      | `cfut_[40 characters][checksum]` |
| Account API Token | Account-owned token that is not tied to a specific user | `cfat_[40 characters][checksum]` |

<br />

You must provide valid data for all of the fields below:

- Domain
- Username
- Account email address
- Cloudflare API credential

<br />

=== ":aetherx-axs-file: /etc/csf/csf.cloudflare"

    ```ini title="/etc/csf/csf.cloudflare"
    DOMAIN:configserver.dev:USER:csftest:CFACCOUNT:user@email.com:CFAPIKEY:XXXXXXXXXXXXXXXXXXXXXXXXXXXXXX:
    ```

<br />

Invalid or malformed entries are rejected before they can be used for Cloudflare API requests. These rejections will be
logged to `/var/log/lfd.log`:

```
lfd[ 557230 ] [ CloudFlare.pm::cf_err_action():81 ] [ error ]: CloudFlare:
    Skipping DOMAIN:[ configserver.dev ]
    CFAPIKEY is not a valid Cloudflare Global API Key
        (My Profile > API Tokens > API Keys > Global API Key)
```

<br />

Users can register for a **Cloudflare Global Token** below:

```embed
url:            https://dash.cloudflare.com/profile/api-keys
name:           Cloudflare › Create Global Token
desc:           Generate new Cloudflare API token for ConfigServer ban integration with the Cloudflare API.
image:          https://www.designyourway.net/blog/wp-content/uploads/2025/01/cloudfare-featured-1.jpg
favicon:        https://www.designyourway.net/blog/wp-content/uploads/2025/01/cloudfare-featured-1.jpg
favicon_size:   25
target:         new
accent:         934804E0
```

<br /><br />

---

<br /><br />

### Feat: Detect Missing Server Dependencies

Most CSF features only require Perl and its standard modules. Some optional integrations, however, depend on additional 
Perl modules or system packages.

CSF can now detect when a required dependency is unavailable and provide an installation command appropriate for the
server. This makes the failure easier to identify and correct without manually searching for the missing package.

For example, CSF's Cloudflare integration can send blocked IP addresses to the Cloudflare API in addition to applying
the local firewall rule. Secure API requests require the `LWP::Protocol::https` Perl module.

If the LWP module is unavailable on your server, CSF skips the Cloudflare request, explains why it failed, and displays
the command needed to install the dependency:

```console
$ csf --cloudflare tempadd deny 172.0.1.126 configserver.dev

FAIL    CloudFlare: [ 172.0.1.126 ] deny skipped; Perl module LWP::Protocol::https not installed. Install:
            cpan LWP::Protocol::https
```

<br />

The command that CSF will give you, depends on what package managers you have available to use. In some instances,
`CPAN` will be the default recommended method.



<br /><br />

---

<br /><br />



### Ref: Revise `csf.cloudflare` Header

In general, all information provided about the purpose of `/etc/csf/csf.cloudflare` was extremely limited. 

We have added extensive documentation at the top of the file as comments, which will explain how to set up the file,
configure your settings, and list the requirements for Cloudflare integration to work properly.

The new template for the file is provided below; directly linked from our Github repo:

=== ":aetherx-axb-perl: /etc/csf/csf.cloudflare"

    ``` ini
    --8<-- "https://raw.githubusercontent.com/Aetherinox/csf-firewall/main/src/csf.cloudflare"
    ```


<br /><br />

---

<br /><br />



### Fix: Failed requests logged empty message

<!-- md:github issue-154 left --> <!-- md:version bug-14.x left -->

A user reported bug stated that when a user enables Cloudflare integration `CF_ENABLE = 1`, any failed IP block requests
that were supposed to be handed off to the Cloudflare API, did not include the reason for the failure in `/var/log/lfd.log`.

A failed block request to Cloudflare can occur for several reasons, including:

- Invalid Cloudflare credentials
- Missing required Perl modules
- Duplicate Cloudflare rules
- Cloudflare API or network errors

<br />

Additionally, CSF erronomously wrote a returned error message to `/var/lib/csf/cloudflare.temp`, which should only be
used to store a valid Cloudflare rule ID. This made failed requests appear successful and could cause problems when CSF
later attempted to remove a rule from the temp file, that contained content that was not a rule.


<br />

Failed requests now record a failed Cloudflare API block request which will be written to `/var/log/lfd.log`. 
Nothing is be written to `cloudflare.temp` as of this update, unless Cloudflare returns a valid rule ID.

```log
CloudFlare: [192.0.2.124] block failed: 403 Forbidden (myuser)
CloudFlare: [192.0.2.126] deny skipped, no csf.cloudflare entry matched domain list [configserver.dev]
```

<br />

This bug was tracked down to earlier versions of CSF including `v14.x`.


<br /><br />

---

<br /><br />



### Fix: Cloudflare CLI combined multiple domains incorrectly

<!-- md:github issue-154 left --> <!-- md:version bug-14.x left -->

When multiple domains were passed to `csf --cloudflare` as separate arguments, CSF joined them without a separator:

```bash
csf --cloudflare tempadd deny 192.0.2.124 example.com example2.com
```

<br />

CSF interpreted multiple domains as a single value such as:

- `example.comexample2.com`

<br />

Since this value did not match any entry in `/etc/csf/csf.cloudflare`, the request was not sent to Cloudflare, and became meaingless. Previously, only comma separated domain lists worked correctly.

<br />

CSF now accepts domains separated by spaces, commas, or both:

```bash
csf --cloudflare tempadd deny 192.0.2.124 example.com example2.com
csf --cloudflare tempadd deny 192.0.2.124 example.com, example2.com
csf --cloudflare tempadd deny 192.0.2.124 example.com,example2.com
```

<br />

This correction applies to the Cloudflare `add`, `del`, `list`, and `tempadd` commands.

<br />

This bug was tracked down to earlier versions of CSF including `v14.x`.


<br /><br />

---

<br /><br />


### Fix: Automatic LFD Blocks Never Sent to Cloudflare

<!-- md:github issue-154 left --> <!-- md:version bug-14.x left -->

??? note "Original Bug Source"

    This bug was originally reported back in 2022 on the old ConfigServer forums. After this repository started our own fork, we have now addressed this issue.

<br />

When LFD blocked an IP because of ModSecurity (`LF_MODSEC`), CXS (`LF_CXS`), or a custom rule, the block was not sent to Cloudflare even when `/etc/csf/csf.cloudflare` contained a valid matching entry.

LFD records the affected domain each time the IP triggers a rule. With the default `LF_MODSEC = 5`, the resulting domain list may look like the following:

```text
www.example.com www.example.com www.example.com www.example.com www.example.com
```

<br />

CSF expected domains to be separated by commas. Space separated domains were joined into one invalid name, so no entry in `csf.cloudflare` matched. No Cloudflare block was created, and no error was logged.

The LFD ban message still included `(CF_ENABLE)`, which incorrectly made the request appear successful.

Automatic blocking only worked when a single domain was recorded or when `csf.cloudflare` contained a `DOMAIN:any` entry. Subdomains also failed to match their parent domain; as an example: `test.example.com` did not match `DOMAIN:example.com`.

<br />

CSF now correctly handles domain lists separated by spaces, commas, or both. Subdomains can also use the credentials configured for their parent domain.

If no matching entry is found, the reason is now written to `/var/log/lfd.log`:

```log
CloudFlare: [192.0.2.124] deny skipped, no csf.cloudflare entry matched domain list [...]
```



<br /><br />

---

<br /><br />



### Fix: HTTPS requests now verify certificates

When CSF downloads something over HTTPS (blocklists, updates, Cloudflare API calls), it now checks that the site's SSL certificate is valid. Before this, some download methods skipped the check, so a fake or intercepted site could be accepted without error.

This now applies to every download method CSF uses:

- `HTTP::Tiny`      certificate check turned on
- `LWP`             always checks, even if PERL_LWP_SSL_VERIFY_HOSTNAME=0 is set
- `curl`            no longer uses -k (skip check)
- `wget`            always checks, even if check_certificate = off in /etc/wgetrc


If an older server can no longer download updates or blocklists because of
outdated SSL certificates, the check can be turned off by setting
`GET_VERIFY_SSL` to `0` in `/usr/local/csf/lib/ConfigServer/URLGet.pm`. This
is not recommended, as it lets any site through without checking.


<br /><br />

---

<br /><br />



### Fix: addr_parse no longer uses `Net::IP` or `Math::BigInt`

In CSF [v16.02](./release-16.02.md), we corrected a zero-address check that treated raw hexadecimal socket addresses as
numeric values. Addresses beginning with a hexadecimal letter were incorrectly interpreted as empty and silently skipped.
This caused LFD Process Tracking to miss connections from roughly 40% of possible IPv4 client addresses, as well as IPv4
connections handled through IPv6 sockets. As a result, suspicious processes and their network activity could go
undetected and unreported.

The bug fix released in [v16.02](./release-16.02.md) introduced a new address conversion process using two new subroutines:

- `ConfigServer::CheckIP::addr_hex_to_ip()`
- `ConfigServer::CheckIP::addr_normalize()`

<br />

Both subroutines were called for every socket, and then further into the logic, the sub 
`ConfigServer::CheckIP::addr_parse()` was called. This subroutine created `Net::IP` objects and used `Net::IP->intip()` 
to build decimal addresses through `Math::Int`, one bit at a time.

<br />

Unfortunately, this correction introduced an unintended side effect that created a significant performance bottleneck.
The impact was not noticeable during small test-bench runs but became severe on active servers with many connections.
Processing each socket address took approximately **0.4 ms** to **2 ms**.

On a server with approximately 21,000 sockets, a single scan could take around 45 seconds of a configured 60 second 
`PT_INTERVAL`, consuming most of one CPU core for much of each interval.

**KillSSH** used the same processing code, which could also delay its response when detecting and blocking an attack.

<br />

CSF v16.03 retains the Process Tracking correction introduced in [v16.02](./release-16.02.md) while replacing the
expensive address-conversion process. Empty addresses are now identified directly from their raw hexadecimal values,
and valid addresses are converted using the faster `hex2ip()` and `ipv4in6()` subroutines.

Processing approximately 20,000 sockets now takes around `0.14 seconds`, compared with the previous 17 to 45 seconds.

**KillSSH** now converts the attacking IP into `/proc` hexadecimal format once and compares that value directly against
each socket entry. Previously, every socket address was converted separately before the comparison was performed.

The new process no longer creates `Net::IP` objects or calls `Math::BigInt()`. It produces the same IP address results
directly from the raw socket data with substantially less processing overhead.


<br />

#### Test Results

The tests results below were generated using our own in-house test script developed for benchmarking and tracking down
bottlenecks. Times vary by CPU; the speedup stays about the same.

<br />

##### Performance (16.02 vs 16.03)

lfd checks every open network connection on the server each time process tracking runs (`PT_INTERVAL`, default 60 seconds). In 16.02, this check became much slower. 16.03 fixes it.

|                                   | CSF 16.02    | CSF 16.03    | Improvement                   |
| --------------------------------- | ------------ | ------------ | ----------------------------- |
| Time per connection               | 2.39 ms      | 0.017 ms     | **137× faster**               |
| 5,000 connections                 | 24.2 seconds | 0.18 seconds | **137× faster**               |
| Share of 60s `PT_INTERVAL` used   | 40.3%        | 0.29%        |                               |
| Results                           | Same         | Same         | No change in what lfd detects |

<br />

##### Time Per Check

These numbers are based on the number of connections.

| Open connections | CSF 16.02      | CSF 16.03    |
| ---------------- | -------------- | ------------ |
| 1,000            | 2.4 seconds    | 0.02 seconds |
| 5,000            | 12 seconds     | 0.09 seconds |
| 10,000           | 24 seconds     | 0.17 seconds |
| 25,000           | 60 seconds ⚠️  | 0.44 seconds |
| 50,000           | 120 seconds ⚠️ | 0.87 seconds |

⚠️ The check takes longer than the default 60 second `PT_INTERVAL`. lfd falls behind and uses CPU constantly.


<br /><br />

---

<br /><br />


## Full Changelog

The full changelog is available [here](../../about/changelog.md).

<br />
<br />