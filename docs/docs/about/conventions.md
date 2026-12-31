# Conventions

This documentation use some symbols for illustration purposes. Before you read on, please make sure you've made yourself familiar with the following list of conventions on this page, as they are used quite frequently.

<br />

## General Badges

The badges in this section are for general use.

<br />

### <!-- md:flag -->  Flags { #flags data-toc-label="Flags" }

These icons denote / mark a particular item with a specific category type. Use these to indicate that a feature or service is `experimental`, `dangerous`, `setting`, or `required`.

:   <!-- md:flag --> Default  `<!-- @md:flag -->`
:   <!-- md:flag experimental --> Experimental  `<!-- @md:flag experimental -->`
:   <!-- md:flag required --> Required  `<!-- @md:flag required -->`
:   <!-- md:flag customization --> Customization  `<!-- @md:flag customization -->`
:   <!-- md:flag metadata --> Metadata  `<!-- @md:flag metadata -->`
:   <!-- md:flag dangerous --> Dangerous  `<!-- @md:flag dangerous -->`
:   <!-- md:flag multiple --> Multiple  `<!-- @md:flag multiple -->`
:   <!-- md:flag setting --> Setting  `<!-- @md:flag setting -->`

<br />

#### Default
<!-- md:flag --> Default  `<!-- @md:flag -->`

Indicates that an entry is a configurable setting or feature. Not specifying a valid flag will simply show an icon with no label.

<br />
<br />

#### Experimental
<!-- md:flag experimental --> Experimental  `<!-- @md:flag experimental -->`

Indicates that this feature is experimental or in a testing phase. Its behavior may change in future releases.

<br />
<br />

#### Required
<!-- md:flag required --> Required  `<!-- @md:flag required -->`

Indicates that this setting cannot be empty or null. A value **must** be provided for CSF to successfully validate it.

<br />
<br />

#### Customization
<!-- md:flag customization --> Customization  `<!-- @md:flag customization -->`

Indicates that the thing described is a customization that must be added by the end-user.

<br />
<br />

#### Metadata
<!-- md:flag metadata --> Metadata  `<!-- @md:flag metadata -->`

This symbol denotes that the thing described is a metadata property, which can be 
used in Markdown documents as part of the front matter definition.

<br />
<br />

#### Multiple Instances
<!-- md:flag multiple --> Multiple  `<!-- @md:flag multiple -->`

Indicates that a specific feature can be utilized in multiple-instances, or it denotes multiple CSF themes.

<br />
<br />

#### Setting
<!-- md:flag setting --> Setting  `<!-- @md:flag setting -->`

Indicates the subject being described is a user configurable setting, or is part of the CSF config file at
`/etc/csf/csf.conf`.

<br />
<br />

#### Dangerous
<!-- md:flag dangerous --> Dangerous  `<!-- @md:flag dangerous -->`

Indicates that modifying the specified setting, or changing a specific feature within CSF, can result 
in stability issues, or be less secure than the alternative.

Change this setting at your own descretion.

<br />
<br />

---

<br />
<br />

### <!-- md:control -->  Controls { #controls data-toc-label="Controls" }

These icons deonote what type of control a specified setting uses if the settings are controlled by a graphical user interface.

:   <!-- md:control --> default  `<!-- @md:control -->`
:   <!-- md:control toggle --> toggle  `<!-- @md:control toggle -->`
:   <!-- md:control toggle_on --> toggle on  `<!-- @md:control toggle_on -->`
:   <!-- md:control toggle_off --> toggle off  `<!-- @md:control toggle_off -->`
:   <!-- md:control textbox --> textbox  `<!-- @md:control textbox -->`
:   <!-- md:control dropdown --> dropdown  `<!-- @md:control dropdown -->`
:   <!-- md:control button --> button  `<!-- @md:control button -->`
:   <!-- md:control slider --> slider  `<!-- @md:control slider -->`
:   <!-- md:control volume --> docker volume  `<!-- @md:control volume -->`
:   <!-- md:control env --> env variable  `<!-- @md:control env -->`
:   <!-- md:control color #FFFFFF #121315 -->  `<!-- @md:control color #FFFFFF #121315 -->`

<br />

#### Default
<!-- md:control --> Default  `<!-- @md:control -->`

Indicates that a control is a textbox.

<br />
<br />

#### Toggle
<!-- md:control toggle --> Toggle  `<!-- @md:control toggle -->`

Indicates that a graphical user interface control is a toggle switch.

<br />
<br />

#### Toggle (On)
<!-- md:control toggle_on --> Toggle (On) `<!-- @md:control toggle_on -->`

Indicates that a graphical user interface control is a toggle switch set in the **on** position.

<br />
<br />

#### Toggle (Off)
<!-- md:control toggle_off --> Toggle (Off) `<!-- @md:control toggle_off -->`

Indicates that a graphical user interface control is a toggle switch set in the **off** position.

<br />
<br />

#### Textbox
<!-- md:control textbox --> Textbox `<!-- @md:control textbox -->`

Indicates that a graphical user interface control is a textbox.

<br />
<br />

#### Dropdown
<!-- md:control dropdown --> Dropdown `<!-- @md:control dropdown -->`

Indicates that a graphical user interface control is a dropdown / select box.

<br />
<br />

#### Button
<!-- md:control button --> Button `<!-- @md:control button -->`

Indicates that a graphical user interface control is a button.

<br />
<br />

#### Slider
<!-- md:control slider --> Slider `<!-- @md:control slider -->`

Indicates that a graphical user interface control is a slider / range input.

<br />
<br />

#### Docker Volume  { #volume data-toc-label="Volume" }
<!-- md:control volume --> Volume `<!-- @md:control volume -->`

Indicates that an item is a mountable docker volume.

<br />
<br />

#### Env
<!-- md:control env --> Environment Variable `<!-- @md:control env -->`

Indicates that an item is a environment variable.

<br />
<br />

#### Color
<!-- md:control color #FFFFFF #121315 --> Color `<!-- @md:control color #FFFFFF #121315 -->`

Indicates that a graphical user interface control accepts a color property.

<br />
<br />

---

<br />
<br />

### <!-- md:version --> Release Type { #release-types data-toc-label="Release Types" }

This badge denotes which version of CSF the content applies to. Hover over the version number to view its changelog.
Versions older than v14.19 are not in the changelog, and will show a legacy release message instead.

If a **stable** or **dev** badge is shown next to a feature, you need that version of CSF or later to use it. A **bug**
badge shows the first version of CSF which had the bug.

Badges are aligned to the left by default. Add `right` or `r` to the end to align a badge to the right.

| Tag                                                                  | Code                                      |
| -------------------------------------------------------------------- | ----------------------------------------- |
| <!-- md:version --> Default                                          | `<!-- @md:version -->`                    |
| <!-- md:version right --> Default, right aligned                     | `<!-- @md:version right -->`              |
| <!-- md:version stable --> Stable                                    | `<!-- @md:version stable -->`             |
| <!-- md:version dev --> Dev                                          | `<!-- @md:version dev -->`                |
| <!-- md:version bug --> Bug                                          | `<!-- @md:version bug -->`                |
| <!-- md:version 15.00 --> Version                                    | `<!-- @md:version 15.00 -->`              |
| <!-- md:version 15.00 right --> Version, right aligned               | `<!-- @md:version 15.00 right -->`        |
| <!-- md:version stable-15.00 --> Stable version                      | `<!-- @md:version stable-15.00 -->`       |
| <!-- md:version stable-15.00 right --> Stable version, right aligned | `<!-- @md:version stable-15.00 right -->` |
| <!-- md:version stable-11.00 --> Stable version, legacy              | `<!-- @md:version stable-11.00 -->`       |
| <!-- md:version dev-15.00 --> Dev version                            | `<!-- @md:version dev-15.00 -->`          |
| <!-- md:version dev-15.00 right --> Dev version, right aligned       | `<!-- @md:version dev-15.00 right -->`    |
| <!-- md:version bug-16.02 --> Bug since version                      | `<!-- @md:version bug-16.02 -->`          |
| <!-- md:version bug-16.02 right --> Bug since version, right aligned | `<!-- @md:version bug-16.02 right -->`    |
| <!-- md:version bug-12.xx --> Bug since version, legacy              | `<!-- @md:version bug-12.xx -->`          |
| <!-- md:version public-15.00 --> Same as stable                      | `<!-- @md:version public-15.00 -->`       |
| <!-- md:version development-15.00 --> Same as dev                    | `<!-- @md:version development-15.00 -->`  |
| <!-- md:version broken-16.02 --> Same as bug                         | `<!-- @md:version broken-16.02 -->`       |


<br />


### <!-- md:github --> Github Issue { #github-ref data-toc-label="Github Issue" }

This badge denotes that the specific text is associated with a Github issue or pull request. You can click
on the badge to view it on Github.

Badges with a number are aligned to the right by default. Add `left` or `l` to the end to align a badge to the left.

| Tag                                                           | Code                                  |
| ------------------------------------------------------------- | ------------------------------------- |
| <!-- md:github --> Default                                    | `<!-- @md:github -->`                 |
| <!-- md:github right --> Default, right aligned               | `<!-- @md:github right -->`           |
| <!-- md:github issue-154 --> Issue                            | `<!-- @md:github issue-154 -->`       |
| <!-- md:github issue-154 right --> Issue, right aligned       | `<!-- @md:github issue-154 right -->` |
| <!-- md:github issue-154 left --> Issue, left aligned         | `<!-- @md:github issue-154 left -->`  |
| <!-- md:github pull-154 --> Pull request                      | `<!-- @md:github pull-154 -->`        |
| <!-- md:github pull-154 right --> Pull request, right aligned | `<!-- @md:github pull-154 right -->`  |
| <!-- md:github pull-154 left --> Pull request, left aligned   | `<!-- @md:github pull-154 left -->`   |


<br />


### <!-- md:default -->  Default Value { #default data-toc-label="Default Values" }

This badge denotes the default value for a setting. If you need to revert a setting back to the default
value; this is the value you should use.

| Tag                                                              | Code                            |
| ---------------------------------------------------------------- | ------------------------------- |
| <!-- md:default --> Setting has default value                    | `<!-- @md:default -->`          |
| <!-- md:default none --> Setting has no default value or empty   | `<!-- @md:default none -->`     |
| <!-- md:default computed --> Setting is auto computed by the app | `<!-- @md:default computed -->` |
| <!-- md:default `false` --> Default value is false               | `<!-- @md:default false -->`    |


<br />


### <!-- md:command -->  Command { #command data-toc-label="Commands" }

This badge denotes a command that can be executed via a terminal, command prompt or some other console.

| Tag                                                                       | Code                               |
| ------------------------------------------------------------------------- | ---------------------------------- |
| <!-- md:command -->                                                       | `<!-- @md:command -->`             |
| <!-- md:command `-s,  --start` -->                                        | `<!-- @md:command -s, --start -->` |


<br />


### <!-- md:3rdparty -->  3rd Party { #3rdparty data-toc-label="3rd Party" }

This badge denotes 3rd-party support for either another application, package, library, or external service.

| Tag                       | Code                         |
| ------------------------- | ---------------------------- |
| <!-- md:3rdparty -->      | `<!-- @md:3rdparty -->`      |
| <!-- md:3rdparty mike --> | `<!-- @md:3rdparty mike -->` |


<br />



### <!-- md:docs -->  Documentation { #docs data-toc-label="View Documentation" }


This badge denotes that this specific item has additional documentation which you can click the badge for, and be 
taken to another website / page.

| Tag                                                         | Code                                                           |
| ----------------------------------------------------------- | -------------------------------------------------------------- |
| <!-- md:docs -->                                            | `<!-- @md:docs -->`                                            |
| <!-- md:docs ../services/blocklist.configserver.md self --> | `<!-- @md:docs ../services/blocklist.configserver.md self -->` |
| <!-- md:docs ../services/blocklist.configserver.md new -->  | `<!-- @md:docs ../services/blocklist.configserver.md new -->`  |
| <!-- md:docs https://google.com new -->                     | `<!-- @md:docs https://google.com new -->`                     |

<br />




### <!-- md:plugin -->  Plugin { #plugin data-toc-label="Plugins" }

This badge denotes that a specific feature requires a plugin in order to function.

| Tag                                          | Code                                       |
| -------------------------------------------- | ------------------------------------------ |
| <!-- md:plugin -->                           | `<!-- @md:plugin -->`                      |
| <!-- md:plugin name -->                      | `<!-- @md:plugin name -->`                 |
| <!-- md:plugin [typeset] – built-in -->      | `<!-- @md:plugin [typeset] – built-in -->` |


<br />
<br />


### <!-- md:feature -->  Feature { #feature data-toc-label="Features" }

This badge denotes an optional feature within CSF. The name of the feature can have spaces. If you do not
provide a name, only the icon is shown.

| Tag                                          | Code                                  |
| -------------------------------------------- | ------------------------------------- |
| <!-- md:feature --> Icon only                | `<!-- @md:feature -->`                |
| <!-- md:feature GeoIP Blocking --> With name | `<!-- @md:feature GeoIP Blocking -->` |
| <!-- md:feature `CC_DENY` --> Name as code   | ``<!-- @md:feature `CC_DENY` -->``    |

This badge may also be used in a heading. The name will show in the table of contents:

```markdown
#### <!-- @md:feature GeoIP Blocking -->
```


<br />
<br />


### <!-- md:requires -->  Requires File { #requires data-toc-label="Requires" }

This badge denotes a file which must exist in order for a feature to function. Hover over the icon to view
which file is required. If you do not provide a file, only the icon is shown.

| Tag                                                   | Code                                          |
| ----------------------------------------------------- | --------------------------------------------- |
| <!-- md:requires --> Icon only                        | `<!-- @md:requires -->`                       |
| <!-- md:requires /etc/csf/csf.conf --> File path      | `<!-- @md:requires /etc/csf/csf.conf -->`     |
| <!-- md:requires `/etc/csf/csf.conf` --> Path as code | ``<!-- @md:requires `/etc/csf/csf.conf` -->`` |

The badge is usually located under the heading of the feature which needs the file:

```markdown
### CSGet
<!-- @md:requires /etc/cron.daily/csget -->
```


<br />
<br />


### <!-- md:source -->  Source File { #source data-toc-label="Source" }

This badge denotes which file a setting or feature can be found in. It can also show the location of a file, such
as a log or script. Hover over the icon to view the location. If you do not provide a file, only the icon is shown.

| Tag                                                 | Code                                        |
| --------------------------------------------------- | ------------------------------------------- |
| <!-- md:source --> Icon only                        | `<!-- @md:source -->`                       |
| <!-- md:source /etc/csf/csf.conf --> File path      | `<!-- @md:source /etc/csf/csf.conf -->`     |
| <!-- md:source get.sh --> File name                 | `<!-- @md:source get.sh -->`                |
| <!-- md:source `/etc/csf/csf.conf` --> Path as code | ``<!-- @md:source `/etc/csf/csf.conf` -->`` |

This badge is usually located under the heading of a setting. It can be used with other badges:

```markdown
#### LF_SSHD
<!-- @md:flag required --> <!-- @md:source /etc/csf/csf.conf --> <!-- @md:default `5` -->
```



<br />
<br />



### <!-- md:flag setting -->  Configurable Settings { #setting data-toc-label="Configurable Setting" }

This badge denotes a setting which can be changed by the user, such as a setting in `/etc/csf/csf.conf`.

| Tag                                | Code                                |
| ---------------------------------- | ----------------------------------- |
| <!-- md:flag setting --> Icon only | `<!-- @md:flag setting -->`         |
| <!-- md:flag setting --> LF_SSHD   | `<!-- @md:flag setting --> LF_SSHD` |

This badge is usually located in the heading of a setting. Other badges may be under the heading:

```markdown
#### <!-- @md:flag setting --> LF_SSHD
<!-- @md:source /etc/csf/csf.conf --> <!-- @md:default `5` -->
```

<br />

You can also use `md:setting` to create a heading for a setting, which can be linked to from anywhere on the page. The
full name is used for the link, and only the text after the last `.` is shown:

#### <!-- md:setting csf.conf.LF_SSHD -->

```markdown
#### <!-- @md:setting csf.conf.LF_SSHD -->
```

To link to the setting, place the full name inside brackets:

```markdown
View the setting [csf.conf.LF_SSHD][] for more information.
```

The name does not need a `.`; you can also use `LF_SSHD`. `md:setting` must be the only thing in the heading, and cannot be
used in a table.


<br />
<br />


### <!-- md:argument -->  Command Argument { #argument data-toc-label="Command Argument" }

This badge denotes an argument which can be passed to a command, such as a protocol or port number. If you do not
provide an argument, only the icon is shown.

| Tag                                                                     | Code                                                    |
| ----------------------------------------------------------------------- | ------------------------------------------------------- |
| <!-- md:argument --> Icon only                                          | `<!-- @md:argument -->`                                 |
| <!-- md:argument --addport --> Argument                                 | `<!-- @md:argument --addport -->`                       |
| <!-- md:argument `<port>` --> Value of an argument                      | ``<!-- @md:argument `<port>` -->``                      |
| <!-- md:argument `--addport <protocol>:<port>` --> Argument with values | ``<!-- @md:argument `--addport <protocol>:<port>` -->`` |
| <!-- md:argument [--addport][Cheatsheet] --> Argument with link         | `<!-- @md:argument [--addport][Cheatsheet] -->`         |

<br />

If an argument has `<` or `>`, it must be placed inside backticks; otherwise the text will not show.

This badge is usually above the description of an argument:

```markdown
<!-- @md:argument `<port>` -->

:   The `<port>` to add or remove from your whitelist. Valid port numbers range from `0` to `65535`.
```

<br />

A link can also be added using a ref style link, defined at the bottom of the page:

```markdown
<!-- @md:argument [--addport][Cheatsheet] -->

[Cheatsheet]: ../usage/cheatsheet/commands.md
```

[Cheatsheet]: ../usage/cheatsheet/commands.md


<br />
<br />


### <!-- md:markdown -->  Markdown Extension { #markdown-extension data-toc-label="Markdown Extension" }

This badge denotes a Markdown extension which must be enabled in `mkdocs.yml` in order for a feature of our documentation
to function. If you do not provide a name, only the icon is shown.

| Tag                                                               | Code                                             |
| ----------------------------------------------------------------- | ------------------------------------------------ |
| <!-- md:markdown --> Icon only                                    | `<!-- @md:markdown -->`                          |
| <!-- md:markdown admonition --> Extension                         | `<!-- @md:markdown admonition -->`               |
| <!-- md:markdown `pymdownx.details` --> Extension as code         | ``<!-- @md:markdown `pymdownx.details` -->``     |
| <!-- md:markdown [admonition][Admonition] --> Extension with link | `<!-- @md:markdown [admonition][Admonition] -->` |

This badge is usually located under the heading of the feature which needs the extension:

```markdown
### Admonitions
<!-- @md:markdown admonition -->
```

A link can also be added using a ref style link, defined at the bottom of the page:

```markdown
<!-- @md:markdown [admonition][Admonition] -->

[Admonition]: https://python-markdown.github.io/extensions/admonition/
```

[Admonition]: https://python-markdown.github.io/extensions/admonition/


<br />
<br />


### <!-- md:fileViewDLExt -->  File Preview { #file-preview data-toc-label="File Preview" }

These badges show buttons which allow the user to **view** or **download** a file. Some badges also show the extension
or name of the file. All links open in a new window.

Add `left` / `l` or `right` / `r` to the end to align a badge. The default alignment is different for each badge.

<br />

#### fileViewDLExt

Shows a view button, a download button, and the extension of the file. The first link is the file to view, and the second
link is the file to download. The extension is only shown if the second link has one. If you do not provide
a second link, only the view button is shown. Aligned to the right by default.

| Tag                                                                                                         | Code                                                     |
| ----------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| <!-- md:fileViewDLExt --> Icon only                                                                         | `<!-- @md:fileViewDLExt -->`                             |
| <!-- md:fileViewDLExt https://example.com/sample.txt https://example.com/sample.zip --> View + download     | `<!-- @md:fileViewDLExt VIEW_URL DOWNLOAD_URL -->`       |
| <!-- md:fileViewDLExt https://example.com/sample.txt https://example.com/sample.zip right --> Right aligned | `<!-- @md:fileViewDLExt VIEW_URL DOWNLOAD_URL right -->` |
| <!-- md:fileViewDLExt https://example.com/sample.txt https://example.com/sample.zip left --> Left aligned   | `<!-- @md:fileViewDLExt VIEW_URL DOWNLOAD_URL left -->`  |

Full example:

```markdown
<!-- @md:fileViewDLExt https://example.com/sample.txt https://example.com/sample.zip left -->
```

<br />

#### fileDLExt

Shows a download button, and the extension of the file. Aligned to the right by default.

| Tag                                                                       | Code                                                          |
| ------------------------------------------------------------------------- | ------------------------------------------------------------- |
| <!-- md:fileDLExt https://example.com/sample.zip --> Download             | `<!-- @md:fileDLExt https://example.com/sample.zip -->`       |
| <!-- md:fileDLExt https://example.com/sample.zip right --> Right aligned  | `<!-- @md:fileDLExt https://example.com/sample.zip right -->` |
| <!-- md:fileDLExt https://example.com/sample.zip left --> Left aligned    | `<!-- @md:fileDLExt https://example.com/sample.zip left -->`  |
| <!-- md:fileDLExt https://example.com/download left --> No file extension | `<!-- @md:fileDLExt https://example.com/download left -->`    |

<br />

#### fileView

Shows a view button for a specific file. Aligned to the right by default.

| Tag                                                                     | Code                                                         |
| ----------------------------------------------------------------------- | ------------------------------------------------------------ |
| <!-- md:fileView https://example.com/sample.txt --> View                | `<!-- @md:fileView https://example.com/sample.txt -->`       |
| <!-- md:fileView https://example.com/sample.txt right --> Right aligned | `<!-- @md:fileView https://example.com/sample.txt right -->` |
| <!-- md:fileView https://example.com/sample.txt left --> Left aligned   | `<!-- @md:fileView https://example.com/sample.txt left -->`  |

<br />

#### fileSourceCode

Shows a Github button, and the full name of the file. Used to link to a file in a Github repository. Aligned to the left
by default.

| Tag                                                                                                              | Code                                         |
| ---------------------------------------------------------------------------------------------------------------- | -------------------------------------------- |
| <!-- md:fileSourceCode https://github.com/Aetherinox/csf-firewall/blob/main/src/csget.pl --> Source code         | `<!-- @md:fileSourceCode FILE_URL -->`       |
| <!-- md:fileSourceCode https://github.com/Aetherinox/csf-firewall/blob/main/src/csget.pl left --> Left aligned   | `<!-- @md:fileSourceCode FILE_URL left -->`  |
| <!-- md:fileSourceCode https://github.com/Aetherinox/csf-firewall/blob/main/src/csget.pl right --> Right aligned | `<!-- @md:fileSourceCode FILE_URL right -->` |

Full example:

```markdown
<!-- @md:fileSourceCode https://github.com/Aetherinox/csf-firewall/blob/main/src/csget.pl -->
```

<br />

#### fileBaseView

Shows the same button as `fileView`, but cannot be aligned. It stays in line with the text around it.

| Tag                                                          | Code                                                       |
| ------------------------------------------------------------ | ---------------------------------------------------------- |
| <!-- md:fileBaseView https://example.com/sample.txt --> View | `<!-- @md:fileBaseView https://example.com/sample.txt -->` |

<br />

#### fileBaseDL

Shows the same buttons as `fileDLExt`, but cannot be aligned. They stay in line with the text around them.

| Tag                                                            | Code                                                     |
| -------------------------------------------------------------- | -------------------------------------------------------- |
| <!-- md:fileBaseDL https://example.com/sample.zip --> Download | `<!-- @md:fileBaseDL https://example.com/sample.zip -->` |

<br />
<br />


### <!-- md:sponsor -->  Insiders Sponsor { #sponsor data-toc-label="Sponsor" }

This badge denotes something related to our **Insiders Program**, which is for users who support our development through
donations. You can click on the badge to view more information about the program.

| Tag                                      | Code                                        |
| ---------------------------------------- | ------------------------------------------- |
| <!-- md:sponsor --> Icon only            | `<!-- @md:sponsor -->`                      |
| <!-- md:sponsor --> **Insiders Program** | `<!-- @md:sponsor --> **Insiders Program**` |

This badge does not have any options. It is usually located before the feature or reference it applies to:

```markdown
Learn more about the <!-- @md:sponsor --> **Insiders Program** below.
```


<br />
<br />

<br />

---

<br />

## Options

Options are another form of setting which lists what the option does, and then examples of how it works.

<!-- md:option rss.enabled -->

:   <!-- md:default `true` --> This option specifies whether
    the plugin is enabled when building your project. If you want to speed up
    local builds, you can use an [environment variable][mkdocs.env]:

    ``` yaml
    plugins:
      - rss:
          enabled: !ENV [CI, false]
    ```

<!-- md:option rss.match_path -->

:   <!-- md:default `.*` --> This option specifies which
    pages should be included in the feed. For example, to only include blog
    posts in the feed, use the following regular expression:

    ``` yaml
    plugins:
      - rss:
          match_path: blog/posts/.*
    ```


<br />
<br />

---

<br />

## General Examples

These are just generic examples with no specific purpose. They demonstrate how badges can be used.

<br />

#### <!-- md:flag setting --> DEBUG_ENABLED 
<!-- md:version stable-15.00  --> <!-- md:default `false` --> <!-- md:flag required --> <!-- md:fileViewDLExt test.zip https://example.com/test.zip -->

This is an example setting.

=== "example.md"

    ```markdown
    #### <!-- @md:flag setting --> DEBUG_ENABLED 
    <!-- @md:version stable-15.00 --> <!-- @md:default `false` --> <!-- @md:flag required --> <!-- @md:fileViewDLExt test.zip -->

    This is an example setting.
    ```


<br />
<br />

---

<br />
<br />

## Security Warnings

The following is a list of **security warnings** you may see through-out our documentation. Take note of them, as they
contain important information.

<br />

<style>
.md-typeset .admonition.bug { display: inline-block !important; width: 48%; margin: 0 1% 1em 0 !important; vertical-align: top; }
</style>

!!! bug "Level 1 › Low"

    <div class="security-severity security-severity--low" role="group" aria-label="Security update severity">
        <span class="security-severity__label">Priority</span>
        <strong class="security-severity__value">Low</strong>
        <span class="security-severity__divider"></span>
        <span class="security-severity__label">Severity</span>
        <strong class="security-severity__score security-severity__score--1" aria-label="1 out of 5">
            <span class="security-severity-score">
                <span class="security-severity-score__current">1</span>
                <span class="security-severity-score__separator">/</span>
                <span class="security-severity-score__maximum">5</span>
            </span>
        </strong>
    </div>

    A **security vulnerability** affecting ConfigServer Security & Firewall has
    been identified and resolved in the update outlined on this page.

!!! bug "Level 2 › Medium"

    <div class="security-severity security-severity--medium" role="group" aria-label="Security update severity">
        <span class="security-severity__label">Priority</span>
        <strong class="security-severity__value">Medium</strong>
        <span class="security-severity__divider"></span>
        <span class="security-severity__label">Severity</span>
        <strong class="security-severity__score security-severity__score--2" aria-label="2 out of 5">
            <span class="security-severity-score">
                <span class="security-severity-score__current">2</span>
                <span class="security-severity-score__separator">/</span>
                <span class="security-severity-score__maximum">5</span>
            </span>
        </strong>
    </div>

    A **security vulnerability** affecting ConfigServer Security & Firewall has
    been identified and resolved in the update outlined on this page.

!!! bug "Level 3 › High"

    <div class="security-severity security-severity--high" role="group" aria-label="Security update severity">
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
    been identified and resolved in the update outlined on this page.

!!! bug "Level 4 › Urgent"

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
    been identified and resolved in the update outlined on this page.

!!! bug "Level 5 › Critical"

    <div class="security-severity security-severity--critical" role="group" aria-label="Security update severity">
        <span class="security-severity__label">Priority</span>
        <strong class="security-severity__value">Critical</strong>
        <span class="security-severity__divider"></span>
        <span class="security-severity__label">Severity</span>
        <strong class="security-severity__score security-severity__score--5" aria-label="5 out of 5">
            <span class="security-severity-score">
                <span class="security-severity-score__current">5</span>
                <span class="security-severity-score__separator">/</span>
                <span class="security-severity-score__maximum">5</span>
            </span>
        </strong>
    </div>

    A **security vulnerability** affecting ConfigServer Security & Firewall has
    been identified and resolved in the update outlined on this page.


<br />
<br />

---

<br />
<br />

## Admonitions

The following are a list of admonitions that you will see throughout our documentation. They can contain important 
information, or even tips.

<br />

??? note "Admonition: Note"

    `LF_BIND` and `LF_APACHE_401` are disabled by default. If you want to use them, set how many attempts are allowed
    before an IP address is blocked:

    ```ini title="/etc/csf/csf.conf"
    LF_BIND = "100"
    LF_APACHE_401 = "10"
    ```

    Be careful with `LF_BIND`. A blocked IP can no longer look up any domains hosted on your server, so it is reocmmended 
    to use a high number.

    If you use nginx, set `MODSEC_LOG` to your nginx error log, such as `/var/log/nginx/error.log`.


??? example "Admonition: Example"

    `LF_BIND` and `LF_APACHE_401` are disabled by default. If you want to use them, set how many attempts are allowed
    before an IP address is blocked:

    ```ini title="/etc/csf/csf.conf"
    LF_BIND = "100"
    LF_APACHE_401 = "10"
    ```

    Be careful with `LF_BIND`. A blocked IP can no longer look up any domains hosted on your server, so it is reocmmended 
    to use a high number.


??? abstract "Admonition: Abstract"

    `LF_BIND` and `LF_APACHE_401` are disabled by default. If you want to use them, set how many attempts are allowed
    before an IP address is blocked:

    ```ini title="/etc/csf/csf.conf"
    LF_BIND = "100"
    LF_APACHE_401 = "10"
    ```

    Be careful with `LF_BIND`. A blocked IP can no longer look up any domains hosted on your server, so it is reocmmended 
    to use a high number.

    If you use nginx, set `MODSEC_LOG` to your nginx error log, such as `/var/log/nginx/error.log`.


??? info "Admonition: Info"

    `LF_BIND` and `LF_APACHE_401` are disabled by default. If you want to use them, set how many attempts are allowed
    before an IP address is blocked:

    ```ini title="/etc/csf/csf.conf"
    LF_BIND = "100"
    LF_APACHE_401 = "10"
    ```

    Be careful with `LF_BIND`. A blocked IP can no longer look up any domains hosted on your server, so it is reocmmended 
    to use a high number.

    If you use nginx, set `MODSEC_LOG` to your nginx error log, such as `/var/log/nginx/error.log`.


??? tip "Admonition: Tip"

    `LF_BIND` and `LF_APACHE_401` are disabled by default. If you want to use them, set how many attempts are allowed
    before an IP address is blocked:

    ```ini title="/etc/csf/csf.conf"
    LF_BIND = "100"
    LF_APACHE_401 = "10"
    ```

    Be careful with `LF_BIND`. A blocked IP can no longer look up any domains hosted on your server, so it is reocmmended 
    to use a high number.


??? success "Admonition: Success"

    `LF_BIND` and `LF_APACHE_401` are disabled by default. If you want to use them, set how many attempts are allowed
    before an IP address is blocked:

    ```ini title="/etc/csf/csf.conf"
    LF_BIND = "100"
    LF_APACHE_401 = "10"
    ```

    Be careful with `LF_BIND`. A blocked IP can no longer look up any domains hosted on your server, so it is reocmmended 
    to use a high number.


??? question "Admonition: Question"

    `LF_BIND` and `LF_APACHE_401` are disabled by default. If you want to use them, set how many attempts are allowed
    before an IP address is blocked:

    ```ini title="/etc/csf/csf.conf"
    LF_BIND = "100"
    LF_APACHE_401 = "10"
    ```

    Be careful with `LF_BIND`. A blocked IP can no longer look up any domains hosted on your server, so it is reocmmended 
    to use a high number.


??? warning "Admonition: Warning"

    `LF_BIND` and `LF_APACHE_401` are disabled by default. If you want to use them, set how many attempts are allowed
    before an IP address is blocked:

    ```ini title="/etc/csf/csf.conf"
    LF_BIND = "100"
    LF_APACHE_401 = "10"
    ```

    Be careful with `LF_BIND`. A blocked IP can no longer look up any domains hosted on your server, so it is reocmmended 
    to use a high number.


??? failure "Admonition: Failure"

    `LF_BIND` and `LF_APACHE_401` are disabled by default. If you want to use them, set how many attempts are allowed
    before an IP address is blocked:

    ```ini title="/etc/csf/csf.conf"
    LF_BIND = "100"
    LF_APACHE_401 = "10"
    ```

    Be careful with `LF_BIND`. A blocked IP can no longer look up any domains hosted on your server, so it is reocmmended 
    to use a high number.


??? danger "Admonition: Danger"

    `LF_BIND` and `LF_APACHE_401` are disabled by default. If you want to use them, set how many attempts are allowed
    before an IP address is blocked:

    ```ini title="/etc/csf/csf.conf"
    LF_BIND = "100"
    LF_APACHE_401 = "10"
    ```

    Be careful with `LF_BIND`. A blocked IP can no longer look up any domains hosted on your server, so it is reocmmended 
    to use a high number.


??? bug "Admonition: Bug"

    `LF_BIND` and `LF_APACHE_401` are disabled by default. If you want to use them, set how many attempts are allowed
    before an IP address is blocked:

    ```ini title="/etc/csf/csf.conf"
    LF_BIND = "100"
    LF_APACHE_401 = "10"
    ```

    Be careful with `LF_BIND`. A blocked IP can no longer look up any domains hosted on your server, so it is reocmmended 
    to use a high number.


??? quote "Admonition: Quote"

    `LF_BIND` and `LF_APACHE_401` are disabled by default. If you want to use them, set how many attempts are allowed
    before an IP address is blocked:

    ```ini title="/etc/csf/csf.conf"
    LF_BIND = "100"
    LF_APACHE_401 = "10"
    ```

    Be careful with `LF_BIND`. A blocked IP can no longer look up any domains hosted on your server, so it is reocmmended 
    to use a high number.

<br />
<br />

---

<br />
<br />

## Icons

Some parts of this documentation may also display icons in one of two ways

1.  Using HTML
    ```
    <i class="axd ax-file axd-xs"></i> [View Raw Version](https://license.md/wp-content/uploads/2022/06/gpl-3.0.txt)
    ```
2.  Using Markdown
    ```
    :aetherx-axd-file:
    ```

<br />
<br />

---

<br />
<br />

## Emoji in Tooltips

Our docs may display an emoji icon search bar which allows for our emoji database to be searched.

``` html
<span class="twemoji">
    <img src="/.icons/aetherx/axs/csf-logo-1.svg" alt="CSF Logo" width="32"> <!-- (1)! -->
</span>
```

1.  Enter a few keywords to find the perfect icon using our [icon search] and
    click on the shortcode to copy it to your clipboard:

    <div class="mdx-iconsearch" data-mdx-component="iconsearch">
        <input class="md-input md-input--stretch mdx-iconsearch__input" placeholder="Search icon" data-mdx-component="iconsearch-query" value="aetherx csf" />
        <div class="mdx-iconsearch-result" data-mdx-component="iconsearch-result" data-mdx-mode="file">
            <div class="mdx-iconsearch-result__meta"></div>
            <ol class="mdx-iconsearch-result__list"></ol>
        </div>
    </div>

<br />
<br />

---

<br />
<br />

## Icon Search

Use the following to search our database for a specific icon which is available through our documentation.

<div class="mdx-iconsearch" data-mdx-component="iconsearch">
    <input class="md-input md-input--stretch mdx-iconsearch__input" placeholder="Search the icon and emoji database" data-mdx-component="iconsearch-query"/>
    <div class="mdx-iconsearch-result" data-mdx-component="iconsearch-result">
        <div class="mdx-iconsearch-result__meta"></div>
        <ol class="mdx-iconsearch-result__list"></ol>
    </div>
</div>

<small>
    :octicons-light-bulb-16:
    **Tip:** Enter some keywords to find icons and emojis and click on the
    shortcode to copy it to your clipboard.
</small>


<br />
<br />

[mkdocs.env]: https://www.mkdocs.org/user-guide/configuration/#environment-variables