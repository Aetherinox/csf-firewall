# #
#   Copyright (c) 2027 Aetherinox
#   
#   Permission is hereby granted, free of charge, to any person obtaining a copy
#   of this software and associated documentation files (the "Software"), to
#   deal in the Software without restriction, including without limitation the
#   rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
#   sell copies of the Software, and to permit persons to whom the Software is
#   furnished to do so, subject to the following conditions:
#   
#   The above copyright notice and this permission notice shall be included in
#   all copies or substantial portions of the Software.
#   
#   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
#   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
#   FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT. IN NO EVENT SHALL THE
#   AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
#   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
#   FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
#   IN THE SOFTWARE.
# #

# #
#   <!-- md:command `-s,  --start` -->
#   <!-- md:backers -->
#   <!-- md:flag metadata -->
#   <!-- md:default `false` -->
#   <!-- md:default none -->
#   <!-- md:default computed -->
#   <!-- md:flag required -->
#   <!-- md:flag customization -->
#   <!-- md:flag experimental -->
#   <!-- md:flag multiple -->
#   <!-- md:example my-example-file -->
#   <!-- md:3rdparty -->
#   <!-- md:3rdparty [mike] -->
#   <!-- md:option social.icon -->
#   <!-- md:setting config.reeee -->
#   <!-- md:feature -->
# #

from __future__ import annotations

# #
#   Import
# #

import functools
import posixpath
import re
import inspect
import os
import html
import urllib.parse

# #
#   From
# #

from mkdocs.config.defaults import MkDocsConfig
from mkdocs.structure.files import File, Files
from mkdocs.structure.pages import Page
from re import Match

# #
#   ASCII Colors
# #

class clr( ):
    BLACK = '\033[30m'
    RED = '\033[31m'
    GREEN = '\033[32m'
    YELLOW = '\033[33m'
    BLUE = '\033[34m'
    MAGENTA = '\033[35m'
    CYAN = '\033[36m'
    WHITE = '\033[37m'
    GREY = '\033[90m'
    UNDERLINE = '\033[4m'
    RESET = '\033[0m'

# #
#   Pages
#   
#   These must be configured to a valid page path; otherwise script
#   will error
# #

PAGE_CHANGELOG      = "about/changelog.md"
PAGE_BACKERS        = "insiders/index.md"
PAGE_CONVENTIONS    = "about/conventions.md"

# #
#   CSF › Legacy Releases
#   
#   Versions of CSF older than LEGACY_BEFORE which do not have their own
#   header in the changelog, show a LEGACY_TOOLTIP when hovered.
#   
#   HTML allowed in tooltip.
# #

LEGACY_BEFORE   = ( 15, 1 )
LEGACY_TOOLTIP  = "This version of CSF is a <strong>legacy release</strong> before August 2025."

# #
#   CSF › Version Types
#   
#   First word of 'md:version' shortcode.
#   Determines which badge is shown.
#   Dash '-' optional when there isn't a ver num.
#       stable      stable-     stable-15.00
# #

VERSION_BUG     = r"^(?:bug|broken)(?:-|\s+|$)"
VERSION_DEV     = r"^(?:dev|development)(?:-|\s+|$)"
VERSION_STABLE  = r"^(?:stable|public)(?:-|\s+|$)"

# #
#   Hooks › on_page_markdown
#   
#   @args       markdown        returns the full markdown of the entire page
#               page            returns page name                               Page(title='Troubleshooting', url='/csf-firewall/usage/troubleshooting/')
#               config          full mkdocs config parameters                   {'config_file_path': '/path/csf-firewall/docs/mkdocs.yml', 'site_name': 'Doc Name', 'nav': [{'Home': 'home.md'}
#               files           file structure                                  <mkdocs.structure.files.Files object at 0x000002296F748C20>
# #

def on_page_markdown( markdown: str, *, page: Page, config: MkDocsConfig, files: Files ):
    """
    This is a hook for mkdocs; do not change the func name.

    Adding @ at the front of a @md tag will make the actual code show, instead of
    the badge. This is used on the conventions page to show examples.

    @eg     <!-- md:flag required -->               Show required badge
            `<!-- @md:flag required -->`            Show raw code to show required badge
    """

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' + Page: ' + clr.YELLOW + str( page ) + clr.WHITE )

    def replace( match: Match ):
        esc_marker, type, args  = match.groups( )
        args                    = args.strip( )

        if esc_marker == "@":
            if args:
                literal = f"<!-- md:{type} {args} -->"
            else:
                literal = f"<!-- md:{type} -->"

            # Return literal directly, no wrapping in backticks
            return literal

        # #
        #   Badge › Version
        # #

        if type == "version":
            if re.match( VERSION_BUG, args, re.I ):
                return badgeVersionBug( args, page, files )
            elif re.match( VERSION_DEV, args, re.I ):
                return badgeVersionDev( args, page, files )
            elif re.match( VERSION_STABLE, args, re.I ):
                return badgeVersionStable( args, page, files )
            else:
                return badgeVersionDefault( args, page, files )

        # #
        #   Badge › Github Ref
        # #

        if type == "github":
            return badgeGithubRef( args, page, files )

        # #
        #   Badge › Other
        # #

        elif type == "link":            return newLink( args, page, files )
        elif type == "control":         return badgeControl( args, page, files )
        elif type == "flag":            return badgeFlag( args, page, files )
        elif type == "option":          return badgeOption( args )
        elif type == "setting":         return badgeSetting( args )
        elif type == "sponsor":         return badgeSponsors( page, files )
        elif type == "command":         return badgeCommand( args, page, files )
        elif type == "feature":         return badgeFeature( args, page, files )
        elif type == "plugin":          return badgePlugin( args, page, files )
        elif type == "markdown":        return badgeMarkdown( args, page, files )
        elif type == "argument":        return badgeArg( args, page, files )
        elif type == "3rdparty":        return badge3rdParty( args, page, files )
        elif type == "docs":            return badgeDocs( args, page, files )
        elif type == "fileViewDLExt":   return badgeFileViewDLExt( args, page, files )
        elif type == "fileDLExt":       return badgeFileDLExt( args, page, files )
        elif type == "fileSourceCode":  return badgeFileSourceCode( args, page, files )
        elif type == "fileView":        return badgeFileView( args, page, files )
        elif type == "fileBaseView":    return badgeFileBaseView( args, page, files )
        elif type == "fileBaseDL":      return badgeFileBaseDL( args, page, files )
        elif type == "source":          return badgeFileSource( args, page, files )
        elif type == "requires":        return badgeFileRequires( args, page, files )
        elif type == "default":
            if   args == "none":        return badgeDefaultNone( page, files )
            elif args == "computed":    return badgeDefaultComputed( page, files )
            else:                       return badgeDefaultCustom( args, page, files )

        raise RuntimeError( f"Error in shortcodes.py - Specified an unknown shortcode: {type}" )

    # #
    #   Badge › Single pass replacement
    # #

    return re.sub(
        r"<!--\s*(@?)md:(\w+)(.*?)-->",
        replace, markdown, flags=re.I | re.M
    )

# #
#   Hooks › on_page_content
#   
#   Remove the header of a markdown table if it does not have any
#   column names. Only shows the body of the markdown table.
#   
#   @warning    do not change this function name
#   
#   @args       html_output     rendered HTML for the page
#               page            current page
#               config          full MkDocs config
#               files           site file collection
#   @return     str             rendered HTML with empty table headers removed
# #

def on_page_content(
    html_output: str,
    *,
    page: Page,
    config: MkDocsConfig,
    files: Files
):
    def empty_header_remove( match: Match ):
        header_html     = match.group( 0 )
        header_cells    = re.findall(
            r"<th\b[^>]*>(.*?)</th\s*>",
            header_html,
            flags=re.I | re.S,
        )

        if not header_cells:
            return header_html

        has_header_content = any(
            html.unescape( cell ).strip( ) for cell in header_cells
        )

        return header_html if has_header_content else ""

    return re.sub(
        r"<thead\b[^>]*>.*?</thead\s*>",
        empty_header_remove,
        html_output,
        flags=re.I | re.S,
    )

# #
#   Helper › Resolve
#   
#   Resolve path of file relative to given page - the posixpath always includes
#   one additional level of `..` which we need to remove
#   
#   used by function _resolve_path
# #

def _resolve( file: File, page: Page ):
    path = posixpath.relpath( file.src_uri, page.file.src_uri )
    return posixpath.sep.join( path.split( posixpath.sep )[1:] )

# #
#   Helper › Resolve › Paths
#   
#   Resolve path for a file relative to given page.
#   
#   posixpath always includes one added level of '..', which needs to
#   be removed.
# #

def _resolve_path( path: str, page: Page, files: Files ):
    path, anchor, *_ = f"{path}#".split("#")
    path = _resolve( files.get_file_from_path( path ), page )
    return "#" . join( [ path, anchor ] ) if anchor else path

# #
#   Helper › Changelog Versions
#   
#   Return every ver which has its own header in changelog.
#   Reads header ids
#       ### <!-- md:version stable- --> 16.05 <small>Dec 28 2026</small> { id="16.05" }
#   
#   Cach until changelog file modified
# #

@functools.lru_cache( maxsize=1 )
def _changelog_versions( path: str, modified: float ):
    with open( path, encoding="utf-8" ) as f:
        return frozenset( re.findall( r'^#{1,6} .*\{[^}]*\bid="([^"]+)"', f.read( ), re.M ) )

# #
#   Helper › Is Legacy Version
#   
#   True if version is older than LEGACY_BEFORE, AND has no changelog header.
#   Wildcard counts as newest release.
#       12.xx, 14.x     legacy
#       15.x            not legacy
# #

def _is_legacy( spec: str, files: Files ):
    match = re.match( r"^v?(\d+)(?:\.(\d+))?", spec, re.I )
    if not match:
        return False

    major   = int( match.group( 1 ) )
    minor   = int( match.group( 2 ) ) if match.group( 2 ) else float( "inf" )

    if ( major, minor ) >= LEGACY_BEFORE:
        return False

    path = files.get_file_from_path( PAGE_CHANGELOG ).abs_src_path

    return spec not in _changelog_versions( path, os.path.getmtime( path ) )

# #
#   Helper › Split Alignment
#   
#   Remove align from end of shortcode arg. All badges that can be 
#   aligned have to use this. 
#   
#   Ensures left/right work the same for all badges.
#   
#   Accepts the following, as upper or lower case. Must be LAST word:
#       left,
#       l,
#       right,
#       r
#   
#       "bug-16.02 right"   "bug-16.02", "right"
#       "right"             "", "right"
#       "15.00"             "15.00", default
# #

ALIGNMENTS = { "l": "left", "left": "left", "r": "right", "right": "right" }

def _split_align( text: str, default: str = "left" ):
    words = text.split( )

    if words and words[ -1 ].lower( ) in ALIGNMENTS:
        return " ".join( words[ :-1 ] ), ALIGNMENTS[ words[ -1 ].lower( ) ]

    return text.strip( ), default

# #
#   Helper › Align Badge
#   
#   Moves a badge to the right side of the page. Left is where a badge already
#   sits, so it is returned as-is.
# #

def _align_badge( badge: str, align: str ):
    if align == "right":
        return f'<span class="mdx-badge--align-right">{badge}</span>'

    return badge

# #
#   Helper › Version Text
#   
#   Text on right side of version badge. 
#   Links to version in changelog, also gives text a preview on hover.
#   
#   Legacy versions have nothing to link, give tooltip instead.
# #

def _version_text( spec: str, page: Page, files: Files, title: str = "" ):
    if not spec:
        return ""

    if _is_legacy( spec, files ):
        return f'<span class="version-legacy" title="{html.escape( LEGACY_TOOLTIP )}" tabindex="0">{spec}</span>'

    href = _resolve_path( f"{PAGE_CHANGELOG}#{spec}", page, files )
    return f"[{spec}]({href} '{title}')" if title else f"[{spec}]({href})"

# #
#   New Links
# #

def newLink( text: str, page: Page, files: Files ):
    """
    Shows a link on a page. Markdown version of href.
    Default behavior opens external link in new window.
    Supports internal page header links, and external urls.

    @eg     <!-- md:link "Local Header" #csf-text-local-header same -->
            <!-- md:link "External URL (Open New Window)" https://raw.githubusercontent.com/Aetherinox/csf-firewall/main/get.sh -->
            <!-- md:link "External URL (Open Same Window)" https://raw.githubusercontent.com/Aetherinox/csf-firewall/main/get.sh same -->
    """

    # #
    #   Extract: "label with spaces" href target
    #   
    #   Regex groups:
    #       1 › quoted label        (optional)
    #       2 › unquoted label      (optional)
    #       3 › href
    #       4 › target              (optional)
    # #

    match = re.match(
        r'^\s*(?:"([^"]+)"|(\S+))\s+(\S+)(?:\s+(\S+))?\s*$',
        text
    )

    if not match:
        return ""

    label   = match.group( 1 ) if match.group( 1 ) else match.group( 2 )
    href    = match.group( 3 )
    target  = ( match.group( 4 ) or "blank" ).lower( )

    # #
    #   Allow web, email, anchor, and relative links
    # #

    scheme = urllib.parse.urlsplit( href ).scheme.lower( )
    if scheme not in ( "", "http", "https", "mailto" ):
        return ""

    # #
    #   Map str to valid html href target
    # #

    target_map = {
        "blank":    "_blank",
        "new":      "_blank",
        "b":        "_blank",
        "self":     "_self",
        "same":     "_self",
        "s":        "_self",
        "parent":   "_parent",
        "p":        "_parent",
        "top":      "_top",
        "t":        "_top",
    }

    target_attr = target_map.get( target, "_blank" )
    rel_attr    = ' rel="noopener noreferrer"' if target_attr == "_blank" else ""

    # #
    #   Escape vals before putting them in html code
    # #

    label_safe  = html.escape( label )
    href_safe   = html.escape( href, quote=True )
    icon        = "aetherx-axs-link"

    return (
        f'<span class="aether-doc-link">'
        f'<a href="{href_safe}" target="{target_attr}"{rel_attr}>'
        f'<span class="aether-doc-link-icon">:{icon}:</span>'
        f'<span class="aether-doc-link-text">{label_safe}</span>'
        f'</a>'
        f'</span>'
    )

# #
#   Badge › Flags
#   
#   @args       args            setting, required, experimental, customization, dangerous
# #

def badgeFlag( args: str, page: Page, files: Files ):
    """
    Shows various normal flag badges.

    @eg     <!-- md:flag -->                        Icon: Flag                  Tooltip: "Important"
            <!-- md:flag experimental -->           Icon: Flask                 Tooltip: "Experimental"
            <!-- md:flag required -->               Icon: Triangle Warn         Tooltip: "Required Value"
            <!-- md:flag customization -->          Icon: Paint Brush           Tooltip: "Customization"
            <!-- md:flag metadata -->               Icon: Grid                  Tooltip: "Metadata property"
            <!-- md:flag dangerous -->              Icon: Skull/Xbone           Tooltip: "This is dangerous to change"
            <!-- md:flag multiple -->               Icon: Stacked box           Tooltip: "Multiple Instances"
            <!-- md:flag setting -->                Icon: Cogwheel              Tooltip: "Configurable Setting"

    """

    type, *_ = args.split( " ", 1 )

    if   type == "experimental":    return badgeFlagExperimental( page, files )
    elif type == "required":        return badgeFlagRequired( page, files )
    elif type == "customization":   return badgeFlagCustomization( page, files )
    elif type == "metadata":        return badgeFlagMetadata( page, files )
    elif type == "dangerous":       return badgeFlagDangerous( page, files )
    elif type == "multiple":        return badgeFlagMultiInstances( page, files )
    elif type == "setting":         return badgeFlagSetting( page, files )
    else:                           return badgeFlagDefault( page, files )

    raise RuntimeError( f"Unknown type: {type}" )

# #
#   Badge › Controls › Default
# #

def newControlDefault( page: Page, files: Files ):
    """
    This func is activated if no control type is specified.
    Acts as default control type.

    @eg     <!-- md:control -->             Icon: Finger Pointed    Tooltip: Interface
    """

    icon    = "aetherx-axs-hand-pointer"
    href    = _resolve_path( f"{PAGE_CONVENTIONS}#controls", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Type: Interface')"
    )

# #
#   Badge › Controls
# #

def badgeControl( args: str, page: Page, files: Files ):
    """
    Shows various normal control badges.

    @eg     <!-- md:control -->                     Icon: Finger Pointed        Tooltip: "Interface"
            <!-- md:control toggle -->              Icon: Toggle Switch         Tooltip: "Type: Toggle Switch"
            <!-- md:control toggle_on -->           Icon: Toggle Switch (R)     Tooltip: "Type: Toggle Enabled"
            <!-- md:control toggle_off -->          Icon: Toggle Switch (L)     Tooltip: "Type: Toggle Disabled"
            <!-- md:control textbox -->             Icon: Textfield             Tooltip: "Type: Textbox"
            <!-- md:control dropdown -->            Icon: Btn Arrow Down        Tooltip: "Type: Dropdown"
            <!-- md:control button -->              Icon: Btn                   Tooltip: "Type: Button"
            <!-- md:control slider -->              Icon: Two Sliders           Tooltip: "Type: Slider"
            <!-- md:control env -->                 Icon: Puzzle Piece          Tooltip: "Type: Environment Var"
            <!-- md:control volume -->              Icon: Hard Drive            Tooltip: "Type: Mountable Volume"
            <!-- md:control color -->               Icon: Paint Tray            Tooltip: "Type: Color Wheel"            Special: Shows square filled color
    """

    type, *_ = args.split( " ", 2 )

    if   type == "toggle":      return newControlToggle( page, files )
    elif type == "toggle_on":   return newControlToggleOn( page, files )
    elif type == "toggle_off":  return newControlToggleOff( page, files )
    elif type == "textbox":     return newControlTextbox( page, files )
    elif type == "dropdown":    return newControlDropdown( page, files )
    elif type == "button":      return newControlButton( page, files )
    elif type == "slider":      return newControlSlider( page, files )
    elif type == "env":         return newControlEnvVar( page, files )
    elif type == "volume":      return newControlVolume( page, files )
    elif type == "color":       return newControlColor( args, page, files )
    else:                       return newControlDefault( page, files )

    raise RuntimeError( f"Unknown type: {type}" )


# #
#   Badge › Github › Reference
# #

def badgeGithubRef( text: str, page: Page, files: Files ):
    """
    Shows Github issue reference badge.
    Clickable, opens new browser window to Github issues page.

    Icon only if no issue or pull specified; links to conventions page.

    @eg     <!-- md:github -->                      Icon: Github                Tooltip: "GitHub Reference"             Special: Icon only, Left Aligned
            <!-- md:github right -->                Icon: Github                Tooltip: "GitHub Reference"             Special: Icon only, Right Aligned

            <!-- md:github issue-154 -->            Icon: Github                Tooltip: "GitHub Issue #154"            Special: Right Aligned
            <!-- md:github issue-154 right -->      Icon: Github                Tooltip: "GitHub Issue #154"            Special: Right Aligned
            <!-- md:github issue-154 left -->       Icon: Github                Tooltip: "GitHub Issue #154"            Special: Left Aligned
            <!-- md:github issue-154 l -->          Icon: Github                Tooltip: "GitHub Issue #154"            Special: Left Aligned

            <!-- md:github pull-154 -->             Icon: Github                Tooltip: "GitHub Pull Request #154"     Special: Right Aligned
            <!-- md:github pull-154 right -->       Icon: Github                Tooltip: "GitHub Pull Request #154"     Special: Right Aligned
            <!-- md:github pull-154 left -->        Icon: Github                Tooltip: "GitHub Pull Request #154"     Special: Left Aligned
            <!-- md:github pull-154 l -->           Icon: Github                Tooltip: "GitHub Pull Request #154"     Special: Left Aligned
    """

    text, align = _split_align( text, "" )
    icon        = "aetherx-axb-github-alt"

    # #
    #   No issue or pull specified; only show icon
    # #

    if not text:
        href  = _resolve_path( f"{PAGE_CONVENTIONS}#github-ref", page, files )
        badge = badgeCreate(
            icon = f"[:{icon}:]({href} 'GitHub Reference')",
            type = "githubref"
        )

        return _align_badge( badge, align )

    match       = re.match( r"^(ref|reference|issue|pull)-(\d+)$", text, re.I )

    if not match:
        raise RuntimeError( f"Error in shortcodes.py - Invalid md:github '{text}'; must be issue-123 or pull-123" )

    ref_type    = match.group( 1 ).lower( )
    ref_number  = match.group( 2 )

    # Keep old ref format as alias for an issue
    if ref_type in ( "ref", "reference" ):
        ref_type = "issue"

    if ref_type == "pull":
        ref_path   = "pull"
        ref_label  = "Pull Request"
    else:
        ref_path   = "issues"
        ref_label  = "Issue"

    href    = f"https://github.com/Aetherinox/csf-firewall/{ref_path}/{ref_number}"
    output  = f"GitHub {ref_label} #{ref_number}"

    print(
        clr.MAGENTA + "VERBOSE - " +
        clr.WHITE + " Running " +
        clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] +
        clr.WHITE + " for page " +
        clr.GREY + href +
        clr.WHITE
    )

    badge = badgeCreate(
        icon = f"[:{icon}:]({href} '{output}')"
               f'{{ target="_blank" rel="noopener noreferrer" }}',
        text = f"[{ref_label} #{ref_number}]({href} '{output}')"
               f'{{ target="_blank" rel="noopener noreferrer" }}',
        type = "githubref"
    )

    return _align_badge( badge, align or "right" )

# #
#   Badge › Version › Default
# #

def badgeVersionDefault( text: str, page: Page, files: Files ):
    """
    Shows version badge; box icon, with optional ver number.
    Only used if no type (stable, dev, bug) specified.

    Icon links to conventions page. Ver links to its header in 
    changelog, shows a preview of it on hover.
    
    Old versions without a header show LEGACY_TOOLTIP on hover 
    instead, and have no link.

    @args   version         (Optional) Version num; icon only if not specified
            align           (Optional) left, l, right, r; (def: left)
                                must be last

    @eg     <!-- md:version -->                     Icon: Box                   Tooltip: "Public Release"               Special: Icon only, no text
            <!-- md:version right -->               Icon: Box                   Tooltip: "Public Release"               Special: Icon only, Right Aligned
            <!-- md:version 15.00 -->               Icon: Box                   Tooltip: Changelog preview              Special: Left Aligned
            <!-- md:version 15.00 right -->         Icon: Box                   Tooltip: Changelog preview              Special: Right Aligned
            <!-- md:version 12.xx -->               Icon: Box                   Tooltip: Legacy release                 Special: No link
    """

    spec, align = _split_align( text )

    icon        = "aetherx-axs-box"
    href        = _resolve_path( f"{PAGE_CONVENTIONS}#release-types", page, files )

    badge = badgeCreate(
        icon    = f"[:{icon}:]({href} 'Public Release')",
        text    = _version_text( spec, page, files ),
        type    = "version"
    )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str( href ) + clr.WHITE )

    return _align_badge( badge, align )

# #
#   Badge › Version › Stable
# #

def badgeVersionStable( text: str, page: Page, files: Files ):
    """
    Shows version badge; tag icon, with optional ver number.
    Requires type 'stable' or 'public' to be specified.

    Icon links to conventions page. Ver links to its header in 
    changelog, shows a preview of it on hover.
    
    Old versions without a header show LEGACY_TOOLTIP on hover 
    instead, and have no link.

    Dash '-' is optional if no version specified; 'stable' and 'stable-' 
    are the same. Can also use a space ' ' instead of dash.

    @args   version         (Optional) Version num; icon only if not specified
            align           (Optional) left, l, right, r; (def: left)
                                must be last

    @eg     <!-- md:version stable -->              Icon: Tag                   Tooltip: "Stable Release"                       Special: Icon only, no text, left aligned
            <!-- md:version stable right -->        Icon: Tag                   Tooltip: "Stable Release"                       Special: Icon only, right aligned
            <!-- md:version stable-15.00 -->        Icon: Tag                   Tooltip: "Requires stable version 15.00"        Special: Left aligned
            <!-- md:version stable-15.00 right -->  Icon: Tag                   Tooltip: "Requires stable version 15.00"        Special: Right aligned
            <!-- md:version stable-15.00 r -->      Icon: Tag                   Tooltip: "Requires stable version 15.00"        Special: Right aligned
            <!-- md:version stable-11.00 -->        Icon: Tag                   Tooltip: "Requires stable version 11.00"        Special: Legacy; no link
            <!-- md:version public-15.00 -->        Icon: Tag                   Tooltip: "Requires stable version 15.00"        Special: Same as stable-15.00
    """

    text, align = _split_align( text )
    spec        = re.sub( VERSION_STABLE, "", text, flags=re.I )

    icon        = "aetherx-axs-tag"
    href        = _resolve_path( f"{PAGE_CONVENTIONS}#release-types", page, files )
    output      = ""

    if spec:
        output = f"Requires stable version {spec}"
    else:
        output = f"Stable Release"

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str( href ) + clr.WHITE )

    badge = badgeCreate(
        icon = f"[:{icon}:]({href} '{output}' )",
        text = _version_text( spec, page, files ),
        type = "version"
    )

    return _align_badge( badge, align )

# #
#   Badge › Version › Bug Since
# #

def badgeVersionBug( text: str, page: Page, files: Files ):
    """
    Shows version badge; red bug icon, optional ver number.

    Used in changelog to show which version a bug first showed up.
    Requires type 'bug' or 'broken' specified.

    Icon links to conventions page. Ver links to its header in 
    changelog, show a preview of it on hover.
    
    Old versions without a header show LEGACY_TOOLTIP on hover 
    instead, and have no link.
    
    Dash '-' is optional if no version specified; 'bug' and 'bug-' 
    are the same. Can also use a space ' ' instead of dash.

    @args   version         (Optional) Version num; icon only if not specified
            align           (Optional) left, l, right, r; (def: left)
                                must be last

    @eg     <!-- md:version bug -->                 Icon: Red Bug               Tooltip: "Bug"                                  Special: Icon only, no text
            <!-- md:version bug right -->           Icon: Red Bug               Tooltip: "Bug"                                  Special: Icon only, Right Aligned
            <!-- md:version bug-16.02 -->           Icon: Red Bug               Tooltip: "Bug since CSF v16.02"                 Special: Left Aligned
            <!-- md:version bug-16.02 right -->     Icon: Red Bug               Tooltip: "Bug since CSF v16.02"                 Special: Right Aligned
            <!-- md:version bug-12.xx right -->     Icon: Red Bug               Tooltip: "Bug since CSF v12.xx"                 Special: Legacy; no link
            <!-- md:version broken-16.02 -->        Icon: Red Bug               Tooltip: "Bug since CSF v16.02"                 Special: Same as bug-16.02
    """

    text, align     = _split_align( text )
    spec            = re.sub( VERSION_BUG, "", text, flags=re.I )

    icon            = "aetherx-axs-shield-bug"
    href            = _resolve_path( f"{PAGE_CONVENTIONS}#release-types", page, files )
    output          = ""

    if spec:
        output = f"Bug since CSF v{spec}"
    else:
        output = f"Bug"

    badge = badgeCreate(
        icon = f"[:{icon}:]({href} '{output}')",
        text = _version_text( spec, page, files, output ),
        type = "since"
    )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str( href ) + clr.WHITE )

    return _align_badge( badge, align )

# #
#   Badge › Version › Development
# #

def badgeVersionDev( text: str, page: Page, files: Files ):
    """
    Shows version badge; code icon, with optional ver number.
    Requires type 'dev' or 'development' to be specified.

    Icon links to conventions page. Ver links to its header in 
    changelog, shows a preview of it on hover.
    
    Old versions without a header show LEGACY_TOOLTIP on hover 
    instead, and have no link.

    Dash '-' is optional if no version specified; 'dev' and 'dev-' 
    are the same. Can also use a space ' ' instead of dash.

    @args   version         (Optional) Version num; icon only if not specified
            align           (Optional) left, l, right, r; (def: left)
                                must be last

    @eg     <!-- md:version dev -->                 Icon: Code                  Tooltip: "Development Release"                  Special: Icon only, no text, left aligned
            <!-- md:version dev right -->           Icon: Code                  Tooltip: "Development Release"                  Special: Icon only, right aligned
            <!-- md:version dev-15.00 -->           Icon: Code                  Tooltip: "Requires dev version 15.00"           Special: Left aligned
            <!-- md:version dev-15.00 right -->     Icon: Code                  Tooltip: "Requires dev version 15.00"           Special: Right aligned
            <!-- md:version dev-15.00 r -->         Icon: Code                  Tooltip: "Requires dev version 15.00"           Special: Right aligned
            <!-- md:version dev-11.00 -->           Icon: Code                  Tooltip: "Requires dev version 11.00"           Special: Legacy; no link
            <!-- md:version development-15.00 -->   Icon: Code                  Tooltip: "Requires dev version 15.00"           Special: Same as dev-15.00
    """

    text, align = _split_align( text )
    spec        = re.sub( VERSION_DEV, "", text, flags=re.I )

    icon        = "aetherx-axs-code"
    href        = _resolve_path( f"{PAGE_CONVENTIONS}#release-types", page, files )
    output      = ""

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    if spec:
        output = f"Requires dev version {spec}"
    else:
        output = f"Development Release"

    badge = badgeCreate(
        icon = f"[:{icon}:]({href} '{output}' )",
        text = _version_text( spec, page, files ),
        type = "version"
    )

    return _align_badge( badge, align )

# #
#   Badge › Default Value › Custom
#   
#   This defines what the default value for a setting is.
#   
#   Normal Badges:
#       <!-- md:default `false` -->
#       <!-- md:default `my settings value` -->
# #

def badgeDefaultCustom( text: str, page: Page, files: Files ):
    icon = "material-water"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#default", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Default value')",
        text = text,
        type = "default"
    )

# #
#   Badge › Default Value › None / Empty
#   
#   This defines what the default value for a setting is.
#   
#   Normal Badges:
#       <!-- md:default none -->
# #

def badgeDefaultNone( page: Page, files: Files ):
    icon = "material-water-outline"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#default", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Default value is empty')",
        type = "default"
    )

# #
#   Badge › Default Value › Computed
#   
#   This defines what the default value for a setting is.
#   
#   Normal Badges:
#       <!-- md:default computed -->
# #

def badgeDefaultComputed( page: Page, files: Files ):
    icon = "material-water-check"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#default", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Default value is computed')",
        type = "default"
    )

# #
#   Badge › Command
#   
#   Used when specifying a command in an app
#   
#   Normal Badges:
#       <!-- md:command -->                     Specified setting has a default value  <!-- @md:command -->
#       <!-- md:command `-s,  --start` -->      Specified setting has a default value  <!-- @md:command -s, --start -->
# #

def badgeCommand(md_line: str, page: Page, files: Files):
    """
    Create command badge from markdown line. Supports optional width
    if a number is provided outside of backticks.

    @usage      <!-- md:command -->
                <!-- md:command `csf --addport <protocol>:<port>` -->
                <!-- md:command 80 `-d, --debug` -->
                <!-- md:command 110 `-h,  --help` -->
                <!-- md:command `-d, --debug` 80 -->
    """

    code_match  = re.search( r"`([^`]*)`", md_line )
    text        = code_match.group( 1 ) if code_match else ""
    code_span   = code_match.span( ) if code_match else ( 0, 0 )

    numbers = [
        int( n.group( ) )
        for n in re.finditer( r"\b\d+\b", md_line )
        if not ( code_span[ 0 ] <= n.start( ) < code_span[ 1 ] )
    ]

    width   = numbers[0] if numbers else None
    icon    = "material-console-line"
    href    = _resolve_path(f"{PAGE_CONVENTIONS}#command", page, files)

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack()[0][3] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE)

    return badgeCreateWidth(
        icon    = f"[:{icon}:]({href} 'Terminal / Console Command')",
        text    = text,
        type    = "command",
        width   = width
    )

# #
#   Badge › 3rd Party
#   
#   This symbol denotes that the item described is classified as something that changes the overall functionality of the plugin.
#   
#   Normal Badges:
#       <!-- md:3rdparty -->
#       <!-- md:3rdparty [mike] -->
# #

def badge3rdParty( text: str, page: Page, files: Files ):
    icon    = "material-package-variant"
    href    = _resolve_path( f"{PAGE_CONVENTIONS}#3rdparty", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Third-party utility')",
        text = text,
        type = "3rdparty"
    )

# #
#   Badge › Docs
#   
#   This symbol denotes that the user can click the button and view additional documentation elsewhere
#   
#   Normal Badges:
#       <!-- md:docs ../advanced/services/blocklist.configserver/ -->
#       <!-- md:docs ../advanced/services/blocklist.configserver/ self -->
# #

def badgeDocs( text: str, page: Page, files: Files ):

    # #
    #   Parse arguments: "href [target]"
    # #

    parts       = text.strip( ).split( )
    href        = parts[ 0 ] if len( parts ) > 0 else ""
    target_arg  = parts[ 1 ].lower( ) if len( parts ) > 1 else "blank"

    # #
    #   If no href, show a generic docs icon linking to the docs page.
    # #

    if not href:
        icon    = "aetherx-axs-book-open"
        href    = _resolve_path( f"{PAGE_CONVENTIONS}#docs", page, files )

        return badgeCreate(
            icon = f"[:{icon}:]({href} 'View Docs')"
        )

    # #
    #   Allow web, email, anchor, and relative links.
    # #

    scheme = urllib.parse.urlsplit( href ).scheme.lower( )
    if scheme not in ( "", "http", "https", "mailto" ):
        return ""

    # #
    #   Map the requested target to a valid HTML target.
    # #

    target_map = {
        "blank":    "_blank",
        "new":      "_blank",
        "b":        "_blank",
        "n":        "_blank",
        "self":     "_self",
        "same":     "_self",
        "s":        "_self",
        "parent":   "_parent",
        "p":        "_parent",
        "top":      "_top",
        "t":        "_top",
    }

    target_attr = target_map.get( target_arg, "_blank" )
    rel_attr    = ' rel="noopener noreferrer"' if target_attr == "_blank" else ""
    link_attrs  = f'{{ target="{target_attr}"{rel_attr} }}'
    icon        = "aetherx-axs-book-open"

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'View Docs'){link_attrs}",
        text = f"[View Docs]({href}){link_attrs}",
        type = "docs-view"
    )

# #
#   Badge › Option
#   
#   Normal Badges:
#       <!-- md:option rss.enabled -->
#       <!-- md:option rss.match_path -->
# #

def badgeOption( type: str ):
    slug = re.sub(r"[^a-z0-9_-]+", "-", type.lower())
    return f"[`{type}`](#{slug}){{ #{slug} }}\n\n"

# #
#   Badge › Setting
#   
#   Normal Badges:
#       #### <!-- md:setting example.setting.enabled -->
#       #### <!-- md:setting config.archive -->
#       #### <!-- md:setting LF_SSHD -->
# #

def badgeSetting( type: str ):
    if not type:
        raise RuntimeError( f"Error in shortcodes.py - md:setting must have a name" )

    name = re.split( r"[.*]", type )[ -1 ]
    return f"`{name}` {{ #{type} }}\n\n[{type}]: #{type}\n\n"

# #
#   Badge › Color Palette
#   
#   Shows one colored box for each clr specified. Hovering a box shows the
#   clr value in a tooltip.
#   
#   First arg is control type; everything after is the clr
#   
#   Normal Badges
#       <!-- md:control color #FFFFFF -->
#       <!-- md:control color #FFFFFF #121315 -->
# #

def badgeColorPalette( icon: str, text: str = "", type: str = "" ):

    clrs    = [ html.escape( clr ) for clr in type.split( )[ 1: ] ]
    classes = f"mdx-badge mdx-badge--{type}" if type else "mdx-badge"

    return "".join([
        f"<span class=\"{classes}\">",
        *([f"<span class=\"mdx-badge__icon\">{icon}</span>"] if icon else []),
        *([f"<span class=\"mdx-badge__text\">{text}</span>"] if text else []),
        *([
            f"<span class=\"color-container\"><span class=\"color-box\" style=\"background-color:{clr};\" title=\"{clr}\">  </span></span>"
            for clr in clrs
        ]),
        f"</span>",
    ])

# #
#   Badge › Insiders Sponsor
#   
#       In order for the sponsor badge to work, you must have a sponsors page created in mkdocs.
#       add a new file; usually about/sponsors.md
#       create a new entry in your mkdocs.yml to add the page to your navigation
#   
#   Normal Badges:
#       <!-- md:sponsors --> __Sponsors only__ – this plugin is currently reserved to [our awesome sponsors].
#       <!-- md:sponsors -->
# #

def badgeSponsors( page: Page, files: Files ):
    icon = "material-heart"
    href = _resolve_path( PAGE_BACKERS, page, files )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Sponsors')",
        type = "heart"
    )

# #
#   Badge › Feature
# #

def badgeFeature( text: str, page: Page, files: Files ):
    """
    Shows feature badge; toggle switch icon, with optional name.
    Used to mark an optional feature of CSF.

    Icon links to conventions page. Can be used as a header; name will 
    show in table of contents.

    Does not support left / right; they will show as part of the name.

    @args   name            (Optional) Name of feature; icon only if not specified
                                can have spaces, markdown, and links

    @eg     <!-- md:feature -->                             Icon: Toggle Switch         Tooltip: "Optional feature"                                             Special: Icon only, no text
            <!-- md:feature GeoIP Blocking -->              Icon: Toggle Switch         Tooltip: "Optional feature"                                             Special: Name with spaces
            <!-- md:feature `CC_DENY` -->                   Icon: Toggle Switch         Tooltip: "Optional feature"                                             Special: Name as inline code
            #### <!-- md:feature GeoIP Blocking -->         Icon: Toggle Switch         Tooltip: "Optional feature"                                             Special: Used as a header
    """

    icon    = "material-toggle-switch"
    href    = _resolve_path( f"{PAGE_CONVENTIONS}#feature", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Optional feature')",
        text = text,
        type = "feature"
    )

# #
#   Badge › Plugin
#   
#   Normal Badges:
#       <!-- md:plugin -->
#       <!-- md:plugin [glightbox] -->
#       <!-- md:plugin [typeset] – built-in -->
# #

def badgePlugin( text: str, page: Page, files: Files ):
    icon    = "material-floppy"
    href    = _resolve_path( f"{PAGE_CONVENTIONS}#plugin", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Plugin')",
        text = text,
        type = "plugin"
    )

# #
#   Badge › Markdown
#   
#   Normal Badges:
#       <!-- md:markdown [admonition][Admonition] -->
# #

def badgeMarkdown( text: str, page: Page, files: Files ):
    icon    = "material-language-markdown"
    href    = _resolve_path( f"{PAGE_CONVENTIONS}#markdown-extension", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Markdown extension')",
        text = text,
        type = "markdown"
    )
    
# #
#   Badge › Argument
#   
#   Normal Badges:
#       <!-- md:argument [admonition][Admonition] -->
# #

def badgeArg( text: str, page: Page, files: Files ):
    icon    = "aetherx-axs-head-side-gear"
    href    = _resolve_path( f"{PAGE_CONVENTIONS}#argument", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Command argument')",
        text = text,
        type = "argument"
    )

# #
#   Badge › Button:(View File)
#   
#   Shows a single view file button.
#   
#   @arg    href                URL / path for user to view file
#   
#   Badges:
#       <!-- md:fileBaseView https://example.com/file.txt -->
# #

def badgeFileBaseView( text: str, page: Page, files: Files ):
    href            = text
    basename, ext   = os.path.splitext(text)
    icon            = "material-folder-eye"

    # #
    #   Prevent empty `` ticks by only showing extension badge when ext is non-empty
    # #

    badge_ext = ""
    return badgeCreate(
        icon = f"[:{icon}:]({href} 'View'){{: target=\"_blank\" }}",
        text = badge_ext,
        type = "files-view"
    )

# #
#   Badge › Button:(Download File)
#   
#   Show single download file button.
#   
#   @arg    href                URL / path for user to view file
#   
#   Badges:
#       <!-- md:fileBaseDL https://example.com/file.txt -->
# #

def badgeFileBaseDL( text: str, page: Page, files: Files ):
    href            = text
    basename, ext   = os.path.splitext( text )
    icon            = "material-folder-download"

    # #
    #   Prevent empty `` ticks by only showing extension badge when ext is non-empty
    # #

    badge_ext = ""
    if ext:
        badge_ext = f"[{ext}]({href}){{: target=\"_blank\" }}"

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Download'){{: target=\"_blank\" }}",
        text = badge_ext,
        type = "files-download"
    )

# #
#   Badge › Button:Source Code
#   
#   Show single link to a github repo file
#   
#   @arg    href                URL / path for user to view file
# #

def badgeFileBaseSource( text: str, page: Page, files: Files ):
    """
    Shows a badge linking to a GitHub repo file,
    displaying the full filename instead of just the extension.
    """
    href        = text
    filename    = os.path.basename( text )          # <-- gets 'csget.pl' from full URL/path
    icon        = "aetherx-axb-github-alt"

    # #
    #   Only show a badge if filename exists
    # #

    file_badge = ""
    if filename:
        file_badge = f"[{filename}]({href}){{: target=\"_blank\" }}"

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'View Source Code'){{: target=\"_blank\" }}",
        text = file_badge,
        type = "files-sourcecode"
    )

# #
#   Badge › Button:(View File) + Button:(Download File) + Box:(File Extension)
#   
#   Accessible via front-end markdown
#   
#   Can show 3 buttons
#       1. View file button
#       2. Download file button
#       3. Box with extension of file (.zip)
#   
#   Uses functions:
#       badgeFileBaseView
#       badgeFileBaseDL
#   
#   @arg    filenameView        URL / path for user to view file
#           filenameDownload    URL / path for user to download file
#            alignment          Which direction to align buttons in (left, right)
#   
#   Badges:
#       <!-- md:fileViewDLExt https://example.com/file.txt https://example.com/fileabc.txt left -->
# #

def badgeFileViewDLExt( text: str, page: Page, files: Files ):

    # #
    #   Parse arguments: "filenameView filenameDownload [alignment]"
    # #

    text, align         = _split_align( text, "" )
    parts               = text.split( )
    filenameView        = parts[0] if len(parts) > 0 else ""
    filenameDownload    = parts[1] if len(parts) > 1 else ""

    # #
    #   No filenameView → show generic file icon badge
    # #

    if not filenameView:
        icon = "material-file"
        href = _resolve_path(f"{PAGE_CONVENTIONS}#file-preview", page, files)
        badge = badgeCreate(
            icon=f"[:{icon}:]({href} 'File reference')"
        )

        return _align_badge( badge, align )

    # #
    #   Normal (view + download) badges
    #   No filenameDownload › only show view button
    # #

    badge_dl = badgeFileBaseDL( filenameDownload, page, files ) if filenameDownload else ""

    return (
        f'<span class="mdx-badge mdx-badge--files-group-{align or "right"}">'
        f'{badgeFileBaseView( filenameView, page, files )}'
        f'{badge_dl}'
        f'</span>'
    )

# #
#   Badge › File › Download (Single)
#   
#   Can show 2 buttons
#       1. Download button
#       2. Box with file extension inside (.zip)
#   
#   Normal Badges:
#       <!-- md:fileDLExt https://raw.githubusercontent.com/Aetherinox/csf-firewall/main/extras/example_configs/etc/csf/csf.conf -->
#       <!-- md:fileDLExt https://example.com/files/sample.zip left -->
#       <!-- md:fileDLExt https://example.com/files/sample.zip right -->
# #

def badgeFileDLExt( text: str, page: Page, files: Files ):

    # #
    #   Parse arguments: "filenameDownload [alignment]"
    # #

    text, align         = _split_align( text, "right" )
    parts               = text.split( )
    filenameDownload    = parts[0] if len(parts) > 0 else ""

    # #
    #   Otherwise, return both badges inside chosen-alignment container
    # #

    return (
        f'<span class="mdx-badge mdx-badge--files-group-{align}">'
        f'{badgeFileBaseDL(filenameDownload, page, files)}'
        f'</span>'
    )

# #
#   Badge › File › Download (Single)
#   
#   Can show 2 buttons
#       1. Download button
#       2. Box with file extension inside (.zip)
#   
#   Normal Badges:
#       <!-- md:fileSourceCode https://raw.githubusercontent.com/Aetherinox/csf-firewall/main/extras/example_configs/etc/csf/csf.conf -->
#       <!-- md:fileSourceCode https://example.com/files/sample.zip left -->
#       <!-- md:fileSourceCode https://example.com/files/sample.zip right -->
# #

def badgeFileSourceCode( text: str, page: Page, files: Files ):

    # #
    #   Parse arguments: "filenameDownload [alignment]"
    # #

    text, align         = _split_align( text, "left" )
    parts               = text.split( )
    filenameDownload    = parts[0] if len(parts) > 0 else ""

    # #
    #   Otherwise, return both badges inside chosen-alignment container
    # #

    return (
        f'<span class="mdx-badge mdx-badge--files-group-{align}">'
        f'{badgeFileBaseSource(filenameDownload, page, files)}'
        f'</span>'
    )

# #
#   Badge › File › View › Single
#   
#   Shows a single button with folder icon, can click to view file in URL.
#   Calls badgeFileBaseView
#   
#   Badges
#       <!-- md:fileView https://example.com/file.txt left --> 1
# #

def badgeFileView( text: str, page: Page, files: Files ):

    # #
    #   Parse arguments: "filenameView [alignment]"
    # #

    text, align     = _split_align( text, "right" )
    parts           = text.split( )
    filenameView    = parts[ 0 ] if len( parts ) > 0 else ""

    # #
    #   Otherwise, return both badges inside chosen-alignment container
    # #

    return (
        f'<span class="mdx-badge mdx-badge--files-group-{align}">'
        f'{badgeFileBaseView(filenameView, page, files)}'
        f'</span>'
    )

# #
#   Badge › File › Requires
#   
#   MUST add an entry in conventions.md
#   
#   can switch out css icons for js icons such as font-awesome's all.js
#       if you replace the icon line with
#       icon=f"<i class='axd ax-file'></i>",
# #

def badgeFileRequires( text: str, page: Page, files: Files ):
    """
    Shows required file badge; file icon, with optional file path.
    Used to mark a file which must exist for a feature to work.

    Icon links to conventions page. File path also shows in tooltip.

    Does not support left / right; they will show as part of the path.
    Do not use a markdown link; the raw link will show in tooltip.

    @args   file            (Optional) File name or path; icon only if not specified

    @eg     <!-- md:requires -->                            Icon: File                  Tooltip: "This feature requires a file"                                 Special: Icon only, no text
            <!-- md:requires /etc/csf/csf.conf -->          Icon: File                  Tooltip: "This feature requires the file /etc/csf/csf.conf"             Special: File path
            <!-- md:requires `/etc/csf/csf.conf` -->        Icon: File                  Tooltip: "This feature requires the file /etc/csf/csf.conf"             Special: File path as inline code
    """

    icon        = "aetherx-axs-file"
    tooltip     = "This feature requires the file <pre>" + text + "</pre>" if text else "This feature requires a file"
    href        = _resolve_path( f"{PAGE_CONVENTIONS}#requires", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW +
          inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' +
          clr.GREY + str(href) + clr.WHITE + ' Text: ' + clr.GREY + text + ' Tooltip: ' + clr.GREY + tooltip + ' Icon: ' + clr.GREY + icon)

    return badgeCreate(
        icon = f"[:{icon}:]({href} '{tooltip}')",
        text = text,
        type = "file-required"
    )

# #
#   Badge › File › Source
#   
#   MUST add an entry in conventions.md
#   
#   can switch out css icons for js icons such as font-awesome's all.js
#       if you replace the icon line with
#       icon=f"<i class='axd ax-file'></i>",
# #

def badgeFileSource( text: str, page: Page, files: Files ):
    """
    Shows source file badge; file icon, with optional file path.
    Used to show which file a setting or feature can be found in, or the
    location of a file such as a log or script.

    Icon links to conventions page. File path also shows in tooltip.

    Does not support left / right; they will show as part of the path.
    Do not use a markdown link; the raw link will show in tooltip.

    @args   file            (Optional) File name or path; icon only if not specified

    @eg     <!-- md:source -->                              Icon: File                  Tooltip: "Location of a file or feature"                                Special: Icon only, no text
            <!-- md:source /etc/csf/csf.conf -->            Icon: File                  Tooltip: "This file or feature can be found at: /etc/csf/csf.conf"      Special: File path
            <!-- md:source get.sh -->                       Icon: File                  Tooltip: "This file or feature can be found at: get.sh"                 Special: File name
            <!-- md:source `/etc/csf/csf.conf` -->          Icon: File                  Tooltip: "This file or feature can be found at: /etc/csf/csf.conf"      Special: File path as inline code
    """

    icon        = "aetherx-axd-file"
    tooltip     = "This file or feature can be found at: <pre>" + text + "</pre>" if text else "Location of a file or feature"
    href        = _resolve_path( f"{PAGE_CONVENTIONS}#source", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW +
          inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' +
          clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} '{tooltip}')",
        text = text,
        type = "file-source"
    )

# #
#   Badge › Flags › Default
#   
#   This symbol denotes that the specified item is a customizable setting
#   
#   MUST add an entry in conventions.md
#   
#   Normal Badges
#       <!-- md:flag --> Default
# #

def badgeFlagDefault( page: Page, files: Files ):
    icon        = "material-flag"
    href        = _resolve_path( f"{PAGE_CONVENTIONS}#setting", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Important')",
        type = "flag-default"
    )

# #
#   Badge › Flags › Metadata Property
#   
#   This symbol denotes that the item described is a metadata property, which can
#   be used in Markdown documents as part of the front matter definition.
#   
#   MUST add an entry in conventions.md
#   
#   Normal Badges
#       <!-- md:flag metadata --> Metadata
# #

def badgeFlagMetadata( page: Page, files: Files ):
    icon        = "material-list-box-outline"
    href        = _resolve_path( f"{PAGE_CONVENTIONS}#metadata", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Metadata property')",
        type = "flag-metadata"
    )

# #
#   Badge › Flags › Dangerous
#   
#   This symbol denotes that the item or setting specified may be dangerous to change.
#   
#   MUST add an entry in conventions.md
#   
#   Normal Badges
#       <!-- md:flag dangerous --> Dangerous
# #

def badgeFlagDangerous( page: Page, files: Files ):
    icon    = "aetherx-axd-skull-crossbones"
    href    = _resolve_path( f"{PAGE_CONVENTIONS}#dangerous", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'This is dangerous to change')",
        type = "dangerous"
    )

# #
#   Badge › Flags › Required
#   
#   Specifies that a value is required.
#   
#   MUST add an entry in conventions.md
#   
#   Normal Badges
#       <!-- md:flag required --> Required 
# #

def badgeFlagRequired( page: Page, files: Files ):
    icon    = "material-alert"
    href    = _resolve_path( f"{PAGE_CONVENTIONS}#required", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Required value')",
        type = "flag-required"
    )

# #
#   Badge › Flags › Customization
#   
#   This symbol denotes that the item described is a customization which affects the overall look of the app.
#   
#   MUST add an entry in conventions.md
#   
#   Normal Badges
#       <!-- md:flag customization --> Customization
# #

def badgeFlagCustomization( page: Page, files: Files ):
    icon = "material-brush-variant"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#customization", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Customization')",
        type = "flag-customization"
    )

# #
#   Badge › Flags › Experimental
#   
#   This symbol denotes that the item described is Experimental
#   
#   MUST add an entry in conventions.md
#   
#   Normal Badges
#       <!-- md:flag experimental --> Experimental
# #

def badgeFlagExperimental( page: Page, files: Files ):
    icon = "material-flask-outline"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#experimental", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Experimental')",
        type = "flag-experimental"
    )

# #
#   Badge › Flags › Multiple Instances
#   
#   This symbol denotes that the plugin supports multiple instances, i.e, that it
#   can be used multiple times in the `plugins` setting
#   
#   MUST add an entry in conventions.md
#   
#   Normal Badges
#       <!-- md:flag multiple --> Multiple Instances
# #

def badgeFlagMultiInstances( page: Page, files: Files ):
    icon = "material-inbox-multiple"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#multiple-instances", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Multiple instances')",
        type = "flag-instance"
    )

# #
#   Badge › Flags › Setting
#   
#   This symbol denotes that the specified item is a customizable setting
#   
#   MUST add an entry in conventions.md
#   
#   Normal Badges
#       <!-- md:flag setting --> Setting
# #

def badgeFlagSetting( page: Page, files: Files ):
    icon = "material-cog"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#setting", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Configurable Setting')",
        type = "flag-setting"
    )

# #
#   Icon › New Control › Textbox
#   
#   Normal Badges
#       <!-- md:control textbox -->
# #

def newControlTextbox( page: Page, files: Files ):
    icon = "aetherx-axs-input-text"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#controls", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Type: Textbox')"
    )

# #
#   Icon › New Control › Toggle Switch
#   
#   Normal Badges
#       <!-- md:control toggle -->
#       <!-- md:control toggle_on --> `Enabled`
#       <!-- md:control toggle_off --> `Disabled`
# #

def newControlToggle( page: Page, files: Files ):
    icon = "aetherx-axs-toggle-large-on"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#controls", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Type: Toggle Switch')"
    )

def newControlToggleOn( page: Page, files: Files ):
    icon = "aetherx-axd-toggle-on"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#controls", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Toggle: Enabled')"
    )

def newControlToggleOff( page: Page, files: Files ):
    icon = "aetherx-axd-toggle-off"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#controls", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Toggle: Disabled')"
    )

# #
#   Icon › New Control › Dropdown
#   
#   Normal Badges
#       <!-- md:control dropdown -->
# #

def newControlDropdown( page: Page, files: Files ):
    icon = "aetherx-axs-square-caret-down"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#controls", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Type: Dropdown')"
    )

# #
#   Icon › New Control › Button
#   
#   Normal Badges
#       <!-- md:control button -->
# #

def newControlButton( page: Page, files: Files ):
    icon = "material-button-pointer"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#controls", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Type: Button')"
    )

# #
#   Icon › New Control › Slider
#   
#   Normal Badges
#       <!-- md:control slider -->
# #

def newControlSlider( page: Page, files: Files ):
    icon = "aetherx-axd-sliders-simple"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#controls", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Type: Slider')"
    )

# #
#   Icon › New Control › Color
#   
#   Normal Badges
#       <!-- md:control color #FFFFFF #121315 -->
# #

def newControlColor( text: str, page: Page, files: Files ):
    icon = "aetherx-axs-palette"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#controls", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeColorPalette(
        icon = f"[:{icon}:]({href} 'Type: Color Wheel')",
        type = text
    )

# #
#   Icon › New Control › Env Variable
#   
#   Normal Badges
#       <!-- md:control env -->
# #

def newControlEnvVar( page: Page, files: Files ):
    icon = "aetherx-axd-puzzle-piece"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#controls", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Type: Environment Var')",
        type = "env"
    )

# #
#   Icon › New Control › Volume
#   
#   Normal Badges
#       <!-- md:control volume -->
# #

def newControlVolume( page: Page, files: Files ):
    icon = "aetherx-axd-volume"
    href = _resolve_path( f"{PAGE_CONVENTIONS}#controls", page, files )

    print( clr.MAGENTA + 'VERBOSE - ' + clr.WHITE + ' Running ' + clr.YELLOW + inspect.stack( )[ 0 ][ 3 ] + clr.WHITE + ' for page ' + clr.GREY + str(href) + clr.WHITE )

    return badgeCreate(
        icon = f"[:{icon}:]({href} 'Type: Mountable Volume')",
        type = "volume"
    )

# #
#   Badge › Create
# #

def badgeCreate( icon: str, text: str = "", type: str = "" ):
    classes = f"mdx-badge mdx-badge--{type}" if type else "mdx-badge"

    return "".join([
        f"<span class=\"{classes}\">",
        *([f"<span class=\"mdx-badge__icon\">{icon}</span>"] if icon else []),
        *([f"<span class=\"mdx-badge__text\">{text}</span>"] if text else []),
        f"</span>",
    ])

# #
#   Badge › Create With Width
# #

def badgeCreateWidth( icon: str, text: str = "", type: str = "", width: int | None = None ):
    """
    Create html badge using defined custom width. Used for console
    cmds via func badgeCommand; can go in markdown tables and look bad
    at different widths.

    <!-- md:command 100 `-d,  --debug` -->

    @param  icon    str         Icon HTML/text
            text    str         Badge text
            type    str         Badge type (adds mdx-badge--type class)
            width   int|None    Optional fixed width for badge (inline CSS)
    @return         str         HTML badge
    """

    classes         = f"mdx-badge mdx-badge--{type}" if type else "mdx-badge"
    text_style      = f' style="width:{width}px !important; display:inline-block; text-align:center; padding-top:2px; padding-bottom:2px;"' if width else ""
    escaped_text    = html.escape( text )

    return "".join([
        f"<span class=\"{classes}\">",
        *([f"<span class=\"mdx-badge__icon\">{icon}</span>"] if icon else []),
        *([f"<span class=\"mdx-badge__text\"{text_style}><code>{escaped_text}</code></span>"] if text else []),
        f"</span>",
    ])