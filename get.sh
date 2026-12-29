#!/bin/sh

# #
#   @app                ConfigServer Firewall & Security (CSF)
#                       Login Failure Daemon (LFD)
#   @service            get.configserver.dev
#   @script             Shell › Script › Quick Installer
#   @desc               downloads, verifies, extracts and installs the latest csf release
#   @website            https://configserver.dev
#   @docs               https://docs.configserver.dev
#   @download           https://download.configserver.dev
#   @repo               https://github.com/Aetherinox/csf-firewall
#   @copyright          Copyright (C) 2025-2026 Aetherinox
#   @license            GPLv3
#   @updated            12.22.2026
#   
#   This program is free software; you can redistribute it and/or modify
#   it under the terms of the GNU General Public License as published by
#   the Free Software Foundation; either version 3 of the License, or (at
#   your option) any later version.
#   
#   This program is distributed in the hope that it will be useful, but
#   WITHOUT ANY WARRANTY; without even the implied warranty of
#   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
#   General Public License for more details.
# #

# #
#   @usage      bash <(curl -fsSL https://get.configserver.dev)
#               bash <(wget -qO- https://get.configserver.dev)
#               curl -fsSL https://get.configserver.dev | sudo sh
#               wget -qO- https://get.configserver.dev | sudo sh
#
#               With opts:
#                   bash <(curl -fsSL https://get.configserver.dev) --dryrun
#                   bash <(wget -qO- https://get.configserver.dev) --dryrun
#                   curl -fsSL https://get.configserver.dev | sudo sh -s -- --dryrun
#                   wget -qO- https://get.configserver.dev | sudo sh -s -- --dryrun
#   
#               Run 'sudo sh get.sh --help' for full examples
# #

# #
#   Define › Files / Folders / Script Path
#   
#   Autodetect from $0 when script is actual file on disk:
#       sh get.sh
#       sudo sh /opt/get.sh
#   
#   If ran as single line command, there is no file on disk,
#   which means $0 is not defined in the script:
#       bash <(curl ...)        $0 = /dev/fd/63
#       curl ... | sh           $0 = sh
#   
#   If that happens, filename falls back to 'get.sh', and both paths
#   are empty.
#   
#   app_file_this       get.sh                      script file name
#   app_file_bin        get                         script file name, no ext
#   app_dir             /opt                        folder script is in
#   app_script          /opt/get.sh                 full path to script
#   app_dir_this_dir    /root                       folder script was run from
#   app_run_type        file | piped | procsub | unknown
# #

app_file_this="get.sh"
app_dir=""
app_script=""
app_run_type="file"
app_dir_this_dir="$( pwd -P )"

# #
#   Check how script was ran/started
#   
#   If get script ran from a saved file or directly from the download cmd.
#   Save its full path if ran from a file.
# #

case "$0" in
    sh|-sh|bash|-bash|dash|-dash|ash|ksh|*/sh|*/bash|*/dash|*/ash|*/ksh)
        app_run_type="piped"
        ;;

    /dev/fd/*|/proc/self/fd/*)
        app_run_type="procsub"
        ;;

    *)
        if [ -f "$0" ]; then
            app_file_this="$( basename -- "$0" )"
            app_dir="$( CDPATH= cd -- "$( dirname -- "$0" )" >/dev/null 2>&1 && pwd -P )"
            app_script="${app_dir}/${app_file_this}"
        else
            app_run_type="unknown"
        fi
        ;;
esac

# #
#   app_file_bin        'get'
# #

app_file_bin="${app_file_this%.*}"

# #
#   Main func
#   
#   Runs everything for this installer.
# #

main( )
{
    # #
    #   Define › General
    #   
    #   Urls can be overwritten using:
    #       CSF_DL_URL=https://mirror.example.com sh get.sh
    #       CSF_GET_URL=https://get.mirror.example.com sh get.sh
    #   
    #   @usage      sh get.sh                                               # use https://download.configserver.dev
    #               CSF_DL_URL=https://mirror.example.com sh get.sh         # use https://mirror.example.com
    #               CSF_GET_URL=https://get.mirror.example.com sh get.sh
    #               sudo CSF_DL_URL=https://mirror.example.com sh get.sh
    # #

    app_title="ConfigServer Firewall & Security"
    app_ver="16.04"
    app_url_repo="https://github.com/aetherinox/csf-firewall"
    app_url_dl_base="${CSF_DL_URL:-https://download.configserver.dev}"
    app_url_get_base="${CSF_GET_URL:-https://get.configserver.dev}"
    app_folder_default="csf"

    # #
    #   Define › GPG
    #   
    #   Fingerprint for gpg key that signs sha256sum.txt.asc in each
    #   Github release.
    #   
    #   Pub key is looked for in this order; first one that has the
    #   fingerprint above is used:
    #       1.  gpg_public_key( ) at bottom of this script (if pasted)
    #       2.  https://github.com/Aetherinox.gpg
    #       3.  https://download.configserver.dev/csf.gpg
    #   
    #   Keys from a url are only trusted if they match the fingerprint,
    #   so a wrong or fake key can't pass the check.
    # #

    app_gpg_fingerprint="6921C2D3F6AE1188B7721C72F397BC89486A29A6"
    app_url_gpg_github="${CSF_GPG_URL:-https://github.com/Aetherinox.gpg}"
    app_url_gpg_dl="${app_url_dl_base}/csf.gpg"

    # #
    #   Define › Args
    # #

    mode="install"                  # install | download | extract | install-only | clean
    format="tgz"                    # tgz | zip
    folder=""                       # empty = temp dir under $TMPDIR (/tmp), remove after
    dryrun="false"                  # passed on to CSF install.sh
    verbose="false"                 # print extra details; also passed on to CSF install.sh
    detect="false"                  # passed on to CSF install.sh; show installer that would run
    keep="false"                    # keep tmp folder in /tmp after finished (used for debugging)
    verify="true"                   # run checksum check
    url=""                          # url to download CSF from
    sha256=""                       # verify custom checksum hash
    tmp_dir=""                      # path where csf is downloaded

    # #
    #   Prepcre colors for terminal output
    # #

    setup_colors

    # #
    #   Options
    #   
    #   Anything after "--" is passed straight to csf's install.sh
    #   
    #   On / off options (-d, -D, -V, -k) also accept a value, same as install.sh:
    #       true        1, true, TRUE, yes, YES, y, Y, on, ON
    #       false       0, false, FALSE, no, NO, n, N, off, OFF
    #           Eg      sh get.sh --verbose=yes
    #                   sh get.sh --dryrun=no
    #                   sh get.sh -V=0
    #   
    #   ----------------------------------------------------------------------------------
    #   MODES (pick one)                                def: --install
    #   ----------------------------------------------------------------------------------
    #       -i, --install                                   (default)
    #   
    #           Download CSF; verify checksum; extract to /tmp; run install.sh
    #           Delete temp folder
    #           Eg      sh get.sh
    #                   sh get.sh --install
    #   ----------------------------------------------------------------------------------
    #       --download, --download-only
    #   
    #           Download archive only; verify checksum; save as ./csf.tgz in cur
    #           folder; do NOT install CSF.
    #           Eg      sh get.sh --download
    #                   sh get.sh --download --zip          (save as ./csf.zip instead)
    #   ----------------------------------------------------------------------------------
    #       -e, --extract
    #   
    #           Download CSF; extract to ./csf; does NOT install CSF.
    #           Can be passed with --folder <foldername>
    #           Eg      sh get.sh --extract
    #                   sh get.sh --extract --folder csftemp
    #   ----------------------------------------------------------------------------------
    #       -I, --install-only, --installOnly, --install-local
    #   
    #           Install from files already in the cur folder. Don't download CSF.
    #               1.      ./csf folder (or --folder)      install from it
    #               2.      ./csf.tgz or ./csf.zip          extract to temp, then install
    #               3.      neither found                   stop with err
    #           Nothing is verified unless --sha256 is given.
    #           Eg      sh get.sh --install-only
    #                   sh get.sh --install-only --folder csftemp
    #   ----------------------------------------------------------------------------------
    #       -c, --clean
    #   
    #           Delete leftover CSF files from cur folder, then exit.
    #           Cleans: ./csf.tgz, ./csf.zip
    #                   ./csf-firewall-v*.tgz, ./csf-firewall-v*.zip
    #                   ./csf folder (or --folder), only if it contains CSF files
    #           Eg      sh get.sh --clean
    #                   sh get.sh --clean --folder csftemp
    #   ----------------------------------------------------------------------------------
    #   OPTIONS:
    #   ----------------------------------------------------------------------------------
    #       -d, --dryrun, --dry-run
    #   
    #           Start install.sh in dryrun mode. No install.
    #           Passed on to CSF's install.sh as --dryrun.
    #           Eg      sh get.sh --dryrun
    #                   sh get.sh --install-only --dryrun
    #   ----------------------------------------------------------------------------------
    #       -D, --detect
    #   
    #           No install; show which CSF installer script would run.
    #           Passed on to CSF's install.sh as --detect.
    #           Eg      sh get.sh --detect
    #   ----------------------------------------------------------------------------------
    #       -z, --zip
    #   
    #           Download csf.zip instead of csf.tgz.
    #           Eg      sh get.sh --zip
    #   ----------------------------------------------------------------------------------
    #       -t, --tgz
    #   
    #           Download csf.tgz. 'tgz' is already the default.
    #           Eg      sh get.sh --tgz
    #   ----------------------------------------------------------------------------------
    #       -f, --folder, --install-folder <dir>
    #       --folder=<dir>, --install-folder=<dir>
    #   
    #           Sets what folder csf is extracted to, installed from, or removed.
    #           Folder "csf" is default for: --extract, --install-only and --clean.
    #   
    #           with --install                              (default)
    #               Extracts to <dir> instead of a temp folder in /tmp, installs
    #               from there, and keeps <dir> afterwards.
    #               Eg      sh get.sh --folder csftemp
    #   
    #           with --extract
    #               Extracts to <dir> instead of ./csf. Does not install.
    #               Eg      sh get.sh --extract --folder csftemp
    #                       sh get.sh --extract --folder=/opt/csf-src
    #   
    #           with --install-only
    #               Install from existing <dir> instead of ./csf.
    #               Eg      sh get.sh --install-only --folder csftemp
    #   
    #           with --clean
    #               Remove <dir> instead of ./csf (only if it looks like csf).
    #               Eg      sh get.sh --clean --folder csftemp
    #   ----------------------------------------------------------------------------------
    #       -k, --keep
    #   
    #           Keep temp folder in /tmp after finishing (used for debugging)
    #               Eg      sh get.sh --keep
    #   ----------------------------------------------------------------------------------
    #       -V, --verbose
    #   
    #           Print extra info (urls, paths, key lookups, checksums).
    #           Passed on to CSF's install.sh as --verbose.
    #           Eg      sh get.sh --verbose
    #                   sh get.sh --download -V
    #   ----------------------------------------------------------------------------------
    #       -u, --url <url>
    #       --url=<url>
    #   
    #           Download from different url or mirror.
    #           .zip / .tgz is detected from the url.
    #           Skips automatic checksum check; use with --sha256.
    #           Eg      sh get.sh --url https://mirror.example.com/csf.tgz
    #                   sh get.sh --url=https://mirror.example.com/csf.zip --sha256 <hash>
    #   ----------------------------------------------------------------------------------
    #       --sha256 <hash>
    #       --sha256=<hash>
    #   
    #           Check archive against <hash> instead of the signed checksum file.
    #           Use with --url or --install-only; normal installs check automatically.
    #           Get hash from:
    #               https://download.configserver.dev/sha256.asc
    #               https://download.configserver.dev/sha256.asc?ver=16.04
    #           Inside the sha256 file, you will see:
    #               d0056744240375ef008572eb58768d95d1239af823b67451e04d8bea2c9c8493  csf-firewall-v16.04.tgz
    #               6fdea9fa248d4f27f890c8f03e9346a1fb0d8b62f6c12a8cf4812c62648849b5  csf-firewall-v16.04-helpers.zip
    #               79d2a409a1f794f23ceee5c291739c47d706b0ea08891a6397f51eb0006a4590  csf-firewall-v16.04.zip
    #           Eg      sh get.sh --sha256 d0056744240375ef008572eb58768d95d1239af823b67451e04d8bea2c9c8493
    #   ----------------------------------------------------------------------------------
    #       --no-verify
    #   
    #           Skip checksum check. (Not recommended);
    #           Use only if checksum file can't be reached/found
    #           Eg      sh get.sh --no-verify
    #   ----------------------------------------------------------------------------------
    #       --no-color
    #   
    #           Plain output with no clrs. Clrs disabled automatically when output isn't
    #           going to terminal; OR 'NO_COLOR' is set.
    #           Eg      sh get.sh --no-color
    #   ----------------------------------------------------------------------------------
    #       -v, --ver, --version
    #   
    #           Print ver of this script; exit
    #           Eg      sh get.sh --version
    #   ----------------------------------------------------------------------------------
    #       -h, --help, ?, /?
    #   
    #           Show help menu; exit
    #           Eg      sh get.sh --help
    #   ----------------------------------------------------------------------------------
    #       --
    #   
    #           Everything after '--' is passed to CSF's install.sh.
    #           Eg      sh get.sh -- --logs-local
    #                   sh get.sh --dryrun -- --debug
    #   ----------------------------------------------------------------------------------
    #   
    #   @usage      bash <(curl -fsSL https://get.configserver.dev)
    #               bash <(curl -fsSL https://get.configserver.dev) --dryrun
    #               bash <(wget -qO- https://get.configserver.dev) --extract --folder csftemp
    #               curl -fsSL https://get.configserver.dev | sudo sh -s -- --dryrun
    # #

    while [ "$#" -gt 0 ]; do
        _arg_name="$1"
        _arg_value="true"

        # #
        #   Args › Normalize Bool Value
        #   
        #   Same as install.sh; accept words like 'yes', 'true', 'no' as
        #   values for each on / off opt.
        #   
        #   @eg     sh get.sh --verbose                 enable verbose
        #           sh get.sh --verbose=yes             enable verbose
        #           sh get.sh --verbose=false           disable verbose
        #           sh get.sh -V=0                      disable verbose
        # #

        case "$1" in
            -d=*|--dryrun=*|--dry-run=*|\
            -D=*|--detect=*|\
            -V=*|--verbose=*|\
            -k=*|--keep=*)
                _arg_name="${1%%=*}"
                _arg_value="${1#*=}"

                case "${_arg_value}" in
                    1|true|TRUE|yes|YES|y|Y|on|ON)
                        _arg_value="true"
                        ;;

                    0|false|FALSE|no|NO|n|N|off|OFF)
                        _arg_value="false"
                        ;;

                    *)
                        die "invalid value '${_arg_value}' for ${_arg_name}; use yes / no, true / false, on / off or 1 / 0"
                        ;;
                esac
                ;;
        esac

        # #
        #   Args › Process
        # #

        case "${_arg_name}" in
            -i|--install)
                mode="install"
                ;;

            --download|--download-only)
                mode="download"
                ;;

            -e|--extract)
                mode="extract"
                ;;

            -I|--install-only|--installOnly|--install-local)
                mode="install-only"
                ;;

            -c|--clean)
                mode="clean"
                ;;

            -d|--dryrun|--dry-run)
                dryrun="${_arg_value}"
                ;;

            -z|--zip)
                format="zip"
                ;;

            -t|--tgz)
                format="tgz"
                ;;

            -k|--keep)
                keep="${_arg_value}"
                ;;

            -V|--verbose)
                verbose="${_arg_value}"
                ;;

            -D|--detect)
                detect="${_arg_value}"
                ;;

            -f|--folder|--install-folder)
                if [ "$#" -lt 2 ]; then
                    die "option $1 needs a folder name"
                fi

                folder="$2"
                shift
                ;;

            --folder=*|--install-folder=*)
                folder="${1#*=}"
                ;;

            -u|--url)
                if [ "$#" -lt 2 ]; then
                    die "option $1 needs a url"
                fi

                url="$2"
                shift
                ;;

            --url=*)
                url="${1#*=}"
                ;;

            --sha256)
                if [ "$#" -lt 2 ]; then
                    die "option $1 needs a checksum"
                fi

                sha256="$2"
                shift
                ;;

            --sha256=*)
                sha256="${1#*=}"
                ;;

            --no-verify)
                verify="false"
                ;;

            --no-color)
                setup_colors off
                ;;

            -v|--ver|--version)
                line="――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――"

                printf '\n %s%s%s\n' "$greyd" "$line" "$end"
                printf '  %s%-17s%s %s%s%s\n' "$greym" "App"                "$end" "$fuchsial" "$app_title › Installer" "$end"
                printf '  %s%-17s%s %s%s%s\n' "$greym" "Version"            "$end" "$fuchsial" "v$app_ver" "$end"
                printf '  %s%-17s%s %s%s%s\n' "$greym" "Repo"               "$end" "$fuchsial" "$app_url_repo" "$end"
                printf '  %s%-17s%s %s%s%s\n' "$greym" "Url (Download)"     "$end" "$fuchsial" "$app_url_dl_base" "$end"
                printf '  %s%-17s%s %s%s%s\n' "$greym" "Url (Get)"          "$end" "$fuchsial" "$app_url_get_base" "$end"
                printf '  %s%-17s%s %s%s%s\n' "$greym" "Script File"        "$end" "$fuchsial" "$app_file_this" "$end"
                printf '  %s%-17s%s %s%s%s\n' "$greym" "Script Path"        "$end" "$fuchsial" "${app_script:-none ($app_run_type)}" "$end"
                printf '  %s%-17s%s %s%s%s\n' "$greym" "Script Ran From"    "$end" "$fuchsial" "$app_dir_this_dir" "$end"
                printf ' %s%s%s\n\n' "$greyd" "$line" "$end"

                exit 0
                ;;

            -h|--help|\?|/\?)
                usage
                exit 0
                ;;

            --)
                shift
                break
                ;;

            # #
            #   Opts › Catch All
            # #

            *)
                die "unknown option: $1  (run with --help; pass options for install.sh after --)"
                ;;
        esac

        shift
    done

    # #
    #   Whatever is left in "$@" goes to install.sh
    # #

    passthru="$#"

    # #
    #   Enable dryrun; passed on to CSF install.sh script
    # #

    if [ "$dryrun" = "true" ]; then
        set -- --dryrun "$@"
    fi

    # #
    #   Enable verbose; passed on to CSF install.sh script
    # #

    if [ "$verbose" = "true" ]; then
        set -- --verbose "$@"
    fi

    # #
    #   Enable detect; passed on to CSF install.sh script
    # #

    if [ "$detect" = "true" ]; then
        set -- --detect "$@"
    fi

    # #
    #   Download URL
    #   
    #   Define what url archive is downloaded from.
    #   
    #   --url not provided:
    #       Use official download server url:
    #           https://download.configserver.dev/csf.tgz
    #           https://download.configserver.dev/csf.zip       ( with --zip )
    #   
    #   --url provided:
    #       Use custom specified url instead. url_custom is set to "true" so
    #       that the automatic checksum check is skipped later, since file from
    #       another server will not match the official release.
    #   
    #   Archive format:
    #       Taken from end of the url (.zip or .tgz );
    #       eg: --url .../csf.zip           use zip, no --zip needed
    #           csf.tgz?ver=16.04           use tgz
    # #

    url_custom="false"

    if [ -n "$url" ]; then
        url_custom="true"
    else
        url="$app_url_dl_base/csf.$format"
    fi

    case "$url" in
        *.zip|*.zip\?*)
            format="zip"
            ;;

        *.tgz|*.tgz\?*|*.tar.gz|*.tar.gz\?*)
            format="tgz"
            ;;
    esac

    header

    verbose "script $(c "$fuchsiam" "${app_script:-none}") ($app_run_type); ran from $(c "$fuchsiam" "$app_dir_this_dir")"
    verbose "mode $(c "$fuchsiam" "$mode"); format $(c "$fuchsiam" "$format"); folder $(c "$fuchsiam" "${folder:-temp}"); verify $(c "$fuchsiam" "$verify"); keep $(c "$fuchsiam" "$keep")"
    verbose "archive url $(c "$fuchsiam" "$url") (custom: $url_custom)"

    if [ "$#" -gt 0 ]; then
        verbose "install.sh args $(c "$fuchsiam" "$*")"
    fi

    # #
    #   Opts › clean
    #   
    #   User specified --clean option
    # #

    if [ "$mode" = "clean" ]; then
        do_clean "${folder:-$app_folder_default}"
        exit 0
    fi

    # #
    #   Opts › Install
    #   
    #   Check for root if user specifies --install or --install-only options.
    #   Not needed for --detect; install.sh skips the root check also.
    # #

    as_root=""

    if [ "$detect" != "true" ]; then
        case "$mode" in
            install|install-only)
                need_root
                ;;
        esac
    fi

    # #
    #   Fail install; can't find curl or wget
    # #

    if [ "$mode" != "install-only" ]; then
        if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
            die "curl or wget is required"
        fi
    fi

    # #
    #   Check if archive commands exist.
    # #

    if [ "$format" = "zip" ]; then
        need_cmd unzip
    else
        need_cmd tar
        need_cmd gzip
    fi

    # #
    #   Temp Folder
    #   
    #   Create new empty folder for download and extracted files,
    #       eg: /tmp/csf-install.A1b2C3.    (XXXXXX replaced with random chars)
    #                                       Ensure two installs running at once never
    #                                       share the same folder.
    #   
    #   Location:       /tmp (default); If user sets $TMPDIR, use that folder instead.
    #   Cleanup:        Folder deleted when script exits, even if finished, failed, or
    #                   was stopped with ctrl+c.
    #   
    #                   Pass --keep to leave the folder in place for debugging.
    #   
    #       trap cleanup EXIT           delete folder when script exits
    #       trap 'exit 130' INT         ctrl+c: exit code 130, run cleanup
    #       trap 'exit 143' TERM HUP    killed / closed terminal: exit code 143;
    #                                   run cleanup
    # #

    tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/csf-install.XXXXXX")

    if [ -z "$tmp_dir" ]; then
        die "could not create a temp folder in ${TMPDIR:-/tmp}"
    fi

    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP

    verbose "temp folder $(c "$fuchsiam" "$tmp_dir")"

    # #
    #   Archive Path
    #   
    #   Where downloaded archive is saved:
    #       /tmp/csf-install.A1b2C3/csf.tgz
    # #

    archive="$tmp_dir/csf.$format"

    # #
    #   Opts › install-only
    #   
    #   Install csf without downloading anything. Looks for csf in the
    #   current folder, in order:
    #   
    #       -   An already extracted folder (./csf, or --folder <dir>)
    #           Found:      install from it and exit.
    #   
    #       -   An archive (./csf.tgz or ./csf.zip)
    #           Found:      use in place of a download; steps below
    #                       extract and install as normal.
    #   
    #       -   Neither found:  stop with err.
    # #

    if [ "$mode" = "install-only" ]; then
        src_folder="${folder:-$app_folder_default}"

        if src_dir=$(find_installer "$src_folder"); then
            info "using existing folder $(c "$bluel" "$src_folder")"
            run_installer "$src_dir" "$@"
            exit 0
        fi

        # #
        #   Find Existing Archive
        #   
        #   Find local CSF archive; set path and format
        # #

        for f in "./csf.$format" ./csf.tgz ./csf.zip; do
            if [ -f "$f" ]; then
                info "using existing archive $(c "$bluel" "$f")"

                case "$f" in
                    *.zip)
                        format="zip"
                        need_cmd unzip
                        ;;

                    *)
                        format="tgz"
                        ;;
                esac

                archive="$f"
                break
            fi
        done

        # #
        #   Local archive file not found
        # #

        if [ ! -f "$archive" ]; then
            die "nothing to install: no ./$src_folder folder and no ./csf.tgz or ./csf.zip here"
        fi
    else
        # #
        #   Download tgz/zip archive / verify checksum
        #   
        #   Decide how checksum will be verified.
        #   
        #   If we download CSF from the official download site; then
        #   we will also verify the checksum which is hosted on the
        #   same service by going to:
        #       Download:       https://download.configserver.dev
        #       Checksum:       https://download.configserver.dev/sha256.asc
        #   
        #       1.  If '--sha256' opt specified:
        #           Do not verify csf.tgz checksum using official sha256 file;
        #           verify checksum using custom checksum provided in
        #           --sha256 <checksum>
        #               Eg:     sh get.sh --sha256 <64-character-sha256>
        #   
        #       2.  If '--no-verify' opt specified:
        #           Do not verify checksum at all.
        #               Eg:     sh get.sh --no-verify
        #   
        #       3.  If '--url' opt specified, an archive will be downloaded
        #           from a custom URL, and not from the official CSF download 
        #           server. If using custom url, do not verify the file's
        #           checksum since the official sha256 checksum we host may not
        #           belong to the custom file / url.
        #               Eg:     sh get.sh --url https://example.com/csf.tgz
        #   
        #       4.  No opt above specified:
        #           If none of the options above are specified, download CSF, 
        #           and then verify the checksum for the downloaded archive using
        #           our official sha256 checksum at:
        #               https://download.configserver.dev/sha256.asc
        #           Then download CSF release archive file.
        #               Eg:     sh get.sh
        # #

        if [ -n "$sha256" ]; then
            info "using the sha256 given with --sha256"
        elif [ "$verify" = "false" ]; then
            warn "--no-verify given; the download will not be checked"
        elif [ "$url_custom" = "true" ]; then
            warn "custom --url given; no checksum to check against (add --sha256 <hash>)"
        else
            gpg_fetch_checksums
            sha256="$release_sha256"
            url="$app_url_dl_base/csf.$format?ver=$release_ver"
        fi

        # #
        #   Download archive from url
        # #

        info "downloading $(c "$bluel" "$url")"

        if ! fetch "$url" "$archive"; then
            die "download failed: $url"
        fi
    fi

    # #
    #   Verify Checksum
    #   
    #   Archive is a valid file. Not some type of html err page
    # #

    if [ -n "$sha256" ]; then
        verify_sha256 "$archive" "$sha256"
    fi

    # #
    #   Check archive valid
    # #

    if [ "$format" = "zip" ]; then
        if ! unzip -tq "$archive" >/dev/null 2>&1; then
            die "downloaded file is not a valid zip archive"
        fi
    else
        if ! gzip -t "$archive" >/dev/null 2>&1; then
            die "downloaded file is not a valid .tgz archive"
        fi
    fi

    ok "archive is valid"

    # #
    #   Opts › Download Only
    #   
    #   Run if user starts script with '--download' or '--download-only':
    #       sh get.sh --download
    #       sh get.sh --download-only
    #   
    #   Copy downloaded and validated archive from temp folder to
    #   current folder. Exit without extracting or installing CSF.
    # #

    if [ "$mode" = "download" ]; then
        if ! cp -- "$archive" "./csf.$format"; then
            die "could not write ./csf.$format"
        fi

        ok "saved $(c "$greenl" "./csf.$format")"
        exit 0
    fi

    # #
    #   Extract Archive
    #   
    #   Unpack archive into tmp folder.
    #   Find the install.sh in extracted files; save its folder in $src_dir.
    # #

    extract_dir="$tmp_dir/extract"

    if ! mkdir -p "$extract_dir"; then
        die "could not create $extract_dir"
    fi

    info "extracting to $(c "$bluel" "$extract_dir")"

    if [ "$format" = "zip" ]; then
        if ! unzip -oq "$archive" -d "$extract_dir"; then
            die "could not extract zip archive"
        fi
    else
        if ! tar -xzf "$archive" -C "$extract_dir"; then
            die "could not extract tgz archive"
        fi
    fi

    if ! src_dir=$(find_installer "$extract_dir"); then
        die "install.sh not found inside the archive"
    fi

    verbose "found install.sh in $(c "$fuchsiam" "$src_dir")"

    # #
    #   Read CSF Version
    #   
    #   If extracted CSF files have a version.txt; read first line,
    #   remove whitespace, show extracted CSF ver found.
    # #

    if [ -f "$src_dir/version.txt" ]; then
        csf_ver=$(head -n1 "$src_dir/version.txt" | tr -d '[:space:]')
        ok "found csf $(c "$greenl" "v$csf_ver")"
    fi

    # #
    #   Opts › extract
    #   
    #   Specifies to keep extracted files on disk after install.
    #   
    #   Run if user specifies --extract or --folder opts:
    #       sh get.sh --extract
    #       sh get.sh --folder csftemp
    #       sh get.sh --extract --folder csftemp
    #   
    #   Create specified folder, copy extracted CSF files in it.
    #   Use def CSF folder if --folder opt not specified.
    #   
    #   Update $src_dir so any later installs use this folder.
    # #

    if [ "$mode" = "extract" ] || [ -n "$folder" ]; then
        dest="${folder:-$app_folder_default}"
        check_folder "$dest"

        if ! mkdir -p -- "$dest"; then
            die "could not create folder $dest"
        fi

        if ! cp -R -- "$src_dir/." "$dest/"; then
            die "could not copy files to $dest"
        fi

        ok "extracted to $(c "$greenl" "$dest/")"
        src_dir="$dest"
    fi

    # #
    #   Stop After Extraction
    #   
    #   Run if user specifies --extract opt.
    #   
    #   Show the cmd for installing CSF later, exit without running
    #   install.sh.
    # #

    if [ "$mode" = "extract" ]; then
        info "to install later, run: $(c "$bluel" "sudo sh $src_dir/install.sh")"
        exit 0
    fi

    # #
    #   install
    # #

    run_installer "$src_dir" "$@"
}

# #
#   Colors
#   
#   Only when writing to terminal and NO_COLOR not set
#   
#   @usage      Eg 1:      NO_COLOR=1 ./get.sh
#               Eg 2:      NO_COLOR=1 bash <(curl -fsSL https://get.configserver.dev)
#               Eg 3:      ./get.sh --no-color
# #

setup_colors( )
{
    if [ "${1:-}" != "off" ] && [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != "dumb" ]; then
        esc=$(printf '\033')
        end="${esc}[0m"
        bold="${esc}[1m"
        dim="${esc}[2m"
        uline="${esc}[4m"
        blink="${esc}[5m"
        strike="${esc}[9m"
        white="${esc}[97m"
        black="${esc}[0;30m"
        greyl="${esc}[38;5;250m"
        greym="${esc}[38;5;244m"
        greyd="${esc}[38;5;240m"
        redl="${esc}[38;5;210m"
        redm="${esc}[38;5;203m"
        redd="${esc}[38;5;196m"
        bluel="${esc}[38;5;39m"
        bluem="${esc}[38;5;33m"
        blued="${esc}[38;5;25m"
        fuchsial="${esc}[38;5;211m"
        fuchsiam="${esc}[38;5;205m"
        fuchsiad="${esc}[38;5;197m"
        magental="${esc}[38;5;197m"
        magentad="${esc}[38;5;161m"
        orangel="${esc}[38;5;214m"
        orangem="${esc}[38;5;208m"
        oranged="${esc}[38;5;166m"
        yellowl="${esc}[38;5;226m"
        yellowm="${esc}[38;5;220m"
        yellowd="${esc}[38;5;214m"
        greenl="${esc}[38;5;47m"
        greenm="${esc}[38;5;78m"
        greend="${esc}[38;5;71m"
        navy="${esc}[38;5;62m"
        olive="${esc}[38;5;144m"
        peach="${esc}[38;5;204m"
        cyan="${esc}[38;5;6m"
        bgEnd="${esc}[49m"
        fgEnd="${esc}[39m"
        bgVerbose="${esc}[1;38;5;15;48;5;125m"
        bgDebug="${esc}[1;38;5;15;48;5;237m"
        bgInfo="${esc}[1;38;5;15;48;5;27m"
        bgOk="${esc}[1;38;5;15;48;5;64m"
        bgWarn="${esc}[1;38;5;16;48;5;214m"
        bgDanger="${esc}[1;38;5;15;48;5;202m"
        bgError="${esc}[1;38;5;15;48;5;160m"
    else
        esc=""
        end=""
        bold=""
        dim=""
        uline=""
        blink=""
        strike=""
        white=""
        black=""
        greyl=""
        greym=""
        greyd=""
        redl=""
        redm=""
        redd=""
        bluel=""
        bluem=""
        blued=""
        fuchsial=""
        fuchsiam=""
        fuchsiad=""
        magental=""
        magentad=""
        orangel=""
        orangem=""
        oranged=""
        yellowl=""
        yellowm=""
        yellowd=""
        greenl=""
        greenm=""
        greend=""
        navy=""
        olive=""
        peach=""
        cyan=""
        bgEnd=""
        fgEnd=""
        bgVerbose=""
        bgDebug=""
        bgInfo=""
        bgOk=""
        bgWarn=""
        bgDanger=""
        bgError=""
    fi
}

# #
#   Declare › Log Tags
# #

LOG_TAG_INFO="INFO"
LOG_TAG_PASS="PASS"
LOG_TAG_WARN="WARN"
LOG_TAG_DANGER="DNGR"
LOG_TAG_ERROR="FAIL"
LOG_TAG_DEBUG="DBUG"
LOG_TAG_VERBOSE="VRBO"
LOG_TAG_RUN="RUN"
LOG_TAG_STATUS_OK="OK"

# #
#   Output
#   
#   c           color text in msg, return to grey
#   verbose     magenta VRBO line; only shown with --verbose
#   info        blue INFO line
#   ok          green OK line
#   warn        yellow WARN line (stderr)
#   die         red ERROR line (stderr); exit 1
# #

c( )
{
    printf '%s%s%s%s' "$1" "$2" "$end" "$greym"
}

verbose( )
{
    if [ "${verbose:-false}" = "true" ]; then
        printf '  %s%-8s%s %s%s%s\n' "$magentad" "$LOG_TAG_VERBOSE" "$end" "$greym" "$*" "$end"
    fi
}

info( )
{
    printf '  %s%-8s%s %s%s%s\n' "$bluel" "$LOG_TAG_INFO" "$end" "$greym" "$*" "$end"
}

ok( )
{
    printf '  %s%-8s%s %s%s%s\n' "$greenl" "$LOG_TAG_PASS" "$end" "$greym" "$*" "$end"
}

warn( )
{
    printf '  %s%-8s%s %s%s%s\n' "$yellowl" "$LOG_TAG_WARN" "$end" "$greym" "$*" "$end" >&2
}

danger( )
{
    printf '  %s%-8s%s %s%s%s\n' "$bgDanger" "$LOG_TAG_DANGER" "$end" "$greym" "$*" "$end" >&2
}

die( )
{
    printf '  %s%-8s%s %s%s%s\n' "$redl" "$LOG_TAG_ERROR" "$end" "$greym" "$*" "$end" >&2
    exit 1
}

# #
#   Func › Print Header
# #

header( )
{
    line="――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――――"
    mode_label="$mode"

    if [ "$detect" = "true" ]; then
        mode_label="$mode (detect)"
    elif [ "$dryrun" = "true" ]; then
        mode_label="$mode (dryrun)"
    fi

    printf '\n %s%s%s\n' "$greyd" "$line" "$end"
    printf '  %s%-12s%s %s%s%s\n' "$greym" "App"     "$end" "$fuchsial" "$app_title › Quick Installer" "$end"
    printf '  %s%-12s%s %s%s%s\n' "$greym" "Source"  "$end" "$fuchsial" "$url" "$end"
    printf '  %s%-12s%s %s%s%s\n' "$greym" "Mode"    "$end" "$fuchsial" "$mode_label" "$end"
    printf '  %s%-12s%s %s%s%s\n' "$greym" "Version" "$end" "$fuchsial" "v$app_ver" "$end"
    printf ' %s%s%s\n\n' "$greyd" "$line" "$end"
}

# #
#   Func › Usage
#   
#   Shows the usage / help menu, lists commands.
# #

usage( )
{
    cat <<EOF

  ${bluel}${app_title} › Quick Installer${end} ${greym}v${app_ver}${end}
  ${greym}Downloads the latest CSF from ${app_url_dl_base}, checks it against the
  signed release checksums, extracts it to a temp folder, runs install.sh
  and cleans up afterwards.${end}

  ${bold}Usage${end}
    bash <(curl -fsSL ${app_url_get_base}) [options] [-- install.sh options]
    bash <(wget -qO- ${app_url_get_base}) [options] [-- install.sh options]
    curl -fsSL ${app_url_get_base} | sudo sh -s -- [options]
    wget -qO- ${app_url_get_base} | sudo sh -s -- [options]

  ${bold}Modes${end}  ${greym}(default: install)${end}
    -i, --install            download, verify, extract to /tmp, install, clean up
        --download           only download and verify; saves ./csf.tgz (or ./csf.zip)
    -e, --extract            no install; download, verify and extract to ./csf (or --folder)
    -I, --install-only       no download; install from ./csf (or --folder),
                             or from ./csf.tgz / ./csf.zip in this folder
    -c, --clean              remove ./csf.tgz, ./csf.zip and the ./csf folder

  ${bold}Options${end}
    -d, --dryrun             pass --dryrun to install.sh; nothing installed
    -D, --detect             pass --detect to install.sh; show installer that would run
    -z, --zip                use csf.zip instead of csf.tgz
    -f, --folder <dir>       extract to <dir> and keep it  ${greyd}(default for -e/-I/-c: csf)${end}
    -k, --keep               keep temp folder in /tmp after finishing
    -V, --verbose            print extra details; also passed to install.sh
    -u, --url <url>          download from another url (skips the automatic checksum check)
        --sha256 <hash>      check archive against this sha-256 instead
        --no-verify          skip checksum check  ${greyd}(not recommended)${end}
        --no-color           plain output
    -v, --version            show version
    -h, --help               show this help menu

  ${bold}Examples${end} ${bluem}(curl)${end}
    bash <(curl -fsSL ${app_url_get_base})                                     ${greym}install csf${end}
    bash <(curl -fsSL ${app_url_get_base}) --dryrun                            ${greym}test install; nothing changed${end}
    bash <(curl -fsSL ${app_url_get_base}) --detect                            ${greym}show which installer would run${end}
    bash <(curl -fsSL ${app_url_get_base}) --verbose                           ${greym}install with extra details${end}
    bash <(curl -fsSL ${app_url_get_base}) --extract --folder csftemp          ${greym}extract to ./csftemp; no install${end}
    bash <(curl -fsSL ${app_url_get_base}) --zip                               ${greym}use csf.zip${end}
    bash <(curl -fsSL ${app_url_get_base}) --download                          ${greym}save ./csf.tgz only${end}
    bash <(curl -fsSL ${app_url_get_base}) --install-only                      ${greym}install from ./csf or ./csf.tgz${end}
    bash <(curl -fsSL ${app_url_get_base}) --clean                             ${greym}remove leftover csf files${end}
    bash <(curl -fsSL ${app_url_get_base}) --sha256 <hash>                     ${greym}check against your own hash${end}
    bash <(curl -fsSL ${app_url_get_base}) --url <url> --sha256 <hash>         ${greym}mirror + your own hash${end}
    bash <(curl -fsSL ${app_url_get_base}) --install-only --sha256 <hash>      ${greym}check local archive + install${end}
    curl -fsSL ${app_url_get_base} | sudo sh -s -- --dryrun                    ${greym}piped, with options${end}

  ${bold}Examples${end} ${bluem}(wget)${end}
    bash <(wget -qO- ${app_url_get_base})                                      ${greym}install csf${end}
    bash <(wget -qO- ${app_url_get_base}) --dryrun                             ${greym}test install; nothing changed${end}
    bash <(wget -qO- ${app_url_get_base}) --extract --folder csftemp           ${greym}extract to ./csftemp; no install${end}
    bash <(wget -qO- ${app_url_get_base}) --download                           ${greym}save ./csf.tgz only${end}
    wget -qO- ${app_url_get_base} | sudo sh                                    ${greym}piped install${end}
    wget -qO- ${app_url_get_base} | sudo sh -s -- --dryrun                     ${greym}piped, with options${end}

  ${bold}Download (Without This Script)${end}
    curl -fLO ${app_url_dl_base}/csf.tgz                                 ${greym}save ./csf.tgz${end}
    wget ${app_url_dl_base}/csf.tgz                                      ${greym}save ./csf.tgz${end}
    curl -fLo csf.tgz "${app_url_dl_base}/csf.tgz?ver=16.04"             ${greym}specific version${end}
    wget -O csf.tgz "${app_url_dl_base}/csf.tgz?ver=16.04"               ${greym}specific version${end}
    curl -fsSL ${app_url_dl_base}/sha256.asc                             ${greym}show signed checksums${end}

    ${greym}curl  -f   stop on a server error instead of saving the error page
          -L   follow redirects to the real file
          -O   save using the name in the url (csf.tgz)
          -o   save as name given
    wget  -O   save as name given; needed with ?ver= or the file
               is saved as "csf.tgz?ver=16.04"
          -q   quiet${end}

EOF
}

# #
#   Func › Script Needs Command
#   
#   Used to check if commands such as 'unzip', 'gzip', 'tar' exist
#   on user computer.
# #

need_cmd( )
{
    if ! command -v "$1" >/dev/null 2>&1; then
        die "required command not found: $1"
    fi
}

# #
#   Func › Root
#   
#   Checks if user running script has root.
# #

need_root( )
{
    if [ "$(id -u)" = "0" ]; then
        as_root=""
    elif command -v sudo >/dev/null 2>&1; then
        as_root="sudo"
    elif command -v doas >/dev/null 2>&1; then
        as_root="doas"
    else
        die "installing csf needs root. Re-run as root, or install sudo"
    fi

    verbose "running as uid $(id -u); install.sh will run ${as_root:+using $as_root}${as_root:-directly as root}"
}

# #
#   Func › Cleanup
#   
#   Clean / remove temp folder
# #

cleanup( )
{
    # #
    #   Stop download still running in bg ( ctrl+c )
    # #

    if [ -n "${fetch_pid:-}" ]; then
        kill "$fetch_pid" 2>/dev/null
    fi

    if [ -n "$tmp_dir" ] && [ -d "$tmp_dir" ]; then
        if [ "$keep" = "true" ]; then
            info "kept temp files in $(c "$bluel" "$tmp_dir")"
        else
            verbose "removing temp folder $(c "$fuchsiam" "$tmp_dir")"
            rm -rf -- "$tmp_dir"
        fi
    fi
}

# #
#   Download file from url, save locally
#       -   curl (preferred)
#       -   wget (fallback)
#   
#   '-f': makes curl fail on any 404/500 errs instead of saving the
#   err page as csf.tgz. https urls not allowed to redirect to plain http
#   
#   $1      url to download
#   $2      file to save as
#   $3      'quiet' (hide progbar (used for small files))
#   
#   Progress bar only shown when output goes to terminal
# #

fetch( )
{
    fetch_url="$1"
    fetch_out="$2"
    fetch_quiet="${3:-}"

    # #
    #   wget fallback; no prog bar
    # #

    if ! command -v curl >/dev/null 2>&1; then
        verbose "wget $(c "$fuchsiam" "$fetch_url") → $fetch_out"

        if ! wget -q -O "$fetch_out" "$fetch_url"; then
            return 1
        fi

        if [ ! -s "$fetch_out" ]; then
            return 1
        fi

        return 0
    fi

    verbose "curl $(c "$fuchsiam" "$fetch_url") → $fetch_out"

    set -- -fsSL --retry 3 --connect-timeout 20 -o "$fetch_out"

    case "$fetch_url" in
        https://*)
            set -- --proto '=https' "$@"
            ;;
    esac

    # #
    #   No terminal, or quiet requested; download without prog bar
    # #

    if [ "$fetch_quiet" = "quiet" ] || [ ! -t 2 ]; then
        if ! curl "$@" "$fetch_url"; then
            return 1
        fi

        if [ ! -s "$fetch_out" ]; then
            return 1
        fi

        return 0
    fi

    # #
    #   Download in gb, draw custom progress bar until it finish.
    #   
    #   '-D': save response headers, this is where file total size
    #   (Content-Length) is gotten from.
    # #

    fetch_hdr="$fetch_out.headers"
    rm -f -- "$fetch_out" "$fetch_hdr"

    curl "$@" -D "$fetch_hdr" "$fetch_url" &
    fetch_pid=$!

    while kill -0 "$fetch_pid" 2>/dev/null; do
        progress_draw "$fetch_out" "$fetch_hdr"
        sleep 0.2 2>/dev/null || sleep 1
    done

    wait "$fetch_pid"
    fetch_status=$?
    fetch_pid=""

    # #
    #   Download done; draw final progress bar; move to next line
    # #

    if [ "$fetch_status" -eq 0 ]; then
        progress_draw "$fetch_out" "$fetch_hdr" finished
        printf '\n' >&2
    else
        printf '\r%80s\r' '' >&2
    fi

    rm -f -- "$fetch_hdr"

    if [ "$fetch_status" -ne 0 ]; then
        return 1
    fi

    if [ ! -s "$fetch_out" ]; then
        return 1
    fi
}

# #
#   Progress Bar
#   
#   Curl --progress-bar sucks. 
#   
#   Draw our own progress bar on one line; then return to start of
#   line so that the next draw (update) replaces the existing.
#       eg:     ━━━━━━━━━━━━━━━━━   68%   1.2 MB / 1.8 MB
#   
#   If a server doesn't send a size, show amount downloaded so far;
#   bar fills once the download is done.
#       eg:     ────────────────────────────────────        1.2 MB
#   
#   $1      file being downloaded
#   $2      headers file from 'curl -D'
#   $3      'finished' when download done
# #

progress_draw( )
{
    prog_now=0
    prog_total=0

    if [ -f "$1" ]; then
        prog_now=$( wc -c < "$1" | tr -d ' ' )
    fi

    if [ -f "$2" ]; then
        prog_total=$( tr -d '\r' < "$2" | awk '
            tolower( $1 ) == "content-length:" {
                size = $2
            }

            END {
                print size + 0
            }
        ' )
    fi

    # #
    #   Show Download Progress
    #   
    #   Draw our own prog bar with percent and dl's filesize.
    #   Update the same line in terminal as the download goes on.
    # #

    awk -v now="$prog_now" -v total="$prog_total" -v state="${3:-}" -v width=36 \
        -v c_done="$bluel" -v c_left="$greyd" -v c_text="$greym" -v c_end="$end" '
        function human( b )
        {
            if ( b >= 1048576 )
                return sprintf( "%.1f MB", b / 1048576 )
            if ( b >= 1024 )
                return sprintf( "%.0f KB", b / 1024 )

            return b " B"
        }

        BEGIN {
            if ( total > 0 )
            {
                if ( now > total )
                    now = total

                filled  = int( now * width / total )
                pct     = sprintf( "%3d%%", int( now * 100 / total ) )
                size    = human( now ) " / " human( total )
            }
            else
            {
                filled  = ( state == "finished" ) ? width : 0
                pct     = ( state == "finished" ) ? "100%" : "    "
                size    = human( now )
            }

            bar_done = ""
            bar_left = ""

            for ( i = 0; i < filled; i++ )      bar_done = bar_done "━"
            for ( i = filled; i < width; i++ )  bar_left = bar_left "─"

            printf "\r  %-8s %s%s%s%s%s  %s %s%s   ", "", c_done, bar_done, c_left, bar_left, c_text, pct, size, c_end > "/dev/stderr"
        }
    '
}

# #
#   Checksum › Download signed checksum file for the latest release
#   
#   /sha256.asc on the download server is sha256sum.txt.asc from the
#   Github release, which looks like:
#   
#       -----BEGIN PGP SIGNED MESSAGE-----
#       Hash: SHA256
#   
#       d0056744...c8493  csf-firewall-v16.04.tgz
#       6fdea9fa...849b5  csf-firewall-v16.04-helpers.zip
#       79d2a409...a4590  csf-firewall-v16.04.zip
#       -----BEGIN PGP SIGNATURE-----
#       [...]
#   
#   Sets:
#       release_sha256      expected hash of archive file
#       release_file        csf-firewall-v16.04.tgz
#       release_ver         16.04
# #

gpg_fetch_checksums( )
{
    sums_url="$app_url_dl_base/sha256.asc"
    sums_file="$tmp_dir/sha256sum.txt.asc"
    sums_signed="$tmp_dir/sha256sum.txt"

    info "downloading checksums $(c "$bluel" "$sums_url")"

    if ! fetch "$sums_url" "$sums_file" quiet; then
        die "could not download $sums_url  (use --no-verify to skip the check)"
    fi

    # #
    #   Check GPG sig; keep only signed lines
    #   
    #   If gpg can't be used, keep only the lines inside the signed block
    # #

    if ! gpg_verify_sig "$sums_file" "$sums_signed"; then
        awk '
            /^-----BEGIN PGP SIGNED MESSAGE-----/ {
                inside = 1
                next
            }

            /^-----BEGIN PGP SIGNATURE-----/ {
                inside = 0
            }

            inside {
                print
            }
        ' "$sums_file" > "$sums_signed"
    fi

    # #
    #   Find main archive line
    #       eg: csf-firewall-v16.04.tgz
    #   
    #   Ignore -helpers.zip and other extras; don't match name pattern
    # #

    sums_line=$(tr -d '\r' < "$sums_signed" | awk -v ext="$format" '
        length( $1 ) == 64 && $1 ~ /^[0-9a-fA-F]+$/ && $2 ~ ( "^csf-firewall-v[0-9][0-9.]*[.]" ext "$" ) {
            print $1 " " $2
            exit
        }
    ')

    if [ -z "$sums_line" ]; then
        die "no csf-firewall-v*.$format entry found in $sums_url"
    fi

    verbose "checksum entry $(c "$fuchsiam" "$sums_line")"

    release_sha256="${sums_line%% *}"
    release_file="${sums_line#* }"
    release_ver="${release_file#csf-firewall-v}"
    release_ver="${release_ver%."$format"}"

    case "$release_ver" in
        ""|*[!0-9.]*)
            die "could not read a version from $release_file"
            ;;
    esac

    ok "latest release $(c "$greenl" "v$release_ver") ($release_file)"
}

# #
#   Verify sha256sum.txt.asc with gpg release pub key
#   
#   Use throwaway keyring in temp folder; users own keyring never 
#   messed with.
#   
#   @return     0       sig valid; made by $app_gpg_fingerprint
#               1       gpg or pub key not available
#               exits   sig bad or made by another key
# #

gpg_verify_sig( )
{
    sig_in="$1"
    sig_out="$2"

    if ! command -v gpg >/dev/null 2>&1; then
        warn "gpg not installed; checksum signature not checked"
        return 1
    fi

    gnupg_dir="$tmp_dir/gnupg"

    if ! mkdir -m 700 "$gnupg_dir"; then
        die "could not create $gnupg_dir"
    fi

    if ! gpg_import_key "$gnupg_dir"; then
        warn "release key $app_gpg_fingerprint not found; checksum signature not checked"
        return 1
    fi

    gpg --batch --yes --homedir "$gnupg_dir" --status-fd 1 \
        --output "$sig_out" --decrypt "$sig_in" > "$tmp_dir/gpg.status" 2>/dev/null

    verbose "gpg result $(c "$fuchsiam" "$( grep -E '^\[GNUPG:\] (VALIDSIG|GOODSIG|BADSIG|ERRSIG|NO_PUBKEY)' "$tmp_dir/gpg.status" | head -n1 | cut -d' ' -f2-3 )")"

    if grep '^\[GNUPG:\] VALIDSIG ' "$tmp_dir/gpg.status" | grep -q "$app_gpg_fingerprint"; then
        ok "checksum file signed by $(c "$greenl" "$app_gpg_fingerprint")"
        return 0
    fi

    die "checksum file signature is NOT valid; refusing to continue"
}

# #
#   Gpg › Import Release Key
#   
#   Try each gpg key src until one has $app_gpg_fingerprint:
#       1.  gpg_public_key( )               built into this script
#       2.  $app_url_gpg_github             all keys on Github account
#       3.  $app_url_gpg_dl                 backup on the download server
#   
#   Longer comment above func gpg_public_key( ) of how this works.
#   
#   Source can hold several keys (just as Github does); only the one
#   that matches the fingerprint matters.
#   
#   $1      gnupg folder to import into
#   
#   @return     0       release key imported
#               1       no source has the release gpg key
# #

gpg_import_key( )
{
    key_dir="$1"
    key_file="$tmp_dir/release-keys.gpg"

    # #
    #   1.  Builtin key (from func gpg_public_key())
    # #

    if [ -n "$(gpg_public_key)" ]; then
        gpg_public_key | gpg --batch --quiet --homedir "$key_dir" --import >/dev/null 2>&1

        if gpg_has_key "$key_dir"; then
            info "using release key built into script"
            return 0
        fi

        verbose "built-in key does not contain $app_gpg_fingerprint"
    else
        verbose "no built-in key in gpg_public_key( ); checking urls"
    fi

    # #
    #   2.  Try Github; if key doesn't exist then
    #   3.  Try download server
    # #

    for key_url in "$app_url_gpg_github" "$app_url_gpg_dl"; do
        rm -f -- "$key_file"

        if ! fetch "$key_url" "$key_file" quiet; then
            verbose "could not download $(c "$fuchsiam" "$key_url")"
            continue
        fi

        gpg --batch --quiet --homedir "$key_dir" --import "$key_file" >/dev/null 2>&1

        if gpg_has_key "$key_dir"; then
            info "using release key from $(c "$bluel" "$key_url")"
            return 0
        fi

        verbose "no key $app_gpg_fingerprint in $(c "$fuchsiam" "$key_url")"
    done

    return 1
}

# #
#   Gpg › Has Release Key
#   
#   Check keyring in $1 has $app_gpg_fingerprint
# #

gpg_has_key( )
{
    gpg --batch --homedir "$1" --list-keys "$app_gpg_fingerprint" >/dev/null 2>&1
}

# #
#   Verify SHA256 Checksum
#   
#   Runs before extracting archive when the expected checksum is
#   available. Checksum comes from --sha256 or the release checksum
#   file.
#   
#   Calc the archive checksum using the first available cmd:
#       1. sha256sum
#       2. shasum
#       3. openssl
#   
#   Stop with err if no cmd available; OR the checksums don't match.
#   
#   $1      Path to archive
#   $2      Expected sha-256 checksum
# #

verify_sha256( )
{
    expected=$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')

    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$1" | awk '{print $1}')
    elif command -v shasum >/dev/null 2>&1; then
        actual=$(shasum -a 256 "$1" | awk '{print $1}')
    elif command -v openssl >/dev/null 2>&1; then
        actual=$(openssl dgst -sha256 "$1" | awk '{print $NF}')
    else
        die "no sha256sum, shasum or openssl found to check the download"
    fi

    verbose "expected $(c "$fuchsiam" "$expected")"
    verbose "actual   $(c "$fuchsiam" "$actual")"

    if [ "$actual" != "$expected" ]; then
        die "sha256 mismatch: expected $expected, got $actual"
    fi

    ok "sha256 matches $(c "$greenl" "$actual")"
}

# #
#   Find CSF Installer
#   
#   Find install.sh inside folder provided in $1.
#   
#   Check these places first:
#       $1/csf/install.sh
#       $1/install.sh
#       $1/src/install.sh
#   
#   If it is not in those locations, search the folder to a max depth
#   of 3. Print folder with the first install.sh found.
#   
#   Return err if CSF install.sh not found
# #

find_installer( )
{
    for install_path in "$1/csf/install.sh" "$1/install.sh" "$1/src/install.sh"; do
        if [ -f "$install_path" ]; then
            dirname -- "$install_path"
            return 0
        fi
    done

    found=$(find "$1" -maxdepth 3 -type f -name install.sh 2>/dev/null | head -n1)

    if [ -z "$found" ]; then
        return 1
    fi

    dirname -- "$found"
}

# #
#   Check Folder Path
#   
#   Prevent --clean and other copy actions from using bad/unsafe paths:
#   
#   Unsafe:
#       Empty val       No folder provided
#       /               Every file / folder on sys
#       . or ./         Folder where script started
#       .. or ../       Folder above where script started
#       ~               Current user's home folder
#       Paths w/ ..     Path that moves up into another folder
#   
#   Stop script if any of the unsafe paths above found.
# #

check_folder( )
{
    case "$1" in
        ""|/|.|./|..|../|~|*/..|*/../*|../*)
            die "refusing to use folder '$1'"
            ;;
    esac
}

# #
#   Clean Downloaded CSF Files
#   
#   Runs if script starts with opt --clean:
#       sh get.sh --clean
#   
#   Remove CSF .tgz and .zip archives from current folder.
#   
#   Remove the folder provided in $1, but only if it has files that
#   see it as an extracted CSF folder. Leave other folders alone.
#   
#   Count / report each archive or folder removed.
# #

do_clean( )
{
    check_folder "$1"
    removed=0

    for f in ./csf.tgz ./csf.zip ./csf-firewall-v*.tgz ./csf-firewall-v*.zip; do
        if [ -f "$f" ]; then
            rm -f -- "$f"
            removed=$((removed + 1))
            info "removed $f"
        fi
    done

    if [ -d "$1" ]; then

        # #
        #   Only delete folder if it really looks like an extracted CSF
        # #

        if { [ -f "$1/install.sh" ] && [ -f "$1/csf.pl" ]; } || [ -f "$1/csf/install.sh" ]; then
            rm -rf -- "$1"
            removed=$((removed + 1))
            info "removed $1/"
        else
            warn "skipped $1/ because it does not look like a csf folder"
        fi
    fi

    if [ "$removed" -eq 0 ]; then
        ok "nothing to clean"
    else
        ok "cleaned $removed item(s)"
    fi
}

# #
#   Run CSF Installer
#   
#   Runs after install.sh found in extracted or existing CSF folder.
#   
#   $1 = folder containing install.sh. Any remaining cli args passed
#   directly to install.sh.
#   
#   Run install.sh through 'sh' and as 'root' when required. Using sh
#   allows the installer to run when its folder is on fs mounted with
#   noexec.
#   
#   Stop if install.sh missing or returns err. Otherwise, report if
#   the install, dry run, or the cmd passed through has finished.
# #

run_installer( )
{
    installer="$1/install.sh"
    shift

    if [ ! -f "$installer" ]; then
        die "install script not found at $installer"
    fi

    info "running $(c "$bluel" "$installer")${*:+ with $(c "$bluel" "$*")}"
    verbose "command $(c "$fuchsiam" "${as_root:+$as_root }sh $installer $*")"
    printf '\n'

    if $as_root sh "$installer" "$@"; then
        printf '\n'

        if [ "$detect" = "true" ]; then
            ok "detect finished; nothing was installed"
        elif [ "$dryrun" = "true" ]; then
            ok "dryrun finished; nothing was installed"
        elif [ "$passthru" -gt 0 ]; then
            ok "install.sh finished"
        else
            ok "$app_title installed"
            info "next: edit $(c "$bluel" "/etc/csf/csf.conf") and set $(c "$bluel" "TESTING = \"0\"") when ready"
        fi
    else
        status=$?
        printf '\n'
        die "install.sh exited with status $status"
    fi
}

# #
#   Release Checksum Public Key (Optional)
#   
#   When looking to see which GPG key signed CSF, we load the public 
#   GPG keys from multiple sources; in this order:
#       1.  The gpg_public_key( ) function
#       2.  Github.com username.gpg url
#       3.  ConfigServer Download server url
#   
#   The gpg_public_key( ) function holds the GPG pub key used to sign
#   CSF which can be used for offline installs that do not have access
#   to internet in order to pull the online GPG keys.
#   
#   Export pubkey with:
#       gpg --armor --export 6921C2D3F6AE1188B7721C72F397BC89486A29A6
#   
#   If left empty, key downloaded from:
#       https://github.com/Aetherinox.gpg
#       https://download.configserver.dev/csf.gpg
# #

gpg_public_key( )
{
    cat <<'EOF'
EOF
}

# #
#   Run main
# #

main "$@"
