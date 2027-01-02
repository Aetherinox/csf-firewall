#!/bin/sh
# #
#   @app                ConfigServer Security & Firewall (CSF)
#                       Login Failure Daemon (LFD)
#   @website            https://configserver.dev
#   @docs               https://docs.configserver.dev
#   @download           https://download.configserver.dev
#   @repo               https://github.com/Aetherinox/csf-firewall
#   @copyright          Copyright (C) 2025-2026 Aetherinox
#                       Copyright (C) 2006-2025 Jonathan Michaelson
#                       Copyright (C) 2006-2025 Way to the Web Ltd.
#   @license            GPLv3
#   @updated            01.01.2027
#   @file               global.sh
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
#   
#   You should have received a copy of the GNU General Public License
#   along with this program; if not, see <https://www.gnu.org/licenses>.
# #

# #
#   @note       Not POSIX compliant:
#                   mv -T       part of gnu coreutils
#                   cp -a
#                   mktemp
#   
#   @ref        https://www.gnu.org/software/coreutils/manual/coreutils.html
# #

# set -eu

# #
#   Global › Security › Umask
#   
#   Remove perms from new files/dirs; never add any. 
#   Existing files/dirs unchanged.
#   
#   Result              0077            0177
#       New files       0600 (rw-)      0600 (rw-)
#       New dirs        0700 (rwx)      0600 (rw-)
#       Group / Other   None            None
#   
#   0077:       Files + dirs    Dirs need +x to be opened.
#   0177:       Files only      Only root can open dirs made with this.
# #

umask 0177

# #
#   Restrict exec searches to trusted system dirs.
# #

PATH="/usr/sbin:/usr/bin:/sbin:/bin"
export PATH

# #
#   Prevent alt dir searches when using cd.
# #

CDPATH=""
export CDPATH

# #
#   Stop new shell from auto running inherited scripts
# #

unset ENV BASH_ENV

# #
#   Global › Declare › Dirs
# #

SCRIPT_DIR=$( cd "$(dirname "$0")" && pwd ) || exit 1               # absolute path script dir

# #
#   Global › Declare › General
# #

APP_NAME="ConfigServer Security & Firewall"
APP_NAME_SHORT="CSF"
APP_NAME_SERVICE_CSF="CSF"
APP_NAME_SERVICE_LFD="LFD"
APP_DESC="Robust linux iptables/nftables firewall"
APP_REPO="https://github.com/aetherinox/csf-firewall"
APP_LINK_DOCS="https://docs.configserver.dev"
APP_LINK_DOWNLOAD="https://download.configserver.dev"
APP_LINK_DISCORD="https://discord.configserver.dev"

# #
#   Global › Declare › Files & Dirs
# #

CSF_ETC="/etc/csf"
CSF_VAR="/var/lib/csf"
CSF_USR="/usr/local/csf"
CSF_BIN="/usr/local/csf/bin"
CSF_TPL="/usr/local/csf/tpl"
CSF_CONF="/etc/csf/csf.conf"
CSF_CHOWN_GENERAL="root:root"
CSF_TMP_BASE="/tmp"
OS_RELEASE_PATH_MAIN="/etc/os-release"
OS_RELEASE_PATH_FALLBACK="/usr/lib/os-release"
CSF_WEBMIN_SHARE_HOME="/usr/share/webmin"
CSF_WEBMIN_SHARE_DEST="${CSF_WEBMIN_SHARE_HOME}/csf"
CSF_WEBMIN_LIBEXEC_HOME="/usr/libexec/webmin"
CSF_WEBMIN_LIBEXEC_DEST="${CSF_WEBMIN_LIBEXEC_HOME}/csf"
CSF_WEBMIN_TARBALL="/usr/local/csf/csfwebmin.tgz"
CSF_WEBMIN_SYMBOLIC="${CSF_ETC}/csfwebmin.tgz"
CSF_WEBMIN_SRC="${SCRIPT_DIR}/webmin"
CSF_WEBMIN_ETC="/etc/webmin"
CSF_WEBMIN_FILE_ACL="${CSF_WEBMIN_ETC}/webmin.acl"
CSF_WEBMIN_FILE_CONF="${CSF_WEBMIN_ETC}/miniserv.conf"
CSF_WEBMIN_ACL_USER="root"
CSF_WEBMIN_ACL_MODULE="csf"
CSF_CWP_FOLD_SRC="csf"
CSF_CWP_PATH_DESIGN="/usr/local/cwpsrv/htdocs/admin/design/csf"
CSF_CRON_CSGET_SRC="csget.pl"
CSF_CRON_CSGET_DEST="/etc/cron.daily/csget"
CSF_CRON_CSGET_LOG="/var/log/csf/csget_daemon.log"
CSF_CRON_CSF_DEST="/etc/cron.d/csf-cron"
CSF_AUTO_GENERIC="auto.generic.pl"
CSF_AUTO_CWP="auto.cwp.pl"
CSF_AUTO_VESTA="auto.vesta.pl"
CSF_AUTO_CYBERPANEL="auto.cyberpanel.pl"
CSF_AUTO_DIRECTADMIN="auto.directadmin.pl"
CSF_AUTO_INTERWORX="auto.interworx.pl"
CSF_AUTO_CPANEL="auto.pl"
CSF_INSTALL_TXT="install.txt"
CSF_INSTALL_SH="install.sh"
CSF_VERSION="version.txt"

# #
#   Global › Declare › Host
# #

SERVER_HOST=$(uname -n 2>/dev/null)
: "${SERVER_HOST:=localhost}"

# #
#   Global › Declare › Files
# #

app_file_this=$(basename "$0")                                          # global.sh (with ext)
app_file_bin="${app_file_this%.*}"                                      # global    (without ext)

# #
#   Global › Declare › Dirs
# #

app_dir_this="$(cd "$(dirname "$0")" >/dev/null 2>&1 && pwd)"           # path where script was last found in
app_dir_this_usr="${PWD}"                                               # path where script is called from

# #
#   Global › Declare › CSF Version › File
#   
#   Get current version of CSF from ./src files.
# #

VERSION_FILE="${SCRIPT_DIR}/${CSF_VERSION}"

# #
#   Global › Declare › CSF Version › Var
#   
#   Extract ver from ./src/version.txt; fallback 'unknown'
# #

APP_VERSION=$( [ -f "$VERSION_FILE" ] && grep -v '^[[:space:]]*$' "$VERSION_FILE" | sed -n '1s/^[[:space:]]*//;s/[[:space:]]*$//p' || true )
: "${APP_VERSION:=unknown}"

# #
#   Global › Declare › Icons
# #

_icoCheckmark='✔'  # ✔ $'\u2714'
_icoXmark='✗'      # ❌ $'\u274C'

# #
#   Global › Declare › Log Tags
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
#   Global › Declare › Log Tag Width
#   
#   LOG_TAG_WIDTH       Visible width of the status tag column
#                       ( eg: '    INFO          ' ) for info / warn / etc.
#   LOG_LABEL_WIDTH     Visible width of the empty column for label( )
#   
#   Counted without color codes, so columns line up with or without
#   colors.
# #

LOG_TAG_WIDTH=17
LOG_LABEL_WIDTH=16

# #
#   Global › Declare › Colors
#   
#   Use the color table at:
#       - https://gist.github.com/fnky/458719343aabd01cfb17a3a4f7296797
# #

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
fucsial="${esc}[38;5;211m"
fucsiam="${esc}[38;5;205m"
fucsiad="${esc}[38;5;197m"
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

# #
#   Global › Declare › Colors › Off
#   
#   Add support for env var 'NO_COLOR'.
#   
#   No clrs shown when stdout is not going to terminal (cron mail,
#   pipe, control panels such as cwp), or if NO_COLOR is set.
#   
#   Keep 'esc'; used to strip clr codes from text.
#   
#   _log_lead   Reset clrs and return to start of line before
#               each log line. Only used in terminal.
#   
#   @usage      Install (normal)        sudo sh install.sh
#               Install (no clr)        sudo env NO_COLOR=1 sh install.sh
#   
#   @ref        https://no-color.org
# #

_log_lead="${esc}[0m$(printf '\r')"

if [ ! -t 1 ] || [ -n "${NO_COLOR:-}" ]; then
    end='' bold='' dim='' uline='' blink='' strike=''
    white='' black=''
    greyl='' greym='' greyd=''
    redl='' redm='' redd=''
    bluel='' bluem='' blued=''
    fucsial='' fucsiam='' fucsiad=''
    magental='' magentad=''
    orangel='' orangem='' oranged=''
    yellowl='' yellowm='' yellowd=''
    greenl='' greenm='' greend=''
    navy='' olive='' peach='' cyan=''
    bgEnd='' fgEnd='' bgVerbose='' bgDebug='' bgInfo=''
    bgOk='' bgWarn='' bgDanger='' bgError=''
    _log_lead=""
fi

# #
#   Global › Logging › Destination
#   
#   Out of box, all installer logs are stored in a specific location
#   depending on which --option is passed:
#   
#   @usage      sudo sh install.sh                  /var/log/lfd_install.log
#               sudo sh install.sh --logs-local     ./src/lfd_install.log
#               sudo sh install.sh -L               ./src/lfd_install.log
# #

INSTALL_LOG_SYSTEM="/var/log/lfd_install.log"
INSTALL_LOG_LOCAL="$SCRIPT_DIR/lfd_install.log"

# #
#   Global › Logging › Ready
#   
#   Installer log only written to after installer_start() has
#   created it. Until that point, log writes are skipped.
# #

INSTALL_LOG_READY="false"

# #
#   Global › Webmin › Failure
#   
#   Returned by installer_complete() as installer exit status.
#       1       Webmin files or integration fail to install.
#       0       Webmin install success.
# #

INSTALL_WEBMIN_FAILED="0"

# #
#   Global › Logging › Debug
#   
#   Show more detailed logs if --debug or --dryrun option passed.
#   
#   @usage      sudo sh install.sh [ -x, --debug, --dev ]
#               sudo sh install.sh [ -d, --dryrun ]
#   
#   @params     message         str     Message to print and log
#   @return     status          int     Completion status
#                                           0       message printed and logged, or skipped
# #

_log_line( )
{
    # #
    #   $1  tag color   ${bgInfo}
    #   $2  tag text    ${LOG_TAG_INFO}
    #   $3  message
    # #

    _ll_pad=$(( LOG_TAG_WIDTH - ${#2} - 5 ))
    [ "${_ll_pad}" -lt 0 ] && _ll_pad=0

    printf "%s   %s %s %s%${_ll_pad}s %s\n" "${_log_lead}" "${1}" "${2}" "${end}" "" "${greym} ${3} ${end}"
}

# #
#   Global › Logging › Debug
#   
#   Requires option --debug.
#   Less detailed logs than --verbose.
#   
#   @usage      sudo sh install.sh --debug
#               sudo sh install.sh --debug=yes
#   
#   @params     message         str     Message to print and log
#   @return     status          int     Completion status
#                                           0       message printed and logged, or skipped
# #

debug( )
{
    if [ "${argDebug:-false}" = "true" ] || [ "${argDryrun:-false}" = "true" ]; then
        _log_line "${bgDebug}" "${LOG_TAG_DEBUG}" "$1"
        installer_log_write "${LOG_TAG_DEBUG}" "$1"
    fi
}

# #
#   Global › Logging › Verbose
#   
#   Show more detailed logs if --verbose option passed.
#   Much more detailed than --debug.
#   
#   @usage      sudo sh install.sh --verbose
#               sudo sh install.sh --verbose=yes
#   
#   @params     message         str     Message to print and log
#   @return     status          int     Completion status
#                                           0       message printed and logged, or skipped
# #

verbose( )
{
    if [ "${argVerbose:-false}" = "true" ]; then
        _log_line "${bgVerbose}" "${LOG_TAG_VERBOSE}" "$1"
        installer_log_write "${LOG_TAG_VERBOSE}" "$1"
    fi
}

# #
#   Global › Logging › Misc
#   
#   Print msg with status tag; write to installer log.
#   None of these below require --debug or --verbose.
#   
#       info    INFO    General info
#       ok      PASS    Step was successful
#       warn    WARN    Item needs attention; script continues
#       danger  DNGR    Serious issue / bad action
#       error   FAIL    Step failed; no exit
#   
#   @usage      info "    Starting install"
#               ok "    Installed ${greenl}csf${greym} successfully"
#               error "    Could not find file ${redl}${file}"
#   
#   @params     message         str     Msg to print and log
#   @return     status          int     Completion status
#                                           0       msg printed / logged
# #

info( )
{
    _log_line "${bgInfo}" "${LOG_TAG_INFO}" "$1"
    installer_log_write "${LOG_TAG_INFO}" "$1"
}

ok( )
{
    _log_line "${bgOk}" "${LOG_TAG_PASS}" "$1"
    installer_log_write "${LOG_TAG_PASS}" "$1"
}

warn( )
{
    _log_line "${bgWarn}" "${LOG_TAG_WARN}" "$1"
    installer_log_write "${LOG_TAG_WARN}" "$1"
}

danger( )
{
    _log_line "${bgDanger}" "${LOG_TAG_DANGER}" "$1"
    installer_log_write "${LOG_TAG_DANGER}" "$1"
}

error( )
{
    _log_line "${bgError}" "${LOG_TAG_ERROR}" "$1"
    installer_log_write "${LOG_TAG_ERROR}" "$1"
}

# #
#   Global › Logging › Label
#   
#   Print line to terminal or log.
#   Labels are purely text, no tags.
#   
#   Options:
#       '-nl, --no-log':
#           Specific print does not write to installer log file.
#           Used for sensitive data.
#               Eg: print --no-log "Password ... ${_webui_passwd}"
#   
#   @usage      label " ${greym}Random label${end}"
#   
#   @params     message         str     Message to print and log
#   @return     status          int     Completion status
#                                           0       message printed and logged, or skipped
# #

label( )
{
    _label_log="true"

    case "${1:-}" in
        -nl|--no-log)
            _label_log="false"
            shift
            ;;
    esac

    printf "%s%${LOG_LABEL_WIDTH}s %s\n" "${_log_lead}" "" "${greyd} ${1:-} ${end}"

    if [ "$_label_log" = "true" ]; then
        installer_log_write "" "${1:-}" 4
    fi

    unset   _label_log
}

# #
#   Global › Logging › Log Wrapper
#   
#   Wrapper for verbose()
#   
#   @usage      sudo sh install.sh --verbose
#               sudo sh install.sh --verbose=yes
#   
#   @params     message         str     Message to print and log
#   @return     status          int     Completion status
#                                           0       message printed and logged, or skipped
# #

log( )
{
    verbose "$@"
}

# #
#   Global › Check › Sudo
#   
#   Check if user ran script using sudo perms.
#   
#   @usage      sh install.sh           Fail
#               sudo sh install.sh      Pass
# #

check_sudo( )
{
    if [ "$( id -u )" != "0" ]; then
        print
        error "    ❌ Must run script as root. Try: ${redl}${bold}sudo sh ${app_file_this}${end}"
        print
        exit 1
    else
        ok "    Success. Running this script with user account ${greenl}${bold}root${end}"
    fi
}

# #
#   Global › Check › install.sh
#   
#   Make sure we can locate the required install.sh file.
# #

check_installsh( )
{
    if [ ! -f "${SCRIPT_DIR}/${CSF_INSTALL_SH}" ]; then
        print
        error "    FAILURE: Aborting install. Could not find ${redl}${bold}${SCRIPT_DIR}/${CSF_INSTALL_SH}${end}"
        print
        exit 1
    else
        ok "    Success. Found installer script ${greenl}${bold}${SCRIPT_DIR}/${CSF_INSTALL_SH}${end}"
    fi
}

# #
#   Global › Logging › Print
#   
#   Print message to terminal and write to installer log.
#   
#   Options:
#       '-nl, --no-log':
#           Specific print does not write to installer log file.
#           Used for sensitive data.
#               Eg: print --no-log "Password ... ${_webui_passwd}"
#   
#   @usage      print "Message"
#               print --no-log "Message"
#               print --no-log "Password ... ${_webui_passwd}"
#               print -nl "Message"
#   
#   @params     message         str     Message to print and log
#   @return     status          int     Completion status
#                                           0       message printed and logged, or skipped
# #

print( )
{
    _print_log="true"

    # #
    #   Options:
    #       '-nl, --no-log':
    #           Specific print does not write to installer log file.
    #           Used for sensitive data.
    #               Eg: print --no-log "Password ... ${_webui_passwd}"
    # #

    case "${1:-}" in
        -nl|--no-log)
            _print_log="false"
            shift
            ;;
    esac

    printf '%s\n' "${greym}${1:-}${end}"

    if [ "$_print_log" = "true" ]; then
        installer_log_write "" "${1:-}"
    fi

    unset   _print_log
}

# #
#   Global › Truncate
#   
#   Truncate text to a certain num of chars; replaces the rest
#   of the text with '...'.
#   
#   @usage      str_truncate "This is a long string" 10 "..."
# #

str_truncate( )
{
    _t_text=$1
    _t_len_max=$2
    _t_suffix=${3:-}
    _t_len=$(printf %s "${_t_text}" | wc -c | tr -d '[:space:]')

    if [ "${_t_len}" -gt "${_t_len_max}" ]; then
        printf '%s%s\n' "$(printf %s "${_t_text}" | cut -c1-"${_t_len_max}")" "${_t_suffix}"
    else
        printf '%s\n' "${_t_text}"
    fi

    unset   _t_text _t_len_max _t_suffix _t_len
}

# #
#   Global › Print › Demo Labels
#   
#   Output a list of example print labels
#   
#   @usage      labels_demo
# #

labels_demo( )
{
    verbose "This is an verbose message"
    debug   "This is an debug message"
    info    "This is an info message"
    ok      "This is an ok message"
    warn    "This is a warn message"
    danger  "This is a danger message"
    error   "This is an error message"
}

# #
#   Global › Print › Line
#   
#   Print single line horizontal line, no text.
#   
#   @usage      prin0
# #

prin0( )
{
    _p0_indent="  "
    _p0_box_w=110
    _p0_line=""
    _p0_line_w=$(( _p0_box_w + 2 ))

    _p0_i=1
    while [ "$_p0_i" -le "${_p0_line_w}" ]; do
        _p0_line="${_p0_line}─"
        _p0_i=$(( _p0_i + 1 ))
    done

    printf '\n'
    printf "%b%s%s%b\n" "${greyd}" "${_p0_indent}" "${_p0_line}" "${end}"
    printf '\n'

    unset   _p0_indent _p0_box_w _p0_line_w _p0_line _p0_i
}

# #
#   Global › Print › Box › Single
#   
#   Print single line with surrounding ascii box, accepts text.
#   
#   @usage      prinb "${APP_NAME_SHORT:-CSF} › Customize csf.config"
# #

prinb( )
{
    _pb_title="$*"
    _pb_indent="   "                                                            # Left padding
    _pb_pad=6                                                                   # Extra horizontal space around text
    _pb_title_len=${#_pb_title}
    _pb_inner_w=$(( _pb_title_len + _pb_pad ))
    _pb_box_w=110

    # Min width for aesthetics
    if [ "$_pb_inner_w" -lt "$_pb_box_w" ]; then
        _pb_inner_w=$_pb_box_w
    fi

    # Horizontal border
    _pb_line=""
    _pb_i=1
    while [ "$_pb_i" -le "$_pb_inner_w" ]; do
        _pb_line="${_pb_line}─"
        _pb_i=$(( _pb_i + 1 ))
    done

    # Draw box
    printf '\n'
    printf '\n'
    printf "%b%s┌%s┐\n" "${greym}" "$_pb_indent" "$_pb_line"
    printf "%b%s│  %-${_pb_inner_w}s \n" "${greym}" "$_pb_indent" "$_pb_title"
    printf "%b%s└%s┘%b\n" "${greym}" "$_pb_indent" "$_pb_line" "${end}"
    printf '\n'

    unset   _pb_title _pb_indent _pb_pad \
            _pb_title_len _pb_inner_w _pb_box_w \
            _pb_line _pb_i
}

# #
#   Global › Print › Box › Paragraph
#   
#   Place ascii / lined box around text with automatically 
#   calculated borders.
#   
#   Supports multiple lines with \n
#   
#   Determine the char count if color codes are used, ensure that the
#   box borders are aligned properly.
#   
#   If using emojis; adjust the spacing so that the right side line
#   aligns with the rest. Add the number of spaces to increase the
#   value, which is specified with a number enclosed in square
#   brackets.
#       [1]     add 1 space to the right.
#       [2]     add 2 spaces to the right.
#       [-1]    remove 1 space from the right
#                   needed for some emojis, if the emoji takes 1 or 2 bytes
#   
#   @usage      prinp "Cert Generation Successful" "Your new cert and keys have been generated successfully.\n\nFind them in ${greenl}${app_dir_output}${greyd} folder."
#               prinp "🎗️[1]  ${file_domain_base}" "The following desc will shows on multiple lines with ASCII box around it."
#               prinp "📄[-1] File Overview" "The following list outlines files you have generated using this util, and what certs/keys are missing."
#               prinp "➡️[15]  ${bluel}Paths${end}"
# #

prinp( )
{
    _pp_title="$1"
    shift
    _pp_text="$*"

    _pp_indent="  "
    _pp_box_w=110
    _pp_pad=1

    _pp_content_w=$(( _pp_box_w ))
    _pp_inner_w=$(( _pp_box_w - _pp_pad*2 ))

    print
    print

    _pp_hline=""
    _pp_i=1

    while [ "$_pp_i" -le "$_pp_content_w" ]; do
        _pp_hline="${_pp_hline}─"
        _pp_i=$(( _pp_i + 1 ))
    done

    printf "${greyd}%s┌%s┐\n" "$_pp_indent" "$_pp_hline"

    # #
    #   Title
    #   
    #   Extract optional [ N ] adjustment from title
    # #

    _pp_emoji_adjust=0
    _pp_display_title="$_pp_title"

    # #
    #   Get content inside first [...] (if present)
    # #

    if printf '%s\n' "$_pp_title" | grep -q '\[[[:space:]]*[-0-9][-0-9[:space:]]*\]'; then

        # #
        #   Read title spacing adjustment from [N]
        #       [1]     add +1 space
        #       [-1]    remove -1 space
        #   
        #   eg:     prinp "🎗️[1]  Example" "Box with +1 adjustment for 1 byte emoji"
        # #

        _pp_bracket=$(printf '%s' "$_pp_title" | sed -n 's/.*\[\([-0-9][-0-9]*\)\].*/\1/p')

        # #
        #   Validate if numeric and assign, otherwise fallback to 0
        # #
    
        if printf '%s\n' "$_pp_bracket" | grep -qE '^-?[0-9]+$'; then
            _pp_emoji_adjust=$_pp_bracket
        else
            _pp_emoji_adjust=0
        fi

        # #
        #   Remove the first [...] token from _pp_display_title
        # #
    
        _pp_display_title=$(printf '%s' "$_pp_title" | sed 's/\[[^]]*\]//')
    fi

    installer_log_write "" "$_pp_display_title"

    # #
    #   Sanity: ensure _pp_emoji_adjust is a decimal int so math works
    # #

    case "$_pp_emoji_adjust" in
        ''|*[!0-9-]*)
            _pp_emoji_adjust=0
            ;;
    esac

    _pp_title_w=$(( _pp_content_w - _pp_pad ))

    # #
    #   Adjust title spacing, keeps right box border aligned
    # #
  
    _pp_title_vis_len=$(( ${#_pp_display_title} - _pp_emoji_adjust ))
    printf "${greyd}%s│%*s${bluel}${bold}%s${end}${greyd}%*s│\n" \
        "$_pp_indent" "$_pp_pad" "" "$_pp_display_title" "$(( _pp_title_w - _pp_title_vis_len ))" ""

    # #
    #   Only render body text ( if provided )
    # #

    if [ -n "$_pp_text" ]; then
        printf "${greyd}%s│%-${_pp_content_w}s│\n" "$_pp_indent" ""

        # #
        #   Literal \n to real newlines
        # #

        _pp_text=$(printf "%b" "$_pp_text")
        installer_log_write "" "$_pp_text"

        # #
        #   Read each line, wrap long text, keep box's lines aligned
        # #

        printf "%s" "$_pp_text" | while IFS= read -r _pp_line || [ -n "$_pp_line" ]; do

        # #
        #   Blank line
        # #
    
        if [ -z "$_pp_line" ]; then
            printf "${greyd}%s│%-*s│\n" "$_pp_indent" "$_pp_content_w" ""
            continue
        fi

        _pp_out=""
        _pp_word=""

        for _pp_word in $_pp_line; do

            # #
            #   Remove ansi color codes, before calculating text width
            #   
            #   _pp_vis_out     Current line with color codes removed
            #   _pp_vis_len     Visible line len if current word is added
            #   _pp_vis_word    Current word with color codes removed
            #   
            #   eg:     prinp "CSF > Web Interface" "Info about the CSF web interface."
            #   
            #   Loop 1  _pp_line        Info about the CSF web interface.
            #           _pp_out 
            #           _pp_word        Info
            #           _pp_vis_out     
            #           _pp_vis_word    Info
            #           _pp_vis_len     11
            #           _pp_content_w   110
            #           _pp_inner_w     108
            #   
            #   Loop 2  _pp_line        Info about the CSF web interface.
            #           _pp_out         Info
            #           _pp_word        about
            #           _pp_vis_out     Info
            #           _pp_vis_word    about
            #           _pp_vis_len     17
            #           _pp_content_w   110
            #           _pp_inner_w     108
            #   
            #   [...]
            #   
            #   Loop 6  _pp_line        Info about the CSF web interface.
            #           _pp_out         Info about the CSF web
            #           _pp_word        Info.
            #           _pp_vis_out     Info about the CSF web
            #           _pp_vis_word    interface.
            #           _pp_vis_len     40          40 ( 29 + 1 space + 10 )
            #           _pp_content_w   110
            #           _pp_inner_w     108
            # #
        
            _pp_vis_out=""
            _pp_vis_len=""
            _pp_vis_word=""

            _pp_vis_out=$(printf "%s" "$_pp_out" | sed "s/${esc}\[[0-9;]*[A-Za-z]//g")
            _pp_vis_word=$(printf "%s" "$_pp_word" | sed "s/${esc}\[[0-9;]*[A-Za-z]//g")
            _pp_vis_len=$(( ${#_pp_vis_out} + ( ${#_pp_vis_out} > 0 ? 1 : 0 ) + ${#_pp_vis_word} ))

            if [ -z "$_pp_out" ]; then
                _pp_out="$_pp_word"
            elif [ $_pp_vis_len -le $_pp_inner_w ]; then
                _pp_out="$_pp_out $_pp_word"
            else
                # #
                #   Print and pad manually based on visible len
                # #

                _pp_vis_len_full=""
                _pp_pad_spaces=""
                _pp_vis_len_full=$(printf "%s" "$_pp_out" | sed "s/${esc}\[[0-9;]*[A-Za-z]//g" | wc -c | tr -d ' ')
                _pp_pad_spaces=$(( _pp_inner_w - _pp_vis_len_full ))
                [ $_pp_pad_spaces -lt 0 ] && _pp_pad_spaces=0

                printf "${greyd}%s│%*s${greym}${bold}%s${end}${greyd}%*s│\n" "$_pp_indent" "$_pp_pad" "" "$_pp_out" "$(( _pp_pad + _pp_pad_spaces ))" ""

                _pp_out="$_pp_word"
            fi

        done

        # #
        #   Final flush line
        # #
    
        if [ -n "$_pp_out" ]; then
            _pp_vis_len_full=""
            _pp_pad_spaces=""

            _pp_vis_len_full=$(printf "%s" "$_pp_out" | sed "s/${esc}\[[0-9;]*[A-Za-z]//g" | wc -c | tr -d ' ')
            _pp_pad_spaces=$(( _pp_inner_w - _pp_vis_len_full ))
            [ $_pp_pad_spaces -lt 0 ] && _pp_pad_spaces=0

            printf "${greyd}%s│%*s${greym}${bold}%s${end}${greyd}%*s│\n" "$_pp_indent" "$_pp_pad" "" "$_pp_out" "$(( _pp_pad + _pp_pad_spaces ))" ""
        fi

        done
    fi

    printf "${greyd}%s└%s┘${end}\n" "$_pp_indent" "$_pp_hline"
    print

    unset   _pp_title _pp_text _pp_indent _pp_box_w _pp_pad \
            _pp_content_w _pp_inner_w _pp_hline _pp_i \
            _pp_emoji_adjust _pp_display_title _pp_bracket \
            _pp_title_w _pp_title_vis_len _pp_line _pp_out \
            _pp_word _pp_vis_out _pp_vis_len _pp_vis_word \
            _pp_vis_len_full _pp_pad_spaces
}

# #
#   Server › Distro
#   
#   Read Linux distro name. Older systems without 'os-release' use
#   legacy release files.
#   
#   If no distro file exists, get kernel name from 'uname'.
#   
#   Check locations in order:
#       1.  /etc/os-release
#       2.  /usr/lib/os-release
#   
#   @params     void
#   @return     stdout      str     Distro name
# #

server_distro( )
{
    _distro_file=""
    _distro_name=""
    _distro_rel=""

    if [ -r "${OS_RELEASE_PATH_MAIN}" ]; then
        _distro_file="${OS_RELEASE_PATH_MAIN}"
    elif [ -r "${OS_RELEASE_PATH_FALLBACK}" ]; then
        _distro_file="${OS_RELEASE_PATH_FALLBACK}"
    fi

    # #
    #   Read PRETTY_NAME from os-release.
    #   
    #   @ref        https://man7.org/linux/man-pages/man5/os-release.5.html
    # #

    if [ -n "${_distro_file}" ]; then
        _distro_name=$(awk '
            function decode( v, out, pos, char, char_next )
            {
                out = ""

                for ( pos = 1; pos <= length( v ); pos++ )
                {
                    char = substr( v, pos, 1 )
                    if ( char == "\\" && pos < length( v ) )
                    {
                        char_next   = substr( v, pos + 1, 1 )
                        char_esc    = 0

                        if ( char_next == "\\" )
                        {
                            char_esc = 1
                        }
                        else if ( char_next == "\"" )
                        {
                            char_esc = 1
                        }
                        else if ( char_next == quote_single )
                        {
                            char_esc = 1
                        }
                        else if ( char_next == "$" )
                        {
                            char_esc = 1
                        }
                        else if ( char_next == "`" )
                        {
                            char_esc = 1
                        }

                        if ( char_esc )
                        {
                            out = out char_next
                            pos++

                            continue
                        }
                    }

                    out = out char
                }

                return out
            }

            BEGIN {
                quote_single    = sprintf( "%c", 39 )
                pretty_name     = ""
            }

            /^PRETTY_NAME=/ {
                v           = substr( $0, length( "PRETTY_NAME=" ) + 1 )
                char_first  = substr( v, 1, 1 )
                char_last   = substr( v, length( v ), 1 )
                v_quote     = 0

                if ( char_first == "\"" && char_last == "\"" )
                {
                    v_quote = 1
                }

                if ( char_first == quote_single )
                {
                    if ( char_last == quote_single )
                    {
                        v_quote = 1
                    }
                }

                if ( v_quote )
                {
                    v = substr( v, 2, length( v ) - 2 )
                }

                pretty_name = decode( v )
            }

            END {
                if ( pretty_name != "" )
                {
                    print pretty_name
                }
            }
        ' "${_distro_file}")
    fi

    # #
    #   Check release files used by older Linux distros
    # #

    if [ -z "${_distro_name}" ]; then
        for _distro_rel in \
            "/etc/redhat-release" \
            "/etc/system-release" \
            "/etc/gentoo-release" \
            "/etc/slackware-version" \
            "/etc/SuSE-release"
        do
            if [ -r "${_distro_rel}" ]; then
                _distro_name=$( awk 'NF { print; exit }' "${_distro_rel}" )

                if [ -n "${_distro_name}" ]; then
                    break
                fi
            fi
        done
    fi

    if [ -z "${_distro_name}" ] && [ -r "/etc/alpine-release" ]; then
        _distro_name=$( awk 'NF { print "Alpine Linux " $0; exit }' "/etc/alpine-release" )
    fi

    if [ -z "${_distro_name}" ] && [ -r "/etc/debian_version" ]; then
        _distro_name=$( awk 'NF { print "Debian GNU/Linux " $0; exit }' "/etc/debian_version" )
    fi

    if [ -z "${_distro_name}" ] && [ -r "/etc/arch-release" ]; then
        _distro_name="Arch Linux"
    fi

    # #
    #   No distro file found, print kernel uname instead.
    # #

    if [ -z "${_distro_name}" ]; then
        _distro_name=$( uname -s 2>/dev/null )
        _distro_rel=$( uname -r 2>/dev/null )

        if [ -n "${_distro_rel}" ]; then
            _distro_name="${_distro_name} ${_distro_rel}"
        fi
    fi

    if [ -z "${_distro_name}" ]; then
        _distro_name="Unknown (Linux)"
    fi

    printf '%s\n' "${_distro_name}"

    return 0
}

# #
#   Server › Kernel
#   
#   Read kernel name / release using 'uname'
#   
#   @params     void
#   @return     stdout      str     Kernel name and release
# #

server_kernel( )
{
    _server_kernel_name=$( uname -s 2>/dev/null )
    _server_kernel_rel=$( uname -r 2>/dev/null )

    if [ -n "${_server_kernel_name}" ] && [ -n "${_server_kernel_rel}" ]; then
        printf '%s %s\n' "${_server_kernel_name}" "${_server_kernel_rel}"
    elif [ -n "${_server_kernel_name}" ]; then
        printf '%s\n' "${_server_kernel_name}"
    elif [ -n "${_server_kernel_rel}" ]; then
        printf '%s\n' "${_server_kernel_rel}"
    else
        printf '%s\n' "Unknown"
    fi

    return 0
}

# #
#   Server › Date & Time
#   
#   Output current server date / time as:
#       MM-DD-YYYY HH:MM:SS
#   
#   @usage      server_datetime
#   
#   @params     void
#   @return     stdout          str     Current server date / time
# #

server_datetime( )
{
    date '+%m-%d-%Y %H:%M:%S'
}

# #
#   Global › Run Command
#   
#   Run shell cmds, write output to installer log.
#   
#   Output of external commands are captured to a file inside a 
#   mktemp dir. After the cmd exits, output is sent to terminal,
#   and copied to installer log. 
#   
#   Preserves exit status.
#   
#   Options:
#       '-d, --dryrun':
#           Print debug messages, do not execute cmds that change
#           system files or perms.
#   
#       '-sof, --stop-on-fail':
#           Stop install if cmd fails.
#           Without this option, a failed cmd prints a warning, 
#           returns exit status, install continues.
#   
#       '-nc, --no-capture, -i, --interactive':
#           Run cmd within installer.
#           Cmd output NOT written to installer log.
#           Use for interactive commands (live output required).
#   
#       '-l, --use-label':
#           Print each cmd output line, format using func label().
#           Formatted messages also written to installer log.
#           Has no effect if --no-capture.
#   
#   @usage      run /sbin/chkconfig csf off
#               run echo "ConfigServer"
#               run chmod -v 700 "./${CSF_AUTO_GENERIC}"
#               run --stop-on-fail systemctl enable csf.service
#               run --no-capture vi /etc/csf/csf.conf
#               run -l chmod -v 700 "${_am_path}"
# #

run( )
{
    _r_sof="false"
    _r_capture_no="false"
    _r_label_use="false"

    while [ "$#" -gt 0 ]; do
        case "${1}" in
            -sof|--stop-on-fail)
                _r_sof="true"
                shift
                ;;
            -nc|--no-capture|-i|--interactive)
                _r_capture_no="true"
                shift
                ;;
            -l|--use-label)
                _r_label_use="true"
                shift
                ;;
            --)
                shift
                break
                ;;
            *)
                break
                ;;
        esac
    done

    if [ "$#" -eq 0 ]; then
        error "    Run failed: no command specified"

        if [ "${_r_sof}" != "true" ]; then
            return 2
        fi

        exit 2
    fi

    if [ "${argDryrun:-false}" = "true" ]; then
        debug "    Dryrun (skip): $*"
        return 0
    fi

    debug "    Run: $*"
    # installer_log_write "${LOG_TAG_RUN}" "    Command started: $*"

    _r_capture_out="false"

    # #
    #   Get output from external cmds.
    #   Run func copi and export (without output capture).
    # #

    if [ "${_r_capture_no}" != "true" ]; then
        case "${1}" in
            copi|export)
                ;;
            *)
                _r_cmd_path=$(command -v "${1}" 2>/dev/null || :)

                if [ -n "${_r_cmd_path}" ] && [ -f "${_r_cmd_path}" ]; then
                    _r_capture_out="true"
                fi
                ;;
        esac
    fi

    if [ "${_r_capture_out}" = "true" ]; then
        if ! _r_capture_dir=$(mktemp -d "${CSF_TMP_BASE}/csf-install-run.XXXXXX"); then
            error "    Run failed: unable to create temp output directory"
            exit 2
        fi

        if ! chmod 700 "${_r_capture_dir}"; then
            error "    Run failed: unable to secure temp output directory"
            rmdir "${_r_capture_dir}" >/dev/null 2>&1
            exit 2
        fi

        _r_capture_file="${_r_capture_dir}/output.log"

        # #
        #   Output goes to file first, so the cmd thinks there's no
        #   terminal, and turns off colors. CSF_COLOR tells the
        #   script to keep colors on.
        #   
        #   ${end} will be blank when installer has colors turned off.
        # #

        _r_color=""
        [ -n "${end}" ] && _r_color="1"

        # if "$@" > "${_r_capture_file}" 2>&1; then
        if CSF_COLOR="${_r_color}" "$@" > "${_r_capture_file}" 2>&1 < /dev/null; then
            _r_status=0
        else
            _r_status=$?
        fi

        # #
        #   Print output and write to installer log. Format with label.
        # #

        if [ "${_r_label_use}" = "true" ]; then
            _r_label_out=""

            while IFS= read -r _r_label_out || [ -n "${_r_label_out:-}" ]; do
                if [ -z "${_r_label_out}" ]; then
                    print
                else
                    label "         ${_r_label_out}"
                fi
            done < "${_r_capture_file}"

            _r_log_status=0

        # #
        #   Print and log raw output from command, without label
        # #

        else
            cat "${_r_capture_file}" 2>/dev/null || :

            if installer_log_file "${_r_capture_file}"; then
                _r_log_status=0
            else
                _r_log_status=$?
            fi
        fi

        rm -f "${_r_capture_file}" >/dev/null 2>&1
        rmdir "${_r_capture_dir}" >/dev/null 2>&1

        if [ "${_r_log_status}" -ne 0 ]; then
            exit 2
        fi
    else
        if "$@"; then
            _r_status=0
        else
            _r_status=$?
        fi
    fi

    unset   _r_capture_no _r_capture_out _r_capture_dir \
            _r_capture_file _r_cmd_path _r_log_status \
            _r_label_use _r_label_out _r_color

    if [ "${_r_status}" -eq 0 ]; then
        installer_log_write "${LOG_TAG_RUN}" "    Cmd: $*"
        return 0
    fi

    # #
    #   if -sof, --stop-on-fail option specified;
    #   exit immediately.
    # #

    if [ "${_r_sof}" = "true" ]; then
        error "    Installation aborted; command failed with exit status ${_r_status}: $*"
        exit "${_r_status}"
    fi

    warn "    Command threw warning ${_r_status}: $*"

    return "${_r_status}"
}

# #
#   Global › Copi
#   
#   Custom copy function to replace 'cp'; handles copy a bit
#   differently but with the same behavior.
#   
#   @usage      ›   Copy file into existing dir:
#                       copi 'csfpre.sh' '/usr/local/csf/bin'
#   
#               ›   Copy file into a dir that may not exist:
#                       copi 'csfpre.sh' '/usr/local/csf/bin/'
#                       copi 'csfpre.sh' '/usr/local/csf/bin/.'
#   
#               ›   Copy file to specific dest filename:
#                       copi 'config.txt' '/etc/csf/config.txt'
#   
#               ›   Copy only if dest does not exist:
#                       copi --if-missing 'config.txt' '/etc/csf/config.txt'
#   
#                       Replaces old 'copy_if_missing()' func:
#                           Old:    copy_if_missing 'src' 'dest'
#   
#               ›   Copy to dest.new if dest already exists:
#                       copi --or-new 'config.txt' '/etc/csf/config.txt'
#   
#                       Replaces old 'copy_or_new()' func:
#                           Old:    copy_or_new 'src' 'dest'
#   
#               ›   Copy dir tree to exact dest (no '/' at the end):
#                       copi './tpl' '/usr/local/csf/tpl'
#   
#               ›   Copy dir into a parent dir ('/' or '/.' at the end):
#                       copi './webmin' '/var/lib/csf/'
#                       copi './webmin' '/var/lib/csf/.'
#
#               ›   Error handling:
#                       copi '/missing/badfile' '/tmp/'             # returns "3" (src missing)
#                       copi '/etc/passwd' '/proc/csf-copy-test/'   # returns "1" (mkdir failed)
#                       copi '/etc/passwd' '/missing/dir/passwd'    # returns "2" (copy failed)
#   
#   @notes      - '/path/to/dir/'       treated as dir
#               - '/path/to/dir/.'      treated as dir
#               - Dest dirs auto created (if required)
#               - Dir copies preserve dir struct and timestamps
#   
#   @return     0   Success
#               1   Failed to create dest dirs
#               2   Failed file copy
#               3   Source does not exist / unsupported type
#               4   Invalid opt or number of args
# #

copi( )
{
    _c_opt="overwrite"
    _c_src=""
    _c_dest=""
    _c_src_name=""
    _c_src_dir=""
    _c_name=""
    _c_final=""
    _c_parent=""

    # #
    #   No opts:
    #       Copy src and overwrite matching dest files
    #   
    #   -m, --if-missing:
    #       Copy only when the dest does not exist.
    #       Leave existing dest unchanged.
    #   
    #   -m, --or-new:
    #       Copy as normal if specified dest does not exist
    #       If dest exists, keep it and copy the src to dest.new.
    #   
    #   --:
    #       Stop reading otps. The next two args are src and dest.
    # #

    case "${1:-}" in
        -m|--if-missing)
            _c_opt="if-missing"
            shift
            ;;
        -n|--or-new)
            _c_opt="or-new"
            shift
            ;;
        --)
            shift
            ;;
        --*)
            warn "    Unknown copi option ${yellowl}${1}${end}"
            return 4
            ;;
    esac

    # #
    #   Require exactly 2 args:
    #       1. Src to copy
    #       2. Dest
    # #

    if [ "$#" -ne 2 ]; then
        warn "    copi requires a <src> and <dest>"
        return 4
    fi

    _c_src="$1"
    _c_dest="$2"

    # #
    #   Stop if src doesn't exist
    #   
    #   Test links separately so a broken link can still be copied.
    # #

    if [ ! -e "${_c_src}" ] && [ ! -L "${_c_src}" ]; then
        warn "    No such file or directory ${yellowl}${_c_src}${end}"
        return 3
    fi

    # #
    #   File or Link Copy
    #   
    #   Figure out the final dest filename before we decide if to
    #   overwrite, skip, or create a .new filename.
    # #

    if [ -f "${_c_src}" ] || [ -L "${_c_src}" ]; then
        _c_src_name="${_c_src%/}"
        _c_name="${_c_src_name##*/}"

        # #
        #   Dest is an existing folder:
        #       Copy into it using the src filename.
        #   
        #   Dest ends with / or /.:
        #       Treat it as a folder and use the src filename.
        #   
        #   Otherwise:
        #       Treat the dest as the exact output filename.
        # #

        if [ -d "${_c_dest}" ]; then
            _c_final="${_c_dest%/}/${_c_name}"
        else
            case "${_c_dest}" in
                */ | */.)
                    _c_parent="${_c_dest%/.}"
                    _c_parent="${_c_parent%/}"
                    [ -n "${_c_parent}" ] || _c_parent="/"
                    _c_final="${_c_parent%/}/${_c_name}"
                    ;;
                *)
                    _c_final="${_c_dest}"
                    ;;
            esac
        fi

        # #
        #   Decides what to do when the dest already exists:
        #   
        #   overwrite:
        #       Continue and replace the existing file.
        #   
        #   if-missing:
        #       Stop successfully without copying.
        #   
        #   or-new:
        #       Keep existing file and copy to dest.new.
        # #

        case "${_c_opt}" in
            if-missing)
                if [ -e "${_c_final}" ] || [ -L "${_c_final}" ]; then
                    info "    Skip copy. Dest already exists ${bluel}${_c_final}${end}"
                    return 0
                fi
                ;;

            or-new)
                if [ -e "${_c_final}" ] || [ -L "${_c_final}" ]; then
                    _c_final="${_c_final}.new"
                    info "    Dest already exists; copying to ${bluel}${_c_final}${end}"
                fi
                ;;
        esac

        # #
        #   A file or link cannot replace an existing folder
        #   
        #   Example:
        #       Cmd:        copi 'config.txt' '/etc/csf/'
        #       Result:     /etc/csf/config.txt
        #   
        #   If /etc/csf/config.txt is a folder, refuse the copy.
        # #

        if [ -d "${_c_final}" ]; then
            error "    Dest exists and is a dir ${redl}${_c_final}${end}"
            return 2
        fi

        # #
        #   Find and create the dest parent folder.
        #   
        #   Example:
        #       Cmd:        copi 'config.txt' '/etc/csf/config.txt'
        #       Result:     /etc/csf/config.txt
        #       Parent:     /etc/csf
        #   
        #   Create /etc/csf if it does not already exist.
        # #

        case "${_c_final}" in
            */*)
                _c_parent="${_c_final%/*}"
                [ -n "${_c_parent}" ] || _c_parent="/"
                ;;
            *)
                _c_parent="."
                ;;
        esac

        mkdir -p "${_c_parent}" || return 1

        # #
        #   Copy File or Link
        #   
        #   cp -a preserves file's mode, owner, timestamps, and link.
        #   
        #   Example:
        #       Cmd:        copi 'config.txt' '/etc/csf/config.txt'
        #       Src:        config.txt
        #       Result:     /etc/csf/config.txt
        # #

        info "    Copying ${bluel}${_c_name}${greym} › ${bluel}${_c_final}${end}"
        cp -a -- "${_c_src}" "${_c_final}" || return 2

        return 0
    fi

    # #
    #   Directory Copy
    #   
    #   Work out if the dest is the exact new folder name or a parent
    #   folder that should contain the src folder.
    # #

    if [ -d "${_c_src}" ]; then
        _c_src_dir="${_c_src%/}"
        [ -n "${_c_src_dir}" ] || _c_src_dir="/"
        _c_final="${_c_dest}"

        # #
        #   Is a dest ending with / or /. Treated as a parent folder.
        #   Add the src folder name to create the final dest.
        #   
        #   Example:
        #       Cmd:        copi './tpl' '/usr/local/csf/'
        #       Src:        ./tpl
        #       Dest:       /usr/local/csf/
        #       Result:     /usr/local/csf/tpl
        # #

        case "${_c_dest}" in
            */ | */.)
                _c_parent="${_c_dest%/.}"
                _c_parent="${_c_parent%/}"
                [ -n "${_c_parent}" ] || _c_parent="/"
                _c_name="${_c_src_dir##*/}"
                _c_final="${_c_parent%/}/${_c_name}"
                ;;
        esac

        # #
        #   Decide what to do when any file, folder, or link already
        #   exists at the dest path:
        #   
        #   overwrite:
        #       Continue. An existing folder is merged; an existing
        #       file or link is refused by the check below.
        #   
        #   if-missing:
        #       Stop without copying (successful).
        #   
        #   or-new:
        #       Keep the existing path and copy the folder to dest.new.
        #           (adds .new to the end)
        # #

        case "${_c_opt}" in
            if-missing)
                if [ -e "${_c_final}" ] || [ -L "${_c_final}" ]; then
                    info "    Skip copy. Dest already exists ${bluel}${_c_final}${end}"
                    return 0
                fi
                ;;
            or-new)
                if [ -e "${_c_final}" ] || [ -L "${_c_final}" ]; then
                    _c_final="${_c_final}.new"
                    info "    Dest already exists; copying to ${bluel}${_c_final}${end}"
                fi
                ;;
        esac

        # #
        #   A src folder cannot replace an existing file or link
        # #

        if [ -e "${_c_final}" ] || [ -L "${_c_final}" ]; then
            if [ ! -d "${_c_final}" ]; then
                error "    Dest exists and is not a dir ${redl}${_c_final}${end}"
                return 2
            fi
        fi

        if [ -d "${_c_final}" ]; then

            # #
            #   Dest folder exists
            #   
            #   Merge the src contents into dest folder. Matching files
            #   are replaced; unrelated dest files left alone.
            # #

            info "    Copying ${bluel}${_c_src_dir}${greym} › ${bluel}${_c_final}${end}"
            cp -a -- "${_c_src_dir}/." "${_c_final}/" || return 2
        else

            # #
            #   Dest folder doesn't exist
            #   
            #   Create its parent and copy complete src folder
            # #

            case "${_c_final}" in
                */*)
                    _c_parent="${_c_final%/*}"
                    [ -n "${_c_parent}" ] || _c_parent="/"
                    ;;
                *)
                    _c_parent="."
                    ;;
            esac

            mkdir -p "${_c_parent}" || return 1

            info "    Copying ${bluel}${_c_src_dir}${greym} › ${bluel}${_c_final}${end}"
            cp -a -- "${_c_src_dir}" "${_c_final}" || return 2
        fi

        return 0
    fi

    # #
    #   Src exists, but src not a supported file, link, or folder
    #       Unknown type
    # #

    warn "    No such file or dir ${yellowl}${_c_src}${greym}"

    return 3
}

# #
#   Global › CSF Config › Get
#   
#   Reads /etc/csf/csf.conf, fetches current settings for CSF web
#   interface.
#   
#   if UI = "1", CSF installer will print in terminal:
#       Status .......  ✔ enabled
#       Url ..........  http://127.0.0.1:6666
#       Username ...... username
#       Password ...... password
#   
#   Grabs the settings:
#       UI_IP           Web ui bind address
#       UI_PORT         Web ui port
#       UI_USER         Web ui username
#       UI_PASS         Web ui password
#   
#   Default values:
#       UI_IP = ""      use 127.0.0.1
#       UI_PORT = ""    use 6666
#   
#   @usage      _ic_webui_creds=$(csf_config_get)
#   
#   @return     status          int     Completion status
#                                           0       config read and output printed
#                                           >0      config file missing or output failed
# #

csf_config_get( )
{
    if [ ! -f "${CSF_CONF}" ]; then
        return 1
    fi

    _ccg_enabled=""
    _ccg_port=""
    _ccg_ip=""
    _ccg_user=""
    _ccg_pass=""
    _ccg_values=""
    _ccg_line=""

    # #
    #   Extract data from csf config '/etc/csf/csf.conf'
    #   
    #   @note       Older versions of awk (mawk 1.3.3) does not
    #               support POSIX bracket expressions like [[:space:]].
    #               Use '[ \t]'
    # #

    _ccg_values=$(awk '
        /^[ \t]*(UI|UI_PORT|UI_IP|UI_USER|UI_PASS)[ \t]*=/ {
            key = $0
            sub(/=.*/, "", key)
            gsub(/[ \t]/, "", key)

            v = substr($0, index($0, "=") + 1)
            sub(/^[ \t]*/, "", v)
            sub(/[ \t\r]*$/, "", v)

            if (v ~ /^".*"$/) {
                v = substr(v, 2, length(v) - 2)
            }

            sub(/^UI_/, "", key)
            print key "=" v
        }
    ' "${CSF_CONF}")

    while IFS= read -r _ccg_line
    do
        _ccg_key="${_ccg_line%%=*}"
        _ccg_value="${_ccg_line#*=}"

        case "${_ccg_key}" in
            UI)     _ccg_enabled="${_ccg_value}" ;;
            PORT)   _ccg_port="${_ccg_value}" ;;
            IP)     _ccg_ip="${_ccg_value}" ;;
            USER)   _ccg_user="${_ccg_value}" ;;
            PASS)   _ccg_pass="${_ccg_value}" ;;
        esac
    done <<EOF
${_ccg_values}
EOF

    # #
    #   Requires UI = '1' in '/etc/csf/csf.conf' to classify csf
    #   web interface as enabled.
    # #

    if [ "${_ccg_enabled}" != "1" ]; then
        printf '%s\n' ""
    else
        [ -z "${_ccg_ip}" ] && _ccg_ip="127.0.0.1"
        [ -z "${_ccg_port}" ] && _ccg_port="6666"

        printf '%s:%s\n%s\n%s\n' \
            "${_ccg_ip}" \
            "${_ccg_port}" \
            "${_ccg_user}" \
            "${_ccg_pass}"
    fi

    _ccg_status=$?
    set -- "${_ccg_status}"

    unset   _ccg_enabled _ccg_port _ccg_ip \
            _ccg_user _ccg_pass _ccg_values \
            _ccg_line _ccg_key _ccg_value _ccg_status

    return "$1"
}

# #
#   Installer › Install.txt › Copi
#   
#   Copy install.txt => /etc/csf/install.txt
# #

installer_installtxt_copi( )
{
    if [ ! -f "${SCRIPT_DIR}/${CSF_INSTALL_TXT}" ]; then
        print
        error "    FAILURE: Aborting install. Could not find ${redl}${SCRIPT_DIR}/${CSF_INSTALL_TXT}${end}"
        print
        exit 1
    else
        ok "    Found ${greenl}${bold}${SCRIPT_DIR}/${CSF_INSTALL_TXT}${end}"
    fi

    info "    Copy file ${bluel}${SCRIPT_DIR}/${CSF_INSTALL_TXT}${greym}"
    run copi "${SCRIPT_DIR}/${CSF_INSTALL_TXT}" "${CSF_ETC}"
}

# #
#   Installer › Version.txt › Get Old
#   
#   Read installed CSF /etc/csf/version.txt before version.txt is replaced.
#   Use version 0 when no existing version can be found.
#   
#   OLDVERSION is used to run auto migration script:
#       run -l "${_am_path}" "${OLDVERSION:-0}"
# #

installer_version_getold( )
{
    OLDVERSION="0"

    if [ -f "${CSF_ETC}/${CSF_VERSION}" ]; then
        IFS= read -r OLDVERSION < "${CSF_ETC}/${CSF_VERSION}" || :

        if [ -z "${OLDVERSION}" ]; then
            OLDVERSION="0"
            warn "    Existing ${yellowl}${bold}${CSF_ETC}/${CSF_VERSION}${end}${greym} is empty; using version ${yellowl}0${end}"
        else
            ok "    Found installed CSF version ${greenl}${bold}${OLDVERSION}${end}${greym}"
        fi
    else
        warn "    Could not find existing ${yellowl}${bold}${CSF_ETC}/${CSF_VERSION}${end}${greym} on system${end}"
    fi
}

# #
#   Installer › Check › Perl
#   
#   Check if Perl available before starting install.
# #

installer_check_perl( )
{
    info "    Verify ${bluel}Perl${greym} Requirements"
    
    if ! command -v perl >/dev/null 2>&1; then
        label
        error "    FAILURE: ${redl}Perl${greym} not found in ${redl}PATH${greym}; must be installed before installing CSF!"
        label "     CSF requires Perl at ${redl}/usr/bin/perl${greyd}. If Perl is installed elsewhere, symlink it:"
        label "         ${yellowd}ln -s /usr/local/bin/perl /usr/bin/perl${greyd}"
        label "     See ${redl}${CSF_ETC}/${CSF_INSTALL_TXT}${greyd} for install details."
        label
        exit 1
    else
        ok "    Found ${greenl}${bold}Perl${end}${greym} on system${end}"
    fi
}

# #
#   Installer › Check › Perl Modules
#   
#   Run os.pl; make sure all required Perl modules are installed.
#   
#   Some users will place the CSF temp files in /tmp, which typically
#   has noexec. Resulting in a "permission denied". Force os.pl to
#   run under perl.
#   
#   Skip during --dryrun.
#   
#   @note       Check whether /tmp uses the noexec option:
#                   mount | grep ' /tmp '
#                   findmnt /tmp
# #

installer_check_perl_modules( )
{
    if [ ! -f "${SCRIPT_DIR}/os.pl" ]; then
        print
        error "    FAILURE: Aborting install. Could not find ${redl}${SCRIPT_DIR}/os.pl${end}"
        print
        exit 1
    else
        ok "    Found ${greenl}${bold}${SCRIPT_DIR}/os.pl${end}${greym}, checking perl modules${end}"
    fi

    run chmod 700 "${SCRIPT_DIR}/os.pl"

    if [ "${argDryrun:-false}" = "true" ]; then
        return 0
    fi

    if ! _perl_modules_stderr=$(mktemp "${CSF_TMP_BASE}/csf-os.XXXXXX"); then
        error "    Failed to create temp output file for ${redl}os.pl${greym}"
        exit 1
    fi

    _perl_modules_result=$(perl "${SCRIPT_DIR}/os.pl" 2>"${_perl_modules_stderr}")
    _perl_modules_status=$?
    _perl_modules_result=$(printf '%s\n' "${_perl_modules_result}" | tail -n 1)

    while IFS= read -r _perl_modules_message || [ -n "${_perl_modules_message}" ]; do
        if [ -z "${_perl_modules_message}" ]; then
            continue
        fi

        case "${_perl_modules_message}" in
            *"cannot access"*|*"No such file or directory"*)
                warn "    ${_perl_modules_message}"
                ;;
            *)
                info "    ${_perl_modules_message}"
                ;;
        esac
    done < "${_perl_modules_stderr}"

    run rm -f "${_perl_modules_stderr}"

    # #
    #   os.pl crashed or Perl failed to execute the file.
    # #

    if [ "${_perl_modules_status}" -ne 0 ]; then
        label
        error "    FAILURE: Perl module check failed with exit status ${redl}${_perl_modules_status}${greym}"
        label "     Make sure ${redl}Perl${greyd} is installed and ${redl}os.pl${greyd} can run."
        label "     See ${redl}${CSF_ETC}/${CSF_INSTALL_TXT}${greyd} for install details."
        label
        exit 1
    fi

    case "${_perl_modules_result}" in
        0)
            ok "    Status of all Perl modules are ${greenl}OK${greym}"
            ;;
        1)
            label
            error "    FAILURE: MUST install the missing Perl modules above before you can install CSF"
            label "     See ${redl}${CSF_ETC}/${CSF_INSTALL_TXT}${greyd} for install details."
            label
            exit 1
            ;;
        *)
            label
            error "    FAILURE: Perl module check returned invalid response: ${_perl_modules_result}"
            label "     See ${redl}${CSF_ETC}/${CSF_INSTALL_TXT}${greyd} for install details."
            label
            exit 1
            ;;
    esac

    unset   _perl_modules_status _perl_modules_result \
            _perl_modules_stderr _perl_modules_message

    return 0
}

# #
#   Installer › Mkdir › /etc/csf/
#   
#   Create the CSF config dir if it does not exist.
# #

installer_mkdir_etc_csf( )
{
    if [ ! -d "${CSF_ETC}" ]; then
        run mkdir -v -m 0600 "${CSF_ETC}"
        info "    Creating folder ${bluel}${CSF_ETC}${greym} with chown ${bluel}0600${greym}"

        if [ -d "${CSF_ETC}" ]; then
            ok "    Created folder ${greenl}${CSF_ETC}${greym}"
        else
            error "    Failed to create folder ${redl}${CSF_ETC}"
        fi
    else
        info "    Folder already exists ${bluel}${CSF_ETC}${greym}; skipping${greym}"
    fi
}

# #
#   Installer › Select Log File
#   
#   Determine which file to save installer logs to.
#   
#   @usage      sudo sh install.sh                  /var/log/lfd_install.log
#               sudo sh install.sh --logs-local     ./src/lfd_install.log
#               sudo sh install.sh -L               ./src/lfd_install.log
# #

installer_log_select( )
{
    if [ "${argLogsLocal:-false}" = "true" ]; then
        INSTALL_LOG="${INSTALL_LOG_LOCAL}"
    else
        INSTALL_LOG="${INSTALL_LOG_SYSTEM}"
    fi
}
installer_log_select

# #
#   Installer › Write Log
#   
#   Write:  Colored messages    => terminal
#   Write:  Plain messages      => install.log
#   
#   @params     level           str         Log level or empty string
#               text            str         Message to write
#               indent          int         Additional ident
#   @return     status          int         Log write status
#                                               0           Logging not ready or write completed
# #

installer_log_write( )
{
    [ "${INSTALL_LOG_READY}" = "true" ] || return 0

    _ilw_level="${1:-}"
    _ilw_text="${2:-}"
    _ilw_indent="${3:-0}"
    _ilw_text=$(printf '%s' "$_ilw_text" | LC_ALL=C sed "s/${esc}\[[0-9;]*[A-Za-z]//g" | tr -d '\r')

    case "$_ilw_indent" in
        ''|*[!0-9]*)
            _ilw_indent=0
            ;;
    esac

    if [ -z "$_ilw_level" ] && [ -z "$_ilw_text" ]; then
        # blank line in logger file
        _ilw_prefix=""
    elif [ -n "$_ilw_level" ]; then
        _ilw_text=$(printf '%s' "$_ilw_text" | sed 's/^[[:space:]]*//')
        _ilw_prefix=$(printf '    %-19s' "$_ilw_level")
    elif [ "$_ilw_indent" -gt 0 ]; then
        _ilw_text=$(printf '%s' "$_ilw_text" | sed 's/^[[:space:]]*//')
        _ilw_prefix=$(printf '%*s' "$(( 23 + _ilw_indent ))" "")
    else
        _ilw_prefix=""
    fi

    if ! printf '%s%s\n' "$_ilw_prefix" "$_ilw_text" >> "${INSTALL_LOG}"; then
        printf '%s\n' "Error: unable to write installer log: ${INSTALL_LOG}" >&2
        exit 1
    fi

    unset   _ilw_level _ilw_text \
            _ilw_indent _ilw_prefix
}

# #
#   Installer › Log › Command Output
#   
#   Capture cmd's output; write to installer log.
#   Remove terminal colors, remove CR before writing to log.
#   
#   @params     file            str         Captured cmd output file
#   @return     status          int         Installer log status
#                                               0           Cmd output written
#                                               1           output file missing or log write failed
# #

installer_log_file( )
{
    [ "${INSTALL_LOG_READY}" = "true" ] || return 0

    _ilf_file="${1:-}"

    if [ ! -f "${_ilf_file}" ]; then
        printf '%s\n' "Error: command output file does not exist: ${_ilf_file}" >&2
        unset _ilf_file
        return 1
    fi

    if ! LC_ALL=C sed "s/${esc}\[[0-9;]*[A-Za-z]//g" "${_ilf_file}" | tr -d '\r' >> "${INSTALL_LOG}"; then
        printf '%s\n' "Error: unable to write command output to: ${INSTALL_LOG}" >&2
        unset _ilf_file
        return 1
    fi

    if [ -s "${_ilf_file}" ] && ! printf '\n' >> "${INSTALL_LOG}"; then
        printf '%s\n' "Error: unable to finish writing command output to: ${INSTALL_LOG}" >&2
        unset _ilf_file
        return 1
    fi

    unset _ilf_file
    return 0
}

# #
#   Installer › Start
#   
#   Print info about selected installer and server.
#   
#   @params     script          str         Installer script name
#               panel           str         Control panel name
#   @return     status          int         Output status
#                                               0           Output completed
# #

installer_start( )
{
    _install_start_script="${1:-Unknown}"
    _install_start_panel="${2:-Generic}"

    # #
    #   Require root before touching install log
    # # 

    if [ "$(id -u)" != "0" ]; then
        print
        error "    FAILURE: Must use ${redl}root${greym} account (UID:0) to install CSF"
        print
        exit 1
    fi

    installer_log_select

    if [ -L "${INSTALL_LOG}" ]; then
        printf '%s\n' "Error: installer log cannot be a symlink: ${INSTALL_LOG}" >&2
        exit 1
    fi

    if ! : > "${INSTALL_LOG}"; then
        printf '%s\n' "Error: unable to create installer log: ${INSTALL_LOG}" >&2
        exit 1
    fi

    if ! chmod 600 "${INSTALL_LOG}"; then
        printf '%s\n' "Error: unable to secure installer log: ${INSTALL_LOG}" >&2
        exit 1
    fi

    # #
    #   Ready to install
    # #

    INSTALL_LOG_READY="true"

    prinp "${APP_NAME_SHORT:-CSF} > Starting Installation" \
           "This script will now install ${yellowl}${APP_NAME}${greym} on your server. \
If you experience issues during installation, make note of any error messages below, \
and report them to the developer on our official repo. \
${greyd}\n\n${greym}Script: ${greyd}..........${yellowl} ${_install_start_script}${greyd} \
${greyd}\n${greym}Installer: ${greyd}.......${yellowl} ${_install_start_panel}${greyd} \
${greyd}\n${greym}Version: ${greyd}.........${yellowl} v${APP_VERSION}${greyd} \
${greyd}\n${greym}Distro: ${greyd}..........${yellowl} $(server_distro)${greyd} \
${greyd}\n${greym}Kernel: ${greyd}..........${yellowl} $(server_kernel)${greyd} \
${greyd}\n${greym}Path: ${greyd}............${yellowl} ${SCRIPT_DIR}${greyd} \
${greyd}\n${greym}Started: ${greyd}.........${yellowl} $(server_datetime)${greyd}"

    unset   _install_start_script _install_start_panel

    return 0
}

# #
#   Installer › CSGet Cron › Init
#   
#   CSGet periodically runs as a cron to check the CSF update servers
#   and see if a newer version of CSF is available.
#   
#   Installs CSGet by copying local file:
#       csget.pl => /etc/cron.daily/csget
#   
#   Set perms and ownership, run once, and check if it created its
#   log file:
#       /var/log/csf/csget_daemon.log
#   
#   Add line to existing csf cron which checks for important release
#   news and new versions every 6 hours.
#   
#   Also installs new versions once a day at AUTO_UPDATES_UTC if
#   AUTO_UPDATES = "1":
#       /etc/cron.d/csf-cron
# #

installer_csget_cron( )
{
    prinp "${APP_NAME_SHORT:-CSF} > Installing CSGet Cron Service" \
           "This cron is responsible for periodic update checks between your workstation and the CSF update servers."

    # #
    #   Check if cron '/etc/cron.daily/csget' file exists, and differs from src
    # #

    if [ -e "${CSF_CRON_CSGET_DEST}" ]; then
        if cmp -s "${CSF_CRON_CSGET_SRC}" "${CSF_CRON_CSGET_DEST}"; then
            info "    Module ${bluel}${CSF_CRON_CSGET_DEST}${greym} already exists and is identical. Skip copy."
        else
            info "    Updating ${bluel}${CSF_CRON_CSGET_DEST}${greym} (file differs from source)"
            run copi "${CSF_CRON_CSGET_SRC}" "${CSF_CRON_CSGET_DEST}"
            _csg_copy_status=$?

            if [ "${_csg_copy_status}" -eq 0 ]; then
                ok "    Successfully updated ${greenl}${CSF_CRON_CSGET_DEST}${greym}"
            else
                error "    Failed to update with status ${redl}${_csg_copy_status}${greym}"
            fi
        fi

    # #
    #   CSGet cron file doesn't exist; copy from local src.
    # #

    else
        info "    Copying ${bluel}${CSF_CRON_CSGET_SRC}${greym} to ${bluel}${CSF_CRON_CSGET_DEST}${greym}"
        run copi "${CSF_CRON_CSGET_SRC}" "${CSF_CRON_CSGET_DEST}"
        _csg_copy_status=$?

        if [ "${_csg_copy_status}" -eq 0 ]; then
            ok "    Successfully copied ${greenl}${CSF_CRON_CSGET_SRC}${greym} to ${greenl}${CSF_CRON_CSGET_DEST}${greym}"
        else
            error "    Failed to copy with status ${redl}${_csg_copy_status}${greym}"
        fi
    fi

    # #
    #   Set perms
    # #

    info "    Chmod ${bluel}0700${greym} on file ${bluel}${CSF_CRON_CSGET_DEST}${greym}"
    run chmod 700 "${CSF_CRON_CSGET_DEST}"

    info "    Chown ${bluel}${CSF_CHOWN_GENERAL}${greym} on file ${bluel}${CSF_CRON_CSGET_DEST}${greym}"
    run chown "${CSF_CHOWN_GENERAL}" "${CSF_CRON_CSGET_DEST}"

    # #
    #   Run CSGet cron once
    # #

    info "    Starting cron ${bluel}${CSF_CRON_CSGET_DEST}${greym}"
    run "${CSF_CRON_CSGET_DEST}" --nodaemon --response
    _csg_run_status=$?

    if [ "${_csg_run_status}" -eq 0 ]; then
        ok "    CSGET daemon ${greenl}${CSF_CRON_CSGET_DEST}${greym} successfully ran"
    else
        warn "    CSGET daemon ${yellowl}${CSF_CRON_CSGET_DEST}${greym} failed to run"
    fi

    # #
    #   CSGet log generated
    # #

    if [ -f "${CSF_CRON_CSGET_LOG}" ]; then
        ok "    CSGET daemon successfully generated log ${greenl}${CSF_CRON_CSGET_LOG}${greym}"
    else
        warn "    CSGET daemon did not generate log ${yellowl}${CSF_CRON_CSGET_LOG}${greym}"
    fi

    # #
    #   Cron › Every hour
    #   
    #   Cron starts CSGet at the top of every hour in UTC (eg: 22:00, 23:00).
    #   
    #   This is NOT the time that auto updates are installed. For that feature
    #   the user must set "AUTO_UPDATES_UTC". If set to 2230, CSGet starts at
    #   2230, csget starts at 22:00, waits 30 minutes, and then updates
    #   at 22:30.
    #   
    #   Cron uses local time of the server. Most TZ are a full hour
    #   from UTC, so minutes would be 0. Some are not and need minute 30
    #   to start at the top of the hour in UTC.
    # #

    _csg_min=$(date +%z | awk '{ m = substr( $0, 4, 2 ) + 0; if ( substr( $0, 1, 1 ) == "-" ) m = ( 60 - m ) % 60; print m }')
    _csg_line="${_csg_min:-0} * * * * root test -x ${CSF_CRON_CSGET_DEST} && ${CSF_CRON_CSGET_DEST} --cron"

    if grep -qxF "${_csg_line}" "${CSF_CRON_CSF_DEST}" 2>/dev/null; then
        info "    Update check already exists in ${bluel}${CSF_CRON_CSF_DEST}${greym}. Skip."
    elif [ "${argDryrun:-false}" = "true" ]; then
        debug "    Dryrun (skip): add update check to ${CSF_CRON_CSF_DEST}"
    else
        # #
        #   Missing file, or last line has no newline
        # #

        if [ ! -s "${CSF_CRON_CSF_DEST}" ]; then
            printf 'SHELL=/bin/sh\n' > "${CSF_CRON_CSF_DEST}"
        elif [ -n "$(tail -c 1 "${CSF_CRON_CSF_DEST}")" ]; then
            printf '\n' >> "${CSF_CRON_CSF_DEST}"
        fi

        run sed -i '/^[^#]*csget --cron/d' "${CSF_CRON_CSF_DEST}"

        if printf '%s\n' "${_csg_line}" >> "${CSF_CRON_CSF_DEST}"; then
            run chmod 644 "${CSF_CRON_CSF_DEST}"
            run chown "${CSF_CHOWN_GENERAL}" "${CSF_CRON_CSF_DEST}"
            ok "    Added update check to ${greenl}${CSF_CRON_CSF_DEST}${greym}"
        else
            warn "    Could not add update check to ${yellowl}${CSF_CRON_CSF_DEST}${greym}"
        fi
    fi

    unset _csg_copy_status _csg_run_status _csg_min _csg_line
}

# #
#   Installer › Migration › Automatic Run
#   
#   Run migration script for the selected installer.
#   
#   @usage      installer_auto_migration "${CSF_AUTO_CPANEL}"
#               installer_auto_migration "${CSF_AUTO_DIRECTADMIN}"
#               installer_auto_migration "${CSF_AUTO_CWP}"
#               installer_auto_migration "${CSF_AUTO_INTERWORX}"
#               installer_auto_migration "${CSF_AUTO_VESTA}"
#               installer_auto_migration "${CSF_AUTO_CYBERPANEL}"
#   
#   @params     migration_file  str     Migration script filename
# #

installer_auto_migration( )
{
    _am_file="${1:-}"

    prinp "${APP_NAME_SHORT:-CSF} > Auto Migrate Settings" \
           "Checks your original config file to see if you are missing settings that may be new and not added to your local csf.conf yet."

    if [ -z "${_am_file}" ]; then
        error "    FAILURE: Aborting install. Automatic settings migration requires a valid migration file to be specified"
        exit 1
    fi

    _am_path="${SCRIPT_DIR}/${_am_file}"

    if [ ! -f "${_am_path}" ]; then
        error "    File not found: ${redl}${_am_path}${greym}"
        exit 1
    else
        ok "    Success. Found auto migration script ${greenl}${bold}${_am_path}${end}"
    fi

    info "    Applying chmod ${bluel}0700${greym} to ${bluel}${_am_file}${greym}"
    run -l chmod -v 700 "${_am_path}"

    if [ "${argDryrun:-false}" != "true" ] && [ ! -x "${_am_path}" ]; then
        error "    File exists, but is not executable: ${redl}${_am_path}${greym}"
        exit 1
    fi

    info "    Running migration script ${bluel}${_am_file}${greym} with version ${bluel}${OLDVERSION:-0}${greym}"
    run -l "${_am_path}" "${OLDVERSION:-0}"

    unset   _am_file _am_path
}

# #
#   Installer › Webmin › Initialize
# #

installer_webmin( )
{
    if ! installer_webmin_run; then
        warn "    CSF is installed, but Webmin integration failed. See ${bluel}${INSTALL_LOG}${greym} for info"
        INSTALL_WEBMIN_FAILED=1
    fi

    return 0
}

# #
#   Installer › Webmin › Run
#   
#   Build tar out of local csf webmin integration source files:
#       ./csf/src/webmin => /usr/local/csf/csfwebmin.tgz
#   
#   Create tar symlink for legacy apps:
#       /usr/local/csf/csfwebmin.tgz => /etc/csf/csfwebmin.tgz
#   
#   Check if Webmin installed in one of two locations:
#       /usr/share/webmin
#       /usr/libexec/webmin
#   
#   Add 'csf' to 'root' user within Webmin acl file:
#       /etc/webmin/webmin.acl
#   
#   Return 1 on failure, installer_webmin() treats as non fatal.
#   
#   @params     void
#   @return     status          int     Completion status
#                                           0       integration completed or skipped
#                                           1       integration failed
# #

installer_webmin_run( )
{
    prinp "${APP_NAME_SHORT:-CSF} > Webmin Integration" \
           "Check the server for Webmin and install the CSF Webmin module."

    _wr_count=0
    _wr_temp=""
    _wr_proto="http"
    _wr_port=""
    _wr_already_registered=0
    _wr_access_host="${WEBMIN_ACCESS_HOST:-${SERVER_HOST}}"
    _wr_resolved_ip=""
    _wr_server_ip=""
    _wr_local_ips=""

    if [ ! -d "${CSF_WEBMIN_SRC}/csf" ]; then
        error "    Webmin source does not exist: ${redl}${CSF_WEBMIN_SRC}/csf${end}"
        return 1
    fi

    # #
    #   Create Webmin module tar
    #   
    #   Main webmin tar:        /usr/local/csf/csfwebmin.tgz
    #   Symlink (legacy):       /etc/csf/csfwebmin.tgz
    # #

    _wr_tar_opts=""
    if tar --version 2>/dev/null | grep -q 'GNU tar'; then
        _wr_tar_opts="--owner=0 --group=0 --numeric-owner"
    fi

    if ! run tar ${_wr_tar_opts} -czf "${CSF_WEBMIN_TARBALL}" -C "${CSF_WEBMIN_SRC}" ./csf; then
        error "    Failed to create tarball ${redl}${CSF_WEBMIN_TARBALL}${end}"
        return 1
    fi

    if [ "${argDryrun:-false}" != "true" ]; then
        if [ ! -f "${CSF_WEBMIN_TARBALL}" ]; then
            error "    Webmin tarball was not created"
            return 1
        fi

        ok "    Created tarball ${greenl}${CSF_WEBMIN_SRC} ${greym}=> ${greenl}${CSF_WEBMIN_TARBALL} ${greym}as manual fallback${end}"
    fi

    # #
    #   Create symlink to Webmin module tar:
    #       /etc/csf/csfwebmin.tgz => /usr/local/csf/csfwebmin.tgz
    #   
    #   Original webmin tarball remains in /usr/local/csf.
    # #

    if ! run ln -sf "${CSF_WEBMIN_TARBALL}" "${CSF_WEBMIN_SYMBOLIC}"; then
        error "    Failed to create ${redl}${CSF_WEBMIN_SYMBOLIC}${end}"
        return 1
    fi

    if [ "${argDryrun:-false}" != "true" ]; then
        if [ ! -L "${CSF_WEBMIN_SYMBOLIC}" ] || [ ! -f "${CSF_WEBMIN_SYMBOLIC}" ]; then
            error "    Webmin tarball symlink was not created"
            return 1
        fi

        ok "    Created symlink ${greenl}${CSF_WEBMIN_TARBALL} ${greym}=> ${greenl}${CSF_WEBMIN_SYMBOLIC}${end}"
    fi

    # #
    #   Copy Webmin (Debian)
    #   
    #   Check if Webmin is installed at:
    #       /usr/share/webmin
    #   
    #   Webmin found:
    #       Create CSF module dir:  /usr/share/webmin/csf
    #       Copy files:             webmin/csf => /usr/share/webmin/csf
    # #

    # /usr/share/webmin
    if [ -d "${CSF_WEBMIN_SHARE_HOME}" ]; then
        ok "    Location 1: Webmin install found in ${greenl}${CSF_WEBMIN_SHARE_HOME}${end}"
    
        if ! installer_webmin_updater "${CSF_WEBMIN_SRC}/csf" "${CSF_WEBMIN_SHARE_DEST}"; then
            error "    Location 1: Failed to install ${redl}${CSF_WEBMIN_SHARE_DEST}${end}"
            return 1
        fi

        _wr_count=$(( _wr_count + 1 ))

        if [ "${argDryrun:-false}" != "true" ]; then
            ok "    Location 1: CSF Webmin module installed to ${greenl}${CSF_WEBMIN_SHARE_DEST}${end}"
        fi
    else
        info "    Location 1: Webmin install not found in ${bluel}${CSF_WEBMIN_SHARE_HOME}${end}"
    fi

    # #
    #   Copy Webmin (RHEL)
    #   
    #   Check if Webmin installed at:
    #       /usr/libexec/webmin
    #   
    #   Webmin found:
    #       Create CSF module dir:  /usr/libexec/webmin/csf
    #       Copy files:             webmin/csf => /usr/libexec/webmin/csf
    # #

    # /usr/libexec/webmin
    if [ -d "${CSF_WEBMIN_LIBEXEC_HOME}" ]; then
        ok "    Location 2: Webmin install found in ${greenl}${CSF_WEBMIN_LIBEXEC_HOME}${end}"
    
        if ! installer_webmin_updater "${CSF_WEBMIN_SRC}/csf" "${CSF_WEBMIN_LIBEXEC_DEST}"; then
            error "    Location 2: Failed to install ${redl}${CSF_WEBMIN_LIBEXEC_DEST}${end}"
            return 1
        fi

        _wr_count=$(( _wr_count + 1 ))

        if [ "${argDryrun:-false}" != "true" ]; then
            ok "    Location 2: CSF Webmin module installed to ${greenl}${CSF_WEBMIN_LIBEXEC_DEST}${end}"
        fi
    else
        info "    Location 2: Webmin install not found in ${bluel}${CSF_WEBMIN_LIBEXEC_HOME}${end}"
    fi

    if [ "${_wr_count}" -eq 0 ]; then
        info "    Webmin was not detected; skipping Webmin module registration"

        return 0
    fi

    # #
    #   Register CSF Module in Webmin
    #   
    #   Check / add 'root' to Webmin's access file:
    #       '/etc/webmin/webmin.acl'
    #   
    #   Each user allowed access to CSF must be listed.
    #       'root: acl bind8 change-user cron firewall firewall6 firewalld xterm csf'
    # #

    if [ ! -f "${CSF_WEBMIN_FILE_ACL}" ]; then
        info "    Webmin ACL does not exist; skipping module registration"
        return 0
    fi

    if [ "${argDryrun:-false}" = "true" ]; then
        debug "    Dryrun (skip): update ${CSF_WEBMIN_FILE_ACL}"
        return 0
    fi

    # #
    #   Check if root account already has access to CSF module in webmin.
    #   
    #   @return     status          int     Webmin ACL access status
    #                                           0       'root' has access to 'csf' in acl
    #                                           1       'root' has no access to 'csf' in acl
    # #

    if awk -v user="${CSF_WEBMIN_ACL_USER}" -v module="${CSF_WEBMIN_ACL_MODULE}" '
        $1 == user ":" {
            for (f = 2; f <= NF; f++) {
                if ($f == module) {
                    found = 1
                }
            }
        }
        END {
            exit(found ? 0 : 1)
        }
    ' "${CSF_WEBMIN_FILE_ACL}"; then
        _wr_already_registered=1
        info "    User ${bluel}${CSF_WEBMIN_ACL_USER}${greym} already added to Webmin ACL ${bluel}${CSF_WEBMIN_FILE_ACL}${end}"
    else

        # #
        #   Create temp file next to Webmin ACL file.
        #   Used to update ACL with new user/perms to 'csf'
        # #

        if ! _wr_temp=$(mktemp "${CSF_WEBMIN_FILE_ACL}.XXXXXX"); then
            error "    Failed to create a temp Webmin ACL file"
            return 1
        fi

        # #
        #   Copy original acl file to temp file.
        #   Mainain ownership, perms, and timestamps.
        # #

        if ! cp -p "${CSF_WEBMIN_FILE_ACL}" "${_wr_temp}"; then
            error "    Failed to copy ${redl}${CSF_WEBMIN_FILE_ACL}${end}"
            rm -f "${_wr_temp}"
            return 1
        fi

        # #
        #   Build updated Webmin acl file
        # #

        if ! awk -v user="${CSF_WEBMIN_ACL_USER}" -v module="${CSF_WEBMIN_ACL_MODULE}" '
            BEGIN {
                found_user = 0
            }
            $1 == user ":" {
                found_user      = 1
                found_module    = 0

                for (f = 2; f <= NF; f++) {
                    if ( $f == module ) {
                        found_module = 1
                        break
                    }
                }

                if ( !found_module ) {
                    $0 = $0 " " module
                }
            }
            {
                print
            }
            END {
                if ( !found_user ) {
                    print user ": " module
                }
            }
        ' "${CSF_WEBMIN_FILE_ACL}" > "${_wr_temp}"; then
            error "    Failed to update the temp Webmin ACL file"
            rm -f "${_wr_temp}"

            return 1
        fi

        # #
        #   Replace original Webmin acl file only after updated
        #   temp file has been written
        # #

        if ! mv "${_wr_temp}" "${CSF_WEBMIN_FILE_ACL}"; then
            error "    Failed to update ${redl}${CSF_WEBMIN_FILE_ACL}${end}"
            rm -f "${_wr_temp}"

            return 1
        fi

        _wr_temp=""

        ok "    Added CSF Webmin module to ${greenl}${CSF_WEBMIN_FILE_ACL}${end}"
    fi

    # #
    #   Read Webmin protocol and port. Used to build info to
    #   show user.
    # #

    if [ -f "${CSF_WEBMIN_FILE_CONF}" ]; then
        if grep -qE '^[[:space:]]*ssl[[:space:]]*=[[:space:]]*1[[:space:]]*$' "${CSF_WEBMIN_FILE_CONF}"; then
            _wr_proto="https"
        fi

        _wr_port=$(awk -F= '
            /^[ \t]*port[ \t]*=/ {
                v = $2
                gsub(/[ \t\r]/, "", v)
                print v
                exit
            }
        ' "${CSF_WEBMIN_FILE_CONF}")
    fi

    # #
    #   Webmin Registration Status
    # #

    if [ "${_wr_already_registered}" -eq 1 ]; then
        label
        warn "    ${yellowd}Webmin has already registered the ${APP_NAME_SHORT:-CSF} module. Skipping registration.${end}"
        label
    else
        label
        ok "    ${greend}Webmin has successfully registered the ${APP_NAME_SHORT:-CSF} module.${end}"
        label
    fi

    # #
    #   Webmin Host
    #   
    #   Resolve server hostname, compare with ip4 addr assigned to
    #   the server.
    #   
    #   WEBMIN_ACCESS_HOST can be set before running CSF installer to
    #   use a specific public hostname or addr.
    # #

    if [ -z "${WEBMIN_ACCESS_HOST:-}" ]; then
        if command -v getent >/dev/null 2>&1; then
            _wr_resolved_ip=$(getent ahostsv4 "${SERVER_HOST}" 2>/dev/null | awk '$2 == "STREAM" { print $1; exit }')
        fi

        if command -v ip >/dev/null 2>&1; then
            _wr_local_ips=$(ip -o -4 addr show scope global 2>/dev/null | awk '{ split($4, address, "/"); print address[1] }')
            _wr_server_ip=$(ip -4 route get 1.1.1.1 2>/dev/null |
                awk '{
                    for (f = 1; f <= NF; f++) {
                        if ($f == "src") {
                            print $(f + 1)
                            exit
                        }
                    }
                }')
        fi

        if [ -z "${_wr_server_ip}" ]; then
            _wr_server_ip=$(printf '%s\n' "${_wr_local_ips}" | awk 'NF { print; exit }')
        fi

        _wr_hostname_matches=0

        for _wr_local_ip in ${_wr_local_ips}; do
            if [ "${_wr_resolved_ip}" = "${_wr_local_ip}" ]; then
                _wr_hostname_matches=1
                break
            fi
        done

        if [ "${_wr_hostname_matches}" -ne 1 ] && [ -n "${_wr_server_ip}" ]; then
            warn "    Webmin hostname does not resolve to this server. Access Webmin using the IP address instead:"
            label "         ${greym}Hostname ........  ${greenl}${SERVER_HOST}${end}"

            if [ -n "${_wr_resolved_ip}" ]; then
                label "         ${greym}Resolved IP .....  ${greenl}${_wr_resolved_ip}${end}"
            else
                label "         ${greym}Resolved IP .....  ${yellowl}[unavailable]${end}"
            fi

            label "         ${greym}Using IP ........  ${greenl}${_wr_server_ip}${end}"

            _wr_access_host="${_wr_server_ip}"
        fi
    fi

    label
    info "    To access ${APP_NAME_SHORT:-CSF} in Webmin, open your browser and go to one of the following addresses:"

    if [ -n "${_wr_port}" ]; then
        label "         ${greym}Network .........  ${greenl}${_wr_proto}://${_wr_access_host}:${_wr_port}/${end}"
        label "         ${greym}Server only .....  ${greenl}${_wr_proto}://127.0.0.1:${_wr_port}/${end}"
    else
        warn "    ${greym}Webmin port could not be read from ${orangel}${CSF_WEBMIN_FILE_CONF}${end}"
    fi

    label
    label "     ${greym}In the left-side menu of Webmin, navigate to:${end}"
    label "         ${yellowd}System${greym} > ${yellowd}${APP_NAME:-ConfigServer Security & Firewall}${end}"
    label
    label "     ${greym}You might see the following message if this is your first time: ${end}"
    label "         ${yellowd}csf updated to symlink webmin module to ${yellowl}/usr/local/csf/lib/webmin/csf/${yellowd}. Click here to continue${end}"
    label
    label "     ${greym}Click the hyperlink and you will be sent to the ${yellowd}${APP_NAME:-ConfigServer Security & Firewall}${greym} main page.${end}"

    unset   _wr_count _wr_temp \
            _wr_proto _wr_port _wr_tar_opts \
            _wr_already_registered _wr_access_host \
            _wr_resolved_ip _wr_server_ip _wr_local_ips \
            _wr_local_ip _wr_hostname_matches

    return 0
}

# #
#   Installer › Webmin › Updater
#   
#   Used to update Webmin's files, and replace any existing files 
#   within the module.
#   
#   Restore original module if update fails.
#   
#   @usage      if ! installer_webmin_updater "${CSF_WEBMIN_SRC}" "${CSF_USR}/lib/webmin"; then
#                   warn "    Could not replace ${yellowl}${CSF_USR}/lib/webmin${greym}; Webmin integration may be incomplete"
#                   INSTALL_WEBMIN_FAILED=1
#               fi
#   
#   @params     _wu_src         str     Webmin module src dir
#               _wu_dest        str     Webmin module dest dir
#   @return     status          int     Completion status
#                                           0       module replaced or dryrun skipped
#                                           1       failed
# #

installer_webmin_updater( )
{
    _wu_src="${1:-}"
    _wu_dest="${2:-}"
    _wu_parent="${_wu_dest%/*}"
    _wu_name="${_wu_dest##*/}"
    _wu_stage=""
    _wu_old=""

    if [ -z "${_wu_src}" ] || [ -z "${_wu_dest}" ] || [ -z "${_wu_parent}" ] || [ -z "${_wu_name}" ]; then
        error "    Webmin module updater requires a source and destination"
        return 1
    fi

    if [ ! -d "${_wu_src}" ]; then
        error "    Webmin module source does not exist: ${redl}${_wu_src}${end}"
        return 1
    fi

    if [ ! -d "${_wu_parent}" ]; then
        error "    Webmin module parent does not exist: ${redl}${_wu_parent}${end}"
        return 1
    fi

    if [ "${argDryrun:-false}" = "true" ]; then
        debug "    Dryrun (skip): update ${_wu_dest} from ${_wu_src}"
        return 0
    fi

    # #
    #   Create unique temp dir
    # #

    if ! _wu_stage=$(mktemp -d "${_wu_parent}/.${_wu_name}.new.XXXXXX"); then
        error "    Failed to create Webmin temp dir in ${redl}${_wu_parent}${end}"
        return 1
    fi

    _wu_old="${_wu_stage}.old"

    # #
    #   Copy entire module to temp dir.
    #   Set ownership and perms before replacing the old module.
    # #

    if ! run cp -a "${_wu_src}/." "${_wu_stage}/" ||
       ! run chown -hR "${CSF_CHOWN_GENERAL}" "${_wu_stage}" ||
       ! run chmod 755 "${_wu_stage}"; then
        error "    Failed to prepare Webmin module in ${redl}${_wu_stage}${end}"

        if ! run rm -rf "${_wu_stage}"; then
            warn "    Could not remove temp dir ${yellowl}${_wu_stage}${end}"
        fi

        return 1
    fi

    # #
    #   Move existing (installed) module out of the way.
    #   Move old module symlink without following target.
    # #

    if [ -e "${_wu_dest}" ] || [ -L "${_wu_dest}" ]; then
        if ! run mv -T "${_wu_dest}" "${_wu_old}"; then
            error "    Failed to move existing Webmin module ${redl}${_wu_dest}${end}"

            if ! run rm -rf "${_wu_stage}"; then
                warn "    Could not remove temp dir ${yellowl}${_wu_stage}${end}"
            fi

            return 1
        fi
    fi

    # #
    #   Move new module from temp dir to correct install path.
    #   If move fails, restore the old module. No changes made.
    # #

    if ! run mv -T "${_wu_stage}" "${_wu_dest}"; then
        error "    Failed to install the new Webmin module at ${redl}${_wu_dest}${end}"

        if [ -e "${_wu_old}" ] || [ -L "${_wu_old}" ]; then
            if [ -e "${_wu_dest}" ] || [ -L "${_wu_dest}" ]; then
                error "    Old Webmin module exists at ${redl}${_wu_old}${end}"
            elif run mv -T "${_wu_old}" "${_wu_dest}"; then
                warn "    Restored old Webmin module ${yellowl}${_wu_dest}${end}"
            else
                error "    Could not restore old module; still exists at ${redl}${_wu_old}${end}"
            fi
        fi

        if ! run rm -rf "${_wu_stage}"; then
            warn "    Could not remove temp dir ${yellowl}${_wu_stage}${end}"
        fi

        return 1
    fi

    # #
    #   Apply correct SELinux labels to installed Webmin module.
    #   
    #   Skip if SELinux or restorecon not available. Warn if
    #   relabeling fails (Webmin probably already installed).
    #   
    #   @note       To test SELinux, so I don't forget:
    #               Check if SELinux enabled:
    #                   getenforce
    #                   sestatus
    #   
    #               Enable permissive mode, do full relabel:
    #                   sudo sed -i 's/^SELINUX=.*/SELINUX=permissive/' /etc/selinux/config
    #                   sudo touch /.autorelabel
    #                   sudo reboot
    #   
    #               After reboot, verify mode:
    #                   getenforce
    #                       Expected: Permissive
    #   
    #               Preview Webmin module label:
    #                   sudo restorecon -Rnv /usr/share/webmin/csf /usr/libexec/webmin/csf
    #                       ( No output = current labels match policy)
    #   
    #               Apply Webmin module label:
    #                   sudo restorecon -Rv /usr/share/webmin/csf /usr/libexec/webmin/csf
    # #

    if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
        if command -v restorecon >/dev/null 2>&1; then
            if ! run restorecon -R "${_wu_dest}"; then
                warn "    Could not relabel Webmin module ${yellowl}${_wu_dest}${end}"
            fi
        else
            warn "    restorecon not found; skipping Webmin module labels"
        fi
    else
        info "    SELinux is not enabled; skipping Webmin module labels"
    fi

    # #
    #   Clean up previous module after replacement succeeds.
    #   Removing the old path never follows a legacy symlink.
    # #

    if [ -e "${_wu_old}" ] || [ -L "${_wu_old}" ]; then
        if ! run rm -rf "${_wu_old}"; then
            warn "    Could not remove old Webmin module ${yellowl}${_wu_old}${end}; remove it manually"
        else
            ok "    Removed old Webmin module ${greenl}${_wu_old}${end}"
        fi
    fi

    unset   _wu_src _wu_dest _wu_parent _wu_name _wu_stage _wu_old

    return 0
}

# #
#   Installer › Log Paths
#   
#   Detect available text system logs, set SYSLOG_LOG and IPTABLES_LOG
#   in /etc/csf/csf.conf:
#       ›   /var/log/syslog         Debian (rsyslog)
#       ›   /var/log/messages       RHEL (rsyslog)
#       ›   /dev/null               No supported syslog exists
#   
#   Opens /etc/csf/csf.conf, and updates:
#       SYSLOG_LOG      = "X"
#       IPTABLES_LOG    = "X"
#   
#   @params     void
#   @return     status          int     Completion status
#                                           0       log paths configured or skipped
#                                           1       cfg file missing or update failed
# #

installer_logs( )
{
    prinp "${APP_NAME_SHORT:-CSF} > Customize csf.config" \
           "Finds available text system log files. Updates SYSLOG_LOG and" \
           "IPTABLES_LOG in ${CSF_CONF}."

    _csl_path=""

    if [ ! -f "${CSF_CONF}" ]; then
        error "    Cannot configure log paths; file does not exist: ${redl}${CSF_CONF}${greym}"
        unset   _csl_path

        return 1
    fi

    ok "    Found CSF config file: ${greenl}${CSF_CONF}${greym}"

    if [ -f "/var/log/syslog" ]; then
        _csl_path="/var/log/syslog"
    elif [ -f "/var/log/messages" ]; then
        _csl_path="/var/log/messages"
    else
        _csl_path="/dev/null"
        warn "    No supported text system log was found; using ${yellowl}/dev/null${greym}"
    fi

    for _csl_key in SYSLOG_LOG IPTABLES_LOG; do
        if grep -qE "^[[:space:]]*${_csl_key}[[:space:]]*=" "${CSF_CONF}"; then
            if [ "${argDryrun:-false}" = "true" ]; then
                debug "    Dryrun (skip): update ${_csl_key} in ${CSF_CONF}"

                continue
            fi

            if ! run sed -i "s|^[[:space:]]*${_csl_key}[[:space:]]*=.*$|${_csl_key} = \"${_csl_path}\"|" "${CSF_CONF}"; then
                error "    Failed to update ${redl}${_csl_key}${greym} in ${redl}${CSF_CONF}${greym}"
                unset   _csl_path _csl_key

                return 1
            fi

            ok "    Updating ${greenl}${CSF_CONF}${greym} setting ${fuchsial}${_csl_key}=${white}\"${bluel}${_csl_path}${white}\"${greym}"
        else
            if [ "${argDryrun:-false}" = "true" ]; then
                debug "    Dryrun (skip): append ${_csl_key} to ${CSF_CONF}"

                continue
            fi

            if ! printf '%s = "%s"\n' "${_csl_key}" "${_csl_path}" >> "${CSF_CONF}"; then
                error "    Failed to append ${redl}${_csl_key}${greym} to ${redl}${CSF_CONF}${greym}"
                unset   _csl_path _csl_key

                return 1
            fi

            ok "    Appending ${greenl}${CSF_CONF}${greym} setting ${fuchsial}${_csl_key}=${white}\"${bluel}${_csl_path}${white}\"${greym}"
        fi
    done

    unset   _csl_path _csl_key

    return 0
}

# #
#   Installer › Service › Running
#   
#   Check if csf/lfd are currently running.
#   
#       csf     firewall rules loaded; chain LOCALINPUT exists
#       lfd     process in /var/run/lfd.pid is alive, and is lfd
#   
#   @usage      if installer_service_running "csf"; then
#               if installer_service_running "lfd"; then
#   
#   @params     service         str     csf, lfd
#   @return     status          int     Service status
#                                           0           running
#                                           1           not running
# #

installer_service_running( )
{
    case "${1:-}" in
        csf)
            _isr_iptables=$(sed -n 's/^[[:space:]]*IPTABLES[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "${CSF_CONF}" 2>/dev/null | head -n 1)
            [ -x "${_isr_iptables}" ] || _isr_iptables=$(command -v iptables 2>/dev/null || :)
            [ -n "${_isr_iptables}" ] || return 1

            # #
            #   Older versions of iptables don't support '-w'
            #       iptables -w (--wait):
            #           tells legacy iptables backend to wait for the
            #           xtables lock if another process holds it.
            # #

            "${_isr_iptables}" -w -n -L LOCALINPUT >/dev/null 2>&1 ||
                "${_isr_iptables}" -n -L LOCALINPUT >/dev/null 2>&1
            ;;
        lfd)
            _isr_pid=$(head -n 1 /var/run/lfd.pid 2>/dev/null | tr -cd '0-9')
            [ -n "${_isr_pid}" ] || return 1
            tr '\000' ' ' < "/proc/${_isr_pid}/cmdline" 2>/dev/null | grep -q 'lfd'
            ;;
        *)
            return 1
            ;;
    esac
}

# #
#   Installer › Restart
#   
#   Restart csf/lfd after a re-install. This ensures any new changes,
#   take affect immediately (such as lfd's web ui not updating).
#   
#   Only perform restart if csf/lfd was already running; don't start
#   any service the end-user has stopped, or hasn't enabled yet.
#   
#   Results saved to INSTALL_RESTART:
#       none        nothing was running, nothing restarted
#       testing     csf or lfd running, but TESTING is enabled
#       update      'csf -u' started the installer; it does the restart
#       dryrun      dryrun; nothing restarted
#       done        restarted, new version running
#       failed      restart failed
#   
#   Save names of services to INSTALL_RESTART_NAME
#   
#   @params     testing         str     Value of TESTING in /etc/csf/csf.conf
#   @return     status          int     Restart status
#                                           0           restarted or skipped
#                                           1           restart failed
# #

installer_restart( )
{
    _ir_testing="${1:-}"
    _ir_csf="false"
    _ir_lfd="false"
    _ir_pid_old=""
    _ir_pid_new=""
    _ir_status=0
    _ir_count=0
    _ir_file=""
    _ir_line=""

    INSTALL_RESTART="none"
    INSTALL_RESTART_NAME=""

    if [ ! -f "${CSF_CONF}" ] || [ -e "${CSF_ETC}/csf.disable" ]; then
        return 0
    fi

    # #
    #   Are we running already?
    # #

    installer_service_running "csf" && _ir_csf="true"
    installer_service_running "lfd" && _ir_lfd="true"

    # #
    #   '-ra'       restart csf + lfd
    #   '-sf'       restart csf only; '-r' can be handed off to lfd,
    #               which is not running.
    # #

    if [ "${_ir_csf}" = "true" ] && [ "${_ir_lfd}" = "true" ]; then
        INSTALL_RESTART_NAME="${APP_NAME_SERVICE_CSF:-CSF} and ${APP_NAME_SERVICE_LFD:-LFD}"
        set -- -ra
    elif [ "${_ir_csf}" = "true" ]; then
        INSTALL_RESTART_NAME="${APP_NAME_SERVICE_CSF:-CSF}"
        set -- -sf
    elif [ "${_ir_lfd}" = "true" ]; then
        INSTALL_RESTART_NAME="${APP_NAME_SERVICE_LFD:-LFD}"
        set -- --lfd restart
    else
        return 0
    fi

    if [ "${_ir_testing}" != "0" ]; then
        INSTALL_RESTART="testing"
        return 0
    fi

    if [ "${CSF_UPDATE:-0}" = "1" ]; then
        INSTALL_RESTART="update"
        return 0
    fi

    if [ "${argDryrun:-false}" = "true" ]; then
        debug "    Dryrun (skip): /usr/sbin/csf $*"
        INSTALL_RESTART="dryrun"
        return 0
    fi

    INSTALL_RESTART="failed"

    info "    Restarting ${bluel}${INSTALL_RESTART_NAME}${greym}; this may take a minute"

    if ! _ir_file=$(mktemp "${CSF_TMP_BASE}/csf-install-restart.XXXXXX"); then
        error "    Restart failed: unable to create temp output file"
        return 1
    fi

    _ir_pid_old=$(head -n 1 /var/run/lfd.pid 2>/dev/null | tr -cd '0-9')

    # #
    #   Firewall rules are too long; write to installer log only.
    #   
    #   Add /usr/local to PATH; csfpre.sh and csfpost.sh might need it?
    # #

    PATH="${PATH}:/usr/local/sbin:/usr/local/bin" /usr/sbin/csf "$@" > "${_ir_file}" 2>&1 < /dev/null || _ir_status=1

    installer_log_file "${_ir_file}" || :

    # #
    #   Make sure csf/lfd really did start.
    #   
    #   Lfd has to have a new process id; having the old one means that
    #   the old copy is still running. That's not good.
    # #

    if [ "${_ir_status}" -eq 0 ] && [ "${_ir_csf}" = "true" ]; then
        installer_service_running "csf" || _ir_status=1
    fi

    if [ "${_ir_status}" -eq 0 ] && [ "${_ir_lfd}" = "true" ]; then
        _ir_status=1

        while [ "${_ir_count}" -lt 15 ]; do
            _ir_pid_new=$(head -n 1 /var/run/lfd.pid 2>/dev/null | tr -cd '0-9')

            if [ "${_ir_pid_new}" != "${_ir_pid_old}" ] && installer_service_running "lfd"; then
                _ir_status=0
                break
            fi

            sleep 1
            _ir_count=$(( _ir_count + 1 ))
        done
    fi

    # #
    #   Show status reason from CSF
    # #

    if [ "${_ir_status}" -eq 0 ]; then
        INSTALL_RESTART="done"
    else
        error "    Failed to restart ${redl}${INSTALL_RESTART_NAME}${greym}"

        while IFS= read -r _ir_line; do
            label "         ${_ir_line}"
        done <<EOF
$(grep -iE 'error|warning|failed' "${_ir_file}" | tail -n 5)
EOF
    fi

    rm -f "${_ir_file}"
    set -- "${_ir_status}"

    unset   _ir_testing _ir_csf _ir_lfd _ir_pid_old _ir_pid_new \
            _ir_status _ir_count _ir_file _ir_line \
            _isr_iptables _isr_pid

    return "$1"
}

# #
#   Installer › Complete
#   
#   Print install status after CSF is installed.
#   Checks several factors of the install, including:
#       ›   If CSF setting 'UI' enabled in /etc/csf/csf.conf.
#       ›   CSF web ui username should not be:
#               'username'
#               'admin'
#               [EMPTY]
#       ›   CSF web ui password should not be:
#               'password'
#               'pass'
#               [EMPTY]
#       ›   If Webmin installed (and path).
#       ›   If CSF setting 'TESTING' enabled in /etc/csf/csf.conf
#   
#   @params     script          str     Installer script name
#               panel           str     Control panel name
#   @return     status          int     Completion status
#                                           0           output complete
#                                           1           output complete; Webmin integration failed
# #

installer_complete( )
{
    _ic_script="${1:-Unknown}"
    _ic_panel="${2:-Generic}"
    _ic_webmin="No"

    # #
    #   Header › Install Complete › Webmin Install Path
    #   
    #   Figure out if webmin was also installed; if so, show path.
    #   
    #   @test       Note:       Test webmin install status (failed)
    #               Command:    mv webmin/csf webmin/csf.test
    #                           sudo sh install.sh --dryrun; echo "exit code: $?"
    #                           mv webmin/csf.test webmin/csf
    #               Result:     Install Webmin: .. Failed (see lfd_install.log) 
    # #

    if [ "${INSTALL_WEBMIN_FAILED:-0}" = "1" ]; then
        _ic_webmin="Failed (see lfd_install.log)"
    elif [ -d "${CSF_WEBMIN_SHARE_DEST}" ] && [ -d "${CSF_WEBMIN_LIBEXEC_DEST}" ]; then
        _ic_webmin="Yes (${CSF_WEBMIN_SHARE_HOME}, ${CSF_WEBMIN_LIBEXEC_HOME})"
    elif [ -d "${CSF_WEBMIN_SHARE_DEST}" ]; then
        _ic_webmin="Yes (${CSF_WEBMIN_SHARE_HOME})"
    elif [ -d "${CSF_WEBMIN_LIBEXEC_DEST}" ]; then
        _ic_webmin="Yes (${CSF_WEBMIN_LIBEXEC_HOME})"
    fi

    # #
    #   Header › Install Complete › Print
    # #

    prinp "${APP_NAME_SHORT:-CSF} > Install Complete" \
           "This script has installed ${yellowl}${APP_NAME}${greym} on your server. \
If you experience issues, make note of any error messages, \
and report them to the developer on our official repo. \
${greyd}\n\n${greym}Install: ${greyd}.........${yellowl} ${_ic_panel}${greyd} \
${greyd}\n${greym}Install Script: ${greyd}..${yellowl} ${_ic_script}${greyd} \
${greyd}\n${greym}Install Source: ${greyd}..${yellowl} ${SCRIPT_DIR}${greyd} \
${greyd}\n${greym}Install Logs: ${greyd}....${yellowl} ${INSTALL_LOG}${greyd} \
${greyd}\n${greym}Install Version: ${greyd}.${yellowl} v${APP_VERSION}${greyd} \
${greyd}\n${greym}Install Webmin: ${greyd}..${yellowl} ${_ic_webmin}${greyd} \
${greyd}\n${greym}Distro: ${greyd}..........${yellowl} $(server_distro)${greyd} \
${greyd}\n${greym}Kernel: ${greyd}..........${yellowl} $(server_kernel)${greyd} \
${greyd}\n${greym}Docs: ${greyd}............${yellowl} ${APP_LINK_DOCS:-https://docs.configserver.dev}${greyd}"

    info "    ${white}If you are a ${magental}${bold}SPONSOR${end}${white} with a license key, set the following line in your config ${bluel}${CSF_CONF}${end}:"
    label "         ${yellowd}SPONSOR_LICENSE ${white}= ${bluel}\"XXXXXX-XXXX-XXXX-XXXXXX\"${end}"

    # #
    #   Found file '/etc/csf/csf.conf'
    # #

    if [ -f "${CSF_CONF}" ]; then
        _ic_testing_value=$(grep '^[[:space:]]*TESTING[[:space:]]*=' "${CSF_CONF}" | awk -F= '{gsub(/ /,"",$2); print $2}' | tr -d '"')
        _ic_webui_creds=$(csf_config_get)

        # #
        #   CSF Web Interface Enabled
        #   
        #   Found UI = "1" in '/etc/csf/csf.conf'
        # #

        if [ -n "${_ic_webui_creds}" ]; then
            _ic_webui_addr=""
            _ic_webui_user=""
            _ic_webui_pass=""

            {
                IFS= read -r _ic_webui_addr || :
                IFS= read -r _ic_webui_user || :
                IFS= read -r _ic_webui_pass || :
            } <<EOF
${_ic_webui_creds}
EOF

            # #
            #   CSF itself will disallow certain usernames and 
            #   passwords that could be easily guessed.
            #   
            #   Provide a few of the forbidden values here, so the
            #   user at least knows that something is not set up right.
            # #

            _ic_webui_user_fail="false"
            _ic_webui_pass_fail="false"

            case "${_ic_webui_user}" in
                "")
                    _ic_webui_user_fail="empty"
                    ;;
                username|admin)
                    _ic_webui_user_fail="default"
                    ;;
            esac

            case "${_ic_webui_pass}" in
                "")
                    _ic_webui_pass_fail="empty"
                    ;;
                password|pass)
                    _ic_webui_pass_fail="default"
                    ;;
            esac

            ok "    ${greenl}${_icoCheckmark}${white} ${yellowd}${bold}UI${end}${white}: ${greenl}${APP_NAME_SHORT:-CSF} web interface is currently enabled ${greenl}${bold}[${LOG_TAG_STATUS_OK}]${end}"
            label "         ${white}Status ..........  ${greenl}${_icoCheckmark}${white} ${greenl}enabled${end}"
            label "         ${white}Address..........  ${yellowd}http://${_ic_webui_addr}${end}"

            # #
            #   Print 'UI_USER' from '/etc/csf/csf.conf';
            #   Or print [EMPTY]
            # #

            case "${_ic_webui_user_fail}" in
                empty)
                    label "         ${white}Username ......... ${redl}[EMPTY] [FAIL]${end}"
                    ;;
                default)
                    label "         ${white}Username ......... ${yellowd}${_ic_webui_user}${end} ${redl}[FAIL]${end}"
                    ;;
                *)
                    label "         ${white}Username ......... ${yellowd}${_ic_webui_user}${end}"
                    ;;
            esac

            # #
            #   Print 'UI_PASS' from '/etc/csf/csf.conf';
            #   Or print [EMPTY].
            # #

            case "${_ic_webui_pass_fail}" in
                empty)
                    label "         ${white}Password ......... ${redl}[EMPTY] [FAIL]${end}"
                    ;;
                default)
                    label --no-log "         ${white}Password ......... ${yellowd}${_ic_webui_pass}${end} ${redl}[FAIL]${end}"
                    ;;
                *)
                    label --no-log "         ${white}Password ......... ${yellowd}${_ic_webui_pass}${end}"
                    ;;
            esac

            print "    "

            # #
            #   UI_USER: Cannot be blank '', 'username', or 'admin'
            # #

            if [ "${_ic_webui_user_fail}" != "false" ]; then
                case "${_ic_webui_user_fail}" in
                    empty)
                        error "    ${white}${APP_NAME_SHORT:-CSF} web interface setting ${redl}${bold}UI_USER${end}${white} is ${redl}${bold}EMPTY${end}"
                        label "     ${greym}Set ${yellowd}${bold}UI_USER${end}${greym} in ${bluel}${CSF_CONF}${greym} before using the web interface.${end}"
                        label
                        ;;

                    default)
                        error "    ${white}${APP_NAME_SHORT:-CSF} web interface setting ${redl}${bold}UI_USER${end}${white} has insecure default value ${redl}${bold}'${_ic_webui_user}'${end}"
                        label "     ${greym}You MUST change ${yellowd}${bold}UI_USER${end}${greym} in ${bluel}${CSF_CONF}${greym} before using the web interface.${end}"
                        label
                        ;;
                esac
            fi

            # #
            #   UI_PASS: Cannot be blank '', 'password', 'pass'
            # #

            if [ "${_ic_webui_pass_fail}" != "false" ]; then
                case "${_ic_webui_pass_fail}" in
                    empty)
                        error "    ${greym}${APP_NAME_SHORT:-CSF} web interface setting ${redl}${bold}UI_PASS${end}${greym} is ${redl}${bold}EMPTY${end}"
                        label "     ${greym}Set ${yellowd}${bold}UI_PASS${end}${greym} in ${bluel}${CSF_CONF}${greym} before using the web interface.${end}"
                        label
                        ;;
                    
                    default)
                        error "    ${greym}${APP_NAME_SHORT:-CSF} web interface setting ${redl}${bold}UI_PASS${end}${greym} has insecure default value ${redl}${bold}'${_ic_webui_pass}'${end}"
                        label "     ${greym}You MUST change ${yellowd}${bold}UI_PASS${end}${greym} in ${bluel}${CSF_CONF}${greym} before using the web interface.${end}"
                        label
                        ;;
                esac
            fi

        # #
        #   CSF Web Interface Disabled
        #   
        #   Found UI = "0" in '/etc/csf/csf.conf'
        # #

        else
            warn "    ${white}${APP_NAME_SHORT:-CSF} web interface is currently disabled, and will not be accessible.${end}"
            label "     ${white}Set ${yellowd}${bold}UI = \"1\" ${end}${white} in ${bluel}${CSF_CONF}${white}, and then restart ${APP_NAME_SERVICE_CSF:-CSF}/${APP_NAME_SERVICE_LFD:-LFD}:${end}"
            label "        ${yellowd}sudo csf -ra${end}"
            label
        fi

    # #
    #   Could not find file '/etc/csf/csf.conf'
    # #

    else
        print "    ${redl}${_icoXmark} Error! cannot locate your ${APP_NAME_SHORT:-CSF} config file.${end}"
        print "    "
        print "    ${white}After adding a ${bluel}${CSF_CONF}${white} config file, restart all ${APP_NAME_SHORT:-CSF}${end}"
        print "    ${white}services for changes to apply${end}"
        print "        ${yellowd}sudo csf -ra${end}"
    fi

    # #
    #   Install Restart and Finish
    #   
    #   Restart CSF/LFD if they were running prior to re-install.
    #   
    #   The lack of this one damn feature has cost me hours of
    #       "Why didn't that take affect?".
    #   
    #   Then give the user the final instructions and info about the 
    #   CSF install.
    # #

    installer_restart "${_ic_testing_value:-}" || :

    # #
    #   If csf failed to start, file '/etc/csf/csf.error' exists, and csf
    #   refuses to run 'csf -ra'.
    #   
    #   'csf -r' still allowed, but only restarts csf; so lfd has to be
    #   restarted on its own.
    # #

    _ic_start_cmd="sudo csf -ra"
    [ -e "${CSF_ETC}/csf.error" ] && _ic_start_cmd="sudo csf -r && sudo csf --lfd restart"

    case "${INSTALL_RESTART}" in

        # #
        #   Re-install; services restarted, nothing exploded.
        # #

        done)
            ok "    ${white}Restarted ${greenl}${bold}${INSTALL_RESTART_NAME}${end}${white}; version ${greenl}${APP_VERSION}${white} is now running${end}"
            print
            ;;

        # #
        #   Re-install; services can't be restarted, houston we have a problem.
        # #

        failed)
            label "     ${white}New version is installed, but may not be running yet. Fix the error, then run:${end}"
            label "         ${yellowd}${_ic_start_cmd}${end}"
            label "     ${white}Full output: ${bluel}${INSTALL_LOG}${end}"
            print
            ;;

        # #
        #   Started by 'csf -u', restart services
        # #

        update)
            info "    ${white}Installed; ${bluel}${INSTALL_RESTART_NAME}${white} will be restarted by the updater${end}"
            print
            ;;

        dryrun)
            info "    ${white}Dryrun; ${bluel}${INSTALL_RESTART_NAME}${white} would be restarted${end}"
            print
            ;;

        # #
        #   New install, or services are stopped
        # #

        *)
            if [ "${INSTALL_RESTART}" = "testing" ]; then
                warn "    ${white}Did ${yellowl}${bold}NOT restart${end}${white} ${INSTALL_RESTART_NAME}; testing mode is enabled${end}"
                label "     ${white}The old version is still running. To use the new version:${end}"
            else
                warn "    ${white}${APP_NAME_SHORT:-CSF} and ${APP_NAME_SERVICE_LFD:-LFD} are installed, but are ${yellowl}${bold}NOT running${end}${white} yet${end}"
                label "     ${white}Both services are ${greenl}${bold}enabled${end}${white} at boot. To start them now:${end}"
            fi

            if [ -f "${CSF_CONF:-/etc/csf/csf.conf}" ]; then
                label "         ${greyl}1. ${white}Review settings in ${bluel}${CSF_CONF}${white}; make sure your SSH port is added to ${yellowd}TCP_IN${end}"
                if [ "${_ic_testing_value}" != "0" ]; then
                    label "         ${greyl}2. ${white}Disable testing mode:${end}"
                    label "            ${yellowm}Before you start ${APP_NAME_SHORT:-CSF}; the setting must be ${redl}${bold}DISABLED${end}${yellowm}.${end}"
                    label "            ${yellowm}${APP_NAME_SERVICE_LFD:-LFD} service will not start if left enabled.${end}"
                    label "            ${yellowm}Disable by opening file ${bluel}${CSF_CONF}${yellowm} and set:${end}"
                    label "                ${yellowd}TESTING ${white}= ${bluel}\"0\"${end}"
                else
                    label "         ${strike}${greyd}2. ${greyd}Disable testing mode: ${yellowd}TESTING ${greyd}= ${bluel}\"0\"${end}"
                fi
            else
                label "         ${greyl}1. ${white}Create the missing config file ${bluel}${CSF_CONF}${end}"
                label "         ${greyl}2. ${white}Add your SSH port to ${yellowd}TCP_IN${end}${white} and set ${yellowd}TESTING ${white}= ${bluel}\"0\"${end}"
            fi

            label "         ${greyl}3. ${white}Start the services: ${yellowd}${_ic_start_cmd}${end}"
            print
            ;;
    esac

    label
    label

    unset   _ic_testing_value _ic_webui_creds \
            _ic_webui_addr _ic_webui_user _ic_webui_pass \
            _ic_webui_user_fail _ic_webui_pass_fail \
            _ic_script _ic_panel _ic_webmin _ic_start_cmd

    return "${INSTALL_WEBMIN_FAILED:-0}"
}
