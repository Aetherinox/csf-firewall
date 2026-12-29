#!/bin/sh
# #
#   @app                ConfigServer Security & Firewall (CSF)
#                       Login Failure Daemon (LFD)
#   @website            https://configserver.dev
#   @docs               https://docs.configserver.dev
#   @download           https://download.configserver.dev
#   @repo               https://github.com/Aetherinox/csf-firewall
#   @copyright          Copyright (C) 2025-2027 Aetherinox
#                       Copyright (C) 2006-2025 Jonathan Michaelson
#                       Copyright (C) 2006-2025 Way to the Web Ltd.
#   @license            GPLv3
#   @updated            12.28.2026
#   @file               csfpost.sh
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
#   Script looks in the folder /usr/local/include/csf/post.d; loads
#   any scripts in there.
#   
#   -   pre.d       ran BEFORE CSF imports its own firewall rules
#                   into iptables.
#   -   post.d      ran AFTER CSF imports its own firewall rules
#                   into iptables.
#   
#   -   Loader script paths:
#           /usr/local/csf/bin/csfpre.sh
#           /usr/local/csf/bin/csfpost.sh
#   
#   -   Add loader scripts to:
#           /usr/local/include/csf/pre.d/
#           /usr/local/include/csf/post.d/
# #

name_csfd="post.d"
path_csfd="/usr/local/include/csf/${name_csfd}"
loaded_i=0
CSF_TMP_BASE="/tmp"

# #
#   define › app
# #

app_name="CSF › Post.d Loader"                                          # name of app
app_desc="Loads custom scripts into CSF after adding iptable rules."
app_ver="16.05"                                                         # current script version
app_repo="Aetherinox/csf-firewall"                                      # repository
app_repo_branch="main"                                                  # repository branch

# #
#   define › app
# #

app_file_this=$(basename "$0")                                          #  csfpost.sh       (with ext)
app_file_bin="${app_file_this%.*}"                                      #  csfpost          (without ext)

# #
#   define › folders
# #

app_dir_this="$(cd "$(dirname "$0")" >/dev/null 2>&1 && pwd)"           # path where script was last found in
app_dir_this_usr="${PWD}"                                               # the path where script is called from

# #
#   Declare › Icons
# #

_icoCheckmark='✔'  # ✔ $'\u2714'
_icoXmark='✗'      # ❌ $'\u274C'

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
#   Declare › Colors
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
#   Declare › Log Tag Width
#   
#   LOG_TAG_WIDTH       Visible width for status tag col
#   LOG_LABEL_WIDTH     Visible width of empty col for label( )
# #

LOG_TAG_WIDTH=17
LOG_LABEL_WIDTH=16

# #
#   Declare › Colors › Off
# #

_log_lead="${end}$(printf '\r')"

if [ -n "${NO_COLOR:-}" ] || [ -z "${CSF_COLOR-1}" ]; then
    for _clr in \
        end bold dim uline blink strike white black greyl greym greyd \
        redl redm redd bluel bluem blued fucsial fucsiam fucsiad \
        magental magentad orangel orangem oranged yellowl yellowm \
        yellowd greenl greenm greend navy olive peach cyan bgEnd fgEnd \
        bgVerbose bgDebug bgInfo bgOk bgWarn bgDanger bgError
    do
        eval "${_clr}=''"
    done

    unset _clr
    _log_lead=$(printf '\r')
fi

# #
#   Logging › Installer Log
#   
#   Empty wrappers; these come from global.sh
# #

installer_log_write( )  { return 0; }
installer_log_file( )   { return 0; }

# #
#   Logging › Print
#   
#   Print plain line of text; no tag.
# #

print( )
{
    printf '%s\n' "${greym}${1:-}${end}"
}

# #
#   Logging › Debug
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
#   Logging › Debug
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
#   Logging › Verbose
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
#   Logging › Misc
#   
#   Print msg with status tag; write to installer log.
#   None of these below require --debug or --verbose.
#   
#       info    INFO    General info
#       ok      PASS    Step successful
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
#   Logging › Label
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
#   Logging › Log Wrapper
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
#   Truncate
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
#   Print › Line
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
#   Print › Box › Paragraph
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
#   Define › Logging › Verbose
# #

log()
{
    case "${argVerbose:-0}" in
        1|true|TRUE|yes|YES)
            verbose "$@"
            ;;
    esac
}

# #
#   Check › Sudo
#   
#   Check if user ran script using sudo perms.
#   
#   @usage      sh csfpost.sh           Fail
#               sudo sh csfpost.sh      Pass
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
#   Run Command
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
    #       exit immediately.
    # #

    if [ "${_r_sof}" = "true" ]; then
        error "    Installation aborted; command failed with exit status ${_r_status}: $*"
        exit "${_r_status}"
    fi

    warn "    Command threw warning ${_r_status}: $*"

    return "${_r_status}"
}

# #
#   Start Script
# #

info "    Script ${bluel}${app_dir_this}/$app_file_this${greym} loading ${bluel}${name_csfd}${greym} initialization scripts in folder ${bluel}${path_csfd}${end}"

# #
#   Load Scripts in folder
# #

if [ -d "$path_csfd" ]; then
    for i in "$path_csfd"/*.sh; do
        [ -e "$i" ] || continue     # skip if no files match
        [ -f "$i" ] || continue     # only regular files
        [ -r "$i" ] || continue     # must be readable

        script_name="${i##*/}"

        . "$i"
        loaded_i=$((loaded_i + 1))
        ok "    Loaded ${name_csfd} script: ${greenl}${script_name}${end}"
    done
    unset i
fi

# #
#   Finished loading
# #

ok "    Loaded ${greenl}${loaded_i}${greym} ${bluel}${name_csfd}${greym} init scripts${end}"