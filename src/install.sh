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
#   @updated            11.29.2026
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
#   Install › About
#   
#   Main installer script, when a user installs CSF, this is the first
#   script they should run.
#   
#   This script will determine the user's control panel (if any), and
#   run the sub-installer script.
#   
#   Subscripts:
#       Generic (no panel)          install.sh => install.generic.sh
#       cPanel                      install.sh => install.cpanel.sh
#       DirectAdmin                 install.sh => install.directadmin.sh
#       Interworx                   install.sh => install.interworx.sh
#       Control Web Panel (CWP)     install.sh => install.cwp.sh
#       VetaCP                      install.sh => install.vesta.sh
#       CyberPanel                  install.sh => install.cyberpanel.sh
#   
#   @usage      sh install.sh
#                   Normal install
#   
#               sh install.sh --dryrun
#                   Simulates install, no changes made to system
#   
#               sh install.sh --verbose
#                   Normal install with detailed logging
#   
#               sh install.sh --logs-local
#                   Normal install, lfd_install.log saved to ./src/lfd_install.log
#   
#               sh install.sh --detect
#                   No install, prints which installer script would run if 
#                   installing CSF.
#   
#               sh install.sh --help
#                   No install, prints help menu.
# #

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
#   Allow for execution from different relative dirs
# #

case $0 in
    /*) script="$0" ;;                       # Absolute path
    *)  script="$(pwd)/$0" ;;                # Relative path
esac

# #
#   Find script dir
# #

script_dir=$(dirname "${script}")

# #
#   Declare › Args
# #

argDebug="false"                # dev / debug mode, extra functionality
argDryrun="false"               # runs logic but doesn't actually install or modify files; no changes
argVerbose="false"              # returns detailed logs if option specified
argDetect="false"               # returns installer name + desc that would have ran, exits; no changes
argLegacy="false"               # certain actions will work how pre CSF v15.01 did 
argLogsLocal="false"            # stores lfd_install.log in the installer dir.
                                #       true        logs saved to ./src/lfd_install.log
                                #       false       logs saved to /var/log/lfd_install.log

# #
#   Include global
# #

. "${script_dir}/global.sh" ||
{
    echo "    Error: cannot source ${script_dir}/global.sh. Aborting." >&2
    exit 1
}

# #
#   Change working dir
# #

cd "${script_dir}" || exit 1

# #
#   Func › Usage Menu
# #

opt_usage( )
{
    echo
    printf "  ${bluel}${APP_NAME}${end}\n" 1>&2
    printf "  ${greym}${APP_DESC}${end}\n" 1>&2
    printf "  ${greyd}version:${end} ${greyd}$APP_VERSION${end}\n" 1>&2
    printf "  ${magental}${app_file_this}${end} ${greyd}[ ${greym}--detect${greyd} | ${greym}--dryrun${greyd} | ${greym}--verbose${greyd} | ${greym}--logs-local${greyd} | ${greym}--version${greyd} | ${greym}--help ${greyd}]${end}" 1>&2
    echo
    echo
    printf '   %-5s %-40s\n' "${greyd}Syntax:${end}" "" 1>&2
    printf '   %-5s %-30s %-40s\n' "    " "${greyd}Command${end}           " "${magental}${app_file_this}${greyd} [ ${greym}--option ${greyd}[ ${yellowd}arg${greyd} ]${greyd} ]${end}" 1>&2
    printf '   %-5s %-30s %-40s\n' "    " "${greyd}Options${end}           " "${magental}${app_file_this}${greyd} [ ${greym}-h${greyd} | ${greym}--help${greyd} ]${end}" 1>&2
    printf '   %-5s %-30s %-40s\n' "    " "    ${greym}-A${end}            " "   ${white}required" 1>&2
    printf '   %-5s %-30s %-40s\n' "    " "    ${greym}-A...${end}         " "   ${white}required; multiple can be specified" 1>&2
    printf '   %-5s %-30s %-40s\n' "    " "    ${greym}[ -A ]${end}        " "   ${white}optional" 1>&2
    printf '   %-5s %-30s %-40s\n' "    " "    ${greym}[ -A... ]${end}     " "   ${white}optional; multiple can be specified" 1>&2
    printf '   %-5s %-30s %-40s\n' "    " "    ${greym}{ -A | -B }${end}   " "   ${white}one or the other; do not use both" 1>&2
    printf '   %-5s %-30s %-40s\n' "    " "${greyd}Examples${end}          " "${magental}${app_file_this}${end} ${greym}--detect${yellowd} ${end}" 1>&2
    printf '   %-5s %-30s %-40s\n' "    " "${greyd}${end}                  " "${magental}${app_file_this}${end} ${greym}--dryrun${yellowd} ${end}" 1>&2
    printf '   %-5s %-30s %-40s\n' "    " "${greyd}${end}                  " "${magental}${app_file_this}${end} ${greym}--logs-local${yellowd} ${end}" 1>&2
    printf '   %-5s %-30s %-40s\n' "    " "${greyd}${end}                  " "${magental}${app_file_this}${end} ${greym}--version${yellowd} ${end}" 1>&2
    printf '   %-5s %-30s %-40s\n' "    " "${greyd}${end}                  " "${magental}${app_file_this}${end} ${greym}--help${greyd} | ${greym}-h${greyd} | ${greym}?${greyd} | ${greym}/?${end}" 1>&2
    echo
    printf '   %-5s %-40s\n' "${greyd}Flags:${end}" "" 1>&2
    printf '   %-5s %-81s %-40s\n' "    " "${blued}-D${greyd},${blued}  --detect ${yellowd}${end}                   " "no install; shows installer script that will run. ${navy}<default> ${peach}${argDetect:-"disabled"} ${end}" 1>&2
    printf '   %-5s %-81s %-40s\n' "    " "${blued}-d${greyd},${blued}  --dryrun ${yellowd}${end}                   " "simulate install; does not install csf ${navy}<default> ${peach}${argDryrun:-"disabled"} ${end}" 1>&2
    printf '   %-5s %-81s %-40s\n' "    " "${blued}-L${greyd},${blued}  --logs-local ${yellowd}${end}               " "normal install; stores lfd_install.log to src install directory ${navy}<default> ${peach}${argLogsLocal:-"disabled"} ${end}" 1>&2
    printf '   %-5s %-81s %-40s\n' "    " "${blued}${greyd}${blued}${yellowd}${end}                                 " "     ${yellowd}true${greym}:     Install log stored in: ${greenl}${INSTALL_LOG_LOCAL:-"disabled"} ${end}" 1>&2
    printf '   %-5s %-81s %-40s\n' "    " "${blued}${greyd}${blued}${yellowd}${end}                                 " "     ${yellowd}false${greym}:    Install log stored in: ${greenl}${INSTALL_LOG_SYSTEM:-"disabled"} ${end}" 1>&2
    printf '   %-5s %-81s %-40s\n' "    " "${blued}-x${greyd},${blued}  --debug ${yellowd}${end}                    " "normal install; prints debug logs ${navy}<default> ${peach}${argDebug:-"disabled"} ${end}" 1>&2
    printf '   %-5s %-81s %-40s\n' "    " "${blued}-V${greyd},${blued}  --verbose ${yellowd}${end}                  " "normal install; prints verbose debug logs ${navy}<default> ${peach}${argVerbose:-"disabled"} ${end}" 1>&2
    printf '   %-5s %-81s %-40s\n' "    " "${blued}-v${greyd},${blued}  --version ${yellowd}${end}                  " "show version of this tool ${navy}<current> ${peach}${APP_VERSION:-"unknown"} ${end}" 1>&2
    printf '   %-5s %-81s %-40s\n' "    " "${blued}-h${greyd},${blued}  --help ${yellowd}${end}                     " "show this help menu ${end}" 1>&2
    echo
    echo
}

# #
#   Args › Parse
# #

while [ "$#" -gt 0 ]; do
    _arg_name="$1"
    _arg_value="true"

    # #
    #   Args › Normalize Bool Value
    #   
    #   Accept words like 'yes', 'true', 'no' as values for each
    #   bool option.
    #   
    #       true        1, true, TRUE, yes, YES, y, Y, on, ON
    #       false       0, false, FALSE, no, NO, n, N, off, OFF
    #   
    #   @eg     sudo sh install.sh --verbose                enable verbose
    #           sudo sh install.sh --verbose=yes            enable verbose
    #           sudo sh install.sh --verbose=false          disable verbose
    #           sudo sh install.sh -V=0                     disable verbose
    # #

    case "$1" in
        -x=*|--debug=*|--dev=*|\
        -d=*|--dryrun=*|--dry-run=*|\
        -V=*|--verbose=*|\
        -D=*|--detect=*|\
        -l=*|--legacy=*|\
        -L=*|--logs-local=*)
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
                    print
                    error "    Invalid bool value '${_arg_value}' for ${_arg_name}. Aborting."
                    print
                    exit 1
                    ;;
            esac
            ;;
    esac

    # #
    #   Args › Process
    # #

    case "${_arg_name}" in
        -x|--debug|--dev)
            argDebug="${_arg_value}"
            ;;

        -d|--dryrun|--dry-run)
            argDryrun="${_arg_value}"
            ;;

        -V|--verbose)
            argVerbose="${_arg_value}"
            ;;

        -D|--detect)
            argDetect="${_arg_value}"
            ;;

        -l|--legacy)
            argLegacy="${_arg_value}"
            ;;

        -L|--logs-local)
            argLogsLocal="${_arg_value}"

            if [ "${argLogsLocal}" = "true" ]; then
                INSTALL_LOG="${INSTALL_LOG_LOCAL}"
            else
                INSTALL_LOG="${INSTALL_LOG_SYSTEM}"
            fi
            ;;

        -v|--ver|--version)
            print
            print "    ${blued}${bold}${APP_NAME}${end} - v${APP_VERSION} "
            print "    ${greenl}${bold}${APP_REPO} "
            print
            exit 0
            ;;

        -h|--help|\?|/\?)
            opt_usage
            exit 0
            ;;

        *)
            print
            error "    ❌ Unknown flag ${redl}$1${greym}. Aborting."
            print
            exit 1
            ;;
    esac
    shift
done

# #
#   Export
# #

export argDebug argDryrun argVerbose argDetect argLegacy argLogsLocal

# #
#   Require Root
# #

if [ "${argDetect}" != "true" ]; then
    check_sudo
fi

# #
#   Runs the requested installer
#   
#   @param  _script         Install script to run
#           _desc           Brief description for the user
#   
#   @usage  run_installer "install.cpanel.sh" "csf cPanel installer"
# #

run_installer( )
{
    _script="$1"
    _desc="$2"

    # #
    #   Dev Mode / Debug
    # #

    if [ "${argDebug}" = "true" ]; then
        ok "    Debug / Dev flag specified${greym} "
    fi

    # #
    #   Dryrun; or run chosen installer script
    # #

    if [ "${argDryrun}" = "true" ]; then
        ok "    Dryrun flag specified; will run in simulation mode for installer ${greenl}${script_dir}/${_script}${greym} "
    fi

    # #
    #   Detect; but do not run
    # #

    if [ "${argDetect}" = "true" ]; then
        print
        ok "    Detected Installer: ${greenl}${script_dir}/${_script}${greym} (${_desc}) "
        print
        exit 0
    fi

    # #
    #   Verbose; detailed logging
    # #

    if [ "${argVerbose}" = "true" ]; then
        ok "    Verbose flag specified; detailed logs enabled${greym} "
    fi

    print
    print "   ${greyd}# #"
    print "   ${greyd}#  ${bluel}${APP_NAME} › Installer${end}" 1>&2
    print "   ${greyd}#  ${greyd}version:${end} ${greyd}$APP_VERSION${end}" 1>&2
    print "   ${greyd}# #"
    print
    ok "    Starting installer ${greenl}${_desc}${greym} › ${greenl}${_script}"
    print

    /bin/sh "${script_dir}/${_script}" "${_script}" "${_desc}"
}

# #
#   Define which installation script to run
# #

if [ -e "/usr/local/cpanel/version" ]; then
    run_installer "install.cpanel.sh" "cPanel"
elif [ -e "/usr/local/directadmin/directadmin" ]; then
    run_installer "install.directadmin.sh" "DirectAdmin"
elif [ -e "/usr/local/interworx" ]; then
    run_installer "install.interworx.sh" "InterWorx"
elif [ -e "/usr/local/cwpsrv" ]; then
    run_installer "install.cwp.sh" "Control Web Panel (CWP)"
elif [ -e "/usr/local/vesta" ]; then
    run_installer "install.vesta.sh" "VestaCP"
elif [ -e "/usr/local/CyberCP" ]; then
    run_installer "install.cyberpanel.sh" "CyberPanel"
else
    run_installer "install.generic.sh" "Generic"
fi