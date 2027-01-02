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
#   @updated            12.16.2026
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
#   Global › Security › Umask
#   
#   Restrict default file and dir perms to owner.
#   
#   Files:  0600
#   Dirs:   0700
# #

umask 0077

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
#   Include global
# #

. "$script_dir/global.sh" ||
{
    echo "    Error: cannot source ${script_dir}/global.sh. Aborting." >&2
    exit 1
}

# #
#   Change working dir
# #

cd "${script_dir}" || exit 1

# #
#   Fetch installer args
# #

ARG_SCRIPT="${1:-install.cpanel.sh}"
ARG_PANEL="${2:-cPanel}"

# #
#   Global Variables
# #

argDryrun="${argDryrun:-false}"
dr="$argDryrun"

# #
#   Installer › Start
# #

installer_start "${ARG_SCRIPT}" "${ARG_PANEL}"

# #
#   Installer › Require Root
# #

check_sudo

# #
#   Installer › Require › install.sh
# #

check_installsh

# #
#   @app        cPanel / WHM
#   @desc       Update shebang for several cpanel scripts
#                   Search for:
#                       #!/usr/bin/perl
#                   Replace with:
#                       #!/usr/local/cpanel/3rdparty/bin/perl
#   
#               Replacement: 1/2
# #

if [ -e "/usr/local/cpanel/3rdparty/bin/perl" ]; then
    run sed -i 's%^#\!/usr/bin/perl%#\!/usr/local/cpanel/3rdparty/bin/perl%' auto.pl
    run sed -i 's%^#\!/usr/bin/perl%#\!/usr/local/cpanel/3rdparty/bin/perl%' cpanel/csf.cgi
    run sed -i 's%^#\!/usr/bin/perl%#\!/usr/local/cpanel/3rdparty/bin/perl%' csf.pl
    run sed -i 's%^#\!/usr/bin/perl%#\!/usr/local/cpanel/3rdparty/bin/perl%' csftest.pl
    run sed -i 's%^#\!/usr/bin/perl%#\!/usr/local/cpanel/3rdparty/bin/perl%' lfd.pl
    run sed -i 's%^#\!/usr/bin/perl%#\!/usr/local/cpanel/3rdparty/bin/perl%' os.pl
    run sed -i 's%^#\!/usr/bin/perl%#\!/usr/local/cpanel/3rdparty/bin/perl%' pt_deleted_action.pl
    run sed -i 's%^#\!/usr/bin/perl%#\!/usr/local/cpanel/3rdparty/bin/perl%' regex.custom.pm
    run sed -i 's%^#\!/usr/bin/perl%#\!/usr/local/cpanel/3rdparty/bin/perl%' webmin/csf/index.cgi
fi

# #
#   Installer › Mkdir › /etc/csf/
# #

installer_mkdir_etc_csf

# #
#   Installer › Copy › install.txt
# #

installer_installtxt_copi

# #
#   Installer › Check › Perl
#   
#   Required for os.pl to run
# #

installer_check_perl

# #
#   Installer › Run › os.pl
# #

installer_check_perl_modules

# #
#	Create Main Structure
#   
#   CSF_ETC="/etc/csf"
#   CSF_VAR="/var/lib/csf"
#   CSF_USR="/usr/local/csf"
#   CSF_BIN="/usr/local/csf/bin"
#   CSF_TPL="/usr/local/csf/tpl"
#   CSF_CONF="/etc/csf/csf.conf"
# #

dirs="
${CSF_ETC}
${CSF_VAR}
${CSF_VAR}/backup
${CSF_VAR}/Geo
${CSF_VAR}/ui
${CSF_VAR}/stats
${CSF_VAR}/lock
${CSF_VAR}/webmin
${CSF_VAR}/zone
${CSF_USR}
${CSF_USR}/bin
${CSF_USR}/lib
${CSF_USR}/tpl
"

for d in $dirs; do
    if [ -d "$d" ]; then
        info "    Skip mkdir. Folder already exists ${bluel}${d}${greym}"
    else
        info "    Creating and setting permissions ${bluel}700${greym} on folder ${bluel}${d}${greym}"
        run mkdir -p "$d"
        if [ $? -eq 0 ]; then
            run chmod 700 "$d"
            if [ $? -eq 0 ]; then
                ok "    Successfully created folder and set permission ${bluel}700${greym} on ${greenl}${d}${greym}"
            else
                error "    Failed to set permission ${bluel}700${greym} on folder ${redl}${d}${greym}"
            fi
        else
            error "    Failed to create folder ${redl}${d}${greym}"
        fi
    fi
done

# #
#   Manage CSF Specific Files
# #

if [ -e "/etc/csf/alert.txt" ]; then
    run sh migratedata.sh
fi

# #
#   Copy › Main CSF Config
#   
#   csf.conf                    cPanel
#   csf.generic.conf            Generic
#   csf.interworx.conf          Interworx
#   csf.directadmin.conf        DirectAdmin
#   csf.cyberpanel.conf         CyberPanel
#   csf.vesta.conf              Vesta
#   csf.cwp.conf                Control Web Panel
# #

if [ "$dr" = "false" ]; then
    run copi --if-missing "csf.conf"                "/etc/csf/"
    run copi --if-missing "csf.allow"               "/etc/csf/"
    run copi --if-missing "csf.deny"                "/etc/csf/"
    run copi --if-missing "csf.redirect"            "/etc/csf/"
    run copi --if-missing "csf.resellers"           "/etc/csf/"
    run copi --if-missing "csf.dirwatch"            "/etc/csf/"
    run copi --if-missing "csf.syslogs"             "/etc/csf/"
    run copi --if-missing "csf.logfiles"            "/etc/csf/"
    run copi --if-missing "csf.logignore"           "/etc/csf/"
    run copi --or-new     "csf.blocklists"          "/etc/csf/"
    run copi --if-missing "csf.ignore"              "/etc/csf/"
    run copi --if-missing "csf.pignore"             "/etc/csf/"
    run copi --if-missing "csf.rignore"             "/etc/csf/"
    run copi --if-missing "csf.fignore"             "/etc/csf/"
    run copi --if-missing "csf.signore"             "/etc/csf/"
    run copi --if-missing "csf.suignore"            "/etc/csf/"
    run copi --if-missing "csf.uidignore"           "/etc/csf/"
    run copi --if-missing "csf.mignore"             "/etc/csf/"
    run copi --if-missing "csf.sips"                "/etc/csf/"
    run copi --if-missing "csf.dyndns"              "/etc/csf/"
    run copi --if-missing "csf.syslogusers"         "/etc/csf/"
    run copi --if-missing "csf.smtpauth"            "/etc/csf/"
    run copi --if-missing "csf.rblconf"             "/etc/csf/"
    run copi --if-missing "csf.cloudflare"          "/etc/csf/"
    run copi --if-missing "alert.txt"               "/usr/local/csf/tpl/"
    run copi --if-missing "reselleralert.txt"       "/usr/local/csf/tpl/"
    run copi --if-missing "logalert.txt"            "/usr/local/csf/tpl/"
    run copi --if-missing "logfloodalert.txt"       "/usr/local/csf/tpl/"
    run copi --if-missing "syslogalert.txt"         "/usr/local/csf/tpl/"
    run copi --if-missing "integrityalert.txt"      "/usr/local/csf/tpl/"
    run copi --if-missing "exploitalert.txt"        "/usr/local/csf/tpl/"
    run copi --if-missing "queuealert.txt"          "/usr/local/csf/tpl/"
    run copi --if-missing "modsecipdbalert.txt"     "/usr/local/csf/tpl/"
    run copi --if-missing "tracking.txt"            "/usr/local/csf/tpl/"
    run copi --if-missing "connectiontracking.txt"  "/usr/local/csf/tpl/"
    run copi --if-missing "processtracking.txt"     "/usr/local/csf/tpl/"
    run copi --if-missing "accounttracking.txt"     "/usr/local/csf/tpl/"
    run copi --if-missing "usertracking.txt"        "/usr/local/csf/tpl/"
    run copi --if-missing "sshalert.txt"            "/usr/local/csf/tpl/"
    run copi --if-missing "webminalert.txt"         "/usr/local/csf/tpl/"
    run copi --if-missing "sualert.txt"             "/usr/local/csf/tpl/"
    run copi --if-missing "sudoalert.txt"           "/usr/local/csf/tpl/"
    run copi --if-missing "consolealert.txt"        "/usr/local/csf/tpl/"
    run copi --if-missing "uialert.txt"             "/usr/local/csf/tpl/"
    run copi --if-missing "cpanelalert.txt"         "/usr/local/csf/tpl/"
    run copi --if-missing "scriptalert.txt"         "/usr/local/csf/tpl/"
    run copi --if-missing "relayalert.txt"          "/usr/local/csf/tpl/"
    run copi --if-missing "filealert.txt"           "/usr/local/csf/tpl/"
    run copi --if-missing "watchalert.txt"          "/usr/local/csf/tpl/"
    run copi --or-new     "loadalert.txt"           "/usr/local/csf/tpl/"
    run copi --if-missing "resalert.txt"            "/usr/local/csf/tpl/"
    run copi --if-missing "portscan.txt"            "/usr/local/csf/tpl/"
    run copi --if-missing "uidscan.txt"             "/usr/local/csf/tpl/"
    run copi --if-missing "permblock.txt"           "/usr/local/csf/tpl/"
    run copi --if-missing "netblock.txt"            "/usr/local/csf/tpl/"
    run copi --if-missing "portknocking.txt"        "/usr/local/csf/tpl/"
    run copi --if-missing "forkbombalert.txt"       "/usr/local/csf/tpl/"
    run copi --if-missing "recaptcha.txt"           "/usr/local/csf/tpl/"
    run copi --if-missing "apache.main.txt"         "/usr/local/csf/tpl/"
    run copi --if-missing "apache.http.txt"         "/usr/local/csf/tpl/"
    run copi --if-missing "apache.https.txt"        "/usr/local/csf/tpl/"
    run copi --if-missing "litespeed.main.txt"      "/usr/local/csf/tpl/"
    run copi --if-missing "litespeed.http.txt"      "/usr/local/csf/tpl/"
    run copi --if-missing "litespeed.https.txt"     "/usr/local/csf/tpl/"
    run copi --if-missing "nginx.main.txt"          "/usr/local/csf/tpl/"
    run copi --if-missing "nginx.http.txt"          "/usr/local/csf/tpl/"
    run copi --if-missing "nginx.https.txt"         "/usr/local/csf/tpl/"
    run copi              "x-arf.txt"               "/usr/local/csf/tpl/"

    run copi --if-missing "regex.custom.pm"                 "/usr/local/csf/bin/"
    run copi --if-missing "pt_deleted_action.pl"            "/usr/local/csf/bin/"
    run copi --if-missing "messenger"                       "/etc/csf/"
    run copi --if-missing "messenger/index.recaptcha.html"  "/etc/csf/messenger/"
    run copi --if-missing "ui"                              "/etc/csf/"

    # #
    #   Cron › Rename old cron file names, then copy if missing
    # #

    if [ -e "/etc/cron.d/csfcron.sh" ]; then
        run mv -fv "/etc/cron.d/csfcron.sh" "/etc/cron.d/csf-cron"
    fi

    if [ -e "/etc/cron.d/lfdcron.sh" ]; then
        run mv -fv "/etc/cron.d/lfdcron.sh" "/etc/cron.d/lfd-cron"
    fi

    run copi --if-missing "csfcron.sh"                      "/etc/cron.d/csf-cron"
    run copi --if-missing "lfdcron.sh"                      "/etc/cron.d/lfd-cron"
    run sed -i "s%/etc/init.d/lfd restart%/usr/sbin/csf --lfd restart%" "/etc/cron.d/lfd-cron"

    # #
    #   Legacy › Remove old files no longer used
    # #

    run rm -f \
        "/usr/local/csf/bin/servercheck.pm" \
        "/etc/csf/cseui.pl" \
        "/etc/csf/csfui.pl" \
        "/etc/csf/csfuir.pl" \
        "/usr/local/csf/bin/cseui.pl" \
        "/usr/local/csf/bin/csfui.pl" \
        "/usr/local/csf/bin/csfuir.pl" \
        "/usr/local/csf/bin/regex.pm"
fi

# #
#   Installer › Version.txt › Get Old
# #

installer_version_getold

if [ "$dr" = "false" ]; then

    # #
    #   Binaries › csf / lfd
    #   
    #   Remove old bins / symlinks first, so that the copy always
    #   creates fresh files instead of writing into the old ones
    # #

    run rm -f "/etc/csf/csf.pl" "/usr/sbin/csf" "/etc/csf/lfd.pl" "/usr/sbin/lfd"
    run chmod 700 "csf.pl" "lfd.pl"

    run copi "csf.pl"                   "/usr/sbin/csf"
    run copi "lfd.pl"                   "/usr/sbin/lfd"

    run chmod 700 "/usr/sbin/csf" "/usr/sbin/lfd"
    run chown "${CSF_CHOWN_GENERAL}" "/usr/sbin/csf" "/usr/sbin/lfd"

    # #
    #   Symlinks › /etc/csf points to installed files
    # #

    run -l ln -svf "/usr/sbin/csf"                         "/etc/csf/csf.pl"
    run -l ln -svf "/usr/sbin/lfd"                         "/etc/csf/lfd.pl"
    run -l ln -svf "/usr/local/csf/bin/csftest.pl"         "/etc/csf/"
    run -l ln -svf "/usr/local/csf/bin/pt_deleted_action.pl" "/etc/csf/"
    run -l ln -svf "/usr/local/csf/bin/remove_apf_bfd.sh"  "/etc/csf/"
    run -l ln -svf "/usr/local/csf/bin/uninstall.sh"       "/etc/csf/"
    run -l ln -svf "/usr/local/csf/bin/regex.custom.pm"    "/etc/csf/"
    run -l ln -svf "/usr/local/csf/lib/webmin"             "/etc/csf/"

    # #
    #   Alerts › /etc/csf/alerts points to templ folder
    #   
    #   Skipped if already exists: older installs might have a real
    #   folder there, and 'ln' would then create the link inside it.
    # #

    if [ ! -e "/etc/csf/alerts" ]; then
        run ln -svf "/usr/local/csf/tpl"                "/etc/csf/alerts"
    fi

    # #
    #   SELinux › Label csf / lfd as programs
    #   
    #   Only run if SELinux enabled; chcon prints error it's off.
    # #

    if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
        if command -v restorecon >/dev/null 2>&1; then
            run restorecon -v "/usr/sbin/csf" "/usr/sbin/lfd"
        else
            run chcon -h system_u:object_r:bin_t:s0 "/usr/sbin/csf" "/usr/sbin/lfd"
        fi
    fi

    # #
    #   Images › Folders in package that images are copied into
    # #

    run mkdir -p "webmin/csf/images" "ui/images" "da/images" "interworx/images"

    # #
    #   Images › Copy contents of ./csf into each pnl's /images folder.
    #   
    #   @note       No trailing '/' on dest = copy what's inside ./csf,
    #               NOT the folder
    # #

    run copi "csf"                      "webmin/csf/images"
    run copi "csf"                      "ui/images"
    run copi "csf"                      "da/images"
    run copi "csf"                      "interworx/images"

    # #
    #   Messenger › .php and .html files
    # #

    for f in messenger/*.php messenger/*.html; do
        [ -e "$f" ] && run copi "$f" "/etc/csf/messenger/"
    done

    # #
    #   Files › Always overwrite
    # #

    run copi "uninstall.sh"             "/usr/local/csf/bin/"
    run copi "csftest.pl"               "/usr/local/csf/bin/"
    run copi "remove_apf_bfd.sh"        "/usr/local/csf/bin/"
    run copi "readme.txt"               "/etc/csf/"
    run copi "sanity.txt"               "/usr/local/csf/lib/"
    run copi "defaults.txt"             "/usr/local/csf/lib/"
    run copi "csf.rbls"                 "/usr/local/csf/lib/"
    run copi "restricted.txt"           "/usr/local/csf/lib/"
    run copi "changelog.txt"            "/etc/csf/"
    run copi "downloadservers"          "/etc/csf/"
    run copi "install.txt"              "/etc/csf/"
    run copi "version.txt"              "/etc/csf/"
    run copi "license.txt"              "/etc/csf/"
    run copi "csf.div"                  "/usr/local/csf/lib/"
    run copi "csfajaxtail.js"           "/usr/local/csf/lib/"

    # #
    #   Log Rotate
    # #

    run copi "lfd.logrotate"            "/etc/logrotate.d/lfd"
    if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
        if command -v restorecon >/dev/null 2>&1; then
            run restorecon -v "/etc/logrotate.d/lfd"
        else
            run chcon --reference "/etc/logrotate.d" "/etc/logrotate.d/lfd"
        fi
    fi

    # #
    #   APF › Compatibility Stub
    #   
    #   Some panels ( InterWorx, CyberPanel ) manage the firewall by
    #   calling APF commands. This stub sits in place of 'apf' and
    #   passes those calls to CSF instead.
    # #

    run copi "apf_stub.pl"              "/etc/csf/"

    # #
    #   Folders › Copy folder into lib
    #       ( trailing '/' = put folder inside dest )
    #   
    #   @note       'Geo' folder removed from CSF in v14.02
    # #

    run copi "ConfigServer"             "/usr/local/csf/lib/"
    run copi "Net"                      "/usr/local/csf/lib/"
    run copi "Geo"                      "/usr/local/csf/lib/"
    run copi "Crypt"                    "/usr/local/csf/lib/"
    run copi "HTTP"                     "/usr/local/csf/lib/"
    run copi "JSON"                     "/usr/local/csf/lib/"

    # #
    #   version/* › Contents goes into lib ( no trailing '/' )
    # #

    run copi "version"                  "/usr/local/csf/lib"

    # #
    #   UI images › Must run AFTER 'csf' => 'ui/images' above
    # #

    run copi "ui/images"                "/etc/csf/ui/"

    # #
    #   Profiles
    # #

    run copi "profiles"                 "/usr/local/csf/"
    run copi "csf.conf"                 "/usr/local/csf/profiles/reset_to_defaults.conf"

    # #
    #   Copies src/webmin => /usr/local/csf/lib/webmin
    #   
    #   Must run after the line:
    #       cp -avf csf/* webmin/csf/images
    # #

    info "    Replacing Webmin files with clean copy ${bluel}${CSF_WEBMIN_SRC}${greym} => ${bluel}${CSF_USR}/lib/webmin${greym}"
    if ! installer_webmin_updater "${CSF_WEBMIN_SRC}" "${CSF_USR}/lib/webmin"; then
        warn "    Could not replace ${yellowl}${CSF_USR}/lib/webmin${greym}; Webmin integration may be incomplete"
        INSTALL_WEBMIN_FAILED=1
    fi
fi

# #
#	Pre & Post Loader
#	
#	Script storage locations for pre and post loaders that can be added by users.
# #

_loader_path_pre="Not Found"
_loader_path_post="Not Found"
_loader_file_pre="Not Found"
_loader_file_post="Not Found"

# Search for csfpre.sh
for p in /usr/local/csf/bin/csfpre.sh /etc/csf/csfpre.sh; do
    if [ -e "$p" ]; then
        _loader_file_pre="$p"
        _loader_path_pre=$(dirname "$p")
        break
    fi
done

# Search for csfpost.sh
for p in /usr/local/csf/bin/csfpost.sh /etc/csf/csfpost.sh; do
    if [ -e "$p" ]; then
        _loader_file_post="$p"
        _loader_path_post=$(dirname "$p")
        break
    fi
done

prinp "${APP_NAME_SHORT:-CSF} > Setup Pre & Post Loader" \
       "The ${yellowl}pre${greyd} and ${yellowl}post${greyd} loader files allow you \
to integrate your own custom bash scripts into ${APP_NAME_SHORT:-CSF}. These loaders activate at two different times: \
${greyd}\n\n${blued}Pre Loader Path: 	${greyd}......${yellowl} ${_loader_path_pre}${greyd} \
${greyd}\n${greym}Place scripts in this folder you want to load ${greenl}before${greym} ${APP_NAME_SHORT:-CSF} imports firewall rules.${greyd} \
${greyd}\n\n${blued}Post Loader Path:	${greyd}.....${yellowl} ${_loader_path_post}${greyd} \
${greyd}\n${greym}Place scripts in this folder you want to load ${greenl}after${greym} ${APP_NAME_SHORT:-CSF} imports firewall rules.${greyd}"

# #
#	Only creates pre and post autoloader if it doesn't exist in either location
# #

if [ ! -e "/usr/local/csf/bin/csfpre.sh" ] && [ ! -e "/etc/csf/csfpre.sh" ]; then
    info "    No existing file ${bluel}csfpre.sh${greym}; copying"
    run copi "csfpre.sh" "/usr/local/csf/bin/"
else
    ok "    File ${greenl}/usr/local/csf/bin/csfpre.sh${greym} already exists in valid location"
fi

if [ ! -e "/usr/local/csf/bin/csfpost.sh" ] && [ ! -e "/etc/csf/csfpost.sh" ]; then
    info "    No existing file ${bluel}csfpost.sh${greym}; copying"
    run copi "csfpost.sh" "/usr/local/csf/bin/"
else
    ok "    File ${greenl}/usr/local/csf/bin/csfpost.sh${greym} already exists in valid location"
fi

# #
#   ISPConfig › Remove Legacy CSF Plugin
#   
#   Only deleted when marker file found. Prevents a folder with the
#   same name that isn't the old CSF plugin is left alone.
# #

if [ -e "/usr/local/ispconfig/interface/web/csf/ispconfig_csf" ]; then
    run -l rm -Rfv "/usr/local/ispconfig/interface/web/csf/"
fi

# #
#	Step › Spamhaus, Man Pages, Permissions
# #

if [ "$dr" = "false" ]; then
    # #
    #   Blocklists › Remove legacy list files ( replaced by csf.blocklists )
    # #

    run -l rm -fv "/etc/csf/csf.spamhaus" "/etc/csf/csf.dshield" "/etc/csf/csf.tor" "/etc/csf/csf.bogon"

    # #
    #   Man Page & Help
    #   
    #   csf.1.txt   › 'man csf'
    #   csf.help    › 'csf --help'; ships pre-built in the package
    #   
    #   @note       Run to update man:
    #                   man -l csf.1.txt | col -b > csf.help
    # #

    run mkdir -p "/usr/local/man/man1/"
    run copi "csf.1.txt"                "/usr/local/man/man1/csf.1"
    run copi "csf.help"                 "/usr/local/csf/lib/"
    run chmod 755 "/usr/local/man/" "/usr/local/man/man1/"
    run chmod 644 "/usr/local/man/man1/csf.1"

    # #
    #   Perms › Owner only
    #   
    #   Folders     700     ( need execute bit to be entered )
    #   Files       600
    # #

    run find /etc/csf /var/lib/csf /usr/local/csf -type d -exec chmod 700 {} +
    run find /etc/csf /var/lib/csf /usr/local/csf/bin /usr/local/csf/lib \
        /usr/local/csf/tpl /usr/local/csf/profiles -type f -exec chmod 600 {} +

    # #
    #   Logs › lfd.log and rotated copies; skipped on new install ( no log yet )
    # #

    for f in /var/log/lfd.log*; do
        [ -e "$f" ] && run chmod 600 "$f"
    done

    # #
    #   Scripts › Exec by owner only
    # #

    for f in /usr/local/csf/bin/*.pl /usr/local/csf/bin/*.sh /usr/local/csf/bin/*.pm \
             /etc/csf/*.pl /etc/csf/*.cgi /etc/csf/*.sh /etc/csf/*.php /etc/csf/*.py \
             /etc/csf/webmin/csf/index.cgi; do
        [ -e "$f" ] && run -l chmod -v 700 "$f"
    done

    # #
    #   Cron › MUST be readable by cron ( 644 )
    # #

    run -l chmod -v 644 "/etc/cron.d/lfd-cron" "/etc/cron.d/csf-cron"
fi

# #
#   Installer › CSGet Cron › Init
#   
#   CSGet periodically runs as a cron to check the CSF servers and
#   see if a newer version of CSF is available.
#   
#   Copy local file csget.pl => /etc/cron.daily/csget
# #

installer_csget_cron

# #
#   Installer › Auto Migration › Init
# #

installer_auto_migration "${CSF_AUTO_CPANEL}"

# #
#   Systemd & SysV Init
# #

prinp "${APP_NAME_SHORT:-CSF} > Systemd & SysV Init Setup" \
       "Detecting init system (systemd or SysV Init)"

# #
#   Check systemd assigned to PID 1
# #

_user_system="Unknown"
if [ "$(cat /proc/1/comm 2>/dev/null)" = "systemd" ]; then
    ok "    Found PID 1 assigned to ${greenl}systemd${greym}"
    if [ -e /etc/init.d/lfd ]; then
        ok "    Found ${greenl}/etc/init.d/lfd${greym}"

        # #
        #	/etc/redhat-release			RHEL / Alma / Rocky / CentOS
        #	/etc/debian_version			Debian
        #	/etc/lsb-release			Ubuntu & derivatives
        #	/etc/gentoo-release			Gentoo
        #	/etc/slackware-version		Slackware
        # #

        if [ -f /etc/redhat-release ]; then
            _user_system="/etc/redhat-release"
            run /sbin/chkconfig csf off
            run /sbin/chkconfig lfd off
            run /sbin/chkconfig csf --del
            run /sbin/chkconfig lfd --del
        elif [ -f /etc/debian_version ] || [ -f /etc/lsb-release ]; then
            if [ -f /etc/debian_version ]; then
                _user_system="/etc/debian_version"
            elif [ -f /etc/lsb-release ]; then
                _user_system="/etc/lsb-release"
            fi
            run update-rc.d -f lfd remove
            run update-rc.d -f csf remove
        elif [ -f /etc/gentoo-release ]; then
            _user_system="/etc/gentoo-release"
            run rc-update del lfd default
            run rc-update del csf default
        elif [ -f /etc/slackware-version ]; then
            _user_system="/etc/slackware-version"
            run rm -vf /etc/rc.d/rc3.d/S80csf
            run rm -vf /etc/rc.d/rc4.d/S80csf
            run rm -vf /etc/rc.d/rc5.d/S80csf
            run rm -vf /etc/rc.d/rc3.d/S85lfd
            run rm -vf /etc/rc.d/rc4.d/S85lfd
            run rm -vf /etc/rc.d/rc5.d/S85lfd
        else
            _user_system="Other"
            run /sbin/chkconfig csf off
            run /sbin/chkconfig lfd off
            run /sbin/chkconfig csf --del
            run /sbin/chkconfig lfd --del
        fi

        ok "    Detected ${greenl}${_user_system}${greym}"

        run rm -fv /etc/init.d/csf
        run rm -fv /etc/init.d/lfd
    else
        info "    Did not detect ${bluel}/etc/init.d/lfd${greym}; skipping${greym}"
    fi

    # #
    #	/etc/systemd/system/
    # #

    path_etc_system="/etc/systemd/system/"
    if [ ! -d "${path_etc_system}" ]; then
        run mkdir -p "${path_etc_system}"
        info "    Creating folder ${bluel}${path_etc_system}${greym}"

        if [ -d "${path_etc_system}" ]; then
            ok "    Created folder ${greenl}${path_etc_system}${greym}"
        else
            error "    Failed to create folder ${redl}${path_etc_system}"
        fi
    else
        info "    Folder already exists ${bluel}${path_etc_system}${greym}; skipping creation${greym}"
    fi

    # #
    #	/usr/lib/systemd/system/
    # #

    path_usr_system="/usr/lib/systemd/system/"
    if [ ! -d "${path_usr_system}" ]; then
        run mkdir -p "${path_usr_system}"
        info "    Creating folder ${bluel}${path_usr_system}${greym}"

        if [ -d "${path_usr_system}" ]; then
            ok "    Created folder ${greenl}${path_usr_system}${greym}"
        else
            error "    Failed to create folder ${redl}${path_usr_system}"
        fi
    else
        info "    Folder already exists ${bluel}${path_usr_system}${greym}; skipping creation${greym}"
    fi

    run -l copi "lfd.service" "/usr/lib/systemd/system/"
    lfd_service_copy_status=$?

    if [ "${lfd_service_copy_status}" -ne 0 ]; then
        error "    Failed to install ${redl}lfd.service${greym}"
        exit "${lfd_service_copy_status}"
    fi

    run -l copi "csf.service" "/usr/lib/systemd/system/"
    csf_service_copy_status=$?

    if [ "${csf_service_copy_status}" -ne 0 ]; then
        error "    Failed to install ${redl}csf.service${greym}"
        exit "${csf_service_copy_status}"
    fi

    unset lfd_service_copy_status csf_service_copy_status

    # #
    #   Override ownership and perms preserved by cp -a with known values.
    # #

    run chown "${CSF_CHOWN_GENERAL}" /usr/lib/systemd/system/lfd.service /usr/lib/systemd/system/csf.service
    run chmod 644 /usr/lib/systemd/system/lfd.service /usr/lib/systemd/system/csf.service

    # #
    #   Set SELinux type used for systemd unit files.
    #   Only applies if SELinux enabled.
    # #

    if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
        if command -v restorecon >/dev/null 2>&1; then
            run restorecon -v /usr/lib/systemd/system/lfd.service
            run restorecon -v /usr/lib/systemd/system/csf.service
        elif command -v chcon >/dev/null 2>&1; then
            info "    restorecon not found; falling back to chcon"
            run chcon -h system_u:object_r:systemd_unit_file_t:s0 /usr/lib/systemd/system/lfd.service
            run chcon -h system_u:object_r:systemd_unit_file_t:s0 /usr/lib/systemd/system/csf.service
        else
            info "    restorecon and chcon not found; skipping systemd unit file labels"
        fi
    else
        info "    SELinux is not enabled; skipping systemd unit file labels"
    fi

    # #
    #   Reload daemon
    # #

    info "    Running systemctl ${bluel}daemon-reload${greym}"
    run -l systemctl daemon-reload

    # #
    #   Enable csf / lfd services
    #   Disable firewalld
    # #

    info "    Enabling systemctl services ${bluel}csf.service${greym} and ${bluel}lfd.service${greym}"
    run -l systemctl enable csf.service
    run -l systemctl enable lfd.service

    if systemctl list-unit-files --no-legend --no-pager 2>/dev/null | grep -q '^firewalld\.service[[:space:]]'; then
        info "    Disabling systemctl service ${bluel}firewalld${greym}"
        run -l systemctl disable firewalld.service
        run -l systemctl stop firewalld.service
        run -l systemctl mask firewalld.service
    else
        info "    Systemctl service ${bluel}firewalld.service${greym} was not found; skipping"
    fi
else
    ok "    Systemd not found in PID 1; Using ${greenl}SysV Init${greym}"

    info "    Copying system services ${bluel}/etc/init.d/${greym}"
    run copi "lfd.sh" "/etc/init.d/lfd"
    run copi "csf.sh" "/etc/init.d/csf"

    info "    Chmod ${bluel}0755${greym} on file ${bluel}/etc/init.d/lfd${greym}"
    run chmod -v 755 /etc/init.d/lfd

    info "    Chmod ${bluel}0755${greym} on file ${bluel}/etc/init.d/csf${greym}"
    run chmod -v 755 /etc/init.d/csf

    if [ -f /etc/redhat-release ]; then
        _user_system="/etc/redhat-release"
        run /sbin/chkconfig lfd on
        run /sbin/chkconfig csf on
    elif [ -f /etc/debian_version ] || [ -f /etc/lsb-release ]; then
        if [ -f /etc/debian_version ]; then
            _user_system="/etc/debian_version"
        elif [ -f /etc/lsb-release ]; then
            _user_system="/etc/lsb-release"
        fi
        run update-rc.d -f lfd remove
        run update-rc.d -f csf remove
        run update-rc.d lfd defaults 80 20
        run update-rc.d csf defaults 20 80
    elif [ -f /etc/gentoo-release ]; then
        _user_system="/etc/gentoo-release"
        run rc-update add lfd default
        run rc-update add csf default
    elif [ -f /etc/slackware-version ]; then
        _user_system="/etc/slackware-version"
        run ln -svf /etc/init.d/csf /etc/rc.d/rc3.d/S80csf
        run ln -svf /etc/init.d/csf /etc/rc.d/rc4.d/S80csf
        run ln -svf /etc/init.d/csf /etc/rc.d/rc5.d/S80csf
        run ln -svf /etc/init.d/lfd /etc/rc.d/rc3.d/S85lfd
        run ln -svf /etc/init.d/lfd /etc/rc.d/rc4.d/S85lfd
        run ln -svf /etc/init.d/lfd /etc/rc.d/rc5.d/S85lfd
    else
        _user_system="Other"
        run /sbin/chkconfig lfd on
        run /sbin/chkconfig csf on
    fi

    ok "    Detected ${greenl}${_user_system}${greym}"
fi

# #
#   Installer › Integration › cPanel
#   
#   @panel      cPanel / WHM
#   @desc       Set various file permissions, create directories, copy files.
# #

prinp "${APP_NAME_SHORT:-CSF} > cPanel Integration" \
       "This step will set up integration between ${APP_NAME_SHORT:-CSF} and cPanel."

# #
#   @panel      cPanel / WHM
#   @desc       Copy files
# #

run copi "csf/csf_small.png"        "/usr/local/cpanel/whostmgr/docroot/addon_plugins/"
run copi "cpanel.comodo.ignore"     "/etc/csf/"
run copi "cpanel.comodo.allow"      "/etc/csf/"
run copi "cpanel.ignore"            "/etc/csf/"
run copi "cpanel.allow"             "/etc/csf/"

# #
#   @panel      cPanel / WHM
#   @desc       ConfigServer plugin folders
# #

run -l mkdir -p "/usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf"
run -l chmod 700 "/usr/local/cpanel/whostmgr/docroot/cgi/configserver" \
                "/usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf"

# #
#   @panel      cPanel / WHM
#   @desc       CSF page
# #

run -l copi "cpanel/csf.cgi"           "/usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf.cgi"
run -l chmod -v 700 "/usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf.cgi"

# #
#   @panel      cPanel / WHM
#   @desc       Images, AppConfig driver, template
# #

run -l copi "csf"                      "/usr/local/cpanel/whostmgr/docroot/cgi/configserver/"
run -l copi "cpanel/Driver"            "/usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf/"
run -l copi "cpanel/csf.tmpl"          "/usr/local/cpanel/whostmgr/docroot/templates/"

# #
#   @panel      cPanel / WHM
#   @desc       Reads the cPanel version from /usr/local/cpanel/version and extracts the second number (the build version).
#                   › If cpanel version is < 65, update file cpanel/csf.conf to use target=mainFrame
#                   › If cpanel version is 65+, update file cpanel/csf.conf to use target=_self
# #

VERSION=`cat /usr/local/cpanel/version | cut -d '.' -f2`
if [ "$VERSION" -lt "65" ]; then
    run -l sed -i "s/^target=.*$/target=mainFrame/" cpanel/csf.conf
    ok "    Found cPanel ${greenl}v$VERSION${greym} - target set to ${greenl}mainFrame${greym}"
else
    run -l sed -i "s/^target=.*$/target=_self/" cpanel/csf.conf
    ok "    Found cPanel ${greenl}v$VERSION${greym} - target set to ${greenl}_self${greym}"
fi

# #
#   @panel      cPanel / WHM
#   @desc       Copy local cpanel/csf.conf to cpanel files
#               Copy local cpanel/upgrade.sh to cpanel files
#               Chmod copied upgrade.sh
# #

run -l copi "cpanel/csf.conf"              "/usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf/"
run -l copi "cpanel/upgrade.sh"            "/usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf/"
run -l chmod 700 /usr/local/cpanel/whostmgr/docroot/cgi/configserver
run -l chmod 700 /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf
run -l chmod 700 /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf.cgi
run -l chmod 700 /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf/upgrade.sh

# #
#   @panel      cPanel / WHM
#	@desc       AppConfig support
#                   If /usr/local/cpanel/bin/register_appconfig exists (newer cPanel):
#                       › Copy CSF AppConfig driver to cpanel's driver dir
#                       › Touch driver folder, update timestamp
#                       › Register CSF AppConfig driver with cpanel
#                       › Remove legacy CSF CGI installer from WHM
#                   If cPanel using older version without AppConfig Support
#                       › Install legacy CSF CGI addon (addon_csf.cgi) to WHM
#                       › Copy CSF UI files into WHM CGI directory
#                       › Fix permissions on /var/cpanel/apps
#                       › Copy old format CSF config to /var/cpanel/apps/csf.conf
#                       › Fix perms on /var/cpanel/apps/csf.conf
# #

if [ -e "/usr/local/cpanel/bin/register_appconfig" ]; then
    run -l /bin/cp -af /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf/Driver/* /usr/local/cpanel/Cpanel/Config/ConfigObj/Driver/
    run -l /bin/touch /usr/local/cpanel/Cpanel/Config/ConfigObj/Driver

    run -l /usr/local/cpanel/bin/register_appconfig /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf/csf.conf
    run -l /bin/rm -f /usr/local/cpanel/whostmgr/docroot/cgi/addon_csf.cgi
    run -l /bin/rm -Rf /usr/local/cpanel/whostmgr/docroot/cgi/csf
else
    run -l cp -avf cpanel/csf.cgi /usr/local/cpanel/whostmgr/docroot/cgi/addon_csf.cgi
    run -l chmod -v 700 /usr/local/cpanel/whostmgr/docroot/cgi/addon_csf.cgi
    run -l cp -avf csf/ /usr/local/cpanel/whostmgr/docroot/cgi/
    if [ ! -d "/var/cpanel/apps" ]; then
        run -l mkdir /var/cpanel/apps
        run -l chmod 755 /var/cpanel/apps
    fi
    run -l /bin/cp -avf cpanel/csf.conf.old /var/cpanel/apps/csf.conf
    run -l chmod 600 /var/cpanel/apps/csf.conf
fi

# #
#   @panel      cPanel / WHM
#   @desc       Update shebang for several cpanel scripts
#                   Search for:
#                       #!/usr/local/cpanel/3rdparty/bin/perl
#                   Replace with:
#                       #!/usr/bin/perl
#   
#               Replacement: 2/2
# #

if [ -e "/usr/local/cpanel/3rdparty/bin/perl" ]; then
    run sed -i 's%^#\!/usr/local/cpanel/3rdparty/bin/perl%#\!/usr/bin/perl%' auto.pl
    run sed -i 's%^#\!/usr/local/cpanel/3rdparty/bin/perl%#\!/usr/bin/perl%' cpanel/csf.cgi
    run sed -i 's%^#\!/usr/local/cpanel/3rdparty/bin/perl%#\!/usr/bin/perl%' csf.pl
    run sed -i 's%^#\!/usr/local/cpanel/3rdparty/bin/perl%#\!/usr/bin/perl%' csftest.pl
    run sed -i 's%^#\!/usr/local/cpanel/3rdparty/bin/perl%#\!/usr/bin/perl%' lfd.pl
    run sed -i 's%^#\!/usr/local/cpanel/3rdparty/bin/perl%#\!/usr/bin/perl%' os.pl
    run sed -i 's%^#\!/usr/local/cpanel/3rdparty/bin/perl%#\!/usr/bin/perl%' pt_deleted_action.pl
    run sed -i 's%^#\!/usr/local/cpanel/3rdparty/bin/perl%#\!/usr/bin/perl%' regex.custom.pm
    run sed -i 's%^#\!/usr/local/cpanel/3rdparty/bin/perl%#\!/usr/bin/perl%' webmin/csf/index.cgi
fi

# #
#	Step › Permissions
# #

prinp "${APP_NAME_SHORT:-CSF} > File Permissions" \
       "This step ensures that your ${APP_NAME_SHORT:-CSF} files contain the correct folder and file permissions."

# #
#   List of directories to set ownership
# #

dirs="/etc/csf /var/lib/csf /usr/local/csf /usr/local/cpanel/whostmgr/docroot/cgi/configserver"

# #
#   List of individual files to set ownership
# #

files="/usr/sbin/csf /usr/sbin/lfd /etc/logrotate.d/lfd /etc/cron.d/csf-cron /etc/cron.d/lfd-cron /usr/local/man/man1/csf.1 /usr/lib/systemd/system/lfd.service /usr/lib/systemd/system/csf.service /etc/init.d/lfd /etc/init.d/csf"

# #
#   Set ownership for directories
# #

for dir in $dirs; do
    if [ -d "$dir" ]; then
        run chown -Rf "${CSF_CHOWN_GENERAL}" "$dir"
        chown_status=$?

        if [ "$dr" = "false" ]; then
            invalid_owner=$(find "$dir" \
                \( ! -user "${CSF_CHOWN_GENERAL%%:*}" -o \
                   ! -group "${CSF_CHOWN_GENERAL#*:}" \) \
                -print -quit)
            find_status=$?

            if [ "$chown_status" -eq 0 ] && [ "$find_status" -eq 0 ] && [ -z "$invalid_owner" ]; then
                ok "    Set ownership ${greenl}${CSF_CHOWN_GENERAL}${greym} for folder ${bluel}${dir}${greym}"
            else
                if [ -n "$invalid_owner" ]; then
                    label "    Incorrect ownership remains on ${yellowl}${invalid_owner}${greym}"
                fi

                error "    Failed to set ownership ${redl}${CSF_CHOWN_GENERAL}${greym} for folder ${redl}${dir}${greym}"
            fi
        else
            info "    Dry run; ownership was not verified for folder ${bluel}${dir}${greym}"
        fi
    else
        warn "    Could not set ownership ${yellowl}${CSF_CHOWN_GENERAL}${greym}; folder does not exist: ${yellowl}${dir}${greym}"
    fi
done

# #
#   Set ownership for individual files
# #

for file in $files; do
    if [ -e "$file" ]; then
        run chown -f "${CSF_CHOWN_GENERAL}" "$file"
        ok "    Set ownership ${greenl}${CSF_CHOWN_GENERAL}${greym} for file ${bluel}${file}${greym}"
    else
        info "    Skipping ownership; file not present on this system: ${bluel}${file}${greym}"
    fi
done

# #
#   Installer › Integration › Webmin
# #

installer_webmin || exit 1

# #
#   Installer › Log Paths
# #

installer_logs || exit 1

# #
#   Installer › Complete
# #

installer_complete "${ARG_SCRIPT}" "${ARG_PANEL}"