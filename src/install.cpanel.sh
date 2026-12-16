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
#   Global › Security › Umask
#   
#   Restrict default file and dir perms to owner
#   
#   Permission          0077    0177
#       Owner +r        Y       Y
#       Owner +w        Y       Y
#       Owner +x        Y       N
#       Group r/w/x     N       N
#       Other r/w/x     N       N
#   
#   0077:       Create dirs that req exec perms.
#   0177:       Sensitive non exec files, creds, configs, logs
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
#	Manage CSF Specific Files
# #

if [ -e "/etc/csf/alert.txt" ]; then
    run sh migratedata.sh
fi

# #
#	Copy › Main CSF Config
#	
#	csf.conf						cPanel
#	csf.generic.conf				Generic
#	csf.interworx.conf				Interworx
#	csf.directadmin.conf			DirectAdmin
#	csf.cyberpanel.conf				CyberPanel
#	csf.vesta.conf					Vesta
#	csf.cwp.conf					Control Web Panel
# #

if [ "$dr" = "false" ]; then
    if [ ! -e "/etc/csf/csf.conf" ]; then
        cp -avf csf.conf /etc/csf/.
    fi

    if [ ! -e "/etc/csf/csf.allow" ]; then
        cp -avf csf.allow /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.deny" ]; then
        cp -avf csf.deny /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.redirect" ]; then
        cp -avf csf.redirect /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.resellers" ]; then
        cp -avf csf.resellers /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.dirwatch" ]; then
        cp -avf csf.dirwatch /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.syslogs" ]; then
        cp -avf csf.syslogs /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.logfiles" ]; then
        cp -avf csf.logfiles /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.logignore" ]; then
        cp -avf csf.logignore /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.blocklists" ]; then
        cp -avf csf.blocklists /etc/csf/.
    else
        cp -avf csf.blocklists /etc/csf/csf.blocklists.new
    fi
    if [ ! -e "/etc/csf/csf.ignore" ]; then
        cp -avf csf.ignore /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.pignore" ]; then
        cp -avf csf.pignore /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.rignore" ]; then
        cp -avf csf.rignore /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.fignore" ]; then
        cp -avf csf.fignore /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.signore" ]; then
        cp -avf csf.signore /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.suignore" ]; then
        cp -avf csf.suignore /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.uidignore" ]; then
        cp -avf csf.uidignore /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.mignore" ]; then
        cp -avf csf.mignore /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.sips" ]; then
        cp -avf csf.sips /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.dyndns" ]; then
        cp -avf csf.dyndns /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.syslogusers" ]; then
        cp -avf csf.syslogusers /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.smtpauth" ]; then
        cp -avf csf.smtpauth /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.rblconf" ]; then
        cp -avf csf.rblconf /etc/csf/.
    fi
    if [ ! -e "/etc/csf/csf.cloudflare" ]; then
        cp -avf csf.cloudflare /etc/csf/.
    fi

    if [ ! -e "/usr/local/csf/tpl/alert.txt" ]; then
        cp -avf alert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/reselleralert.txt" ]; then
        cp -avf reselleralert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/logalert.txt" ]; then
        cp -avf logalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/logfloodalert.txt" ]; then
        cp -avf logfloodalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/syslogalert.txt" ]; then
        cp -avf syslogalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/integrityalert.txt" ]; then
        cp -avf integrityalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/exploitalert.txt" ]; then
        cp -avf exploitalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/queuealert.txt" ]; then
        cp -avf queuealert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/modsecipdbalert.txt" ]; then
        cp -avf modsecipdbalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/tracking.txt" ]; then
        cp -avf tracking.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/connectiontracking.txt" ]; then
        cp -avf connectiontracking.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/processtracking.txt" ]; then
        cp -avf processtracking.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/accounttracking.txt" ]; then
        cp -avf accounttracking.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/usertracking.txt" ]; then
        cp -avf usertracking.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/sshalert.txt" ]; then
        cp -avf sshalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/webminalert.txt" ]; then
        cp -avf webminalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/sualert.txt" ]; then
        cp -avf sualert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/sudoalert.txt" ]; then
        cp -avf sudoalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/consolealert.txt" ]; then
        cp -avf consolealert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/uialert.txt" ]; then
        cp -avf uialert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/cpanelalert.txt" ]; then
        cp -avf cpanelalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/scriptalert.txt" ]; then
        cp -avf scriptalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/relayalert.txt" ]; then
        cp -avf relayalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/filealert.txt" ]; then
        cp -avf filealert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/watchalert.txt" ]; then
        cp -avf watchalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/loadalert.txt" ]; then
        cp -avf loadalert.txt /usr/local/csf/tpl/.
    else
        cp -avf loadalert.txt /usr/local/csf/tpl/loadalert.txt.new
    fi
    if [ ! -e "/usr/local/csf/tpl/resalert.txt" ]; then
        cp -avf resalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/portscan.txt" ]; then
        cp -avf portscan.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/uidscan.txt" ]; then
        cp -avf uidscan.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/permblock.txt" ]; then
        cp -avf permblock.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/netblock.txt" ]; then
        cp -avf netblock.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/portknocking.txt" ]; then
        cp -avf portknocking.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/forkbombalert.txt" ]; then
        cp -avf forkbombalert.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/recaptcha.txt" ]; then
        cp -avf recaptcha.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/apache.main.txt" ]; then
        cp -avf apache.main.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/apache.http.txt" ]; then
        cp -avf apache.http.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/apache.https.txt" ]; then
        cp -avf apache.https.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/litespeed.main.txt" ]; then
        cp -avf litespeed.main.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/litespeed.http.txt" ]; then
        cp -avf litespeed.http.txt /usr/local/csf/tpl/.
    fi
    if [ ! -e "/usr/local/csf/tpl/litespeed.https.txt" ]; then
        cp -avf litespeed.https.txt /usr/local/csf/tpl/.
    fi
    cp -avf x-arf.txt /usr/local/csf/tpl/.

    if [ ! -e "/usr/local/csf/bin/regex.custom.pm" ]; then
        cp -avf regex.custom.pm /usr/local/csf/bin/.
    fi
    if [ ! -e "/usr/local/csf/bin/pt_deleted_action.pl" ]; then
        cp -avf pt_deleted_action.pl /usr/local/csf/bin/.
    fi
    if [ ! -e "/etc/csf/messenger" ]; then
        cp -avf messenger /etc/csf/.
    fi
    if [ ! -e "/etc/csf/messenger/index.recaptcha.html" ]; then
        cp -avf messenger/index.recaptcha.html /etc/csf/messenger/.
    fi
    if [ ! -e "/etc/csf/ui" ]; then
        cp -avf ui /etc/csf/.
    fi
    if [ -e "/etc/cron.d/csfcron.sh" ]; then
        mv -fv /etc/cron.d/csfcron.sh /etc/cron.d/csf-cron
    fi
    if [ ! -e "/etc/cron.d/csf-cron" ]; then
        cp -avf csfcron.sh /etc/cron.d/csf-cron
    fi
    if [ -e "/etc/cron.d/lfdcron.sh" ]; then
        mv -fv /etc/cron.d/lfdcron.sh /etc/cron.d/lfd-cron
    fi
    if [ ! -e "/etc/cron.d/lfd-cron" ]; then
        cp -avf lfdcron.sh /etc/cron.d/lfd-cron
    fi
    sed -i "s%/etc/init.d/lfd restart%/usr/sbin/csf --lfd restart%" /etc/cron.d/lfd-cron
    if [ -e "/usr/local/csf/bin/servercheck.pm" ]; then
        rm -f /usr/local/csf/bin/servercheck.pm
    fi
    if [ -e "/etc/csf/cseui.pl" ]; then
        rm -f /etc/csf/cseui.pl
    fi
    if [ -e "/etc/csf/csfui.pl" ]; then
        rm -f /etc/csf/csfui.pl
    fi
    if [ -e "/etc/csf/csfuir.pl" ]; then
        rm -f /etc/csf/csfuir.pl
    fi
    if [ -e "/usr/local/csf/bin/cseui.pl" ]; then
        rm -f /usr/local/csf/bin/cseui.pl
    fi
    if [ -e "/usr/local/csf/bin/csfui.pl" ]; then
        rm -f /usr/local/csf/bin/csfui.pl
    fi
    if [ -e "/usr/local/csf/bin/csfuir.pl" ]; then
        rm -f /usr/local/csf/bin/csfuir.pl
    fi
    if [ -e "/usr/local/csf/bin/regex.pm" ]; then
        rm -f /usr/local/csf/bin/regex.pm
    fi
fi

# #
#   Installer › Version.txt › Get Old
# #

installer_version_getold

if [ "$dr" = "false" ]; then
    rm -f /etc/csf/csf.pl /usr/sbin/csf /etc/csf/lfd.pl /usr/sbin/lfd
    chmod 700 csf.pl lfd.pl
    cp -avf csf.pl /usr/sbin/csf
    cp -avf lfd.pl /usr/sbin/lfd
    chmod 700 /usr/sbin/csf /usr/sbin/lfd
    chown "${CSF_CHOWN_GENERAL}" /usr/sbin/csf /usr/sbin/lfd
    ln -svf /usr/sbin/csf /etc/csf/csf.pl
    ln -svf /usr/sbin/lfd /etc/csf/lfd.pl
    ln -svf /usr/local/csf/bin/csftest.pl /etc/csf/
    ln -svf /usr/local/csf/bin/pt_deleted_action.pl /etc/csf/
    ln -svf /usr/local/csf/bin/remove_apf_bfd.sh /etc/csf/
    ln -svf /usr/local/csf/bin/uninstall.sh /etc/csf/
    ln -svf /usr/local/csf/bin/regex.custom.pm /etc/csf/
    ln -svf /usr/local/csf/lib/webmin /etc/csf/
    if [ ! -e "/etc/csf/alerts" ]; then
        ln -svf /usr/local/csf/tpl /etc/csf/alerts
    fi
    chcon -h system_u:object_r:bin_t:s0 /usr/sbin/lfd
    chcon -h system_u:object_r:bin_t:s0 /usr/sbin/csf

    mkdir -p webmin/csf/images
    mkdir -p ui/images
    mkdir -p da/images
    mkdir -p interworx/images

    cp -avf csf/* webmin/csf/images/
    cp -avf csf/* ui/images/
    cp -avf csf/* da/images/
    cp -avf csf/* interworx/images/

    cp -avf messenger/*.php messenger/*.html /etc/csf/messenger/
    cp -avf csf/csf_small.png /usr/local/cpanel/whostmgr/docroot/addon_plugins/
    cp -avf uninstall.sh /usr/local/csf/bin/
    cp -avf csftest.pl /usr/local/csf/bin/
    cp -avf remove_apf_bfd.sh /usr/local/csf/bin/
    cp -avf readme.txt /etc/csf/
    cp -avf sanity.txt /usr/local/csf/lib/
    cp -avf defaults.txt /usr/local/csf/lib/
    cp -avf csf.rbls /usr/local/csf/lib/
    cp -avf restricted.txt /usr/local/csf/lib/
    cp -avf changelog.txt /etc/csf/
    cp -avf downloadservers /etc/csf/
    cp -avf install.txt /etc/csf/
    cp -avf version.txt /etc/csf/
    cp -avf license.txt /etc/csf/
    cp -avf ConfigServer /usr/local/csf/lib/
    cp -avf Net /usr/local/csf/lib/
    cp -avf Geo /usr/local/csf/lib/
    cp -avf Crypt /usr/local/csf/lib/
    cp -avf HTTP /usr/local/csf/lib/
    cp -avf JSON /usr/local/csf/lib/
    cp -avf version/* /usr/local/csf/lib/
    cp -avf csf.div /usr/local/csf/lib/
    cp -avf csfajaxtail.js /usr/local/csf/lib/
    cp -avf ui/images /etc/csf/ui/.
    cp -avf profiles /usr/local/csf/
    cp -avf csf.conf /usr/local/csf/profiles/reset_to_defaults.conf
    cp -avf cpanel.comodo.ignore /etc/csf/
    cp -avf cpanel.comodo.allow /etc/csf/
    cp -avf cpanel.ignore /etc/csf/
    cp -avf cpanel.allow /etc/csf/
    cp -avf messenger/*.php messenger/*.html /etc/csf/messenger/
    cp -avf lfd.logrotate /etc/logrotate.d/lfd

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
#	Step › Spamhaus, Man Pages, Permissions
# #

if [ "$dr" = "false" ]; then
    rm -fv /etc/csf/csf.spamhaus /etc/csf/csf.dshield /etc/csf/csf.tor /etc/csf/csf.bogon

    mkdir -p /usr/local/man/man1/
    cp -avf csf.1.txt /usr/local/man/man1/csf.1
    if man -l csf.1.txt 2>/dev/null | col -b > csf.help.tmp && [ -s csf.help.tmp ]; then
        mv -f csf.help.tmp csf.help
    else
        rm -f csf.help.tmp
    fi
    cp -avf csf.help /usr/local/csf/lib/
    chmod 755 /usr/local/man/
    chmod 755 /usr/local/man/man1/
    chmod 644 /usr/local/man/man1/csf.1

    find /etc/csf /var/lib/csf /usr/local/csf -type d -exec chmod 700 {} +
    find /etc/csf /var/lib/csf /usr/local/csf/bin /usr/local/csf/lib \
        /usr/local/csf/tpl /usr/local/csf/profiles -type f -exec chmod 600 {} +
    chmod 600 /var/log/lfd.log*

    for f in /usr/local/csf/bin/*.pl /usr/local/csf/bin/*.sh /usr/local/csf/bin/*.pm \
             /etc/csf/*.pl /etc/csf/*.cgi /etc/csf/*.sh /etc/csf/*.php /etc/csf/*.py \
             /etc/csf/webmin/csf/index.cgi; do
        [ -e "$f" ] && chmod -v 700 "$f"
    done
    chmod -v 644 /etc/cron.d/lfd-cron
    chmod -v 644 /etc/cron.d/csf-cron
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
#	@app			cPanel / WHM
#	@desc			Set various cpanel file permissions, create directories, copy files.
# #

run mkdir -p /usr/local/cpanel/whostmgr/docroot/cgi/configserver
run chmod 700 /usr/local/cpanel/whostmgr/docroot/cgi/configserver
run mkdir -p /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf
run chmod 700 /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf

run cp -avf cpanel/csf.cgi /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf.cgi
run chmod -v 700 /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf.cgi

run cp -avf csf/ /usr/local/cpanel/whostmgr/docroot/cgi/configserver/
run cp -avf cpanel/Driver /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf/
run cp -avf cpanel/csf.tmpl /usr/local/cpanel/whostmgr/docroot/templates/

# #
#	@app			cPanel / WHM
#	@desc			Reads the cPanel version from /usr/local/cpanel/version and extracts the second number (the build version).
#						› If cpanel version is < 65, update file cpanel/csf.conf to use target=mainFrame
#						› If cpanel version is 65+, update file cpanel/csf.conf to use target=_self
# #

VERSION=`cat /usr/local/cpanel/version | cut -d '.' -f2`
if [ "$VERSION" -lt "65" ]; then
    run sed -i "s/^target=.*$/target=mainFrame/" cpanel/csf.conf
    echo "cPanel v$VERSION, target set to mainFrame"
else
    run sed -i "s/^target=.*$/target=_self/" cpanel/csf.conf
    echo "cPanel v$VERSION, target set to _self"
fi

# #
#	@app			cPanel / WHM
#	@desc			Copy local cpanel/csf.conf to cpanel files
#					Copy local cpanel/upgrade.sh to cpanel files
#					Chmod copied upgrade.sh
# #

run cp -avf cpanel/csf.conf /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf/csf.conf
run cp -avf cpanel/upgrade.sh /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf/upgrade.sh
run chmod 700 /usr/local/cpanel/whostmgr/docroot/cgi/configserver
run chmod 700 /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf
run chmod 700 /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf.cgi
run chmod 700 /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf/upgrade.sh

# #
#	@app			cPanel / WHM
#	@desc			AppConfig support
#						If /usr/local/cpanel/bin/register_appconfig exists (newer cPanel):
#							› Copy CSF AppConfig driver to cpanel's driver dir
#							› Touch driver folder, update timestamp
#							› Register CSF AppConfig driver with cpanel
#							› Remove legacy CSF CGI installer from WHM
#						If cPanel using older version without AppConfig Support
#							› Install legacy CSF CGI addon (addon_csf.cgi) to WHM
#							› Copy CSF UI files into WHM CGI directory
#							› Fix permissions on /var/cpanel/apps
#							› Copy old format CSF config to /var/cpanel/apps/csf.conf
#							› Fix perms on /var/cpanel/apps/csf.conf
# #

if [ -e "/usr/local/cpanel/bin/register_appconfig" ]; then
    run /bin/cp -af /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf/Driver/* /usr/local/cpanel/Cpanel/Config/ConfigObj/Driver/
    run /bin/touch /usr/local/cpanel/Cpanel/Config/ConfigObj/Driver

    run /usr/local/cpanel/bin/register_appconfig /usr/local/cpanel/whostmgr/docroot/cgi/configserver/csf/csf.conf
    run /bin/rm -f /usr/local/cpanel/whostmgr/docroot/cgi/addon_csf.cgi
    run /bin/rm -Rf /usr/local/cpanel/whostmgr/docroot/cgi/csf
else
    run cp -avf cpanel/csf.cgi /usr/local/cpanel/whostmgr/docroot/cgi/addon_csf.cgi
    run chmod -v 700 /usr/local/cpanel/whostmgr/docroot/cgi/addon_csf.cgi
    run cp -avf csf/ /usr/local/cpanel/whostmgr/docroot/cgi/
    if [ ! -d "/var/cpanel/apps" ]; then
        run mkdir /var/cpanel/apps
        run chmod 755 /var/cpanel/apps
    fi
    run /bin/cp -avf cpanel/csf.conf.old /var/cpanel/apps/csf.conf
    run chmod 600 /var/cpanel/apps/csf.conf
fi

# #
#   Systemd & SysV Init
# #

prinp "${APP_NAME_SHORT:-CSF} > Systemd & SysV Init Setup" \
       "Detecting init system (systemd or SysV Init)"

# #
#	Check systemd assigned to PID 1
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

    run copi "lfd.service" "/usr/lib/systemd/system/"
    lfd_service_copy_status=$?

    if [ "${lfd_service_copy_status}" -ne 0 ]; then
        error "    Failed to install ${redl}lfd.service${greym}"
        exit "${lfd_service_copy_status}"
    fi

    run copi "csf.service" "/usr/lib/systemd/system/"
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
    run systemctl daemon-reload

    # #
    #   Enable csf / lfd services
    #   Disable firewalld
    # #

    info "    Enabling systemctl services ${bluel}csf.service${greym} and ${bluel}lfd.service${greym}"
    run systemctl enable csf.service
    run systemctl enable lfd.service

    if systemctl list-unit-files --no-legend --no-pager 2>/dev/null | grep -q '^firewalld\.service[[:space:]]'; then
        info "    Disabling systemctl service ${bluel}firewalld${greym}"
        run systemctl disable firewalld.service
        run systemctl stop firewalld.service
        run systemctl mask firewalld.service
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
#   @app        cPanel / WHM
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