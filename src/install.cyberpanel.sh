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

ARG_SCRIPT="${1:-install.cyberpanel.sh}"
ARG_PANEL="${2:-CyberPanel}"

# #
#   Global Variables
# #

argDryrun="${argDryrun:-false}"
dr="$argDryrun"

# #
#	Check if any other panels are installed first
# #

if [ -e "/usr/local/cpanel/version" ]; then
    info "    Detected ${bluel}cPanel${greym} on this workstation; running installer ${greym}"
    echo
    /bin/sh "${script_dir}/install.cpanel.sh" "install.cpanel.sh" "cPanel"
    exit "$?"
elif [ -e "/usr/local/directadmin/directadmin" ]; then
    info "    Detected ${bluel}DirectAdmin${greym} on this workstation; running installer ${greym}"
    echo
    /bin/sh "${script_dir}/install.directadmin.sh" "install.directadmin.sh" "DirectAdmin"
    exit "$?"
fi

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
        info "    Creating and setting permissions ${bluel}600${greym} on folder ${bluel}${d}${greym}"
        run mkdir -p "$d"
        if [ $? -eq 0 ]; then
            run chmod 600 "$d"
            if [ $? -eq 0 ]; then
                ok "    Successfully created folder and set permission ${bluel}600${greym} on ${greenl}${d}${greym}"
            else
                error "    Failed to set permission ${bluel}600${greym} on folder ${redl}${d}${greym}"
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
        cp -avf csf.cyberpanel.conf /etc/csf/csf.conf
    fi

    if [ ! -d /var/lib/csf ]; then
        mkdir -v -p -m 0600 /var/lib/csf
    fi
    if [ ! -d /usr/local/csf/lib ]; then
        mkdir -v -p -m 0600 /usr/local/csf/lib
    fi
    if [ ! -d /usr/local/csf/bin ]; then
        mkdir -v -p -m 0600 /usr/local/csf/bin
    fi
    if [ ! -d /usr/local/csf/tpl ]; then
        mkdir -v -p -m 0600 /usr/local/csf/tpl
    fi

    if [ ! -e "/etc/csf/csf.allow" ]; then
        cp -avf csf.cyberpanel.allow /etc/csf/csf.allow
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
        cp -avf csf.cyberpanel.ignore /etc/csf/csf.ignore
    fi
    if [ ! -e "/etc/csf/csf.pignore" ]; then
        cp -avf csf.cyberpanel.pignore /etc/csf/csf.pignore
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

    mkdir webmin/csf/images
    mkdir ui/images
    mkdir da/images
    mkdir interworx/images

    cp -avf csf/* webmin/csf/images/
    cp -avf csf/* ui/images/
    cp -avf csf/* da/images/
    cp -avf csf/* interworx/images/

    cp -avf messenger/*.php messenger/*.html /etc/csf/messenger/
    cp -avf uninstall.cyberpanel.sh /usr/local/csf/bin/uninstall.sh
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
    cp -avf lfd.logrotate /etc/logrotate.d/lfd
    chcon --reference /etc/logrotate.d /etc/logrotate.d/lfd
    cp -avf apf_stub.pl /etc/csf/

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
${greyd}\n${greym}Place scripts in this folder you want to load ${bold}${greenl}before${end}${greym} ${APP_NAME_SHORT:-CSF} imports firewall rules.${greyd} \
${greyd}\n\n${blued}Post Loader Path:	${greyd}.....${yellowl} ${_loader_path_post}${greyd} \
${greyd}\n${greym}Place scripts in this folder you want to load ${bold}${greenl}after${end}${greym} ${APP_NAME_SHORT:-CSF} imports firewall rules.${greyd}"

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
    cp -avf csf.help /usr/local/csf/lib/
    chmod 755 /usr/local/man/
    chmod 755 /usr/local/man/man1/
    chmod 644 /usr/local/man/man1/csf.1

    chmod -R 600 /etc/csf
    chmod -R 600 /var/lib/csf
    chmod -R 600 /usr/local/csf/bin
    chmod -R 600 /usr/local/csf/lib
    chmod -R 600 /usr/local/csf/tpl
    chmod -R 600 /usr/local/csf/profiles
    chmod 600 /var/log/lfd.log*

    chmod -v 700 /usr/local/csf/bin/*.pl /usr/local/csf/bin/*.sh /usr/local/csf/bin/*.pm
    chmod -v 700 /etc/csf/*.pl /etc/csf/*.cgi /etc/csf/*.sh /etc/csf/*.php /etc/csf/*.py
    chmod -v 700 /etc/csf/webmin/csf/index.cgi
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

installer_auto_migration "${CSF_AUTO_CYBERPANEL}"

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
    #	Reload daemon
    # #

    info "    Running systemctl ${bluel}daemon-reload${greym}"
    run systemctl daemon-reload

    # #
    #	Enable csf / lfd services
    #	Disable firewalld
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
#	Step › Permissions
# #

prinp "${APP_NAME_SHORT:-CSF} > File Permissions" \
       "This step ensures that your ${APP_NAME_SHORT:-CSF} files contain the correct folder and file permissions."

# #
#   List of directories to set ownership
# #

dirs="/etc/csf /var/lib/csf /usr/local/csf"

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
        warn "    Could not set ownership ${yellowl}${CSF_CHOWN_GENERAL}${greym}; file does not exist: ${yellowl}${file}${greym}"
    fi
done

# #
#	Step › Cyberpanel Integration
# #

prinp "${APP_NAME_SHORT:-CSF} > Cyberpanel Integration" \
       "This step will set up integration between ${APP_NAME_SHORT:-CSF} and Cyberpanel."

# #
#	@app			CyberPanel
#	@desc			Set specific VestaCP integration
#   
#	Cyberpanel Structure Reference
#	    stat -c "%n %U:%G %a" /usr/local/CyberCP/CyberCP/*
#		    /usr/local/CyberCP/CyberCP/__init__.py 			root:root 		644
#		    /usr/local/CyberCP/CyberCP/__pycache__ 			root:root 		755
#		    /usr/local/CyberCP/CyberCP/secMiddleware.py 	root:root 		644
#		    /usr/local/CyberCP/CyberCP/SecurityLevel.py 	root:root 		644
#		    /usr/local/CyberCP/CyberCP/settings.py 			root:cyberpanel 640
#		    /usr/local/CyberCP/CyberCP/urls.py 				root:root 		644
#		    /usr/local/CyberCP/CyberCP/wsgi.py 				root:root 		644
# #

run mkdir -vp /usr/local/CyberCP/public/static/configservercsf/
run cp -avf csf/* /usr/local/CyberCP/public/static/configservercsf/
run cp -avf csf/* cyberpanel/configservercsf/static/configservercsf/
run chmod 755 /usr/local/CyberCP/public/static/configservercsf/

run cp cyberpanel/cyberpanel.pl /usr/local/csf/bin/
run chmod 700 /usr/local/csf/bin/cyberpanel.pl
run cp -avf cyberpanel/configservercsf /usr/local/CyberCP/

run mkdir -p /home/cyberpanel/plugins
run touch /home/cyberpanel/plugins/configservercsf

# #
#	@app			CyberPanel
#	@desc			Open
#		                /usr/local/CyberCP/CyberCP/settings.py
#	                Find
#		                'pluginHolder',
#	                Add Above
#		                'configservercsf',
#   
#	@target			/usr/local/CyberCP/CyberCP/settings.py
#	@perms			root:cyberpanel 640
# #

SETTINGSPY_FILE="/usr/local/CyberCP/CyberCP/settings.py"
if [ -f "$SETTINGSPY_FILE" ] && [ "$dr" = "false" ]; then
    info "    Scan Cyberpanel modification ${bluel}settings.py${greym}"
    label "         find ${oranged}'pluginHolder',${greyd}"
    label "         add above ${oranged}'configservercsf',${greyd}"
    label "         in ${oranged}${SETTINGSPY_FILE}${greyd}"

    if ! grep "configservercsf" "$SETTINGSPY_FILE" >/dev/null 2>&1; then
        SETTINGSPY_TEMP="/tmp/settings.py.$$"
        i=1

        # #
        #	Ensure temp file does not collide
        # #

        while [ -e "$SETTINGSPY_TEMP" ]; do
            SETTINGSPY_TEMP="/tmp/settings.py.$$.$i"
            i=$((i + 1))
        done

        # #
        #	Store original file permission + owner:group to restore after patched
        #		settings.py requires root:cyberpanel 0640
        # #

        if stat --version >/dev/null 2>&1; then
            # GNU stat (Linux)
            FILE_MODE=$(stat -c %a "$SETTINGSPY_FILE")
            FILE_OWNER=$(stat -c %u "$SETTINGSPY_FILE")
            FILE_GROUP=$(stat -c %g "$SETTINGSPY_FILE")
        else
            # BSD/macOS stat
            FILE_MODE=$(stat -f %Lp "$SETTINGSPY_FILE")
            FILE_OWNER=$(stat -f %u "$SETTINGSPY_FILE")
            FILE_GROUP=$(stat -f %g "$SETTINGSPY_FILE")
        fi

        trap 'rm -f "$SETTINGSPY_TEMP"' EXIT INT TERM

        # #
        #	Insert 'configservercsf' above pluginHolder
        # #

        sed "/pluginHolder/ i \
    \ \ \ \ 'configservercsf'," "$SETTINGSPY_FILE" > "$SETTINGSPY_TEMP" \
            && mv "$SETTINGSPY_TEMP" "$SETTINGSPY_FILE" \
            && chown "$FILE_OWNER:$FILE_GROUP" "$SETTINGSPY_FILE" \
            && chmod "$FILE_MODE" "$SETTINGSPY_FILE"

        ok "    Apply Cyberpanel modification ${greenl}settings.py${greym} (add ${greend}configservercsf${greym})"
        label "     ${SETTINGSPY_FILE}"

        trap - EXIT INT TERM
    else
        ok "    Skip Cyberpanel modification ${greenl}settings.py${greym} (already applied)"
    fi
fi

# #
#	@app			CyberPanel
#	@desc			Open
#		                /usr/local/CyberCP/CyberCP/urls.py
#	                Find
#		                path('plugins/', include('pluginHolder.urls')),
#	                Add Above
#		                path('configservercsf/',include('configservercsf.urls')),
#   
#	@target			/usr/local/CyberCP/CyberCP/urls.py
#	@perms			root:root 644
# #

URLSPY_FILE="/usr/local/CyberCP/CyberCP/urls.py"
if [ -f "$URLSPY_FILE" ] && [ "$dr" = "false" ]; then
    info "    Scan Cyberpanel modification ${bluel}register menu${greym}"
    label "         find ${oranged}path('plugins/', include('pluginHolder.urls')),${greyd}"
    label "         add ${oranged}path('configservercsf/',include('configservercsf.urls')),${greyd}"
    label "         in ${oranged}${URLSPY_FILE}${greyd}"

    if ! grep "configservercsf" "$URLSPY_FILE" >/dev/null 2>&1; then
        URLSPY_TEMP="/tmp/urls.py.$$"
        i=1

        # #
        #	Ensure temp file does not collide
        # #

        while [ -e "$URLSPY_TEMP" ]; do
            URLSPY_TEMP="/tmp/urls.py.$$.$i"
            i=$((i + 1))
        done

        # #
        #	Store original file permission to restore after patched
        # #

        if stat --version >/dev/null 2>&1; then
            FILE_MODE=$(stat -c %a "$URLSPY_FILE")		# GNU stat
        else
            FILE_MODE=$(stat -f %Lp "$URLSPY_FILE")		# BSD/macOS stat
        fi

        trap 'rm -f "$URLSPY_TEMP"' EXIT INT TERM

        # #
        #	Insert the CSF URL above pluginHolder
        # #

        sed "/pluginHolder/ i \
    \ \ \ \ path('configservercsf/',include('configservercsf.urls'))," \
            "$URLSPY_FILE" > "$URLSPY_TEMP" \
            && mv "$URLSPY_TEMP" "$URLSPY_FILE" \
            && chmod "$FILE_MODE" "$URLSPY_FILE"

        ok "    Apply Cyberpanel modification ${greenl}register menu${greym}"
        label "     ${URLSPY_FILE}"

        trap - EXIT INT TERM
    else
        ok "    Skip Cyberpanel modification ${greenl}register menu${greym} (already applied)"
    fi
else
    warn "    Abort Cyberpanel modification ${yellowl}register menu${greym} (target file not found)"
    label "     ${URLSPY_FILE}"
fi

# #
#	if ! cat /usr/local/CyberCP/baseTemplate/templates/baseTemplate/index.html | grep -q configservercsf; then
#   	sed -i "/url 'csf'/ i <li><a href='/configservercsf/' title='ConfigServer Security and Firewall'><span>ConfigServer Security \&amp; Firewall</span></a></li>" /usr/local/CyberCP/baseTemplate/templates/baseTemplate/index.html
#	fi
# #

# #
#	@app			CyberPanel
#	@desc			This is for older versions of Cyberpanel, not needed in newer releases.
#   
#                   Open
#		                /usr/local/CyberCP/baseTemplate/templates/baseTemplate/index.html
#	                Find
#		                <a href="#" title="{% trans 'Plugins' %}">
#	                Insert New (above it):
#		                {% include "/usr/local/CyberCP/configservercsf/templates/configservercsf/menu.html" %}
#   
#	@target			/usr/local/CyberCP/baseTemplate/templates/baseTemplate/index.html
#	@perms			root:root 644
# #

BASEINDEX_FILE="/usr/local/CyberCP/baseTemplate/templates/baseTemplate/index.html"
if [ -f "$BASEINDEX_FILE" ] && [ "$dr" = "false" ]; then
    info "    Scan Cyberpanel modification ${bluel}legacy menu support${greym}"
    label "         find ${oranged}<a href=\"#\" title=\"{% trans 'Plugins' %}\">${greyd}"
    label "         insert ${oranged}{% include \"/usr/local/CyberCP/configservercsf/templates/configservercsf/menu.html\" %}${greyd}"
    label "         in ${oranged}${BASEINDEX_FILE}${greyd}"

    if ! grep "configserver" "$BASEINDEX_FILE" >/dev/null 2>&1; then
        BASEINDEX_TEMP="/tmp/index.html.$$"
        i=1

        # #
        #	Ensure temp file does not collide
        # #

        while [ -e "$BASEINDEX_TEMP" ]; do
            BASEINDEX_TEMP="/tmp/index.html.$$.$i"
            i=$((i + 1))
        done

        # #
        #	Store original file permission to restore after patched
        # #

        if stat --version >/dev/null 2>&1; then
            FILE_MODE=$(stat -c %a "$BASEINDEX_FILE")		# GNU stat
        else
            FILE_MODE=$(stat -f %Lp "$BASEINDEX_FILE")		# BSD/macOS stat
        fi

        trap 'rm -f "$BASEINDEX_TEMP"' EXIT INT TERM

        # #
        #	Insert the CSF menu include above the Plugins line
        # #

        sed "/trans 'Plugins'/ i \
\{\% include \"/usr/local/CyberCP/configservercsf/templates/configservercsf/menu.html\" \%\}" \
            "$BASEINDEX_FILE" > "$BASEINDEX_TEMP" \
            && mv "$BASEINDEX_TEMP" "$BASEINDEX_FILE" \
            && chmod "$FILE_MODE" "$BASEINDEX_FILE"

        ok "    Apply Cyberpanel modification ${greenl}legacy menu support${greym}"
        label "     ${BASEINDEX_FILE}"

        trap - EXIT INT TERM
    else
        ok "    Skip Cyberpanel modification ${greenl}legacy menu support${greym} (already applied)"
    fi
else
    warn "    Abort Cyberpanel modification ${yellowl}legacy menu support${greym} (target file not found)"
    label "     ${BASEINDEX_FILE}"
fi

# #
#	@app			CyberPanel
#	@desc			For newer versions of CyberPanel.
#   
#                   Open
#		                /usr/local/CyberCP/baseTemplate/templates/baseTemplate/index.html
#	                Find
#		                <a href="{% url 'imunify' %}" class="menu-item">
#			                <span>Imunify 360</span>
#		                </a>
#	                Add Above
#		                <a href="{% url 'configservercsf' %}" class="menu-item">
#			                <span>CSF</span>
#		                </a>
#   
#	@target			/usr/local/CyberCP/baseTemplate/templates/baseTemplate/index.html
#	@perms			root:root 644
#	@todo			Make POSIX compliant
# #

BASEINDEX_MENU_MODERN_FILE="/usr/local/CyberCP/baseTemplate/templates/baseTemplate/index.html"
if [ -f "$BASEINDEX_MENU_MODERN_FILE" ] && [ "$dr" = "false" ]; then
    info "    Scan Cyberpanel modification ${bluel}modern menu support${greym}"
    label "         find ${oranged}<span>Imunify 360</span>${greyd}"
    label "         add ${oranged}<span>CSF</span>${greyd}"
    label "         in ${oranged}${BASEINDEX_MENU_MODERN_FILE}${greyd}"

    if ! grep -q "configservercsf" "$BASEINDEX_MENU_MODERN_FILE"; then
        run sed -i '/url '\''imunify'\''/ i \
                    <a href="{% url '\''configservercsf'\'' %}" class="menu-item">\
                        <span>CSF</span>\
                    </a>' "$BASEINDEX_MENU_MODERN_FILE"

        ok "    Apply Cyberpanel modification ${greenl}modern menu support${greym}"
        label "     ${BASEINDEX_MENU_MODERN_FILE}"
    else
        ok "    Skip Cyberpanel modification ${greenl}modern menu support${greym} (already applied)"
    fi
else
    warn "    Abort Cyberpanel modification ${yellowl}modern menu support${greym} (target file not found)"
    label "     ${BASEINDEX_MENU_MODERN_FILE}"
fi

# #
#	@app			CyberPanel v3.x.x
#	@desc			Rename Firewall hub tile to identify CSF integration.
#   
#                   Change:
#		                Firewall
#		                Manage rules
#	                To:
#		                ConfigServer Firewall
#		                Manage CSF
#   
#	@target			/usr/local/CyberCP/baseTemplate/templates/baseTemplate/hub.html
#	@perms			root:root 644
# #

HUB_MENU_FILE="/usr/local/CyberCP/baseTemplate/templates/baseTemplate/hub.html"

if [ -f "$HUB_MENU_FILE" ] && [ "$dr" = "false" ]; then
    info "    Scan Cyberpanel modification ${bluel}hub CSF menu text${greym}"
    label "         change ${oranged}Firewall > Manage rules${greyd}"
    label "         to ${oranged}ConfigServer Firewall > Manage CSF${greyd}"
    label "         in ${oranged}${HUB_MENU_FILE}${greyd}"

    if grep -F '{% trans "ConfigServer Firewall" %}' "$HUB_MENU_FILE" |
        grep -F '{% trans "Manage CSF" %}' >/dev/null 2>&1; then
        ok "    Skip Cyberpanel modification ${greenl}hub CSF menu text${greym} (already applied)"
    elif grep -F '{% trans "Firewall" %}' "$HUB_MENU_FILE" |
        grep -F '{% trans "Manage rules" %}' >/dev/null 2>&1; then

        if run sed -i.csf-backup \
            -e '/fire-flame-curved/s|{% trans "Firewall" %}|{% trans "ConfigServer Firewall" %}|' \
            -e '/fire-flame-curved/s|{% trans "Manage rules" %}|{% trans "Manage CSF" %}|' \
            "$HUB_MENU_FILE"; then
            ok "    Apply Cyberpanel modification ${greenl}hub CSF menu text${greym}"
            label "     ${HUB_MENU_FILE}"
            label "     Backup: ${HUB_MENU_FILE}.csf-backup"
        else
            error "    Fail Cyberpanel modification ${redl}hub CSF menu text${greym}"
            run cp -p "${HUB_MENU_FILE}.csf-backup" "$HUB_MENU_FILE"
            exit 1
        fi
    else
        warn "    Skip Cyberpanel modification ${yellowl}hub CSF menu text${greym} (expected tile not found)"
        label "     ${HUB_MENU_FILE}"
    fi
else
    warn "    Abort Cyberpanel modification ${yellowl}hub CSF menu text${greym} (target file not found)"
    label "     ${HUB_MENU_FILE}"
fi

# #
#	@app			CyberPanel
#	@desc			In Django 2.x+, URL routing switched from the old url() function to the newer path().
#                       which means older versions of Cyberpabel require url().
#                   Check the target file to see if we need to convert back to the old url() method.
#   
#                   Change
#		                from django.urls import path
#	                To
#		                from django.conf.urls import url
#   
#	@target			/usr/local/CyberCP/CyberCP/urls.py
#	@perms			root:root 644
#	@todo			Make POSIX compliant
# #

DJANGOLEGACY_FILE="/usr/local/CyberCP/CyberCP/urls.py"
if [ -f "$DJANGOLEGACY_FILE" ] && [ "$dr" = "false" ]; then
    info "    Scan Cyberpanel modification ${bluel}Django legacy urls${greym}"
    label "         change ${oranged}django.urls import path${greyd}"
    label "         to ${oranged}django.conf.urls import url${greyd}"
    label "         in ${oranged}${DJANGOLEGACY_FILE}${greyd}"

    if grep -q "import url" "$DJANGOLEGACY_FILE"; then
        run sed -i \
            -e "s/from django\.urls import path/from django.conf.urls import url/g" \
            -e "s|path('', views.configservercsf, name='configservercsf')|url(r'^$', views.configservercsf, name='configservercsf')|g" \
            -e "s|path('iframe', views.configservercsfiframe, name='configservercsfiframe')|url(r'^iframe/$', views.configservercsfiframe, name='configservercsfiframe')|g" \
            -e "s/path(/url(/g" \
            "$DJANGOLEGACY_FILE"

        ok "    Apply Cyberpanel modification ${greenl}Django legacy urls${greym}"
        label "     ${DJANGOLEGACY_FILE}"
    else
        ok "    Skip Cyberpanel modification ${greenl}Django legacy urls${greym} (already applied)"
    fi
else
    warn "    Abort Cyberpanel modification ${yellowl}Django legacy urls${greym} (target file not found)"
    label "     ${DJANGOLEGACY_FILE}"
fi

# #
#	@app			CyberPanel
#	@desc		    Saving form on "Firewall Configuration" page will toss the following error:
#		                {"error_message": "Data supplied is not accepted, following characters are not allowed in the input ` $ & ( ) [ ] { } ; : 
#			                \u2018 < >.", "errorMessage": "Data supplied is not accepted, following characters are not allowed in the input ` $ & ( ) [ ] { } ; : \u2018 < >."}
#   
#                   Around 07/25, Cyberpabel removed path "configservercsf" from whitelisted path.
#                   
#                   Manually re-add exception.
#   
#                   Adds
#                       if not isAPIEndpoint and valueAlreadyChecked == 0:
#	
#                           if 'configservercsf' in pathActual:
#                               continue
#   
#	@target			/usr/local/CyberCP/CyberCP/secMiddleware.py
#	@perms			root:root 644
# #

SECMID_FILE="/usr/local/CyberCP/CyberCP/secMiddleware.py"
SECMID_TARGET_IF="if not isAPIEndpoint and valueAlreadyChecked == 0:"
BYPASS_LINE="                        if 'configservercsf' in pathActual:"
BYPASS_CONT="                            continue"

if [ -f "$SECMID_FILE" ] && [ "$dr" = "false" ]; then
    info "    Scan Cyberpanel modification ${bluel}secMiddleware.py security exception${greym}"
    label "         add ${oranged}if 'configservercsf' in pathActual:${greyd}"
    label "              ${oranged}continue${greyd}"
    label "         in ${oranged}${SECMID_FILE}${greyd}"

    # #
    #	Skip if exception already present
    # #

    if grep "if 'configservercsf' in pathActual" "$SECMID_FILE" >/dev/null 2>&1; then
        ok "    Skip Cyberpanel modification ${greenl}secMiddleware.py security exception${greym} (already applied)"
    else
        # #
        #	Backup
        # #

        SECMID_BACKUP="${SECMID_FILE}.bak.$$"
        run cp -p "$SECMID_FILE" "$SECMID_BACKUP" ||
        {
            error "    Fail Cyberpanel modification ${redl}secMiddleware.py security exception${greym} (cannot create backup)${greym}"
            label "     ${SECMID_BACKUP}"
            exit 1
        }

        SECMID_TEMP="${SECMID_FILE}.tmp.$$"
        i=1

        while [ -e "$SECMID_TEMP" ]; do
            SECMID_TEMP="${SECMID_FILE}.tmp.$$.$i"
            i=$((i + 1))
        done

        # #
        #	Store original file permission to restore after patched
        # #

        if stat --version >/dev/null 2>&1; then
            FILE_MODE=$(stat -c %a "$SECMID_FILE")		# GNU stat
        else
            FILE_MODE=$(stat -f %Lp "$SECMID_FILE")		# BSD/macOS stat
        fi

        trap 'rm -f "$SECMID_TEMP"' EXIT INT TERM

        # #
        #	Insert bypass after every target line
        # #

        while IFS= read -r line || [ -n "$line" ]; do
            printf '%s\n' "$line" >>"$SECMID_TEMP"

            case "$line" in
                *"$SECMID_TARGET_IF"*)
                    printf '%s\n' '' >>"$SECMID_TEMP"
                    printf '%s\n' "$BYPASS_LINE" >>"$SECMID_TEMP"
                    printf '%s\n' "$BYPASS_CONT" >>"$SECMID_TEMP"
                    printf '%s\n' '' >>"$SECMID_TEMP"
                    ;;
            esac
        done <"$SECMID_FILE"

        if cp -p "$SECMID_TEMP" "$SECMID_FILE"; then

            # #
            #	Restore original permissions
            # #

            run chmod "$FILE_MODE" "$SECMID_FILE"
            ok "    Apply Cyberpanel modification ${greenl}secMiddleware.py security exception${greym} (look for every occurrence of:${greym})"
            label "     ${SECMID_TARGET_IF}"
        else
            error "    Fail Cyberpanel modification ${redl}secMiddleware.py security exception${greym} (cannot write patched file - restoring backup)"
            label "     ${SECMID_BACKUP} => ${SECMID_FILE}"
        
            run cp -p "$SECMID_BACKUP" "$SECMID_FILE" >/dev/null 2>&1 || true
            exit 1
        fi

        trap - EXIT INT TERM
        run rm -f "$SECMID_TEMP"
    fi
else
    warn "    Abort Cyberpanel modification ${yellowl}secMiddleware.py security exception${greym} (target file not found)"
    label "     ${SECMID_FILE}"
fi

# #
#	restart services
# #

info "    Restarting Cyberpanel service ${bluel}lscpd${greym}${greym}"
run service lscpd restart >/dev/null 2>&1
if [ $? -eq 0 ]; then
    ok "    Successfully restarted service ${greenl}lscpd${greym}"
else
    error "    Failed to restart service ${redl}lscpd"
fi

info "    Restarting Cyberpanel service ${bluel}lsws${greym}${greym}"
run service lsws restart >/dev/null 2>&1
if [ $? -eq 0 ]; then
    ok "    Successfully restarted service ${greenl}lsws${greym}"
else
    error "    Failed to restart service ${redl}lsws"
fi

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