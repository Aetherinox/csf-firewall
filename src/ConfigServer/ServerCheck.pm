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
#   @updated            12.31.2026
#   @file               ServerCheck.pm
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

## no critic (RequireUseWarnings, ProhibitExplicitReturnUndef, ProhibitMixedBooleanOperators, RequireBriefOpen)

# #
#   Declare › Package
# #

package ConfigServer::ServerCheck;

# #
#   Declare › Use
# #

use strict;
use lib '/usr/local/csf/lib';
use Fcntl ( );
use File::Basename ( );
use Socket ( );
use IPC::Open3 ( );
use ConfigServer::Slurp ( );
use ConfigServer::Sanity ( );
use ConfigServer::Config ( );
use ConfigServer::GetIPs ( );
use ConfigServer::CheckIP ( );
use ConfigServer::Service ( );
use ConfigServer::GetEthDev ( );
use ConfigServer::Logger ( );
use ConfigServer::URLGet ( );
use ConfigServer::Packages ( );
use ConfigServer::License ( );
use ConfigServer::Secrets ( );

# #
#	ServerCheck › Version
# #

our $VERSION = '16.02';

# #
#	ServerCheck › Generic
# #

use constant IS_DEBUG => 0;

# #
#	ServerCheck › CSF Config File
# #

use constant CSF_CONF => "/etc/csf/csf.conf";

# #
#	ServerCheck › Min Supported Distro
# #

use constant
{
    MIN_FEDORA  => 30,      # Fedora 30+
    MIN_RH      => 6,       # RHEL / Centos / Almalinux / Rocky 6+
    MIN_DEBIAN  => 10,      # Debian 10+
    MIN_UBUNTU  => 20.04,   # Ubuntu 20.04+
};

# #
#	ServerCheck › Ports
# #

use constant
{
    PORT_TELNET => 23,
    PORT_DNS    => 53,
};

# #
#	ServerCheck › Services › Optional
#   
#   Services checked by security report, eligible for automatic
#   disabling.
#   
#   These services can be shut down via CSF's web ui, first requires
#   user to confirm shutdown before actually doing it.
#   
#   View Unused (RHEL):
#       sudo dnf list --autoremove
#       sudo dnf repoquery --unneeded
#   
#   List Services:
#       systemctl list-units --type=service --state=running --no-pager
#       systemctl list-units --type=service --all --state=inactive --no-pager
#       systemctl list-unit-files --type=service --state=disabled --no-pager
# #

my @SERVICES_OPTIONAL =
(
    "abrt-xorg",        "abrtd",                "alsa-state",       "anacron",      "avahi-daemon",
    "avahi-dnsconfd",   "bluetooth",            "bolt",             "canna",        "colord",
    "cups",             "cups-config-daemon",   "cupsd",            "firewalld",    "FreeWnn",
    "gssproxy",         "hidd",                 "iiim",             "ksmtuned",     "mDNSResponder",
    "ModemManager",     "nfslock",              "nifd",             "packagekit",   "pcscd",
    "portreserve",      "pulseaudio",           "qpidd",            "rpcbind",      "rpcidmapd",
    "saslauthd",        "sbadm",                "wpa_supplicant",   "xfs",          "xinetd",
    "woff2",            "rexec",                "apport",           "zeitgeist"
);

# #
#	ServerCheck › Services › Review Only
#   
#   Services that may be required for networking, auth, jobs, storage
#   or other server functionality.
#   
#   These services are shown in the report, but cannot be stopped or
#   disabled through CSF. User must stop them manually.
# #

my %SERVICES_REVIEWONLY = map { $_ => 1 } qw(
    anacron         bolt            gssproxy            ksmtuned
    ModemManager    nfslock         nifd                pcscd
    portreserve     qpidd           rpcbind             rpcidmapd
    saslauthd       sbadm           wpa_supplicant      xinetd
    firewalld
);

# #
#	ServerCheck › Package › Lifecycle › Map
#
#   Upstream security support lifecycle for packages and libraries.
#
#   eol             Last day or month of upstream security support.
#                   Use Date format(s):
#                       YYYY-MM-DD
#                       YYYY-MM
#
#                   An undef date means "no EOL date currently
#                   configured for a known branch".
#
#   legacy_before   All release branches older than this ver are
#                   considered EOL.
# #

my %MAP_PKG_LIFECYCLE =
(
    # #
    #   Apache HTTP Server
    #   
    #   @ref        https://httpd.apache.org/
    #               https://endoflife.date/apache-http-server
    # #

    'apache' =>
    {
        legacy_before   => '2.2',

        '2.2'           => { eol => '2017-12' },
        '2.4'           => { eol => undef },
    },

    # #
    #   Nginx
    #   
    #   Nginx doesn't publish fixed EOL dates (check endoflife.date).
    #   Current stable and mainline branches supported. Older upstream
    #   branches are legacy.
    #   
    #   @ref        https://nginx.org/en/download.html
    #               https://nginx.org/en/security_advisories.html
    #               https://endoflife.date/nginx
    # #

    'nginx' =>
    {
        legacy_before   => '1.21',

        '1.21'          => { eol => '2022-06-21' },
        '1.22'          => { eol => '2023-04-11' },
        '1.23'          => { eol => '2023-05-23' },
        '1.24'          => { eol => '2024-04-23' },
        '1.25'          => { eol => '2024-05-29' },
        '1.26'          => { eol => '2025-04-23' },
        '1.27'          => { eol => '2025-06-24' },
        '1.28'          => { eol => '2026-04-14' },
        '1.29'          => { eol => '2026-05-13' },
        '1.30'          => { eol => undef },
        '1.31'          => { eol => undef },
    },

    # #
    #   Perl
    #   @ref        https://perldoc.perl.org/perlpolicy
    #               https://endoflife.date/perl
    # #

    'perl' =>
    {
        legacy_before   => '5.20',

        '5.20'          => { eol => '2017-05-27' },
        '5.22'          => { eol => '2018-06-01' },
        '5.24'          => { eol => '2019-05-09' },
        '5.26'          => { eol => '2020-05-30' },
        '5.28'          => { eol => '2021-06-23' },
        '5.30'          => { eol => '2022-05-22' },
        '5.32'          => { eol => '2023-06-20' },
        '5.34'          => { eol => '2024-05-20' },
        '5.36'          => { eol => '2025-05-27' },
        '5.38'          => { eol => '2026-07-02' },
        '5.40'          => { eol => '2027-06-09' },
        '5.42'          => { eol => '2028-07-03' },
        '5.44'          => { eol => '2029-07-15' },
    },

    # #
    #   PHP
    #   @ref        https://php.net/supported-versions.php
    #               https://php.net/eol.php
    # #

    'php' =>
    {
        legacy_before   => '7.0',

        '7.0'           => { eol => '2019-01-10' },
        '7.1'           => { eol => '2019-12-01' },
        '7.2'           => { eol => '2020-11-30' },
        '7.3'           => { eol => '2021-12-06' },
        '7.4'           => { eol => '2022-11-28' },

        '8.0'           => { eol => '2023-11-26' },
        '8.1'           => { eol => '2025-12-31' },
        '8.2'           => { eol => '2026-12-31' },
        '8.3'           => { eol => '2027-12-31' },
        '8.4'           => { eol => '2028-12-31' },
        '8.5'           => { eol => '2029-12-31' },
        '8.6'           => { eol => '2030-12-31' },
    },
);

# #
#	ServerCheck › Vars
# #

my (
    %config,    $cpconf,    %daconfig,      $cleanreg,      $mypid,         $childin,       $childout,
    $verbose,   $cpurl,     @processes,     $total,         $failures,      $current,       $DEBIAN,
    $output,    $sysinit,   %g_ifaces,      %g_ipv4,        %g_ipv6
);

# #
#	ServerCheck › IP
# #

my $ipv4reg = ConfigServer::Config->ipv4reg;
my $ipv6reg = ConfigServer::Config->ipv6reg;

# #
#	ServerCheck › CSS
# #

my $css_tag_location    = 'display: flex;align-items: center;gap: 4px;font-size: 0.80em;';
my $css_pill_container  = 'display: inline-flex;padding: 1px 5px;margin: 3px 1px;border-radius: 6px;min-width: 60px;vertical-align: middle;justify-content: center;align-items: center;text-align: center;line-height: 1.4 !important;font-size: 10px;font-weight: 800;font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif, "Apple Color Emoji", "Segoe UI Emoji", "Segoe UI Symbol";';

# #
#	ServerCheck › Codename
# #

my $codename = ConfigServer::Config->getCodename( );

# #
#	ServerCheck › Package › Lifecycle
#   
#   Check if pkg release still receives security updates from its
#   developers.
#   
#   Look for exact release branch first. If not listed, check if it is
#   older than the oldest supported legacy release.
#   
#   Use current UTC date unless a custom date is provided.
#   
#   @params     package         str             Pkg name
#               branch          str             Release branch (eg: 8.3)
#               today           str|undef       (Optional) UTC date (YYYY-MM-DD)
#   @return     status          str             Support status
#                                                   EOL         Security support ended
#                                                   CURRENT     Security support active
#                                                   UNKNOWN     Support status unavailable
#               eol             str|undef       Known EOL date
#                                                   undef       No EOL date available
# #

sub _pkg_lifecycle
{
    my ( $package, $branch, $today ) = @_;

    return ( 'UNKNOWN', undef )
        if !defined( $package ) or !exists( $MAP_PKG_LIFECYCLE{$package} );

    return ( 'UNKNOWN', undef )
        if !defined( $branch ) or $branch !~ /\A[0-9]+(?:\.[0-9]+)+\z/;

    if ( !defined( $today ) )
    {
        my ( undef, undef, undef, $day, $month, $year ) = gmtime( time() );
        $today = sprintf( "%04d-%02d-%02d", $year + 1900, $month + 1, $day );
    }

    return ( 'UNKNOWN', undef )
        if $today !~ /\A[0-9]{4}-[0-9]{2}-[0-9]{2}\z/;

    my $data = $MAP_PKG_LIFECYCLE{$package};

    # #
    #   Check branches: release
    # #

    if ( exists( $data->{$branch} ) )
    {
        my $eol = $data->{$branch}{eol};

        return ( 'CURRENT', undef )
            if !defined( $eol );

        return ( 'UNKNOWN', undef )
            if $eol !~ /\A[0-9]{4}-[0-9]{2}(?:-[0-9]{2})?\z/;

        return ( substr( $today, 0, length( $eol ) ) gt $eol ? 'EOL' : 'CURRENT', $eol );
    }

    # #
    #   Check branches: legacy release
    # #

    if ( defined( $data->{legacy_before} ) )
    {
        my @branch_parts = split( /\./, $branch );
        my @legacy_parts = split( /\./, $data->{legacy_before} );

        for ( my $i = 0; $i < @branch_parts or $i < @legacy_parts; $i++ )
        {
            my $local = defined( $branch_parts[ $i ] ) ? $branch_parts[ $i ] : 0;
            my $limit = defined( $legacy_parts[ $i ] ) ? $legacy_parts[ $i ] : 0;

            return ( 'EOL', undef ) if $local < $limit;

            last
                if $local > $limit;
        }
    }

    return ( 'UNKNOWN', undef );
}

# #
#   ServerCheck › Package › Lifecycle › Last EOL
#   
#   Find pkg release that most recently hit EOL. Shown to the user.
#   
#   @params     package         str             Pkg identifier
#   @return     branch          str|undef       Last expired release branch
#                                                   undef           No expired branch found
#               eol             str|undef       EOL date for that branch
#                                                   undef           No EOL date found
# #

sub _pkg_lifecycle_last_eol
{
    my ( $package ) = @_;

    return ( undef, undef )
        if !defined( $package ) or !exists( $MAP_PKG_LIFECYCLE{ $package } );

    my $last_branch;
    my $last_eol;

    foreach my $branch ( keys %{ $MAP_PKG_LIFECYCLE{ $package } } )
    {
        next
            if $branch eq 'legacy_before';

        my ( $status, $eol ) = _pkg_lifecycle( $package, $branch );

        next
            if $status ne 'EOL' or !defined( $eol );

        if ( !defined( $last_eol ) or $eol gt $last_eol )
        {
            $last_branch = $branch;
            $last_eol    = $eol;
        }
    }

    return ( $last_branch, $last_eol );
}

# #
#   ServerCheck › Package › Lifecycle › Minimum Ver
#   
#   Find oldest release that still receives updates.
#   
#   @params     package         str             Pkg identifier
#   @return     branch          str|undef       Oldest supported release branch
#                                                   undef           No supported branch found
# #

sub _pkg_lifecycle_min_version
{
    my ( $package ) = @_;

    return undef
        if !defined( $package ) or !exists( $MAP_PKG_LIFECYCLE{ $package } );

    my @curr;

    foreach my $branch ( keys %{ $MAP_PKG_LIFECYCLE{ $package } } )
    {
        next
            if $branch eq 'legacy_before';

        my ( $status ) = _pkg_lifecycle( $package, $branch );

        push( @curr, $branch )
            if $status eq 'CURRENT';
    }

    return undef
        if !@curr;

    @curr = sort
    {
        my @parts_a = split( /\./, $a );
        my @parts_b = split( /\./, $b );
        my $parts   = @parts_a > @parts_b ? scalar( @parts_a ) : scalar( @parts_b );
        my $compare = 0;

        for my $index ( 0 .. $parts - 1 )
        {
            my $part_a = defined( $parts_a[ $index ] ) ? $parts_a[ $index ] : 0;
            my $part_b = defined( $parts_b[ $index ] ) ? $parts_b[ $index ] : 0;

            $compare = $part_a <=> $part_b;

            last
                if $compare;
        }

        $compare;
    } @curr;

    return $curr[ 0 ];
}

# #
#	ServerCheck › Package › Lifecycle › Display
#
#   Check package lifecycle; add result to report.
#
#   @params     package         str             Pkg identifier
#               label           str             Pkg display name
#               ver             str             Detected ver
#               branch          str             Release branch
#   @return     void
# #

sub _pkg_lifecycle_display
{
    my ( $package, $label, $ver, $branch ) = @_;

    my ( $lifecycle, $eol ) = _pkg_lifecycle( $package, $branch );
    if ( $lifecycle eq 'UNKNOWN' )
    {
        addline(
            0,
            "$label: Support Status Unknown",
            "Unable to determine if <code>$label v$ver</code> is still supported. " .
            "Check with your software provider to see if an update is needed.",
            1
        );

        return;
    }

    if ( $lifecycle eq 'EOL' )
    {
        my $minimum = _pkg_lifecycle_min_version( $package );
        my $message = "<b>Installed:</b> $label <code>v$ver</code> (outdated). ";

        if ( defined( $eol ) )
        {
            $message .= "Security support ended: <code>$eol</code>. ";
        }

        if ( defined( $minimum ) )
        {
            $message .= "<br><b>Minimum supported:</b> $label <code>v$minimum</code> ";
        }

        $message .= "";

        addline(
            1,
            "$label: Outdated Version",
            $message
        );
    }
    else
    {
        # #
        #   Show last expired release, and user installed version
        # #

        my ( $last_branch, $last_eol ) = _pkg_lifecycle_last_eol( $package );
        my $message = '';

        if ( defined( $last_branch ) and defined( $last_eol ) )
        {
            $message = "<b>Last expired release:</b> <code>$label v$last_branch</code> " .
                "(EOL: <code>$last_eol</code>).<br>";
        }

        $message .= "<b>Installed:</b> <code>$label v$ver</code>";

        if ( defined( $eol ) )
        {
            $message .= " (EOL: <code>$eol</code>).";
        }
        else
        {
            $message .= " (no configured EOL date).";
        }

        addline(
            ( IS_DEBUG ? 1 : 0 ),
            "$label: Version Check",
            $message
        );
    }

    return;
}

# #
#	ServerCheck › Output › Start
# #

sub startoutput
{
    if ( $config{THIS_UI} and !$config{GENERIC} )
    {
        $output .= "<p align='center'><strong>Note: Internal WHM links will not work within the csf Integrated UI</strong></p>\n";
    }

    return;
}

# #
#	ServerCheck › Add Line
# #

sub debug_add
{
    return
        if !IS_DEBUG;

    my ( $title, $message ) = @_;

    $output .= "<div class='bs-callout bs-callout-danger'>\n";
    $output .= "<div style='padding-bottom: 1em;'>" . $title . "</div>\n";
    $output .= "<div style='line-height:1.4;'>" . $message . "</div>\n";
    $output .= "</div>\n";

    return;
}

# #
#	ServerCheck › Add Line
# #

sub addline
{
    my $status      = shift;
    my $check       = shift;
    my $comment     = shift;
    my $unscored    = shift;

    $total++
        if !$unscored;

    if ( $status or $unscored )
    {
        $output     .= "<tr><td style='border:1px solid #ffffff14;background-color: color-mix(in srgb, currentColor 3%, transparent);white-space: nowrap;min-width:18%;'>$check</td><td style='border:1px solid #ffffff14;width:100%'>$comment</td></tr>\n\n";
        $failures ++
            if $status and !$unscored;

        $current++;
    }
    elsif ( $verbose )
    {
        $output     .= "<tr><td style='border:1px solid #ffffff14;background-color: color-mix(in srgb, currentColor 3%, transparent);white-space: nowrap;min-width:18%;'>$check</td><td style='border:1px solid #ffffff14;width:100%'>$comment</td></tr>\n\n";
        $current++;
    }

    return;
}

# #
#   ServerCheck › Title › Add
# #

sub addtitle
{
    my $title 	= shift;

    # #
    #   Add Title › Parent Table › Start
    # #

    $output .= "<table class='table table-bordered table-solid' style='margin-bottom:0px;'>\n";

    # #
    #   Add Title › Status
    # #

    if ( defined $current and $current == 0 )
    {
        $output .= "<div class='bs-callout-success' style='background:transparent;box-shadow: inset 0 0 0 9999px color-mix(in srgb, currentColor 16%, transparent);padding:10px;'>OK</div>\n";
    }

    # #
    #   Add Title › Title
    # #

    $current    = 0;
    $output     .= "<br><thead><tr><th colspan='2'>$title</th></tr></thead>\n";

    return;
}

# #
#   ServerCheck › Output › End
# #

sub endoutput
{
    # #
    #   Output › Parent Table › End
    # #

    $output .= "</table>";
    if ( defined $current and $current == 0 )
    {
        $output .= "<div class='bs-callout-success' style='background:transparent;box-shadow: inset 0 0 0 9999px color-mix(in srgb, currentColor 16%, transparent);padding:10px;'>OK</div>\n";
    }

    # #
    #   Output › Override
    #   Allow custom override values if IS_DEBUG => 1.
    # #

    $total          = IS_DEBUG ? 100 : $total;
    $failures       = IS_DEBUG ? 75  : $failures;

    # Score 37  |  Total 47  |  Failures 10
    my $score       = $total - $failures;
    $score          = 0 if $score < 0;

    my $percent     = $total > 0 ? int( ( $score / $total ) * 100 ) : 0;
    $percent        = 0 if $percent < 0;

    my $width       = int( ( 500 / $total ) * $score ) - 4;
    $width          = 0 if $width < 0;

    # #
    #	Debug Values
    # #

    debug_add(
          "DEBUG",
          "<span style='font-weight:800;color:var( --general-page-text-n, #FFF );'>[total]</span> $total "
        . "<span style='font-weight:800;color:var( --general-page-text-n, #FFF );'>[failures]</span> $failures "
        . "<span style='font-weight:800;color:var( --general-page-text-n, #FFF );'>[score]</span> $score "
        . "<span style='font-weight:800;color:var( --general-page-text-n, #FFF );'>[percent]</span> $percent "
        . "<span style='font-weight:800;color:var( --general-page-text-n, #FFF );'>[width]</span> $width"
    );

    # #
    #	Test Standings › Legacy
    # #

    if ( $config{UI_LEGACY} == 1 )
    {
        $output 	.= "<br>\n<table align='center'>\n<tr><td><div class='panel-body' style='border: 1px solid color-mix(in srgb, currentColor 10%, transparent);'>\n";
        $output 	.= "<div style='text-align:center;padding:10px 0;'>\n";
        $output 	.= "<div style='font-size:12px;color:#646464;text-transform:uppercase;margin-bottom:2px;'>Security Score</div>\n";
        $output 	.= "<div>\n";
        $output 	.= "<span style='font-size:42px;font-weight:300;line-height:1;'>${score}&nbsp;<span style='color:#dd2d66;'>/</span>&nbsp;</span><span style='font-size:18px;color:#646464;vertical-align:top;'>${total}</span>\n";
        $output 	.= "</div>\n";
        $output 	.= "</div>\n";
        $output 	.= "<div style='text-align: center;border-bottom: 1px solid #e3e3e31a;width: 100%;margin: auto;'>\n";
        $output 	.= "<table>\n";
        $output 	.= "<tr>\n";
        $output 	.= "<td nowrap style='width: 250px;height: 30px;background:#c42f4f;'>&nbsp;</td>\n";
        $output 	.= "<td nowrap style='width: 125px;height: 30px;background: #be931a;'>&nbsp;</td>\n";
        $output 	.= "<td nowrap style='width: 60px;height: 30px;background: #e4bd4b;'>&nbsp;</td>\n";
        $output 	.= "<td nowrap style='width: 40px;height: 30px;background: #58a43c;'>&nbsp;</td>\n";
        $output 	.= "<td nowrap style='width: 25px;height: 30px;background: #4c8138;'>&nbsp;</td>\n";
        $output 	.= "<td nowrap style='width:100px; height:30px;padding-left: 7px;text-align: left;'>&nbsp;${total} (max)&nbsp;</td>\n";
        $output 	.= "</tr>\n";
        $output 	.= "</table>\n";
        $output 	.= "</div>\n";
        $output 	.= "<div style='text-align: center;border-bottom: 1px solid #e3e3e31a;width: 100%;margin: auto;'>\n";
        $output 	.= "<table>\n";
        $output 	.= "<tr class='server-check-grade-container'>\n";
        $output 	.= "<td nowrap style='width:${width}px; height:30px;'>&nbsp;</td>\n";
        $output 	.= "<td nowrap style='width:1px; height:30px; background:#afac08'>&nbsp;</td>\n";
        $output 	.= "<td nowrap style='padding-left: 7px;text-align: left;width: 100px;'>&nbsp;${score} (now)&nbsp;</td>\n";
        $output 	.= "</tr>\n";
        $output 	.= "</table>\n";
        $output 	.= "</div>\n";
        $output 	.= "<br><div class='server-check-grade-notice' style='max-width:600px;margin:0 auto;white-space:normal;word-wrap:break-word;overflow-wrap:break-word;text-align:center;font-size: 11px;font-weight: 100;color: #AFAFAF;'>This score does not represent the actual security of the server, nor does it indicate the relative importance of each check. The tests are provided as recommended configuration guidelines only.</div>";
        $output 	.= "</td></tr></table>";
    }

    # #
    #	Test Standings › Revised
    # #

    else
    {
        $output		.= "<br>\n";
        $output 	.= "<br>\n<table align='center'>\n<tr><td><div class='panel-body' style='border: 1px solid color-mix(in srgb, currentColor 10%, transparent);'>\n";
        $output 	.= "<div style='text-align:center;padding:10px 10px 0px 10px;'>\n";
        $output 	.= "<div style='font-size:12px;color:#646464;text-transform:uppercase;'>Security Score</div>\n";
        $output 	.= "<div>\n";
        $output 	.= "<span style='font-size:42px;font-weight:300;line-height:1;'>$score&nbsp;<span style='color:#dd2d66;'>/</span>&nbsp;</span><span style='font-size:18px;color:#646464;vertical-align:top;'>$total</span>\n";
        $output 	.= "</div>\n";
        $output 	.= "</div>\n";
        $output 	.= "<div style='border-bottom:1px solid #e3e3e31a;padding:5px 10px 30px 10px;'>\n";

        # 0 and max labels
        $output 	.= "<div style='display:flex;justify-content:space-between;font-size:13px;color:#777;margin-bottom:4px;'>\n";
        $output 	.= "<span>0 (min)</span>\n";
        $output 	.= "<span>$total (max)</span>\n";
        $output 	.= "</div>\n";

        $output 	.= "<div style='position:relative;height:24px;border-radius:4px;overflow:hidden;background:#2a2a2a;'>\n";
        $output 	.= "<div style='position:absolute;inset:0;display:flex;'>\n";
        $output 	.= "<div style='flex:50;background:#c42f4f;'></div>\n";
        $output 	.= "<div style='flex:25;background:#be931a;'></div>\n";
        $output 	.= "<div style='flex:12;background:#e4bd4b;'></div>\n";
        $output 	.= "<div style='flex:8;background:#58a43c;'></div>\n";
        $output 	.= "<div style='flex:5;background:#4c8138;'></div>\n";
        $output 	.= "</div>\n";
        # $output 	.= "<div style='position:absolute;top:0;left:calc(${percent}% + 1px);right:0;height:100%;background:#000000b5;'></div>\n";
        $output 	.= "</div>\n";
        $output 	.= "<div style='position:relative;height:22px;margin-top:0px;margin-right:2px;'>\n";

        # Marker line
        $output 	.= "<div style='position:absolute;top:4px;left:calc(${percent}% + 1px);width:3px;height:24px;background:#afac08;transform:translateX(-1px);'></div>\n";

        # Score label
        $output 	.= "<div style='position:absolute;left:${percent}%;top:28px;transform:translateX(-50%);font-weight:700;font-size:12px;color:#aaa;white-space:nowrap;'>$score (now)</div>\n";

        $output 	.= "</div>\n";
        $output 	.= "</div>\n";
        $output 	.= "<br><div class='server-check-grade-notice' style='max-width:600px;margin:0 auto;white-space:normal;word-wrap:break-word;overflow-wrap:break-word;text-align:center;font-size: 11px;font-weight: 100;color: #AFAFAF;'>This score does not represent the actual security of the server, nor does it indicate the relative importance of each check. The tests are provided as recommended configuration guidelines only.</div>";
        $output 	.= "</td></tr></table>";
    }

    return;
}

# #
#	ServerCheck › Get Port Info
#	
#	Returns information about a specified port.
# #

sub getportinfo
{
    my $port    = shift;
    my $hit     = 0;

    foreach my $proto ( "udp", "tcp", "udp6", "tcp6" )
    {
        open ( my $IN, "<", "/proc/net/$proto" );
        flock ( $IN, Fcntl::LOCK_SH( ) );
        while ( <$IN> )
        {
            my @rec                         = split();
            if ( $rec[ 9 ] =~ /uid/ )       { next }
            my ( undef, $sport )            = split( /:/,$rec[ 1 ] );
            if ( hex( $sport ) == $port )   { $hit = 1 }
        }
        close ( $IN );
    }

    return $hit;
}

# #
#   ServerCheck › Check › Firewall
# #

sub check_firewall
{
    addtitle( "Firewall Check" );

    # #
    #   @panel          All
    #   @funct          check_firewall
    #   @app            csf
    #   @desc           load csf configuration file
    # #

    my $status = 0;
    open ( my $IN, "<", CSF_CONF );
    flock ( $IN, Fcntl::LOCK_SH( ) );
    my @config = <$IN>;
    chomp @config;

    foreach my $line ( @config )
    {
        if ( $line =~ /^\#/ ) 	{ next }
        if ( $line !~ /=/ ) 	{ next }
    
        my ( $name, $value ) = split( /=/,$line, 2 );
    
        $name =~ s/\s//g;
        if ( $value =~ /\"(.*)\"/ )
        {
            $value = $1;
        }
        else
        {
            &error( __LINE__, "Invalid configuration line" );
        }
    
        $config{$name} = $value;
    }

    # #
    #   @panel          All
    #   @funct          check_firewall
    #   @app            csf
    #   @desc           check csf disabled
    # #

    $status = 0;
    if ( -e "/etc/csf/csf.disable" ) { $status = 1 }

    my $message = $status
                    ? "CSF is currently disabled, you are not protected." .
                        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>ACTION</div> <div style='display: inline;vertical-align: middle;'><code>rm -f /etc/csf/csf.disable</code></div></div>"
                    : "CSF is enabled.";

    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Service: CSF Status",
        $message
    );
    
    # #
    #	@desc			iptables installed
    # #

    if ( -x $config{IPTABLES} )
    {
        my ( $childin, $childout );
        my @wait        = split( ' ', $config{IPTABLESWAIT} );
        my $mypid       = IPC::Open3::open3( $childin, $childout, $childout, $config{IPTABLES}, @wait, "-L", "INPUT", "-n" );
        my @iptstatus   = <$childout>;

        waitpid ( $mypid, 0 );
        chomp @iptstatus;

        if ( $iptstatus[ 0 ] =~ /# Warning: iptables-legacy tables present/ ) { shift @iptstatus }
        $status = 0;
        if ( $iptstatus[ 0 ] =~ /policy ACCEPT/ ) { $status = 1 }

        my $message = $status
                        ? "The iptables INPUT policy is set to ACCEPT, which may mean the CSF firewall is not active. " .
                            "Start CSF and ensure its service is enabled and running." .
                            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>ACTION</div> <div style='display: inline;vertical-align: middle;'><code>sudo csf -s</code></div></div>"
                        : "The iptables INPUT policy is configured and CSF appears to be active.";

        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Service: CSF Firewall Status",
            $message
        );
    }

    # #
    #   @desc           iptables NOT installed
    # #

    if ( !-x $config{IPTABLES} or IS_DEBUG )
    {
        my $cmd = ConfigServer::Packages::getcommand(all => "iptables");
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Service: Cannot Start CSF",
            "<strong>OpenSSL</strong> is not installed. This is required in order to run ConfigServer Security & Firewall." .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <div style='display: inline;vertical-align: middle;'><code>$cmd</code></div></div>"
        );
    }

    # #
    #   @panel          All
    #   @funct          check_firewall
    #   @app            csf
    #   @desc           check lfd daemon status in config
    # #

    $status = 0;
    if ( ! $config{LF_DAEMON} ) { $status = 1 }

    my $message = $status
                    ? "LFD is disabled in the CSF config file, which limits the effectiveness of CSF." .
                        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>LF_DAEMON = \"1\"</code></div></div>"
                    : "LFD is enabled in the CSF config file.";

    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Service: LFD Configuration",
        $message
    );

    # #
    #	@panel      All
    #	@funct      check_firewall
    #	@app        csf
    #	@desc       check csf version
    # #

    $status                 = 0;
    my $ver_local_txt       = "/etc/csf/version.txt";
    my $ver_local           = "";
    my $ver_remote          = "";
    my $ver_err             = "";

    if ( open( my $fh, "<", $ver_local_txt ) )
    {
        $ver_local = <$fh>;
        close( $fh );

        $ver_local = ""
            if !defined( $ver_local );

        chomp( $ver_local );
    }
    else
    {
        $ver_err = "Could not open <code>$ver_local_txt</code>; check file permissions and if file exists.";
    }

    if ( $ver_err eq "" )
    {
        my $url     = "https://$config{DOWNLOADSERVER}/csf/version.txt";
        $url        = "http://$config{DOWNLOADSERVER}/csf/version.txt"
                        if ( $config{URLGET_SSL_DISABLED} == 1 );

        ( $url )                    = ConfigServer::License::url_channel( $url, \%config );
        my ( $status_get, $text )   = ConfigServer::URLGet->urlget( $url, { timeout => 5 } );

        if ( $status_get )
        {
            $ver_err = "Could not fetch version from <code>" . ConfigServer::License::url_redact( $url ) . "</code>; " .
                "error: " . ConfigServer::Secrets::redact_obj_str( $text );
        }
        else
        {
            $ver_remote = defined( $text ) ? $text : "";
            $ver_remote =~ s/^\s+|\s+$//g;

            $ver_err = "Unexpected response from CSF update server."
                if $ver_remote !~ /^\d+(?:\.\d+)*(?:-\S+)?$/;
        }
    }

    if ( $ver_err ne "" )
    {
        addline(
            1,
            "Service: Bad CSF Version",
            $ver_err
        );
    }
    else
    {
        my ( $remote_numeric )  = split( /-/,   $ver_remote, 2 );   # strip suffix like "-insiders"
        my @remote_parts        = split( /\./,  $remote_numeric );
        my @local_parts         = split( /\./,  $ver_local );
        my $is_outdated         = 0;

        for ( my $i = 0; $i < @local_parts or $i < @remote_parts; $i++ )
        {
            my $l = defined( $local_parts[ $i ] ) ? $local_parts[ $i ] : 0;
            my $r = defined( $remote_parts[ $i ] ) ? $remote_parts[ $i ] : 0;

            if ( $r > $l )
            {
                $is_outdated = 1;
                last;
            }

            last
                if $l > $r;
        }

        if ( $is_outdated or IS_DEBUG )
        {
            addline(
                1,
                "Service: CSF Outdated",
                "Current version: <code>$ver_local</code><br>Latest version: <code>$ver_remote</code><br>" .
                "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>ACTION</div> <div style='display: inline;vertical-align: middle;'>Download <a href='https://download.configserver.dev/csf.tgz' target='_blank'>CSF latest version here</a></div></div>"
            );
        }

        if ( !$is_outdated or IS_DEBUG )
        {
            addline(
                ( IS_DEBUG ? 1 : 0 ),
                "Service: CSF Version",
                "You are running the latest version: <code>$ver_local</code>"
            );
        }
    }

    # #
    #	@panel			All
    #	@funct			check_firewall
    #	@app			csf
    #	@desc			check csf testing mode
    # #

    $status = 0;
    if ( $config{TESTING} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Setting: Disable TESTING Mode",
        "CSF & LFD are in TESTING mode. Set <code>TESTING</code> to <code>\"0\"</code> in <strong>Firewall Configuration</strong>. CSF is disabled when this is set to 1." .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>TESTING = \"0\"</code></div></div>"
    );

    # #
    #	@panel			All
    #	@funct			check_firewall
    #	@app			csf
    #	@desc			check csf restrict_syslog
    # #

    $status = 0;
    if ( ! $config{RESTRICT_SYSLOG} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Setting: RESTRICT_SYSLOG",
        "Due to issues with syslog/rsyslog you should consider enabling this option. See the Firewall Configuration (<code>" . CSF_CONF . "</code>) for more information" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>RESTRICT_SYSLOG = \"1\"</code></div></div>"
    );

    # #
    #	@panel			All
    #	@funct			check_firewall
    #	@app			csf
    #	@desc			check csf auto updates
    # #

    $status = 0;
    if ( ! $config{AUTO_UPDATES} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Setting: AUTO_UPDATES",
        "Keep CSF up to date and secure. You can also monitor our <a href='https://github.com/Aetherinox/csf-firewall' target='_blank'>repository</a>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>AUTO_UPDATES = \"1\"</code></div></div>"
    );

    if ( ! $config{DNSONLY} and ! $config{GENERIC} )
    {
        if ( ! $config{VPS} )
        {
            $status = 0;
            if ( ! $config{SMTP_BLOCK} ) { $status = 1 }
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Setting: SMTP_BLOCK",
                "Helps prevent the most common form of spam abuse on a server that bypasses exim and sends spam directly out through port 25. Enabling this option will prevent any web script from sending out using socket connection, such scripts should use the exim or sendmail binary instead" .
                "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>SMTP_BLOCK = \"1\"</code></div></div>"
            );
        }

        $status = 0;
        if ( ! $config{LF_SCRIPT_ALERT} ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Setting: LF_SCRIPT_ALERT",
            "Notify you when a large amount of email is sent from a particular script or process on the server." .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>LF_SCRIPT_ALERT = \"1\"</code></div></div>"
        );
    }

    $status                     = 0;
    my @options                 = ( "LF_SSHD", "LF_FTPD", "LF_SMTPAUTH", "LF_POP3D", "LF_IMAPD", "LF_HTACCESS", "LF_MODSEC", "LF_CPANEL", "LF_CPANEL_ALERT", "SYSLOG_CHECK", "RESTRICT_UI" );
    if ( $config{GENERIC} )     { @options = ( "LF_SSHD", "LF_FTPD", "LF_SMTPAUTH", "LF_POP3D", "LF_IMAPD", "LF_HTACCESS", "LF_MODSEC", "SYSLOG_CHECK", "FASTSTART", "RESTRICT_UI" ); }
    if ( $config{DNSONLY} )     { @options = ( "LF_SSHD", "LF_CPANEL", "SYSLOG_CHECK", "FASTSTART", "RESTRICT_UI" ) }

    foreach my $option ( @options )
    {
        $status = 0;
        if ( !$config{$option} ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Setting: $option",
            "Disable to prevent brute-force attacks and improve server stability" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>$option = \"1\"</code></div></div>"
        );
    }

    # #
    #	@desc			setting › directory watch
    # #

    $status = 0;
    if ( !$config{LF_DIRWATCH} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Setting: LF_DIRWATCH",
        "Enable to get notified when a suspicious file is found in one of your temp directories." .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>LF_DIRWATCH = \"1\"</code></div></div>"
    );

    # #
    #	@desc			setting › integrity
    # #

    $status = 0;
    if ( !$config{LF_INTEGRITY} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Setting: LF_INTEGRITY",
        "Enable to get notified when an executable in a common directory changes in some way. Will alert you to potential rootkit installation or server compromise." .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>LF_INTEGRITY = \"1\"</code></div></div>"
    );

    # #
    #	@desc			setting › faststart
    # #

    $status = 0;
    if ( !$config{FASTSTART} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Setting: FASTSTART",
        "This option can dramatically improve the startup time of csf and the rule loading speed of lfd" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>FASTSTART = \"1\"</code></div></div>"
    );

    # #
    #	@desc			setting › urlget
    # #

    $status = 0;
    if ( $config{URLGET} == 1 ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Setting: URLGET",
        "Determines which perl module is used to upgrade CSF. Recommended to set this to use <strong>LWP</strong> instead of HTTP::Tiny so that upgrades are performed using an SSL connection." .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>URLGET = \"2\"</code></div></div>"
    );

    # #
    #	@desc			setting › user kill
    # #

    $status = 0;
    if ( $config{PT_USERKILL} == 1 ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Setting: PT_USERKILL",
        "Should not normally be enabled. Can lead to legitimate processes being terminated, use csf.pignore instead" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>PT_USERKILL = \"0\"</code></div></div>"
    );

    # #
    #	@desc			setting › disable debug mode
    # #

    $status = 0;
    if ( $config{DEBUG} >= 1 ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Setting: Disable DEBUG",
        "You have enabled <strong>debug mode</strong>. This could potentially leak sensitive information into your log file <code>/var/log/lfd.log</code>. You should turn this off when in production mode." .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>DEBUG = \"0\"</code></div></div>"
    );

    # #
    #	@desc			if dns or generic enabled
    # #

    if ( ! $config{DNSONLY} and ! $config{GENERIC} )
    {
        $status = 0;
        if ( $config{PT_SKIP_HTTP} ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Setting: PT_SKIP_HTTP",
            "This option disables checking of processes running under apache and can limit false-positives but may then miss running exploits" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>PT_SKIP_HTTP = \"0\"</code></div></div>"
        );
    }

    # #
    #	@desc			ipset
    # #

    $status = 0;
    if ( !$config{LF_IPSET} and !$config{VPS} and ( $config{CC_DENY} or $config{CC_ALLOW} or $config{CC_ALLOW_FILTER} or $config{CC_ALLOW_PORTS} or $config{CC_DENY_PORTS} ) ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Setting: LF_IPSET",
        "If supported by your distro, you should install ipset and enable <code>LF_IPSET</code> when using Country Code <code>(CC_*)</code> filters" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>LF_IPSET = \"1\"</code></div></div>"
    );

    # #
    #	@desc			check mysql port open on port 3306
    # #

    $status = 0;
    if ( $config{TCP_IN} =~ /\b3306\b/ ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Security: Incoming MySQL Port",
        "MySQL port <code>3306</code> is open to incoming traffic. This can be a security risk and allow users to host databases accessible from other hosts, potentially abusing server resources." .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>REMOVE</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>TCP_IN = \"3306\"</code></div></div>"
    );

    # #
    #	Fcntl::O_RDWR( )        Open the file for both reading and writing
    #	Fcntl::O_CREAT( )       Create the file if it does not exist
    # #

    sysopen ( my $CONF, CSF_CONF, Fcntl::O_RDWR( ) | Fcntl::O_CREAT( ) );
    flock ( $CONF, Fcntl::LOCK_SH( ) );
    my @confdata = <$CONF>;
    close ( $CONF );
    chomp @confdata;

    foreach my $line ( @confdata )
    {
        if ( ( $line !~ /^\#/) and ($line =~ /=/ ) )
        {
            my ( $start, $end )                 = split ( /=/, $line,2 );
            my $name                            = $start;
            $name                               =~ s/\s/\_/g;

            if ( $end =~ /\"(.*)\"/ )           { $end = $1 }
            my ( $insane, $range, $default )    = ConfigServer::Sanity::sanity( $start, $end );
            $end                                = 'none' if !defined $end or $end eq '';
            my $defaults                        = ConfigServer::Config::getdefault( $start );
            if ( !defined( $defaults ) )
            {
                $defaults = 'none';
            }

            my $recommended                     = '';
            my $range_html                      = '';

            if ( defined $range and $range ne '' )
            {
                $recommended = "$range";
            }

            if ( defined $range and $range ne '' )
            {
                $range_html =
                    "<div class='tag-location' style='$css_tag_location'>" .
                    "<div style='$css_pill_container' class='tag-pill-grey'>RANGE</div> " .
                    "<div style='display: inline;vertical-align: middle;'><code>$range</code></div></div>";
            }

            if ( $insane or IS_DEBUG )
            {
                addline(
                    1,
                    "Sanity: $start",
                    "Outside recommended range." .
                    $range_html .
                    "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-grey'>DEFAULT</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>$start = \"$defaults\"</code></div></div>" .
                    "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-red'>NOW</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>$start = \"$end\"</code></div></div>" .
                    "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-green'>NEW</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>$start = \"$defaults\"</code></div></div>"
                );
            }
        }
    }
    return;
}

# #
#	DNS (Domain Name System)
#	
#	@ref		https://support.cpanel.net/hc/en-us/articles/1500007826022-How-to-Hide-A-DNS-Server-s-Version
# #

sub check_dns
{
    addtitle( "DNS (Domain Name System)" );

    # #
    #	@panel			All
    #	@funct			check_dns
    #	@app			PowerDNS
    #	@desc			Load config
    # #

    my $status 			= 0;
    my $conf_powerdns 	= '/etc/pdns/pdns.conf';

    if ( -e "$conf_powerdns" or IS_DEBUG )
    {
        open ( my $IN, "<", "$conf_powerdns" );
        flock ( $IN, Fcntl::LOCK_SH( ) );
        my @config = <$IN>;
        close ($IN);
        chomp @config;

        foreach my $line ( @config )
        {
            next if $line =~ /^\#/;             # skip comments
            next if $line !~ /=/;               # skip lines without '='

            my ( $name, $value ) = split( /=/, $line, 2 );
            $name =~ s/\s//g;

            $value          =~ s/^"(.*)"$/$1/;  # strip quotes if present, otherwise keep val as is
            $config{$name}  = $value;
        }
        
        # #
        #	@panel			All
        #	@funct			check_dns
        #	@app			PowerDNS
        #	@desc			If a user sets "webserver-address" to a nonlocal IP, warn them.
        # #

        $status = 0;
        my $webserver = defined $config{'webserver-address'} ? $config{'webserver-address'} : '127.0.0.1';

        # ip private / loopback
        my $is_local = 0;
        if ( $webserver eq '::1' or $webserver =~ /^127\./ )
        {
            $is_local = 1;                  # IPv6 or IPv4 loopback
        }
        elsif ( $webserver =~ /^10\./ )
        {
            $is_local = 1;                  # 10.x.x.x private
        }
        elsif ( $webserver =~ /^192\.168\./ )
        {
            $is_local = 1;                  # 192.168.x.x private
        }
        elsif ( $webserver =~ /^172\.(1[6-9]|2[0-9]|3[0-1])\./ )
        {
            $is_local = 1;                  # 172.16.x.x - 172.31.x.x private
        }

        if ( !$is_local or IS_DEBUG )
        {
            $status = 1;
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "PowerDNS: Exposed webserver-address",
                "The <code>webserver-address</code> is currently set to <strong>$webserver</strong>. " .
                "It should be bound to a local/private IP (127.x.x.x, 10.x.x.x, 172.16-31.x.x, 192.168.x.x, or ::1) " .
                "to avoid exposing the web interface externally." .
                "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-grey'>DEFAULT</div> <div style='display: inline;vertical-align: middle;'><code>$conf_powerdns</code> › <code>webserver-address = \"127.0.0.1\"</code></div></div>" .
                "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-red'>NOW</div> <div style='display: inline;vertical-align: middle;'><code>$conf_powerdns</code> › <code>webserver-address = \"$webserver\"</code></div></div>"
            );
        }

        # #
        #	@panel			All
        #	@funct			check_dns
        #	@app			PowerDNS
        #	@desc			version-string must be 'anonymous'
        # #

        $status = 0;
        my $curr = defined $config{'version-string'} ? $config{'version-string'} : 'full';
        if ( $curr ne 'anonymous' or IS_DEBUG )
        {
            $status = 1;
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "PowerDNS: Set version-string",
                "The <code>version-string</code> is currently set to <strong>$curr</strong>. " .
                "It should be set to <strong>anonymous</strong> to avoid exposing your PowerDNS version to the public." .
                "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-grey'>DEFAULT</div> <div style='display: inline;vertical-align: middle;'><code>$conf_powerdns</code> › <code>version-string = \"anonymous\"</code></div></div>" .
                "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-red'>NOW</div> <div style='display: inline;vertical-align: middle;'><code>$conf_powerdns</code> › <code>version-string = \"$curr\"</code></div></div>"
            );
        }

        # #
        #	@panel			All
        #	@funct			check_dns
        #	@app			PowerDNS
        #	@desc			webserver-hash-plaintext-credentials must be 'no'
        # #
    
        $status = 0;
        my $hash_setting = defined $config{'webserver-hash-plaintext-credentials'} ? $config{'webserver-hash-plaintext-credentials'} : 'no';
        $hash_setting =~ tr/A-Z/a-z/;
        if ( $hash_setting eq 'yes' or $hash_setting eq '1' or IS_DEBUG )
        {
            $status = 1;
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "PowerDNS: Set webserver-hash-plaintext-credentials",
                "The <code>webserver-hash-plaintext-credentials</code> is currently set to <strong>$hash_setting</strong>. " .
                "It should be set to <strong>no</strong> to avoid storing plaintext credentials." .
                "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-grey'>DEFAULT</div> <div style='display: inline;vertical-align: middle;'><code>$conf_powerdns</code> › <code>webserver-hash-plaintext-credentials = \"no\"</code></div></div>" .
                "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-red'>NOW</div> <div style='display: inline;vertical-align: middle;'><code>$conf_powerdns</code> › <code>webserver-hash-plaintext-credentials = \"$hash_setting\"</code></div></div>"
            );
        }

        # #
        #	@panel			All
        #	@funct			check_dns
        #	@app			PowerDNS
        #	@desc			webserver-password must not be blank
        # #

        $status = 0;
        my $webserver_password = defined $config{'webserver-password'} ? $config{'webserver-password'} : '';
        if ( $webserver_password eq '' or IS_DEBUG )
        {
            $status = 1;
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "PowerDNS: Set webserver-password",
                "The <code>webserver-password</code> is currently <strong>blank</strong>. " .
                "It should be set to a strong password to prevent unauthorized access to the PowerDNS web interface." .
                "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-grey'>DEFAULT</div> <div style='display: inline;vertical-align: middle;'><code>$conf_powerdns</code> › <code>webserver-password = &lt;non-blank&gt;</code></div></div>" .
                "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-red'>NOW</div> <div style='display: inline;vertical-align: middle;'><code>$conf_powerdns</code> › <code>webserver-password = \"$webserver_password\"</code></div></div>"
            );
        }
    }
}

# #
#   ServerCheck › Check › Web Interface
# #

sub check_webui
{
    addtitle( "CSF Web Interface" );

    # #
    #   @panel			All
    #   @funct			check_webui
    #   @app			CSF (Web Interface)
    #   @desc			Load CSF config
    # #

    my $status = 0;
    open ( my $IN, "<", CSF_CONF );
    flock ( $IN, Fcntl::LOCK_SH( ) );
    my @config = <$IN>;
    chomp @config;

    foreach my $line ( @config )
    {
        if ( $line =~ /^\#/ )   { next }
        if ( $line !~ /=/ )     { next }
    
        my ( $name, $value ) = split( /=/,$line, 2 );
    
        $name =~ s/\s//g;
        if ( $value =~ /\"(.*)\"/ )
        {
            $value = $1;
        }
        else
        {
            &error( __LINE__, "Invalid configuration line" );
        }
    
        $config{$name} = $value;
    }

    # #
    #   Firewall › Webui › Show number of failed login attempts
    # #

    $status = 0;
    if ( ( $config{UI} and !$config{UI_BLOCK_PRIVATE_NET} ) or IS_DEBUG )
    {
        if ( ! $config{UI_BLOCK_PRIVATE_NET} ) { $status = 1 }
        my $def_UI_BLOCK_PRIVATE_NET = ConfigServer::Config::getdefault( 'UI_BLOCK_PRIVATE_NET' );
        if ( !defined( $def_UI_BLOCK_PRIVATE_NET ) )
        {
            $def_UI_BLOCK_PRIVATE_NET = 'none';
        }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Web: Enable UI_BLOCK_PRIVATE_NET",
            "This should be <strong>disabled</strong>. Allows for anyone outside of your local network to access your CSF web interface." .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-grey'>DEFAULT</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>UI_BLOCK_PRIVATE_NET = \"$def_UI_BLOCK_PRIVATE_NET\"</code></div></div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-red'>NOW</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>UI_BLOCK_PRIVATE_NET = \"$config{UI_BLOCK_PRIVATE_NET}\"</code></div></div>"
        );
    }

    # #
    #   Firewall › Webui Login Limit High or Unlimited
    #   
    #   Triggers if UI_RETRY set to 0; or > 10
    # #

    $status = 0;
    if ( $config{UI} or IS_DEBUG )
    {
        if ( $config{UI_RETRY}+0 > 10 ) { $status = 1; }
        my $msg = "";
        if ( $config{UI_RETRY} eq '0' )
        {
            $msg = "Your current value allows unlimited attempts and can be exploited for brute-force attacks.";
        }
        elsif ( $config{UI_RETRY}+0 > 10 )
        {
            $msg = "Your current value is unusually high. Consider lowering this value to <code>10</code> or below to prevent brute-force attacks.";
        }
        elsif ( IS_DEBUG )
        {
            $msg = "This is showing because <code>IS_DEBUG</code> is enabled.";
        }

        my $def_UI_RETRY = ConfigServer::Config::getdefault( 'UI_RETRY', 'none' );
        if ( !defined( $def_UI_RETRY ) )
        {
            $def_UI_RETRY = 'none';
        }

        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Web: Limit UI_RETRY",
            "Defines the maximum number allowed of failed login attempts to the web interface. " .
            "$msg" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-grey'>DEFAULT</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>UI_RETRY = \"$def_UI_RETRY\"</code></div></div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-red'>NOW</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>UI_RETRY = \"$config{UI_RETRY}\"</code></div></div>"
        );
    }

    # #
    #	Firewall › Webui Children Limit High or Unlimited
    # #

    $status = 0;
    if ( $config{UI} or IS_DEBUG )
    {
        if ( $config{UI_CHILDREN}+0 > 10 ) { $status = 1; }
        my $msg = "";
        if ( $config{UI_CHILDREN} eq '0' )
        {
            $msg = "Your current value allows unlimited concurrent connections and can be exploited for brute-force attacks.";
        }
        elsif ( $config{UI_CHILDREN}+0 > 10 )
        {
            $msg = "Your current value is unusually high. Consider lowering this value to <code>10</code> or below to prevent brute-force attacks.";
        }
        elsif ( IS_DEBUG )
        {
            $msg = "This is showing because <code>IS_DEBUG</code> is enabled.";
        }

        my $def_UI_CHILDREN = ConfigServer::Config::getdefault( 'UI_CHILDREN' );
        if ( !defined( $def_UI_CHILDREN ) )
        {
            $def_UI_CHILDREN = 'none';
        }

        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Web: Limit UI_CHILDREN",
            "Defines the maximum number allowed of concurrent connections to the web interface. " .
            "$msg" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-grey'>DEFAULT</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>UI_CHILDREN = \"$def_UI_CHILDREN\"</code></div></div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-red'>NOW</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>UI_CHILDREN = \"$config{UI_CHILDREN}\"</code></div></div>"
        );
    }

    # #
    #   Firewall › Webui CSRF Protection
    #   
    #   Missing / empty setting UI_CSRF auto enables protection.
    #   Only explicit value of "0" disables it.
    # #

    $status = 0;

    my $ui_csrf_enabled = 1;
    if ( defined( $config{UI_CSRF} ) and $config{UI_CSRF} eq '0' )
    {
        $ui_csrf_enabled = 0;
        $status          = 1;
    }

    my $ui_csrf_now = 'missing (enabled)';
    if ( defined( $config{UI_CSRF} ) )
    {
        $ui_csrf_now = $config{UI_CSRF} eq '' ? 'empty (enabled)' : $config{UI_CSRF};
    }

    my $msg = $ui_csrf_enabled
        ? "CSRF protection is enabled. Requests that make changes must include the correct security token."
        : "CSRF protection is disabled. Another website could trick a logged-in administrator into sending unwanted requests to CSF.";

    my $def_UI_CSRF = ConfigServer::Config::getdefault( 'UI_CSRF' );
    if ( !defined( $def_UI_CSRF ) or $def_UI_CSRF eq '' )
    {
        $def_UI_CSRF = '1';
    }

    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Web: Enable UI_CSRF",
        "$msg " .
        "Enable this setting unless it conflicts with CSRF protection provided by your control panel." .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-grey'>DEFAULT</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>UI_CSRF = \"$def_UI_CSRF\"</code></div></div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-red'>NOW</div> <div style='display: inline;vertical-align: middle;'><code>" . CSF_CONF . "</code> › <code style='white-space: wrap;'>UI_CSRF = \"$ui_csrf_now\"</code></div></div>"
    );
}

# #
#   ServerCheck › Services › Check
#   
#   List of services NOT required for a server to operate.
#   Inform users that these can be disabled.
#   
#   Give instructions to user for both manual and automatic ways to 
#   stop services.
# #

sub check_services
{
    my $systemctl   = "/usr/bin/systemctl";
    my $chkconfig   = "/sbin/chkconfig";
    my $servicebin  = "/sbin/service";

    if ( -x "/bin/systemctl" )      { $systemctl = "/bin/systemctl" }
    if ( -x "/usr/sbin/chkconfig" ) { $chkconfig = "/usr/sbin/chkconfig" }
    if ( -x "/usr/sbin/service" )   { $servicebin = "/usr/sbin/service" }

    addtitle( "Services" );

    my $disable;
    my ( $childin, $childout );
    my $mypid;

    if ( $sysinit eq "init" )
    {
        $disable    = "<ul><li><code>$servicebin [service] stop</code></li><li><code>$chkconfig [service] off</code></li></ul>";
        $mypid      = IPC::Open3::open3( $childin, $childout, $childout, $chkconfig,"--list" );
    }
    else
    {
        $disable    = "<ul><li><code>$systemctl stop [service]</code></li><li><code>$systemctl disable [service]</code></li></ul>";
        $mypid      = IPC::Open3::open3( $childin, $childout, $childout, $systemctl, "list-unit-files", "--state=enabled", "--no-pager", "--no-legend" );
    }

    my @chkconfig = <$childout>;
    waitpid ( $mypid, 0 );
    chomp @chkconfig;

    my @enabled;
    foreach my $service ( @SERVICES_OPTIONAL )
    {
        if ( $service eq "xinetd" and $config{PLESK} )
        {
            next;
        }

        if ( $sysinit eq "init" )
        {
            if ( my @ls = grep { $_ =~ /^\Q$service\E\s/ } @chkconfig )
            {
                if ( $ls[ 0 ] =~ /\:on/ )
                {
                    push @enabled, $service;
                }
            }
        }
        else
        {
            if ( my @ls = grep { $_ =~ /^\Q$service\E\.service\s/ } @chkconfig )
            {
                push @enabled, $service;
            }
        }
    }

    if ( scalar @enabled > 0 )
    {
        # my $desktop = _is_desktop( );
        my $desktop = 0;
        my $list;
        foreach my $service ( @enabled )
        {
            my $review = ( $desktop or $SERVICES_REVIEWONLY{$service} )
                            ? " <strong>(manual review)</strong>"
                            : "";

            # First service in list
            if ( length( $list ) == 0 )
            {
                $list = "<li><code>$service</code>$review</li>";
            }

            # Append additional services if more than one
            else
            {
                $list .= "<li><code>$service</code>$review</li>";
            }
        }

        my $services_autofix_form = "";

        # Only show 'Disable Service' button in web ui
        if ( $desktop )
        {
            $services_autofix_form = "<div class='bs-callout bs-callout-info'>A desktop display manager is enabled on this system, so services are not stopped automatically. Review the list above yourself.</div>";
        }
        elsif ( defined $ENV{SCRIPT_NAME} or defined $ENV{GATEWAY_INTERFACE} )
        {
            my $script = "";
            if ( defined( $ENV{SCRIPT_NAME} ) )
            {
                $script = $ENV{SCRIPT_NAME};
            }
    
            $script =~ s/'/&#39;/g;

            my $verbo_field = "";
            if ( $verbose )
            {
                $verbo_field = "<input type='hidden' name='verbose' value='1'>";
            }

            my $btn = "<form action='$script' method='post' style='margin:0'>"
                . "<input type='hidden' name='action' value='servercheck'>"
                . "<input type='hidden' name='fix' value='services_disable'>"
                . $verbo_field
                . "<button type='submit' class='btn btn-default'>Disable listed services (except manual review)</button>"
                . "</form>";

            $services_autofix_form = "<div style='margin-top:10px;'>$btn</div>";
        }

        addline( 
            "1",
            "Services: Shut Down Optional",
            "Some optional services have been detected as <strong>running</strong> on your server. Typically, unnecessary services should be stopped and disabled unless they are explicitly required so that you can decrease your attack surface." .
            "<p><ul>" . ( $list ? $list : "<li>None Found</li>" ) . "</ul></p><br>\nManually disable each service using the commands:<br>$disable<br>Automatically stop and disable the services listed above, except those marked manual review, by clicking the button below:<br />$services_autofix_form"
        );
    }
    else
    {
        addline(
            "0",
            "Services: Shut Down Optional",
            "Some optional services have been detected as <strong>running</strong> on your server. Typically, unnecessary services should be stopped and disabled unless they are explicitly required so that you can decrease your attack surface." .
            "<p><ul><li>None Found</li></ul></p><br>\nManually disable each service using the commands:<br>$disable"
        );
    }

    return;
}

# #
#   ServerCheck › Services › Desktop Detect
#   
#   Failsafe precaution. 
#   
#   Returns 1 if server has a display manager enabled:
#       gdm, sddm, lightdm, etc.
#   
#   Ensures that a display manager does NOT get stopped as a service.
# #

sub _is_desktop
{
    return 1
        if -e "/etc/systemd/system/display-manager.service";

    return 1
        if -e "/etc/X11/default-display-manager";

    return 0;
}

# #
#   ServerCheck › Services › Run Command
#   
#   Runs a command quietly, wait to finish, return exit status.
#   Read / discard output so pipe cannot fill up and make the 
#   command wait forever.
#   
#   Used primarily to stop/disable services for systemctl / initd.
# #

sub _run_quiet_rc
{
    my @cmd = @_;

    my ( $childin, $childout );
    my $pid = eval
    {
        local $SIG{__DIE__};
        IPC::Open3::open3( $childin, $childout, $childout, @cmd );
    };

    return -1
        if !defined( $pid ) or $pid <= 0;

    close( $childin );

    # #
    #   Read/ discard output by command. If output not read, the
    #   pipe can fill up and prevent the command from exiting.
    # #

    while (<$childout>) { }

    close( $childout );

    my $waited  = waitpid( $pid, 0 );
    my $exit    = $?;

    return -1
        if $waited != $pid or $exit == -1;

    return 128 + ( $exit & 127 )
        if $exit & 127;

    return $exit >> 8;
}

# #
#	ServerCheck › Services › Disable Automatically
#	
#   List of services that are not required for a server to function.
#   Tell the user that these services can be disabled.
#   
#   Give instructions to the user for both manual and automatic
#   disabling of services.
#   
#   For the automatvc method, show a button. User clicks the button,
#   and gets a confirmation form to make sure they want to terminate
#   the services. 
#   
#   User presses yes, services stopped, page refreshes, done.
# #

sub services_disable_automatic
{
    my $dry_run = shift;
    # my $desktop = _is_desktop( );
    my $desktop = 0;

    my $sysinit = ConfigServer::Service::type();
    if ( $sysinit ne "systemd" )
    {
        $sysinit = "init"
    }

    my $systemctl   = "/usr/bin/systemctl";
    my $chkconfig   = "/sbin/chkconfig";
    my $servicebin  = "/sbin/service";

    if ( -x "/bin/systemctl" )      { $systemctl = "/bin/systemctl" }
    if ( -x "/usr/sbin/chkconfig" ) { $chkconfig = "/usr/sbin/chkconfig" }
    if ( -x "/usr/sbin/service" )   { $servicebin = "/usr/sbin/service" }

    my $is_plesk = 0;
    if ( -e "/etc/psa/psa.conf" )   { $is_plesk = 1 }

    my ( $childin, $childout );
    my $mypid;

    if ( $sysinit eq "init" )
    {
        $mypid = IPC::Open3::open3( $childin, $childout, $childout, $chkconfig, "--list" );
    }
    else
    {
        $mypid = IPC::Open3::open3( $childin, $childout, $childout, $systemctl, "list-unit-files", "--state=enabled", "--no-pager", "--no-legend" );
    }

    my @chkconfig = <$childout>;
    waitpid ( $mypid, 0 );
    close ( $childin );
    close ( $childout );
    chomp @chkconfig;

    my @enabled;
    foreach my $service ( @SERVICES_OPTIONAL )
    {
        if ( $service eq "xinetd" and $is_plesk )
        {
            next;
        }

        if ( $sysinit eq "init" )
        {
            if ( my @ls = grep { $_ =~ /^\Q$service\E\s/ } @chkconfig )
            {
                if ( $ls[0] =~ /\:on/ )
                {
                    push @enabled, $service
                }
            }
        }
        else
        {
            if ( my @ls = grep { $_ =~ /^\Q$service\E\.service\s/ } @chkconfig )
            {
                push @enabled, $service
            }
        }
    }

    my @disabled;
    my @failed;
    my @manual;

    foreach my $service ( @enabled )
    {
        # #
        #   Enabled, but service might be needed by the server;
        #   report only, don't terminate anything
        # #

        if ( $desktop or $SERVICES_REVIEWONLY{$service} )
        {
            push @manual, $service;
            next;
        }

        # #
        #   Dry run; only show what would be stopped. Don't actually
        #   terminate anything.
        # #

        if ( $dry_run )
        {
            push @disabled, $service;
            next;
        }

        my @cmd_stop;
        my @cmd_disable;

        if ( $sysinit eq "init" )
        {
            @cmd_stop       = ( $servicebin, $service, "stop" );
            @cmd_disable    = ( $chkconfig,  $service, "off"  );
        }
        else
        {
            @cmd_stop       = ( $systemctl, "stop",    $service );
            @cmd_disable    = ( $systemctl, "disable", $service );
        }

        my $rc_stop         = _run_quiet_rc( @cmd_stop );
        my $rc_disable      = _run_quiet_rc( @cmd_disable );

        if ( $rc_stop == 0 and $rc_disable == 0 )
        {
            push @disabled, $service;
        }
        else
        {
            push @failed, $service;
        }
    }

    return ( \@disabled, \@failed, \@manual );
}

# #
#   ServerCheck › Run
# #

sub check_server
{
    addtitle( "Server Check" );

    my $status  = 0;
    my ( $dev, $ino, $mode, $nlink, $uid, $gid, $rdev, $size, $atime, $mtime, $ctime, $blksize, $blocks ) = stat( "/tmp" );
    my $pmode   = sprintf "%03o", $mode & oct( "07777" );

    $status     = 0;
    if ( $pmode != 1777 ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Server: /tmp: Set Permissions",
        "Folder <code>/tmp</code> should be chmod <code>1777</code>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <div style='display: inline;vertical-align: middle;'><code>chmod 1777 /tmp</code></div></div>"
    );

    $status = 0;
    if ( ( $uid != 0 ) or ( $gid != 0 ) ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Server: /tmp: Set Ownership",
        "Folder <code>/tmp</code> should be owned by <code>root:root</code>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <div style='display: inline;vertical-align: middle;'><code>chown root:root /tmp</code></div></div>"
    );

    if ( -d "/var/tmp" )
    {
        ( $dev, $ino, $mode, $nlink, $uid, $gid, $rdev, $size, $atime, $mtime, $ctime, $blksize, $blocks ) = stat( "/var/tmp" );
        $pmode = sprintf "%04o", $mode & oct( "07777" );

        $status = 0;
        if ( $pmode != 1777 ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Server: /var/tmp: Set Permissions",
            "Folder <code>/var/tmp</code> should be chmod <code>1777</code>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <div style='display: inline;vertical-align: middle;'><code>chmod 1777 /var/tmp</code></div></div>"
        );

        $status = 0;
        if ( ( $uid != 0 ) or ( $gid != 0 ) ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Server: /var/tmp: Set Ownership",
            "Folder <code>/var/tmp</code> should be owned by <code>root:root</code>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <div style='display: inline;vertical-align: middle;'><code>chown root:root /var/tmp</code></div></div>"
        );
    }

    if ( -d "/usr/tmp" )
    {
        ( $dev, $ino, $mode, $nlink, $uid, $gid, $rdev, $size, $atime, $mtime, $ctime, $blksize, $blocks ) = stat( "/usr/tmp" );
        $pmode = sprintf "%04o", $mode & oct( "07777" );

        $status = 0;
        if ( $pmode != 1777 ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Server: /usr/tmp: Set Permissions",
            "Folder <code>/usr/tmp</code> should be chmod <code>1777</code>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <div style='display: inline;vertical-align: middle;'><code>chmod 1777 /usr/tmp</code></div></div>"
        );

        $status = 0;
        if ( ( $uid != 0 ) or ( $gid != 0 ) ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Server: /usr/tmp: Set Ownership",
            "Folder <code>/usr/tmp</code> should be owned by <code>root:root</code>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <div style='display: inline;vertical-align: middle;'><code>chown root:root /usr/tmp</code></div></div>"
        );
    }

    $status = 0;
    if ( getportinfo( PORT_DNS ) )
    {
        my @files = ( "/var/named/chroot/etc/named.conf", "/etc/named.conf", "/etc/bind/named.conf", "/var/named/chroot/etc/bind/named.conf" );
        my @namedconf;
        my @morefiles;
        my $hit;

        foreach my $file ( @files )
        {
            if ( -e $file )
            {
                $hit = 1;
                open ( my $IN, "<", "$file" );
                flock ( $IN, Fcntl::LOCK_SH( ) );
                my @conf = <$IN>;
                close ( $IN );
                chomp @conf;

                if (my @ls = grep { $_ =~ /^\s*include\s+(.*)\;\s*$/i } @conf )
                {
                    foreach my $more ( @ls )
                    {
                        if ( $more =~ /^\s*include\s+\"(.*)\"\s*\;\s*$/i )
                        {
                            push @morefiles, $1;
                        }
                    }
                }
                @namedconf = ( @namedconf, @conf );
            }
        }

        foreach my $file ( @morefiles )
        {
            if ( -e $file )
            {
                open ( my $IN, "<", "$file" );
                flock ( $IN, Fcntl::LOCK_SH( ) );
                my @conf = <$IN>;
                close ( $IN );
                chomp @conf;

                @namedconf = ( @namedconf, @conf );
            }
        }

        if ( $hit )
        {
#           if (my @ls = grep {$_ =~ /^\s*(recursion\s+no|allow-recursion)/} @namedconf) { $status = 0 } else { $status = 1 }
#           addline(( IS_DEBUG ? 1 : $status ),"Check for DNS recursion restrictions","You have a local DNS server running but do not appear to have any recursion restrictions set. This is a security and performance risk and you should look at restricting recursive lookups to the local IP addresses only" );

            if ( my @ls = grep { $_ =~ /^\s*(query-source\s[^\;]*@{[PORT_DNS]})/ } @namedconf ) { $status = 1; } else { $status = 0; }
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Server: Enable DNS Random Query Port",
                "Remove any <code>query-source</code> configuration that forces BIND to use port <code>@{[PORT_DNS]}</code>. Random source ports improve DNS security." .
                "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>REMOVE</div> <div style='display: inline;vertical-align: middle;'><code>/etc/named.conf</code> › <code>query-source address * port 53;</code></div></div>" .
                "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>REMOVE</div> <div style='display: inline;vertical-align: middle;'><code>/etc/named.conf</code> › <code>query-source-v6 address * port 53;</code></div></div>"
            );
        }
    }

    if ( ( !$DEBIAN and $sysinit eq "init" and -x "/sbin/runlevel" ) or IS_DEBUG )
    {
        $status     = 0;
        $mypid      = IPC::Open3::open3( $childin, $childout, $childout, "/sbin/runlevel" );
        my @conf    = <$childout>;

        waitpid ( $mypid, 0 );
        chomp @conf;

        my ( undef, $runlevel )     = split( /\s/, $conf[ 0 ] );
        if ( $runlevel != 3 )       { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Server: Change Runlevel to 3",
            "Your server is using RUNLEVEL <code>$runlevel</code>. For proper operation, it should run at <strong>runlevel 3</strong>.<br><br>" .
            "To fix this, edit <code>/etc/inittab</code> and update the <code>initdefault</code> line to use <code>id:3:initdefault:</code><br>" .
            "Reboot the server to apply the change." .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>FIND</div> <div style='display: inline;vertical-align: middle;'><code>/etc/inittab</code> › <code>id:X:initdefault:</code></div></div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>REPLACE</div> <div style='display: inline;vertical-align: middle;'><code>/etc/inittab</code> › <code>id:3:initdefault:</code></div></div>"
        );
    }

    $status = 0;
    if ( ( -e "/var/spool/cron/nobody" ) and !( -z "/var/spool/cron/nobody" ) ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Server: Remove Nobody Cron",
        "Found a nobody cron log file. Check that this file has not been created by an exploit. Delete the file if not required." .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <div style='display: inline;vertical-align: middle;'><code>rm -f /var/spool/cron/nobody</code></div></div>"
    );

    # #
    #   Unsupported Distro
    # #

    $status = 0;
    my ( $isfedora, $isrh, $isdebian, $isubuntu, $version, $conf ) = ( 0, 0, 0, 0, 0, '' );

    # Fedora
    if ( -e "/etc/fedora-release" )
    {
        open ( my $IN, "<", "/etc/fedora-release" ) or die $!;
        flock ( $IN, Fcntl::LOCK_SH( ) );
        $conf = <$IN>;
        close ( $IN );

        $isfedora = 1;
        if ( $conf =~ /release (\d+)/i ) { $version = $1; }
    }

    # RHEL / CentOS / AlmaLinux / Rocky
    elsif (-e "/etc/redhat-release")
    {
        open ( my $IN, "<", "/etc/redhat-release" ) or die $!;
        flock ( $IN, Fcntl::LOCK_SH( ) );
        $conf = <$IN>;
        close ( $IN );

        $isrh = 1;
        if ( $conf =~ /release (\d+)/i ) { $version = $1; }
    }

    # Ubuntu
    elsif ( -e "/etc/lsb-release" )
    {
        open ( my $IN, "<", "/etc/lsb-release" ) or die $!;
        while ( <$IN> )
        {
            $conf .= $_;
            if ( /DISTRIB_ID="?Ubuntu"?/ )          { $isubuntu = 1; $isdebian = 0; }
            if ( /DISTRIB_DESCRIPTION=(.*)/ )       { $conf = $1; $conf =~ s/^"|"$//g; }
            if ( /DISTRIB_RELEASE="?([\d\.]+)"?/ )  { $version = $1; }
        }
        close ( $IN );
    }

    # Debian
    elsif ( -e "/etc/debian_version" )
    {
        open ( my $IN, "<", "/etc/debian_version" ) or die $!;
        flock ( $IN, Fcntl::LOCK_SH( ) );
        $conf = <$IN>;
        close ( $IN );

        $isdebian   = 1;
        $version    = $conf;                # eg: "11.6"
        $conf       = "Debian $version";
    }

    chomp( $conf );

    # Unsupported distro check
    if ( $isrh or $isfedora or $isdebian or $isubuntu or IS_DEBUG )
    {
        # Min supported vers
        my $unsupported                                     = 0;
        if      ( $isfedora and $version < MIN_FEDORA )     { $unsupported = 1; }
        elsif   ( $isrh     and $version < MIN_RH )         { $unsupported = 1; }
        elsif   ( $isdebian and $version < MIN_DEBIAN )     { $unsupported = 1; }
        elsif   ( $isubuntu and $version < MIN_UBUNTU )     { $unsupported = 1; }
        if      ( IS_DEBUG )                                { $unsupported = 1; }

        addline(
            $unsupported,
            "Server: Distro Unsupported",
            "<code>$conf</code> is no longer supported by the OS vendor, or is about to become obsolete. You will receive no further updates or security fixes. You should consider moving to a distro that is supported as soon as possible."
        );
    }

    # #
    #   Check Perl Package Lifecycle
    # #

    my $perl_version            = sprintf( "%vd", $^V );
    my ( $mas, $maj )           = split( /\./, $perl_version );
    my $perl_branch             = "$mas.$maj";

    _pkg_lifecycle_display(
        'perl',
        'Perl',
        $perl_version,
        $perl_branch
    );

    # #
    #   Found Superuser Accounts
    # #

    $status = 0;
    while ( my ( $name, undef, $uid ) = getpwent( ) )
    {
        if ( ( $uid == 0 ) and ( $name ne "root" ) ) { $status = 1 }
    }

    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Server: Found SUPERUSER Accounts",
        "You have accounts other than root set up with UID <code>0</code>. This is a considerable security risk. You should use <strong>su</strong> or <strong>sudo</strong> for such access"
    );

    # #
    #   IPv6
    # #

    if ( ! $config{IPV6} )
    {
        $status     = 0;
        my $ipv6    = "";
        foreach my $key ( keys %g_ipv6 )
        {
            if ( $ipv6 ) { $ipv6 .= ", " }
            $ipv6 	.= $key;
            $status = 1;
        }

        if ( $ipv6 eq "::1" ) { $ipv6 = ""; $status = 0 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Server: Enable IPv6 Support",
            "System detected IPv6 as enabled [<strong>$ipv6</strong>]. If ip6tables is installed, you should enable the CSF IPv6 firewall (IPV6 in <code>" . CSF_CONF . "</code>)"
        );
    }

    if ( $sysinit eq "init" or IS_DEBUG )
    {
        $status     = 1;
        my $syslog  = 0;

        if ( ( grep { $_ =~ /\/syslogd\s*/ } @processes ) or IS_DEBUG )
        {
            $syslog = 1;
            if ( grep { $_ =~ /\/klogd$/ } @processes) { $status = 0 }
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Server: Enable Kernel Logging (syslog)",
                "syslogd is running, but klogd is not. Kernel firewall messages are not being logged. Start <strong>klogd</strong> to enable kernel logging."
            );
        }

        if ( ( grep { $_ =~ /\/rsyslogd\s*/ } @processes ) or IS_DEBUG )
        {
            $syslog = 1;
            if ( grep { $_ =~ /\/rklogd\s*/ } @processes )
            {
                $status = 0;
            }
            else
            {
                open ( my $IN, "<", "/etc/rsyslog.conf" );
                flock ( $IN, Fcntl::LOCK_SH( ) );
                my @conf = <$IN>;
                close ( $IN );
                chomp @conf;

                if ( grep { $_ =~ /^\$ModLoad imklog/ } @conf ) { $status = 0 }
            }

            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Server: Enable Kernel Logging (rsyslog)",
                "rsyslogd is running, but kernel logging is disabled. The imklog module is not loaded, so kernel firewall messages are not being logged. Enable imklog and restart rsyslog." .
                "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>/etc/rsyslog.conf</code> › add <code>\$ModLoad imklog</code></div></div>"
            );
        }

        if ( ! $syslog or IS_DEBUG )
        {
            $status = 1;
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Server: Syslog and Rsyslog Missing",
                "Neither <strong>syslogd</strong> nor <strong>rsyslogd</strong> appears to be running. Kernel and system messages will not be logged. Start either syslogd or rsyslogd to enable logging."
            );
        }
    }

    $status = 0;
    if ( grep { $_ =~ /\/dhclient\s*/ } @processes ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Server: Assign Static IP for dhclient",
        "<strong>dhclient</strong> is running, indicating the server obtains its IP via DHCP. This is a security risk. Configure a static IP address for each ethernet interface in your network configuration files."
    );

    if ( ! $config{VPS} or IS_DEBUG )
    {
        $status = 1;

        open ( my $IN, "<", "/proc/swaps" );
        flock ( $IN, Fcntl::LOCK_SH( ) );
        my @swaps = <$IN>;
        close ( $IN );

        if ( scalar( @swaps ) > 1 ) { $status = 0 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Server: Create SWAP",
            "Server missing swap file. This is a stability and performance risk. Add a swap partition, or <a href='http://cyberciti.biz/faq/linux-add-a-swap-file-howto/' target='_blank'>create one via a normal file on an existing partition</a>"
        );

        if ( -e "/etc/redhat-release" or IS_DEBUG )
        {
            open ( my $IN, "<", "/etc/redhat-release" );
            flock ( $IN, Fcntl::LOCK_SH( ) );
            $conf = <$IN>;
            close ( $IN );
            chomp $conf;

            if ( $conf =~ /^CloudLinux/i or IS_DEBUG )
            {
                $status = 0;
                if ( -e "/usr/sbin/cagefsctl" ) { } else { $status = 1 }
                addline(
                    ( IS_DEBUG ? 1 : $status ),
                    "CloudLinux: CageFS Missing",
                    "<strong>CageFS</strong> <a style='' target='_blank' href='https://docs.cloudlinux.com/index.html?cagefs.html'>[1]</a> <a target='_blank' href='https://web.archive.org/web/20150321082524/https://docs.cloudlinux.com/index.html?cagefs.html'>[2]</a> is not installed. This feature greatly improves security on servers by separating user accounts into their own environment."
                );

                if ( ! $status or IS_DEBUG )
                {
                    $status = 0;
                    my @conf = `/usr/sbin/cagefsctl --cagefs-status 2>&1`;
                    chomp @conf;

                    if ( !@conf or $conf[0] !~ /^Enabled/ ) { $status = 1; }
                    addline(
                        ( IS_DEBUG ? 1 : $status ),
                        "CloudLinux: CageFS Enabled",
                        "<strong>CageFS</strong> <a target='_blank' href='https://docs.cloudlinux.com/index.html?cagefs.html'>[1]</a> <a target='_blank' href='https://web.archive.org/web/20150321082524/https://docs.cloudlinux.com/index.html?cagefs.html'>[2]</a> is not enabled. This CloudLinux option greatly improves server security on we servers by separating user accounts into their own environment"
                    );
                }

                $status = 0;
                open ( my $ENFORCE_SYMLINKSIFOWNER, "<", "/proc/sys/fs/enforce_symlinksifowner" );
                flock ( $ENFORCE_SYMLINKSIFOWNER, Fcntl::LOCK_SH( ) );
                $conf = <$ENFORCE_SYMLINKSIFOWNER>;
                close ( $ENFORCE_SYMLINKSIFOWNER );
                chomp $conf;

                if ( $conf < 1 ) { $status = 1 }
                addline(
                    ( IS_DEBUG ? 1 : $status ),
                    "CloudLinux: Symlink Protection",
                    "<strong>Symlink Protection</strong> <a target='_blank' href='https://docs.cloudlinux.com/cloudlinuxos/control_panel_integration/#how-to-enable-symlink-protection'>[1]</a> <a target='_blank' href='https://web.archive.org/web/20150219013520/http://docs.cloudlinux.com/index.html?securelinks.html'>[2]</a> is not configured. You should configure it in <code>/etc/sysctl.conf</code> to prevent symlink attacks on web servers"
                );

                $status = 0;
                open ( my $PROC_CAN_SEE_OTHER_UID, "<", "/proc/sys/fs/proc_can_see_other_uid" );
                flock ( $PROC_CAN_SEE_OTHER_UID, Fcntl::LOCK_SH( ) );
                $conf = <$PROC_CAN_SEE_OTHER_UID>;
                close ( $PROC_CAN_SEE_OTHER_UID );
                chomp $conf;

                if ( $conf > 0 ) { $status = 1 }
                addline(
                    ( IS_DEBUG ? 1 : $status ),
                    "CloudLinux: Virtualised /proc",
                    "<strong>Virtualised /proc</strong> <a target='_blank' href='https://docs.cloudlinux.com/cloudlinuxos/cloudlinux_os_kernel/#virtualized-proc-filesystem'>[1]</a> <a target='_blank' href='https://web.archive.org/web/20181118223944/http://docs.cloudlinux.com/index.html?virtualized_proc_filesystem.html'>[2]</a> is not configured. You should configure it in /etc/sysctl.conf to prevent users accessing server resources that they do not need on web servers"
                );

                $status = 0;
                open ( my $USER_PTRACE, "<", "/proc/sys/kernel/user_ptrace" );
                flock ( $USER_PTRACE, Fcntl::LOCK_SH( ) );
                $conf = <$USER_PTRACE>;
                close ( $USER_PTRACE );
                chomp $conf;

                if ( $conf > 0 ) { $status = 1 }
                addline(
                    ( IS_DEBUG ? 1 : $status ),
                    "CloudLinux: Disable Ptrace",
                    "<strong>Disable Ptrace</strong> <a target='_blank' href='https://docs.cloudlinux.com/cloudlinuxos/cloudlinux_os_kernel/#ptrace-block'>[1]</a> <a target='_blank' href='https://web.archive.org/web/20161118235806/http://docs.cloudlinux.com/index.html?ptrace_block.html'>[2]</a> is not configured. You should configure it in /etc/sysctl.conf to prevent users accessing server resources that they do not need on web servers"
                );
            }
        }
    }

    return;
}

# #
#	ServerCheck › SSH Telnet Check
# #

sub check_sshtelnet
{
    addtitle( "SSH/Telnet Check" );

    # #
    #   SSH › Define
    # #

    my $ssh_conf            = "/etc/ssh/sshd_config";
    my $ssh_conf_err        = "SSH Config Missing";
    my $status              = 0;

    if ( -e "$ssh_conf" or IS_DEBUG )
    {
        open ( my $IN, "<", "$ssh_conf" );
        flock ( $IN, Fcntl::LOCK_SH( ) );
        my @sshconf = <$IN>;
        close ( $IN );
        chomp @sshconf;

        if ( my @ls = grep { $_ =~ /^\s*Protocol/i } @sshconf ) { if ( $ls[0] =~ /1/ ) { $status = 1 } } else { $status = 0 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "SSH: Disable SSHv1",
            "Disable SSHv1 in the SSHD config." .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . ( $ssh_conf || $ssh_conf_err ) . "</code> › <code>Protocol 2</code></div></div>"
        );

        $status = 0;
        my $sshport = "22";
        if ( my @ls = grep { $_ =~ /^\s*Port/i } @sshconf )
        {
            if ( $ls[0] =~ /^\s*Port\s+(\d*)/i )
            {
                $sshport = $1;
                if ( $sshport eq "22" ) { $status = 1 }
            }
            else
            {
                $status = 1
            }
        }
        else
        {
            $status = 1
        }

        addline(
            ( IS_DEBUG ? 1 : $status ),
            "SSH: Change to Non-standard Port",
            "Change SSH to a non-standard port [current:<code>$sshport</code>] to evade basic SSH port scans. Don't forget to open the port in the firewall; if necessary." .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . ( $ssh_conf || $ssh_conf_err ) . "</code> › <code>Port 3000</code></div></div>"
        );

        $status = 0;
        if ( my @ls = grep { $_ =~ /^\s*PasswordAuthentication/i } @sshconf ) { if ( $ls[0] =~ /\byes\b/i ) { $status = 1 } } else { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "SSH: Disable PasswordAuthentication",
            "Disable <code>PasswordAuthentication</code> and only allow access using <code>PubkeyAuthentication</code> to improve brute-force SSH security" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . ( $ssh_conf || $ssh_conf_err ) . "</code> › <code>PasswordAuthentication no</code></div></div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . ( $ssh_conf || $ssh_conf_err ) . "</code> › <code>PubkeyAuthentication yes</code></div></div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . ( $ssh_conf || $ssh_conf_err ) . "</code> › <code>ChallengeResponseAuthentication no</code></div></div>"
        );

        $status = 0;
        if ( my @ls = grep { $_ =~ /^\s*UseDNS/i } @sshconf )
        {
            if ( $ls[0] !~ /\bno\b/i ) { $status = 1 }
        }
        else
        {
            $status = 1
        }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "SSH: Disable UseDNS",
            "Disable <strong>UseDNS</strong>, otherwise LFD will be unable to track SSHD login failures successfully as the log files will not report IP addresses." .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . ( $ssh_conf || $ssh_conf_err ) . "</code> › <code>UseDNS no</code></div></div>"
        );
    }
    else
    {
        addline(
            1,
            "SSH: Scan Configuration File",
            "Unable to find <code>" . ( $ssh_conf || $ssh_conf_err ) . "</code>"
        );
    }

    $status         = 0;
    my $check       = getportinfo( PORT_TELNET );
    if ( $check )   { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "Telnet: Close Port 23",
        "A service is listening on port <code>23</code> (Telnet). Telnet is an insecure and unencrypted protocol and should be disabled unless it is explicitly required for legacy purposes." .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <div style='display: inline;vertical-align: middle;'><code>systemctl stop telnet.socket && systemctl disable telnet.socket</code></div></div>"
    );

    if ( ! ( $config{DNSONLY} or $config{GENERIC} ) )
    {
        if ( ! $config{VPS} )
        {
            if ( -e "/etc/redhat-release" )
            {
                open ( my $IN, "<", "/etc/redhat-release" );
                flock ( $IN, Fcntl::LOCK_SH( ) );
                my $conf = <$IN>;
                close ( $IN );
                chomp $conf;

                if ( $conf !~ /^CloudLinux/i )
                {
                    if ( -e "/etc/profile" )
                    {
                        $status = 0;
                        open ( my $IN, "<", "/etc/profile" );
                        flock ( $IN, Fcntl::LOCK_SH( ) );

                        my @profile = <$IN>;

                        close ( $IN );
                        chomp @profile;

                        if ( grep { $_ =~ /^LIMITUSER=\$USER/ } @profile )
                        {
                            $status = 0;
                        }
                        else
                        {
                            $status = 1
                        }

                        addline(
                            ( IS_DEBUG ? 1 : $status ),
                            "WHM: Shell Limits",
                            "Enable shell resource limits to prevent shell users from consuming server resources. DOS exploits typically do this" .
                            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <div style='display: inline;vertical-align: middle;'>Security Center &gt; <a href='$cpurl/scripts2/modlimits' target='_blank'>Shell Fork Bomb Protection</a></div></div>"
                        );
                    }
                    else
                    {
                        addline(
                            1,
                            "WHM: Shell Limits",
                            "Unable to find <code>/etc/profile</code>"
                        );
                    }
                }
            }
        }
    }

    return;
}

# #
#   ServerCheck › PHP Check
# #

sub check_php
{
    addtitle( "PHP Check" );

    my $main_phpini;
    my %phpbinaries;
    my %phpinis;

    # #
    #   @panel          cPanel
    #   @funct          check_php
    #   @app            PHP
    #   @desc           PHP directory
    # #

    if ( -e "/usr/local/cpanel/version" and -e "/etc/cpanel/ea4/is_ea4" )
    {
        foreach my $phpdir ( glob( "/opt/cpanel/ea-*" ) )
        {
            if ( -e "${phpdir}/root/usr/bin/php" ) { $phpbinaries{"${phpdir}/root/usr/bin/php"} = 1 }
        }
    }

    # #
    #   @panel          DirectAdmin
    #   @funct          check_php
    #   @app            PHP
    #   @desc           PHP directory
    # #

    elsif ( $config{DIRECTADMIN} )
    {
        foreach my $phpdir ( glob( "/usr/local/php*" ) )
        {
            if ( -e "${phpdir}/bin/php" )
            {
                $phpbinaries{"${phpdir}/bin/php"} = 1;
            }
        }
    }

    # #
    #	@panel			All
    #	@funct			check_php
    #	@app			PHP
    #	@desc			Custom installers
    #					Compiled from source
    # #

    elsif ( -e "/usr/local/bin/php" ) 	{ $phpbinaries{ "/usr/local/bin/php" } = 1 }

    # #
    #	@panel			All
    #	@funct			check_php
    #	@app			PHP
    #	@desc			installation path for package managers
    # #

    elsif ( -e "/usr/bin/php" ) 		{ $phpbinaries{ "/usr/bin/php" } = 1 }

    # #
    #	@panel			All
    #	@funct			check_php
    #	@app			PHP
    #	@desc			Usually CloudLinux's Alt-PHP
    # #

    if ( -e "/opt/alt/alt-php-config" )
    {
        foreach my $phpdir ( glob( "/opt/alt/php*" ) )
        {
            if ( -e "${phpdir}/usr/bin/php" ) { $phpbinaries{"${phpdir}/usr/bin/php"} = 1 }
        }
    }

    if ( scalar( keys %phpbinaries ) == 0 )
    {
        if ( $config{DIRECTADMIN} or $codename eq 'directadmin' )
        {
            addline(
                1,
                "PHP: Binary Not Found",
                "PHP binary not found or not executable." .
                "<br><br><strong>Search Locations:</strong>" .
                "<ul>" .
                "<li><code>/root/usr/bin/php</code></li>\n" .
                "<li><code>/bin/php</code></li>\n" .
                "<li><code>/usr/local/bin/php</code></li>\n" .
                "<li><code>/usr/bin/php</code></li>\n" .
                "</ul>" .
                "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>DirectAdmin</div> <div style='display: inline;vertical-align: middle;'><a target='_top' href='$cpurl/evo/admin/custombuild'>Custom Build</a> &gt; PHP &gt; Build Button</div></div>"
            );
        }
        else
        {
            addline(
                1,
                "PHP: Binary Not Found",
                "PHP binary not found or not executable" .
                "<br><br><strong>Search Locations:</strong>" .
                "<ul>" .
                "<li><code>/root/usr/bin/php</code></li>\n" .
                "<li><code>/bin/php</code></li>\n" .
                "<li><code>/usr/local/bin/php</code></li>\n" .
                "<li><code>/usr/bin/php</code></li>\n" .
                "</ul>"
            );
        }

        return;
    }

    foreach my $phpbin ( keys %phpbinaries )
    {
        if ( $phpbin =~ /php44/ )
        {
            $phpinis{"/opt/alt/php44/etc/php.ini"} = $phpbin;
            $main_phpini = "/opt/alt/php44/etc/php.ini";
        }
        elsif ( $phpbin =~ /php51/ )
        {
            $phpinis{"/opt/alt/php51/etc/php.ini"} = $phpbin;
            $main_phpini = "/opt/alt/php51/etc/php.ini";
        }
        else
        {
            my ( $childin, $childout );
            my $mypid   = IPC::Open3::open3( $childin, $childout, $childout, $phpbin, "-d", "zlib.output_compression=Off", "--ini" );
            my @conf    = <$childout>;

            waitpid ( $mypid, 0 );
            chomp @conf;

            foreach my $line ( @conf )
            {
                if ($line =~ /^Loaded Configuration File:\s*(\S+)$/)
                {
                    $phpinis{$1} = $phpbin;
                    $main_phpini = $1
                        if !defined( $main_phpini );
                }
            }
        }
    }

    my %phpconf;
    my %php_versions_checked;
    my $php_lifecycle_checked   = 0;
    my $php_legacy_checked      = 0;

    foreach my $phpini ( sort keys %phpinis )
    {
        my $phpbin      = $phpinis{$phpini};
        my $status      = 0;
        my ( $childin, $childout );
        my $mypid;

        if ( $phpbin =~ /php44|php51/ )
        {
            $mypid = IPC::Open3::open3( $childin, $childout, $childout, $phpbin, "-i" );
        }
        else
        {
            $mypid = IPC::Open3::open3( $childin, $childout, $childout, $phpbin, "-d", "zlib.output_compression=Off", "-i" );
        }

        my @conf = <$childout>;
        waitpid ( $mypid, 0 );
        chomp @conf;

        if ( my @ls = grep { $_ =~ /^PHP Version\s*=>/i } @conf )
        {
            my $version;
            my ( $mas, $maj, $min );

            foreach my $line ( @ls )
            {
                if ( $line =~ /^PHP Version\s*=>\s*([0-9]+)\.([0-9]+)\.([0-9]+)(?=\s|[-+~]|[A-Za-z]|$)/i )
                {
                    ( $mas, $maj, $min ) = ( $1, $2, $3 );
                    $version = "$mas.$maj.$min";
                    last;
                }
            }

            # #
            #	Check PHP package lifecycle
            #   
            #   Cloudlinux alt-php installs are excluded from EOL
            #   checks due to the extended vendor support they get.
            # #

            if ( $phpbin !~ m[^/opt/alt/php] )
            {
                my $php_path    = $phpbin;
                $php_path       =~ s/&/&amp;/g;
                $php_path       =~ s/</&lt;/g;
                $php_path       =~ s/>/&gt;/g;
                $php_path       =~ s/\,/&#44;/g;

                my ( $lifecycle, $eol ) = ( 'UNKNOWN', undef );
                if ( defined( $version ) )
                {
                    ( $lifecycle, $eol ) = _pkg_lifecycle( 'php', "$mas.$maj" );

                    $php_versions_checked{ $version } =
                    {
                        lifecycle   => $lifecycle,
                        eol         => $eol,
                    };
                }

                if ( $lifecycle eq 'UNKNOWN' )
                {
                    my $message = defined( $version )
                        ? "Unable to determine the upstream support status of <code>PHP v$version</code>."
                        : "Unable to determine the installed PHP version.";

                    addline(
                        0,
                        "PHP: Lifecycle Unknown",
                        $message . " Binary: <code>$php_path</code>.",
                        1
                    );
                }
                else
                {
                    $php_lifecycle_checked++;

                    if ( $lifecycle eq 'EOL' )
                    {
                        my $date = defined( $eol ) ? $eol : "Not recorded";

                        $phpconf{version} .= "$version ($php_path; EOL: $date),";
                    }
                }

                # #
                #	Check legacy php 4 apache handler
                # #

                if ( !$php_legacy_checked )
                {
                    $php_legacy_checked = 1;

                    if ( open( my $IN, "<", "/usr/local/apache/conf/php.conf.yaml" ) )
                    {
                        if ( flock( $IN, Fcntl::LOCK_SH( ) ) )
                        {
                            my @phpyamlconf = <$IN>;

                            if ( my @ls = grep { $_ =~ /php4:/i } @phpyamlconf )
                            {
                                if ( $ls[ 0 ] !~ /none/ )
                                {
                                    $php_lifecycle_checked++;
                                    $phpconf{version} .= "4.* (Apache PHP handler),";
                                }
                            }
                        }

                        close( $IN );
                    }
                }
            }

            $status = 1;
            if ( my @ls = grep { $_ =~ /^enable_dl\s*=>\s*Off/i } @conf )
            {
                $status = 0;
            }

            if ( my @ls = grep { $_ =~ /^disable_functions\s*=>.*dl.*/i } @conf )
            {
                $status = 0;
            }

            if ( $status )
            {
                $phpconf{enable_dl} .= "$phpini ($phpbin),"
            }
            
            $status = 1;
            if ( my @ls = grep { $_ =~ /^disable_functions\s*=>.*\,/i } @conf )
            {
                $status = 0;
            }

            if ( $status or IS_DEBUG )
            {
                $phpconf{disable_functions} .= "$phpini ($phpbin),"
            }

            $status = 1;
            if ( my @ls = grep { $_ =~ /^disable_functions\s*=>.*ini_set.*/i } @conf )
            {
                $status = 0;
            }

            if ( $status or IS_DEBUG )
            {
                $phpconf{ini_set} .= "$phpini ($phpbin),"
            }

            if ( ( defined( $mas ) and defined( $maj ) and ( $mas < 5 or ( $mas == 5 and $maj < 4 ) ) ) or IS_DEBUG )
            {
                $status = 1;
                if ( my @ls = grep { $_ =~ /^register_globals\s*=>\s*Off/i } @conf )
                {
                    $status = 0;
                }

                if ( $status or IS_DEBUG )
                {
                    $phpconf{register_globals} .= "$phpini ($phpbin),"
                }
            }
        }
        else
        {
            $status = 1;
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "PHP: Binary Issue [$phpbin]",
                "Unable to examine PHP settings due to an error in the output from: [$phpbin -i]"
            );
        }
    }

    foreach my $key ( "version", "enable_dl", "disable_functions", "ini_set", "register_globals" )
    {
        my $values = "";
        foreach my $value ( split( /\,/, defined( $phpconf{$key} ) ? $phpconf{$key} : "" ) )
        {
            next if $value eq "";
            $values .= "<li><code>$value</code></li>\n";
        }

        my $affected_versions = "";
        if ( $values ne "" )
        {
            $affected_versions = "<br><strong>Affected PHP versions:</strong><ul>$values</ul>";
        }

        if ( $key eq "version" )
        {
            if ( $php_lifecycle_checked or IS_DEBUG )
            {
                my $status = 0;
                $status = 1 if $values ne "";

                my ( $last_branch, $last_eol ) = _pkg_lifecycle_last_eol( 'php' );
                my @installed_php;

                foreach my $version (
                    sort
                    {
                        my ( $major_a, $minor_a, $patch_a ) = split( /\./, $a );
                        my ( $major_b, $minor_b, $patch_b ) = split( /\./, $b );

                        $major_a <=> $major_b or
                        $minor_a <=> $minor_b or
                        $patch_a <=> $patch_b;
                    }
                    keys %php_versions_checked
                )
                {
                    my $info = $php_versions_checked{ $version };
                    my $support;

                    if ( $info->{lifecycle} eq 'UNKNOWN' )
                    {
                        $support = 'support status unknown';
                    }
                    elsif ( defined( $info->{eol} ) )
                    {
                        $support = "EOL: <code>$info->{eol}</code>";
                    }
                    else
                    {
                        $support = 'no configured EOL date';
                    }

                    push( @installed_php, "<code>PHP v$version</code> ($support)" );
                }

                my $message = '';
                if ( defined( $last_branch ) and defined( $last_eol ) )
                {
                    $message = "<b>Last expired release:</b> <code>PHP v$last_branch</code> " .
                        "(EOL: <code>$last_eol</code>).<br>";
                }

                if ( @installed_php )
                {
                    $message .= "<b>Installed:</b> " .
                        join( ', ', @installed_php ) . ".";
                }
                else
                {
                    $message .= "No installed PHP versions were evaluated.";
                }

                if ( $status )
                {
                    $message .= " One or more installed PHP versions have reached upstream " .
                        "EOL. Update them or verify that your software vendor continues to " .
                        "provide security patches.";
                }

                addline(
                    ( IS_DEBUG ? 1 : $status ),
                    ( $status ? "PHP: Outdated Version" : "PHP: Version Check" ),
                    $message . $affected_versions
                );
            }
        }

        # #
        #	@panel			All
        #	@funct			check_php
        #	@app			PHP
        #	@desc			enable_dl instructs PHP if or not to enable dynamic
        #					loading of PHP modules with dl(). If you enable dynamic
        #					module loading, it's possible to bypass the safe_mode
        #					restrictions. Dynamic loading is enabled by default.
        # #

        if ( $key eq "enable_dl" )
        {
            my $status 		= 0;
            $status 		= 1 if $values ne "";
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "PHP: Disable enable_dl()",
                "Disable <code>enable_dl</code>. This prevents users from loading php modules that affect everyone on the server. If using dynamic libraries like ioncube, you must load them directly in the PHP configuration.<br>" .
                $affected_versions .
                "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>$main_phpini</code> › <code>enable_dl = Off</code></div></div>"
            );
        }

        # #
        #   @panel          All
        #   @funct          check_php
        #   @app            PHP
        #   @desc           disable_functions allows you to prevent certain functions
        #                   from being used. This feature is utilized to secure your
        #                   setup and reduce your attack surface by preventing the
        #                   execution of potentially risky PHP functions that could be
        #                   exploited by attackers. 
        #                   Includes dl
        #                       disable_functions => dl,exec
        # #

        if ( $key eq "disable_functions" )
        {
            my $status 		= 0;
            $status 		= 1 if $values ne "";
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "PHP: Satisfy disable_functions",
                "Disable commonly abused php functions. Some client web scripts may break with some of these functions disabled, so you may have to remove them from this list. List includes: " .
                "<br><ul><li><code>disable_functions = show_source, system, shell_exec, passthru, exec, popen, proc_open</code></li></ul>" .
                $affected_versions
            );
        }

        # #
        #	@panel          All
        #	@funct          check_php
        #	@app            PHP
        #	@desc           'register_globals' turns req values (GET, POST) into global
        #                   PHP variables. Attacker can overwrite vars used for auth,
        #                   perms, or app settings.
        # #

        if ( $key eq "register_globals" )
        {
            my $status 		= 0;
            $status 		= 1 if $values ne "";
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "PHP: Disable register_globals",
                "PHP <code>register_globals</code> is considered a high security risk. It is currently enabled in <code>/usr/local/cpanel/3rdparty/etc/php.ini</code> and should be disabled (disabling may break 3rd party PHP cPanel apps)" .
                "<br>$affected_versions" .
                "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>$main_phpini</code> › <code>register_globals = Off</code></div></div>"
            );
        }
    }

    return;
}

# #
#	ServerCheck › Apache Check
#	
#  	(CPANEL) PHP runtime configuration
#        /opt/cpanel/ea-php83/root/etc/php.ini:
#   
#  	(CPANEL) cPanel EasyApache 4
#        /etc/cpanel/ea4/ea4.conf
#	
#	(CPANEL) Apache integration for PHP
#		Modified when changing php handler (cgi, suphp, none)
#		 /usr/local/apache/conf/php.conf
# #

sub check_apache
{
    addtitle( "Apache" );

    my $apache_cipher_grep 	= "SSLCipherSuite";
    my $apache_conf 		= "/usr/local/apache/conf/httpd.conf";
    my $apache_conf_err		= "Apache Config Missing";
    my $status 				= 0;
    my $mypid;
    my ( $childin, $childout );
    my %ea4;

    if ( -e "/usr/local/cpanel/version" and -e "/etc/cpanel/ea4/is_ea4" and -e "/etc/cpanel/ea4/paths.conf" )
    {
        my @file = ConfigServer::Slurp::slurp( "/etc/cpanel/ea4/paths.conf" );
        $ea4{enabled} = 1;

        foreach my $line ( @file )
        {
            $line =~ s/$cleanreg//g;
            if ( $line =~ /^(\s|\#|$)/ ) 	{ next }
            if ( $line !~ /=/ ) 			{ next }
    
            my ( $name,$value ) 			= split ( /=/, $line, 2 );
            $value 							=~ s/^\s+//g;
            $value 							=~ s/\s+$//g;
            $ea4{$name} 					= $value;
        }
    }

    if ( $ea4{enabled} )
    {
        if ( ! -x $ea4{bin_httpd} )
        {
            addline( 
                1,
                "Apache: Binary Missing",
                "System could not locate the apache binary <code>$ea4{bin_httpd}</code>. Make sure Apache is installed, and executable."
            );

            return
        }
    }
    elsif ( $config{DIRECTADMIN} )
    {
        if ( ! -x "/usr/sbin/httpd" )
        {
            addline(
                1,
                "Apache: Binary Missing",
                "System could not locate the apache binary <code>/usr/sbin/httpd</code>. Make sure Apache is installed, and executable."
            );

            return
        }
    }
    else
    {
        if ( ! -x "/usr/local/apache/bin/httpd" ) 
        {
            addline(
                1,
                "Apache: Binary Missing",
                "System could not locate the apache binary <code>/usr/local/apache/bin/httpd</code>. Make sure Apache is installed, and executable."
            );

            return
        }
    }

    my $apache_bin = "/usr/local/apache/bin/httpd";

    if ( $ea4{enabled} )
    {
        $apache_bin = $ea4{bin_httpd};
    }
    elsif ( $config{DIRECTADMIN} )
    {
        $apache_bin = "/usr/sbin/httpd";
    }

    # #
    #	@panel      All
    #	@funct      check_apache
    #	@app        Apache
    #	@desc       Check installed Apache version
    # #

    my ( $mas, $maj, $min );

    $mypid = eval
    {
        local $SIG{__DIE__} = undef;
        IPC::Open3::open3( $childin, $childout, undef, $apache_bin, "-v" );
    };

    if ( defined( $mypid ) and $mypid > 0 )
    {
        close ( $childin );
        my @version = <$childout>;
        close ( $childout );

        my $waitpid 		= waitpid( $mypid, 0 );
        my $child_status 	= $?;

        if ( $waitpid == $mypid and $child_status == 0 )
        {
            foreach my $line ( @version )
            {
                if ( $line =~ /^\s*Server version:\s+Apache\/([0-9]+)\.([0-9]+)\.([0-9]+)(?=\s|-|$)/ )
                {
                    ( $mas, $maj, $min ) = ( $1, $2, $3 );
                    last;
                }
            }
        }
    }

    if ( !defined( $mas ) or !defined( $maj ) or !defined( $min ) )
    {
        addline(
            1,
            "Apache: Version Detection Failed",
            "Unable to determine the installed version of Apache using <code>httpd -v</code>. " .
            "Verify that the Apache executable is installed and functioning correctly."
        );
    }
    else
    {
        _pkg_lifecycle_display(
            'apache',
            'Apache',
            "$mas.$maj.$min",
            "$mas.$maj"
        );
    }

    # #
    #	@panel				All (except DirectAdmin)
    #	@funct				check_apache
    #	@app				Apache
    #	@desc				Check modsecurity
    # #

    if ( ! $config{DIRECTADMIN} )
    {
        my $ruid2 = 0;
        if ( $ea4{enabled} )
        {
            $mypid = IPC::Open3::open3( $childin, $childout, $childout, $ea4{bin_httpd}, "-M" );
        }
        else
        {
            $mypid = IPC::Open3::open3( $childin, $childout, $childout, "/usr/local/apache/bin/httpd", "-M" );
        }

        my @modules = <$childout>;
        waitpid ( $mypid, 0 );
        chomp @modules;

        if ( my @ls = grep { $_ =~ /ruid2_module/ } @modules ) 		{ $ruid2 = 1 }
        if ( my @ls = grep { $_ =~ /mpm_itk_module/ } @modules ) 	{ $ruid2 = 1 }

        $status = 0;
        if ( my @ls = grep { $_ =~ /security2_module/ } @modules ) 	{ $status = 0 } else { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Apache: Install ModSecurity",
            "Install the Apache module <strong>ModSecurity</strong> to help prevent exploitation of vulnerable web scripts. You should also configure a set of rules for ModSecurity."
        );

        # #
        #	@panel          All (except DirectAdmin)
        #	@funct          check_apache
        #	@app            Apache
        #	@desc           Check mod_cloudflare
        #	@dep            Cloudflare no longer updates and supports mod_cloudflare,
        #                   starting with Debian 9 and Ubuntu 18.04 LTS.
        #                   Recommend mod_remoteip for customers using Apache web servers.
        # #

        $status = 0;
        if ( my @ls = grep { $_ =~ /cloudflare_module/ } @modules ) { $status = 1 } else { $status = 0 }
        if ( $config{CF_ENABLE} ) { $status = 0 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Apache: Cloudflare IP Masking",
            "This warning appears because Cloudflare is enabled or a Cloudflare Apache module such as <code>cloudflare_module</code> is detected. In this setup, Apache receives Cloudflare IPs instead of real visitor IPs, so local firewalls and abuse blocking will not work. Configure blocking, rate limits, and WAF rules in the Cloudflare Firewall." .
            "The apache module <code>mod_cloudflare</code> is no longer managed and is abandoned, please consider switching to <code>mod_remoteip</code>."
        );

        # #
        #	@panel			All (except DirectAdmin)
        #	@funct			check_apache
        #	@app			Apache
        #	@desc			Check Frontpage
        # #

        $status = 0;
        if ( my @ls = grep { $_ =~ /frontpage_module/ } @modules) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Apache: Uninstall FrontPage",
            "<strong>Microsoft Frontpage Extensions</strong> reached end-of-life in 2006 and no longer is supported for bugs or security issues. For this reason, it should be considered a security risk to continue using. You should rebuild apache through EasyApache and deselect this module when re-building."
        );

        # sudo grep -B 5 -A 5 cipher /usr/local/apache/conf/httpd.conf
        my @conf;
        if ( -e "$apache_conf" )
        {
            open ( my $IN, "<", "$apache_conf" );
            flock ( $IN, Fcntl::LOCK_SH( ) );
            @conf = <$IN>;
            close ( $IN );
            chomp @conf;
        }

        if ( -e "$ea4{file_conf}" )
        {
            open ( my $IN, "<", "$ea4{file_conf}" );
            flock ( $IN, Fcntl::LOCK_SH( ) );
            @conf = <$IN>;
            close ( $IN );
            chomp @conf;
        }

        if ( @conf )
        {
            $status = 0;
            my $ciphers;
            my @ciphers_weak;
            my $error;
    
            if ( my @ls = grep { $_ =~ /^\s*$apache_cipher_grep/ } @conf )
            {
                $ls[0] 				=~ s/^\s+//g;
                ( undef, $ciphers ) = split( /\ /,$ls[0] );
                $ciphers 			=~ s/\s*|\"|\'//g;

                if ( $ciphers eq "" )
                {
                    $status = 1;
                }
                else
                {
                    # #
                    #	@panel			All (except DirectAdmin)
                    #	@funct			check_apache
                    #	@app			Apache
                    #	@note			Uses OpenSSL to see if Ciphers are newer or older
                    #					as-of CSF 15.10, we have flagged the following as insecure:
                    #						SSLv3, TLS1, TLS1.1
                    # #

                    if ( -x "/usr/bin/openssl" )
                    {
                        my ( $childin, $childout );
                        my $cmdpid 		= IPC::Open3::open3( $childin, $childout, $childout,
                                                        "/usr/bin/openssl", "ciphers", "-v", $ciphers );
                        my @openssl 	= <$childout>;
                        waitpid( $cmdpid, 0 );
                        chomp @openssl;

                        # Check if OpenSSL returns an error
                        if ( my @ls = grep { /error/i } @openssl )
                        {
                            $error 		= $openssl[0];
                            $status 	= 2;
                        }

                        if ( @ciphers_weak = _ciphers_weak( @openssl ) )
                        {
                            $status 	= 1;
                        }
                    }

                    # #
                    #	@panel			All (except DirectAdmin)
                    #	@funct			check_apache
                    #	@app			Apache
                    #	@note			openssl not installed
                    # #

                    if ( ! -x "/usr/bin/openssl" )
                    {
                        my $cmd = ConfigServer::Packages::getcommand( all => "openssl" );
                        addline(
                            ( IS_DEBUG ? 1 : $status ),
                            "Apache: Error Analyzing Apache Ciphers",
                            "<strong>OpenSSL</strong> is not installed, could not evaluate ciphers." .
                            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <div style='display: inline;vertical-align: middle;'><code>$cmd</code></div></div>"
                        );
                    }
                }
            }
            else
            {
                $status = 1
            }

            # #
            #	@panel			All (except DirectAdmin)
            #	@funct			check_apache
            #	@app			Apache
            #	@desc			Cannot find Cipher lists
            # #

            if ( $status == 2 or IS_DEBUG )
            {
                addline(
                    ( IS_DEBUG ? 1 : $status ),
                    "Apache: Error Fetching Apache Ciphers",
                    "This check was unable to verify your current list of ciphers:" .
                    "<br><ul><li><strong>Error:</strong> " . ( $error ? $error : "Unknown error" ) . "</li></ul>" .
                    "<br><strong>Ciphers:</strong>" .
                    "<ul>" .
                    "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                    "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                    "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                    "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                    "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                    "<li>✅ TLS 1.3 (2018) - Best</li>" .
                    "</ul>" .
                    "<br><strong>Your ciphers:</strong>" .
                    "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>"
                );
            }

            addline(
                ( IS_DEBUG ? 1 : ( $status == 1 ? 1 : 0 ) ),
                "Apache: Remove Weak Apache Ciphers",
                "Found Apache using weak ciphers in <code>" . ( $apache_conf || $apache_conf_err ) . "</code> for setting <code>$apache_cipher_grep</code>. " .
                "These are older cipher suites first made for <code>SSLv3</code>, <code>TLSv1</code> or <code>TLSv1.1</code>, and use weaker encryption ( CBC / SHA-1 ). To fix this, remove the cipher suites listed under <strong>Weak Ciphers</strong>. " .
                "<br><br>After making changes, you should re-build and restart Apache for these to take effect. " .
                "<br><br><strong>Protocol Versions:</strong>" .
                "<ul>" .
                "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                "<li>✅ TLS 1.3 (2018) - Best</li>" .
                "</ul>" .
                "<br><strong>Your Ciphers:</strong>" .
                "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>" .
                "<br><strong>Weak Ciphers:</strong>" .
                "<ul>" . ( @ciphers_weak ? join( '', map { "<li><code>$_</code></li>" } @ciphers_weak ) : $ciphers ? "<li>None found</li>" : "<li>No cipher list is set, so the server default ciphers are used. Set this to a list of TLS 1.2 / TLS 1.3 cipher suites.</li>" ) . "</ul>" .
                "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . ( $apache_conf || $apache_conf_err ) . "</code> &gt; <code>$apache_cipher_grep ECDHE-ECDSA-CHACHA20-POLY1305:[...]</code></div></div>"
            );

            $status = 0;
            if ( my @ls = grep { $_ =~ /^\s*TraceEnable Off/ } @conf ) { $status = 0; } else { $status = 1 }
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Apache: Set TraceEnable Off",
                "This directive sets the behavior of TRACE requests for both the core server and mod_proxy. Ensure you save, rebuild the configuration, and restart apache, otherwise the changes will not take effect in httpd.conf" .
                "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <div style='display: inline;vertical-align: middle;'><a href='$cpurl/scripts2/displayapachesetup' target='_blank'>Apache Configuration</a> &gt; <a href='$cpurl/scripts2/globalapachesetup' target='_blank'>Global Configuration</a> &gt; Trace Enable &gt; Off</div></div>"
            );

            $status = 0;
            if ( my @ls = grep { $_ =~ /^\s*ServerSignature Off/ } @conf ) { $status = 0; } else { $status = 1 }
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Apache: Set ServerSignature Off",
                "This \"signature\" is the trailing footer line under server-generated documents (error messages, information pages, etc). Ensure you save, rebuild the configuration, and restart apache, otherwise the changes will not take effect in httpd.conf" .
                "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <div style='display: inline;vertical-align: middle;'><a href='$cpurl/scripts2/displayapachesetup' target='_blank'>Apache Configuration</a> &gt; <a href='$cpurl/scripts2/globalapachesetup' target='_blank'>Global Configuration</a> &gt; Server Signature &gt; Off</div></div>"
            );

            $status = 0;
            if ( my @ls = grep { $_ =~ /^\s*ServerTokens ProductOnly/ } @conf ) { $status = 0 } else { $status = 1 }
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Apache: Set ServerTokens ProductOnly",
                "This controls if a \"Server\" response header field is sent back to clients, and if so what level of detail is included. Ensure you save, rebuild the configuration, and restart apache, otherwise the changes will not take effect in httpd.conf" .
                "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <div style='display: inline;vertical-align: middle;'><a href='$cpurl/scripts2/displayapachesetup' target='_blank'>Apache Configuration</a> &gt; <a href='$cpurl/scripts2/globalapachesetup' target='_blank'>Global Configuration</a> &gt; Server Tokens &gt; Product Only</div></div>"
            );

            $status = 0;
            if ( my @ls = grep { $_ =~ /^\s*FileETag None/ } @conf ) { $status = 0 } else { $status = 1 }
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Apache: Set FileETag None",
                "This directive configures the file attributes that are used to create the ETag response header field when the request is file based. Note: \"None\" means that if a document is file based, no ETag field will be included in the response. Ensure you save, rebuild the configuration, and restart apache, otherwise the changes will not take effect in httpd.conf" .
                "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <div style='display: inline;vertical-align: middle;'><a href='$cpurl/scripts2/displayapachesetup' target='_blank'>Apache Configuration</a> &gt; <a href='$cpurl/scripts2/globalapachesetup' target='_blank'>Global Configuration</a> &gt; File ETag &gt; Off</div></div>"
            );
        }

        my @apacheconf;
        if ( -e "/usr/local/apache/conf/php.conf.yaml" )
        {
            open ( my $IN, "<", "/usr/local/apache/conf/php.conf.yaml" );
            flock ( $IN, Fcntl::LOCK_SH( ) );
            @apacheconf = <$IN>;
            close ( $IN );
            chomp @apacheconf;
        }

        if ( -e "$ea4{dir_conf}/php.conf.yaml" )
        {
            open ( my $IN, "<", "$ea4{dir_conf}/php.conf.yaml" );
            flock ( $IN, Fcntl::LOCK_SH( ) );
            @apacheconf = <$IN>;
            close ( $IN );
            chomp @apacheconf;
        }

        if ( @apacheconf or IS_DEBUG )
        {
            if ( ! $ruid2 or IS_DEBUG )
            {
                $status = 0;
                if ( my @ls = grep { $_ =~ /suphp/ } @apacheconf ) { $status = 0; } else { $status = 1 }
                addline(
                    ( IS_DEBUG ? 1 : $status ),
                    "Apache: Create suPHP",
                    "Enable suPHP to minimize the risk of a compromised PHP script affecting all sites on the server. Be aware that enabling suPHP can have side effects, so review its implications before activating it.<br><br>After enabling, make sure suPHP is set as the default PHP handler in WHM." .
                    "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <div style='display: inline;vertical-align: middle;'><a href='$cpurl/scripts7/EasyApache4/' target='_blank'>EasyApache 4</a> &gt; <a href='$cpurl/scripts7/EasyApache4/loadPackages' target='_blank'>Customize</a> &gt; <a href='$cpurl/scripts7/EasyApache4/modules' target='_blank'>Apache Modules</a> &gt; mod-suphp &gt; Enable</div></div>" .
                    "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <div style='display: inline;vertical-align: middle;'><a href='$cpurl/scripts7/multiphp-manager/system' target='_blank'>MultiPHP Manager</a> &gt; PHP Handlers &gt; PHP 8.* ( ea-php8* ) &gt; PHP Handler &gt; Select <code>suphp</code></div></div>"
                );
        
                $status = 0;
                if ( ! $cpconf->{userdirprotect} ) { $status = 1 }
                addline(
                    ( IS_DEBUG ? 1 : $status ),
                    "Apache: Enable mod_userdir Protection",
                    "Prevents users from stealing bandwidth or hackers hiding access to your servers by enabling mod_userdir protection." .
                    "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <div style='display: inline;vertical-align: middle;'><a href='$cpurl/scripts2/tweakmoduserdir' target='_blank'>Apache mod_userdir Tweak</a> &gt; Enable mod_userdir Protection </div></div>"
                );

                $status = 1;
                if ( my @ls = grep { $_ =~ /suexec_module/ } @modules) { $status = 0 }
                addline(
                    ( IS_DEBUG ? 1 : $status ),
                    "Apache: Enable suEXEC",
                    "To reduce the risk of hackers accessing all sites on the server from a compromised CGI web script, you should enable suEXEC." .
                    "<br><br>WHM Users: MUST disable <a href='$cpurl/scripts7/EasyApache4/' target='_blank'>EasyApache 4</a> <code>mod-ruid2 </code> module if you plan to use suEXEC." .
                    "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <div style='display: inline;vertical-align: middle;'><a href='$cpurl/scripts7/EasyApache4/' target='_blank'>EasyApache 4</a> &gt; <a href='$cpurl/scripts7/EasyApache4/loadPackages' target='_blank'>Customize</a> &gt; <a href='$cpurl/scripts7/EasyApache4/modules' target='_blank'>Apache Modules</a> &gt; mod-suexec &gt; Enable</div></div>" .
                    "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <div style='display: inline;vertical-align: middle;'><a href='$cpurl/scripts7/EasyApache4/' target='_blank'>EasyApache 4</a> &gt; <a href='$cpurl/scripts7/EasyApache4/loadPackages' target='_blank'>Customize</a> &gt; <a href='$cpurl/scripts7/EasyApache4/modules' target='_blank'>Apache Modules</a> &gt; mod-ruid2 &gt; Disable</div></div>"
                );
            }
        }
    } # end ALL panels EXCEPT DirectAdmin

    return;
}

# #
#   ServerCheck › Nginx Check
#   
#   Find Nginx, read installed ver, check if release branch still
#   under support.
#   
#   @params     void
#   @return     void
# #

sub check_nginx
{
    my @nginx_bins =
    (
        "/usr/sbin/nginx",
        "/usr/local/sbin/nginx",
        "/usr/local/nginx/sbin/nginx",
        "/opt/nginx/sbin/nginx",
    );

    my $nginx_bin;
    foreach my $path ( @nginx_bins )
    {
        if ( -x $path )
        {
            $nginx_bin = $path;
            last;
        }
    }

    return
        if !defined( $nginx_bin ) and !IS_DEBUG;

    addtitle( "Nginx" );

    if ( !defined( $nginx_bin ) )
    {
        addline(
            1,
            "Nginx: Binary Not Found",
            "Unable to find an executable Nginx binary in the expected locations."
        );

        return;
    }

    my ( $childin, $childout );
    my $pid = eval
    {
        local $SIG{__DIE__} = undef;
        IPC::Open3::open3( $childin, $childout, $childout, $nginx_bin, "-v" );
    };

    if ( !$pid )
    {
        addline(
            1,
            "Nginx: Version Detection Failed",
            "Unable to run <code>$nginx_bin -v</code>."
        );

        return;
    }

    close( $childin );

    my @ver_output = <$childout>;
    close( $childout );

    my $waited  = waitpid( $pid, 0 );
    my $exit    = $?;

    if ( $waited != $pid or $exit != 0 )
    {
        addline(
            1,
            "Nginx: Version Detection Failed",
            "Nginx returned an error while checking its installed version."
        );

        return;
    }

    my $ver_text = join( '', @ver_output );
    my ( $major, $minor, $patch );

    if ( $ver_text =~ m{nginx/([0-9]+)\.([0-9]+)\.([0-9]+)(?=\s|[-+~]|$)}i )
    {
        ( $major, $minor, $patch ) = ( $1, $2, $3 );
    }

    if ( !defined( $major ) or !defined( $minor ) or !defined( $patch ) )
    {
        addline(
            1,
            "Nginx: Version Detection Failed",
            "Unable to read the installed Nginx version from <code>$nginx_bin -v</code>."
        );

        return;
    }

    _pkg_lifecycle_display(
        'nginx',
        'Nginx',
        "$major.$minor.$patch",
        "$major.$minor"
    );

    return;
}

# #
#	ServerCheck › Mail Check
# #

sub check_mail
{
    addtitle( "Mail Check" );

    my $status = 0;

    # #
    #	ServerCheck › Mail Check › DirectAdmin (root .forward)
    # #

    if ( ! $config{DIRECTADMIN} )
    {
        $status = 0;

        if ( -e "/root/.forward" )
        {
            if ( -z "/root/.forward" ) { $status = 1 }
        }
        else
        {
            $status = 1;
        }

        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Mail: Root Forwarder",
            "The root account should have a forwarder set so that you receive essential email from your server"
        );
    }

    # #
    #	ServerCheck › Mail Check › Exim Extended Logging
    #   
    #   Check ciphers with:
    #       exim -bP tls_require_ciphers
    # #

    my $exim_conf           = "/etc/exim.conf";
    my $exim_conf_err       = "EXIM Config Missing";
    my $exim_bin            = "/usr/sbin/exim";
    my $exim_localopts      = "$exim_conf.localopts";
    my $exim_cipher_grep    = "tls_require_ciphers";

    if ( ( -e "$exim_conf" and -x $exim_bin ) or IS_DEBUG )
    {
        $status         = 0;

        my ( $childin, $childout );
        my $cmdpid          = IPC::Open3::open3( $childin, $childout, $childout, $exim_bin, "-bP" );
        my @eximconf        = <$childout>;
    
        waitpid ( $cmdpid, 0 );
        chomp @eximconf;

        if ( my @ls = grep { $_ =~ /^\s*log_selector/ } @eximconf )
        {
            if ( ( $ls[0] !~ /\+all/ ) and ( $ls[0] !~ /\+arguments/ ) and ( $ls[0] !~ /\+arguments/ )) { $status = 1 }
        }
        else
        {
            $status = 1
        }

        if ( $config{DIRECTADMIN} or $codename eq 'directadmin' )
        {
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Mail: Enable Extended Exim Logging",
                "Enable extended exim logging in <code>" . ( $exim_conf || $exim_conf_err ) . "</code> to allow for easier tracking potential of outgoing spam issues. " .
                "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . ( $exim_conf || $exim_conf_err ) . "</code> &gt; <code>log_selector = +arguments +subject +received_recipients</code></div></div>"
            );
        }
        elsif ( $config{CPANEL} or $codename eq 'cpanel' )
        {
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Mail: Enable Extended Exim Logging",
                "Enable extended exim logging in <code>" . ( $exim_conf || $exim_conf_err ) . "</code> to allow for easier tracking potential of outgoing spam issues. " .
                "<br><br><div class='tag-location' style='$css_tag_location'><div class='tag-pill tag-pill-yellow'>WHM</div> <div style='display: inline;vertical-align: middle;'><a href='$cpurl/scripts2/displayeximconfforedit/' target='_blank'>Exim Configuration Manager</a> &gt; Advanced Editor &gt; log_selector</div></div>" .
                "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . ( $exim_conf || $exim_conf_err ) . "</code> &gt; <code>log_selector = +incoming_port +smtp_connection +all_parents +retry_defer +subject +arguments +received_recipients</code></div></div>"
            );
        }
        else
        {
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Mail: Enable Extended Exim Logging",
                "Enable extended exim logging in <code>" . ( $exim_conf || $exim_conf_err ) . "</code> to allow for easier tracking potential of outgoing spam issues. " .
                "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . ( $exim_conf || $exim_conf_err ) . "</code> › <code>log_selector = +arguments +subject +received_recipients</code></div></div>"
            );
        }

        # #
        #	ServerCheck › Mail Check › Secure Ciphers
        # #

        $status = 0;
        my $ciphers;
        my @ciphers_weak;
        my $error;
        if ( ( my @ls = grep { /^\s*$exim_cipher_grep\s*=/i } @eximconf ) or IS_DEBUG )
        {
            ( undef, $ciphers ) = split( /\=/, $ls[0], 2 );
            $ciphers =~ s/^\s+|\s+$//g;     # trim leading/trailing spaces
            $ciphers =~ s/^["']|["']$//g;   # remove surrounding quotes
            if ( $ciphers eq "" )
            {
                $status = 1;
            }
            else
            {
                # #
                #	@panel			All
                #	@funct			check_mail
                #	@app			Exim
                #	@note			Uses OpenSSL to see if Ciphers are newer or older
                #					as-of CSF 15.10, we have flagged the following as insecure:
                #						SSLv3, TLS1, TLS1.1
                # #

                if ( -x "/usr/bin/openssl" )
                {
                    my ( $childin, $childout );
                    my $cmdpid 		= IPC::Open3::open3( $childin, $childout, $childout,
                                                    "/usr/bin/openssl", "ciphers", "-v", $ciphers );
                    my @openssl 	= <$childout>;
                    waitpid( $cmdpid, 0 );
                    chomp @openssl;

                    # Check if OpenSSL returns an error
                    if ( my @ls = grep { /error/i } @openssl )
                    {
                        $error 		= $openssl[0];
                        $status 	= 2;
                    }

                    if ( @ciphers_weak = _ciphers_weak( @openssl ) )
                    {
                        $status 	= 1;
                    }
                }

                # #
                #	@panel			All
                #	@funct			check_mail
                #	@app			Exim
                #	@note			openssl not installed
                # #

                if ( ! -x "/usr/bin/openssl" )
                {
                    my $cmd = ConfigServer::Packages::getcommand( all => "openssl" );
                    addline(
                        ( IS_DEBUG ? 1 : $status ),
                        "Mail: Error Analyzing Exim Ciphers",
                        "<strong>OpenSSL</strong> is not installed, could not evaluate ciphers." .
                        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <div style='display: inline;vertical-align: middle;'><code>$cmd</code></div></div>"
                    );
                }
            }
        }
        else
        {
            $status = 1;
        }

        # #
        #	@panel			All
        #	@funct			check_mail
        #	@app			Exim
        #	@desc			Cannot find Cipher lists
        # #

        if ( $status == 2 or IS_DEBUG )
        {
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Mail: Error Fetching Exim Ciphers",
                "This check was unable to verify your current list of ciphers:" .
                "<br><ul><li><strong>Error:</strong> " . ( $error ? $error : "Unknown error" ) . "</li></ul>" .
                "<br><strong>Ciphers:</strong>" .
                "<ul>" .
                "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                "<li>✅ TLS 1.3 (2018) - Best</li>" .
                "</ul>" .
                "<br><strong>Your ciphers:</strong>" .
                "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>"
            );
        }

        # #
        #	@panel			DirectAdmin
        #	@funct			check_mail
        #	@app			Exim
        #	@desc			Check insecure ciphers
        # #

        if ( $config{DIRECTADMIN} or $codename eq 'directadmin' or IS_DEBUG )
        {
            addline(
                ( IS_DEBUG ? 1 : ( $status == 1 ? 1 : 0 ) ),
                "DirectAdmin: Remove Weak Exim Ciphers",
                "Found Exim using weak ciphers in <code>" . ( $exim_conf || $exim_conf_err ) . "</code> for setting <code>$exim_cipher_grep</code>. " .
                "These are older cipher suites first made for <code>SSLv3</code>, <code>TLSv1</code> or <code>TLSv1.1</code>, and use weaker encryption ( CBC / SHA-1 ). To fix this, remove the cipher suites listed under <strong>Weak Ciphers</strong>. " .
                "<br><br>After making changes, restart any services associated with Exim for these to take effect. " .
                "<br><br><strong>Protocol Versions:</strong>" .
                "<ul>" .
                "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                "<li>✅ TLS 1.3 (2018) - Best</li>" .
                "</ul>" .
                "<br><strong>Your Ciphers:</strong>" .
                "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>" .
                "<br><strong>Weak Ciphers:</strong>" .
                "<ul>" . ( @ciphers_weak ? join( '', map { "<li><code>$_</code></li>" } @ciphers_weak ) : $ciphers ? "<li>None found</li>" : "<li>No cipher list is set, so the server default ciphers are used. Set this to a list of TLS 1.2 / TLS 1.3 cipher suites.</li>" ) . "</ul>" .
                "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . ( $exim_conf || $exim_conf_err ) . "</code> &gt; <code>$exim_cipher_grep = ECDHE-ECDSA-AES128-GCM-SHA256:[...]</code></div></div>"
            );
        }

        # #
        #	@panel			cPanel
        #	@funct			check_mail
        #	@app			Exim
        #	@desc			Check insecure ciphers
        # #

        elsif ( $config{CPANEL} or $codename eq 'cpanel' )
        {
            addline(
                ( IS_DEBUG ? 1 : ( $status == 1 ? 1 : 0 ) ),
                "cPanel: Remove Weak Exim Ciphers",
                "Found Exim using weak ciphers in <code>" . ( $exim_conf || $exim_conf_err ) . "</code> for setting <code>$exim_cipher_grep</code>. " .
                "These are older cipher suites first made for <code>SSLv3</code>, <code>TLSv1</code> or <code>TLSv1.1</code>, and use weaker encryption ( CBC / SHA-1 ). To fix this, remove the cipher suites listed under <strong>Weak Ciphers</strong>. " .
                "<br><br>After making changes, restart any services associated with Exim for these to take effect. " .
                "<br><br><strong>Protocol Versions:</strong>" .
                "<ul>" .
                "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                "<li>✅ TLS 1.3 (2018) - Best</li>" .
                "</ul>" .
                "<br><strong>Your Ciphers:</strong>" .
                "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>" .
                "<br><strong>Weak Ciphers:</strong>" .
                "<ul>" . ( @ciphers_weak ? join( '', map { "<li><code>$_</code></li>" } @ciphers_weak ) : $ciphers ? "<li>None found</li>" : "<li>No cipher list is set, so the server default ciphers are used. Set this to a list of TLS 1.2 / TLS 1.3 cipher suites.</li>" ) . "</ul>" .
                "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <div style='display: inline;vertical-align: middle;'><a href='$cpurl/scripts2/displayeximconfforedit/' target='_blank'>Exim Configuration Manager</a> &gt; Basic Editor &gt; Allow weak SSL/TLS ciphers &gt; Disable</div></div>" .
                "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <div style='display: inline;vertical-align: middle;'><a href='$cpurl/scripts2/displayeximconfforedit/' target='_blank'>Exim Configuration Manager</a> &gt; Advanced Editor &gt; $exim_cipher_grep</div></div>"
            );
        }

        # #
        #	ServerCheck › Mail Check › Secure Ciphers › Other Panels
        # #

        else
        {
            addline(
                ( IS_DEBUG ? 1 : ( $status == 1 ? 1 : 0 ) ),
                "Mail: Remove Weak Exim Ciphers",
                "Found Exim using weak ciphers in <code>" . ( $exim_conf || $exim_conf_err ) . "</code> for setting <code>$exim_cipher_grep</code>. " .
                "These are older cipher suites first made for <code>SSLv3</code>, <code>TLSv1</code> or <code>TLSv1.1</code>, and use weaker encryption ( CBC / SHA-1 ). To fix this, remove the cipher suites listed under <strong>Weak Ciphers</strong>. " .
                "<br><br>After making changes, restart any services associated with Exim for these to take effect. " .
                "<br><br><strong>Protocol Versions:</strong>" .
                "<ul>" .
                "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                "<li>✅ TLS 1.3 (2018) - Best</li>" .
                "</ul>" .
                "<br><strong>Your Ciphers:</strong>" .
                "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>" .
                "<br><strong>Weak Ciphers:</strong>" .
                "<ul>" . ( @ciphers_weak ? join( '', map { "<li><code>$_</code></li>" } @ciphers_weak ) : $ciphers ? "<li>None found</li>" : "<li>No cipher list is set, so the server default ciphers are used. Set this to a list of TLS 1.2 / TLS 1.3 cipher suites.</li>" ) . "</ul>" .
                "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>" . ( $exim_conf || $exim_conf_err ) . "</code> &gt; <code>$exim_cipher_grep = ECDHE-ECDSA-AES128-GCM-SHA256:[...]</code></div></div>"
            );
        }
    }
    else
    {
        addline(
            1,
            "Mail: Missing Exim Configuration",
            "Unable to find <code>" . ( $exim_conf || $exim_conf_err ) . "</code> and/or <code>$exim_bin</code>"
        );
    }

    # #
    #	@panel			DirectAdmin
    #	@funct			mailchemail
    #	@app			Exim
    #	@desc			Checks /etc/exim.conf.localopts
    # #

    if ( -e "$exim_localopts" or IS_DEBUG )
    {
        $status = 0;
        open ( my $IN, "<", "$exim_localopts" );
        flock ( $IN, Fcntl::LOCK_SH( ) );
        my @conf = <$IN>;
        close ( $IN );
        chomp @conf;

        if ( my @ls = grep { $_ =~ /require_secure_auth=0/i } @conf ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "Mail: Enable Exim Secure Auth",
            "You should require clients to connect with SSL or issue the STARTTLS command before they are allowed to authenticate with the server. Disabling this option will significantly decrease the security of the server by allowing the plaintext transmission of authentication credentials." .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <div style='display: inline;vertical-align: middle;'><a href='$cpurl/scripts2/displayeximconfforedit/' target='_blank'>Exim Configuration Manager</a> &gt; Basic Editor &gt; Require clients to connect with SSL or issue the STARTTLS command before they are allowed to authenticate with the server</div></div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <div style='display: inline;vertical-align: middle;'><code>$exim_localopts</code> &gt; <code>require_secure_auth=1</code></div></div>"
        );
    }

    # #
    #	@panel			DirectAdmin
    #	@funct			mailchemail
    #	@app			Dovecot
    #	@desc			Checks dovecot configs
    # #

    if ( $config{DIRECTADMIN} or IS_DEBUG )
    {
        my $dovecot_conf;
        my $dovecot_conf_err 		= "DirectAdmin Dovecot Config Missing";
        my $dovecot_cipher_grep 	= "ssl_cipher_list";
    
        # #
        #	Attempt 1		/etc/dovecot/ssl.conf
        #						cpanel file where the following are stored:
        #						ssl_min_protocol
        #						ssl_server_cert_file
        #						ssl_server_key_file
        #						ssl_cipher_list
        #	Attempt 2		/etc/dovecot/dovecot.conf
        #						Standard dovecot config
        #	Attempt 3		Attempt to locate automatically.
        # #

        if ( -e "/etc/dovecot.conf" )
        {
            $dovecot_conf = "/etc/dovecot.conf";
        }
        elsif ( -e "/etc/dovecot/dovecot.conf" )
        {
            $dovecot_conf = "/etc/dovecot/dovecot.conf";
        } 
        else
        {
            if ( -x "/usr/bin/doveconf" )
            {
                my $out = `doveconf -n 2>/dev/null | head -n1`;
                chomp $out;
                if ( $out =~ /:\s*(\/.*dovecot\.conf)/ )
                {
                    $dovecot_conf = $1;
                }
            }
        }

        if ( !$dovecot_conf )
        {
            $dovecot_conf = "Dovecot Config Missing";
        }

        if ( ( -e "$dovecot_conf" and ( $daconfig{dovecot} ) ) or IS_DEBUG ) 
        {
            $status = 0;
            open ( my $IN, "<", "$dovecot_conf" );
            flock ( $IN, Fcntl::LOCK_SH( ) );
            my @conf = <$IN>;
            close ( $IN );
            chomp @conf;

            # #
            #	cPanel stores Dovecot ciphers inside:
            #		/etc/dovecot/ssl.conf
            #	
            #	Which stores:
            #		ssl_min_protocol
            #		ssl_server_cert_file
            #		ssl_server_key_file
            #		ssl_cipher_list
            #	
            #	The code below will open the main dovecot config:
            #		/etc/dovecot/dovecot.conf
            #	
            #	It will search for !include or !include_try in /etc/dovecot/dovecot.conf
            #	 which will actually load cpanel's ssl.conf file as well.
            #	
            #	Inside: cat /etc/dovecot/dovecot.conf
            #		!include_try /etc/dovecot/ssl.conf
            # #

            my @morefiles;
            # match REQUIRED ! for !include or !include_try
            if ( my @ls = grep { $_ =~ /^\s*\!\s*include(_try)?\s+(.*)\s*$/i } @conf )
            {
                foreach my $more ( @ls )
                {
                    if ( $more =~ /^\s*\!\s*include(_try)?\s+(.*)\s*$/i )
                    {
                        my $conf = $2;
                        if ( $conf !~ /^\// ) { $conf = "/etc/dovecot/" . $conf }
                        push @morefiles, $conf;
                    }
                }
            }

            foreach my $file ( @morefiles )
            {
                if ( -e $file)
                {
                    open ( my $IN, "<", "$file" );
                    flock ( $IN, Fcntl::LOCK_SH( ) );
                    my @moreconf = <$IN>;
                    close ( $IN );
                    chomp @conf;
                    @conf = ( @conf, @moreconf );
                }
            }

            my $ciphers;
            my @ciphers_weak;
            my $error;
            if ( my @ls = grep { $_ =~ /^$dovecot_cipher_grep/ } @conf )
            {
                ( undef, $ciphers ) = split( /\=/,$ls[0] );
                $ciphers =~ s/\s*|\"|\'//g;
                if ( $ciphers eq "" )
                {
                    $status = 1;
                }
                else
                {
                    # #
                    #	@panel			DirectAdmin
                    #	@funct			check_mail
                    #	@app			Dovecot
                    #	@note			Uses OpenSSL to see if Ciphers are newer or older
                    #					as-of CSF 15.10, we have flagged the following as insecure:
                    #						SSLv3, TLS1, TLS1.1
                    # #

                    if ( -x "/usr/bin/openssl" )
                    {
                        my ( $childin, $childout );
                        my $cmdpid      = IPC::Open3::open3( $childin, $childout, $childout, "/usr/bin/openssl", "ciphers", "-v", $ciphers );
                        my @openssl     = <$childout>;

                        waitpid( $cmdpid, 0 );
                        chomp @openssl;

                        # Check if OpenSSL returns an err
                        if ( my @ls = grep { /error/i } @openssl )
                        {
                            $error      = $openssl[ 0 ];
                            $status     = 2;
                        }

                        if ( @ciphers_weak = _ciphers_weak( @openssl ) )
                        {
                            $status     = 1;
                        }
                    }

                    # #
                    #	@panel			DirectAdmin
                    #	@funct			check_mail
                    #	@app			Dovecot
                    #	@note			openssl not installed
                    # #

                    if ( ! -x "/usr/bin/openssl" )
                    {
                        my $cmd = ConfigServer::Packages::getcommand( all => "openssl" );
                        addline(
                            ( IS_DEBUG ? 1 : $status ),
                            "Mail: Error Analyzing Dovecot Ciphers",
                            "<strong>OpenSSL</strong> is not installed, could not evaluate ciphers." .
                            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <code>$cmd</code></div>"
                        );
                    }
                }
            }
            else
            {
                $status = 1
            }

            # #
            #	@panel			DirectAdmin
            #	@funct			check_mail
            #	@app			Dovecot
            #	@desc			Cannot find Cipher lists
            # #

            if ( $status == 2 or IS_DEBUG )
            {
                addline(
                    ( IS_DEBUG ? 1 : $status ),
                    "DirectAdmin: Error Fetching Dovecot Mail Ciphers",
                    "This check was unable to verify your current list of ciphers:" .
                    "<br><ul><li><strong>Error:</strong> " . ( $error ? $error : "Unknown error" ) . "</li></ul>" .
                    "<br><strong>Ciphers:</strong>" .
                    "<ul>" .
                    "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                    "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                    "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                    "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                    "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                    "<li>✅ TLS 1.3 (2018) - Best</li>" .
                    "</ul>" .
                    "<br><strong>Your ciphers:</strong>" .
                    "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>"
                );
            }

            # #
            #	@panel			DirectAdmin
            #	@funct			check_mail
            #	@app			Dovecot
            #	@desc			Weak Ciphers
            # #

            addline(
                ( IS_DEBUG ? 1 : ( $status == 1 ? 1 : 0 ) ),
                "DirectAdmin: Remove Weak Dovecot Ciphers",
                "Found Dovecot using weak ciphers in <code>" . ( $dovecot_conf || $dovecot_conf_err ) . "</code> for setting <code>$dovecot_cipher_grep</code>. " .
                "These are older cipher suites first made for <code>SSLv3</code>, <code>TLSv1</code> or <code>TLSv1.1</code>, and use weaker encryption ( CBC / SHA-1 ). To fix this, remove the cipher suites listed under <strong>Weak Ciphers</strong>. " .
                "<br><br>After making changes, restart any services associated with Dovecot for these to take effect. " .
                "<br><br><strong>Protocol Versions:</strong>" .
                "<ul>" .
                "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                "<li>✅ TLS 1.3 (2018) - Best</li>" .
                "</ul>" .
                "<br><strong>Your Ciphers:</strong>" .
                "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>" .
                "<br><strong>Weak Ciphers:</strong>" .
                "<ul>" . ( @ciphers_weak ? join( '', map { "<li><code>$_</code></li>" } @ciphers_weak ) : $ciphers ? "<li>None found</li>" : "<li>No cipher list is set, so the server default ciphers are used. Set this to a list of TLS 1.2 / TLS 1.3 cipher suites.</li>" ) . "</ul>" .
                "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>" . ( $dovecot_conf || $dovecot_conf_err ) . "</code> &gt; <code>$dovecot_cipher_grep = ECDHE-ECDSA-AES128-GCM-SHA256:[...]</code></div>"
            );
        }
    } # END DirectAdmin Dovecot

    # #
    #	check_mail (All Except DirectAdmin)
    # #

    else
    {
        
        # #
        #	@panel			All (Except DirectAdmin)
        #	@funct			check_mail
        #	@app			Dovecot
        #	@desc			attempt to find dovecot config; first try the known,
        #					then try to locate it using dovecot.
        # #

        my $dovecot_conf;
        my $dovecot_conf_err        = "Dovecot Config Missing";
        my $dovecot_cipher_grep     = "ssl_cipher_list";
        my $courier_cipher_grep     = "TLS_CIPHER_LIST";
        my $courier_bin_imap        = "/usr/lib/courier-imap/etc/imapd-ssl";
        my $courier_bin_pop3        = "/usr/lib/courier-imap/etc/pop3d-ssl";

        # #
        #	Attempt 1		/etc/dovecot/ssl.conf
        #						cpanel file where the following are stored:
        #						ssl_min_protocol
        #						ssl_server_cert_file
        #						ssl_server_key_file
        #						ssl_cipher_list
        #	Attempt 2		/etc/dovecot/dovecot.conf
        #						Standard dovecot config
        #	Attempt 3		Attempt to locate automatically.
        # #

        if ( -e "/etc/dovecot.conf" )
        {
            $dovecot_conf = "/etc/dovecot.conf";
        }
        elsif ( -e "/etc/dovecot/dovecot.conf" )
        {
            $dovecot_conf = "/etc/dovecot/dovecot.conf";
        } 
        else
        {
            if ( -x "/usr/bin/doveconf" )
            {
                my $out = `doveconf -n 2>/dev/null | head -n1`;
                chomp $out;
                if ( $out =~ /:\s*(\/.*dovecot\.conf)/ )
                {
                    $dovecot_conf = $1;
                }
            }
        }

        # #
        #	Found dovecot config
        # #

        if ( ( -e $dovecot_conf and $cpconf->{mailserver} eq "dovecot" ) or IS_DEBUG )
        {
            $status = 0;
            open ( my $IN, "<", $dovecot_conf ) or die "Cannot open $dovecot_conf: $!";
            flock ( $IN, Fcntl::LOCK_SH( ) );
            my @conf = <$IN>;
            close ( $IN );
            chomp @conf;

            # #
            #	cPanel stores Dovecot ciphers inside:
            #		/etc/dovecot/ssl.conf
            #	
            #	Which stores:
            #		ssl_min_protocol
            #		ssl_server_cert_file
            #		ssl_server_key_file
            #		ssl_cipher_list
            #	
            #	The code below will open the main dovecot config:
            #		/etc/dovecot/dovecot.conf
            #	
            #	It will search for !include or !include_try in /etc/dovecot/dovecot.conf
            #	 which will actually load cpanel's ssl.conf file as well.
            #	
            #	Inside: cat /etc/dovecot/dovecot.conf
            #		!include_try /etc/dovecot/ssl.conf
            # #

            my @morefiles;
            # match OPTIONAL ! for !include or !include_try
            if ( my @ls = grep { $_ =~ /^\s*\!?include(_try)?\s+(.*)\s*$/i } @conf )
            {
                foreach my $more ( @ls )
                {
                    if ( $more =~ /^\s*\!?include(_try)?\s+(.*)\s*$/i )
                    {
                        push @morefiles, $2
                    }
                }
            }

            foreach my $file ( @morefiles )
            {
                if ( -e $file )
                {
                    open ( my $IN, "<", "$file" );
                    flock ( $IN, Fcntl::LOCK_SH( ) );
                    my @moreconf = <$IN>;
                    close ( $IN );
                    chomp @conf;
                    @conf = ( @conf, @moreconf );
                }
            }
            
            $status = 0;
            my $ciphers;
            my @ciphers_weak;
            my $error;

            if ( ( my @ls = grep { $_ =~ /^$dovecot_cipher_grep/ } @conf ) or IS_DEBUG )
            {
                (undef,$ciphers) = split( /\=/,$ls[0] );
                $ciphers =~ s/\s*|\"|\'//g;
                if ( $ciphers eq "" )
                {
                    $status = 1;
                }
                else
                {
                    # #
                    #	@panel			All (except DirectAdmin)
                    #	@funct			check_mail
                    #	@app			Dovecot
                    #	@note			Uses OpenSSL to see if Ciphers are newer or older
                    #					as-of CSF 15.10, we have flagged the following as insecure:
                    #						SSLv3, TLS1, TLS1.1
                    # #

                    if ( -x "/usr/bin/openssl" )
                    {
                        my ( $childin, $childout );
                        my $cmdpid 		= IPC::Open3::open3( $childin, $childout, $childout,
                                                        "/usr/bin/openssl", "ciphers", "-v", $ciphers );
                        my @openssl 	= <$childout>;
                        waitpid( $cmdpid, 0 );
                        chomp @openssl;

                        # Check if OpenSSL returns an error
                        if ( my @ls = grep { /error/i } @openssl )
                        {
                            $error 		= $openssl[0];
                            $status 	= 2;
                        }

                        if ( @ciphers_weak = _ciphers_weak( @openssl ) )
                        {
                            $status 	= 1;
                        }
                    }

                    # #
                    #	@panel			All (except DirectAdmin)
                    #	@funct			check_mail
                    #	@app			Dovecot
                    #	@note			openssl not installed
                    # #

                    if ( ! -x "/usr/bin/openssl" )
                    {
                        my $cmd = ConfigServer::Packages::getcommand( all => "openssl" );
                        addline(
                            ( IS_DEBUG ? 1 : $status ),
                            "Mail: Error Analyzing Dovecot Ciphers",
                            "<strong>OpenSSL</strong> is not installed, could not evaluate ciphers." .
                            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <code>$cmd</code></div>"
                        );
                    }
                }
            }
            else
            {
                $status = 1
            }

            # #
            #	@panel			All (except DirectAdmin)
            #	@funct			check_mail
            #	@app			Dovecot
            #	@desc			Cannot find Cipher lists
            # #
    
            if ( $status == 2 or IS_DEBUG )
            {
                addline(
                    ( IS_DEBUG ? 1 : $status ),
                    "Mail: Error Fetching Dovecot Ciphers",
                    "This check was unable to verify your current list of ciphers:" .
                    "<br><ul><li><strong>Error:</strong> " . ( $error ? $error : "Unknown error" ) . "</li></ul>" .
                    "<br><strong>Ciphers:</strong>" .
                    "<ul>" .
                    "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                    "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                    "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                    "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                    "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                    "<li>✅ TLS 1.3 (2018) - Best</li>" .
                    "</ul>" .
                    "<br><strong>Your ciphers:</strong>" .
                    "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>"
                );
            }

            # #
            #	@panel			cPanel
            #	@funct			check_mail
            #	@app			Dovecot
            #	@desc			Check insecure ciphers
            #					Some settings stored in
            #						/etc/dovecot/ssl.conf
            #						/etc/dovecot/dovecot.conf
            # #

            if ( $config{CPANEL} or $codename eq 'cpanel' )
            {
                addline(
                    ( IS_DEBUG ? 1 : ( $status == 1 ? 1 : 0 ) ),
                    "cPanel: Remove Weak Dovecot Ciphers",
                    "Found Dovecot using weak ciphers in <code>" . ( $dovecot_conf || $dovecot_conf_err ) . "</code> for setting <code>$dovecot_cipher_grep</code>. " .
                    "These are older cipher suites first made for <code>SSLv3</code>, <code>TLSv1</code> or <code>TLSv1.1</code>, and use weaker encryption ( CBC / SHA-1 ). To fix this, remove the cipher suites listed under <strong>Weak Ciphers</strong>. " .
                    "<br><br>After making changes, restart any services associated with Dovecot for these to take effect. " .
                    "<br><br><strong>Protocol Versions:</strong>" .
                    "<ul>" .
                    "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                    "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                    "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                    "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                    "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                    "<li>✅ TLS 1.3 (2018) - Best</li>" .
                    "</ul>" .
                    "<br><strong>Your Ciphers:</strong>" .
                    "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>" .
                "<br><strong>Weak Ciphers:</strong>" .
                "<ul>" . ( @ciphers_weak ? join( '', map { "<li><code>$_</code></li>" } @ciphers_weak ) : $ciphers ? "<li>None found</li>" : "<li>No cipher list is set, so the server default ciphers are used. Set this to a list of TLS 1.2 / TLS 1.3 cipher suites.</li>" ) . "</ul>" .
                    "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/mailserversetup/' target='_blank'>Mailserver Configuration</a> &gt; SSL Cipher List &gt; Edit</div>"
                );
            }

            # #
            #	@panel			All (except DirectAdmin)
            #	@funct			check_mail
            #	@app			Dovecot
            #	@desc			Check insecure ciphers
            # #

            else
            {
                addline(
                    ( IS_DEBUG ? 1 : ( $status == 1 ? 1 : 0 ) ),
                    "Mail: Remove Weak Dovecot Ciphers",
                    "Found Dovecot using weak ciphers in <code>" . ( $dovecot_conf || $dovecot_conf_err ) . "</code> for setting <code>$dovecot_cipher_grep</code>. " .
                    "These are older cipher suites first made for <code>SSLv3</code>, <code>TLSv1</code> or <code>TLSv1.1</code>, and use weaker encryption ( CBC / SHA-1 ). To fix this, remove the cipher suites listed under <strong>Weak Ciphers</strong>. " .
                    "<br><br>After making changes, restart any services associated with Dovecot for these to take effect. " .
                    "<br><br><strong>Protocol Versions:</strong>" .
                    "<ul>" .
                    "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                    "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                    "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                    "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                    "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                    "<li>✅ TLS 1.3 (2018) - Best</li>" .
                    "</ul>" .
                    "<br><strong>Your Ciphers:</strong>" .
                    "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>" .
                "<br><strong>Weak Ciphers:</strong>" .
                "<ul>" . ( @ciphers_weak ? join( '', map { "<li><code>$_</code></li>" } @ciphers_weak ) : $ciphers ? "<li>None found</li>" : "<li>No cipher list is set, so the server default ciphers are used. Set this to a list of TLS 1.2 / TLS 1.3 cipher suites.</li>" ) . "</ul>" .
                    "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>" . ( $dovecot_conf || $dovecot_conf_err ) . "</code> &gt; <code>$dovecot_cipher_grep = ECDHE-ECDSA-AES128-GCM-SHA256:[...]</code></div>"
                );
            }
        }

        # #
        #	@panel			All (Except DirectAdmin)
        #	@funct			check_mail
        #	@app			Courier IMAP
        # #

        if ( ( -e "$courier_bin_imap" and $cpconf->{mailserver} eq "courier" ) or IS_DEBUG )
        {
            my @conf;
            my $ciphers;
            my @ciphers_weak;
            my $error;
            $status = 0;

            if ( $courier_bin_imap and -e $courier_bin_imap )
            {
                open ( my $IN, "<", "$courier_bin_imap" );
                flock ( $IN, Fcntl::LOCK_SH( ) );
                @conf = <$IN>;
                close ( $IN );
                chomp @conf;
            }
            else
            {
                $error 	= "Config file does not exist: " . ( $courier_bin_imap || "undefined path" );
                $status = 2;
            }

            # #
            #	@panel			All (Except DirectAdmin)
            #	@funct			check_mail
            #	@app			Courier IMAP
            #	@note			Grep
            # #

            if ( ( my @ls = grep { $_ =~ /^$courier_cipher_grep/ } @conf ) or IS_DEBUG )
            {
                ( undef, $ciphers ) = split( /\=/,$ls[0] );
                $ciphers =~ s/\s*|\"|\'//g;
                if ( $ciphers eq "" )
                {
                    $status = 1;
                }
                else
                {
                    # #
                    #	@panel			All (Except DirectAdmin)
                    #	@funct			check_mail
                    #	@app			Courier IMAP
                    #	@note			Uses OpenSSL to see if Ciphers are newer or older
                    #					as-of CSF 15.10, we have flagged the following as insecure:
                    #						SSLv3, TLS1, TLS1.1
                    # #

                    if ( -x "/usr/bin/openssl" )
                    {
                        my ( $childin, $childout );
                        my $cmdpid 		= IPC::Open3::open3( $childin, $childout, $childout,
                                                        "/usr/bin/openssl", "ciphers", "-v", $ciphers );
                        my @openssl 	= <$childout>;
                        waitpid( $cmdpid, 0 );
                        chomp @openssl;

                        # Check if OpenSSL returns an error
                        if ( my @ls = grep { /error/i } @openssl )
                        {
                            $error 		= $openssl[0];
                            $status 	= 2;
                        }

                        if ( @ciphers_weak = _ciphers_weak( @openssl ) )
                        {
                            $status 	= 1;
                        }
                    }

                    # #
                    #	@panel			All (except DirectAdmin)
                    #	@funct			check_mail
                    #	@app			Courier IMAP
                    #	@note			openssl not installed
                    # #

                    if ( ! -x "/usr/bin/openssl" )
                    {
                        my $cmd = ConfigServer::Packages::getcommand( all => "openssl" );
                        addline(
                            ( IS_DEBUG ? 1 : $status ),
                            "Mail: Error Analyzing Courier IMAP Ciphers",
                            "<strong>OpenSSL</strong> is not installed, could not evaluate ciphers." .
                            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <code>$cmd</code></div>"
                        );
                    }
                }
            }
            else
            {
                $status = 1 unless $status == 2;
            }

            # #
            #	@panel			All (except DirectAdmin)
            #	@funct			check_mail
            #	@app			Courier IMAP
            #	@desc			Cannot find Cipher lists
            # #

            if ( $status == 2 or IS_DEBUG )
            {
                addline(
                    ( IS_DEBUG ? 1 : $status ),
                    "Mail: Error Fetching Courier IMAP Ciphers",
                    "This check was unable to verify your current list of ciphers:" .
                    "<br><ul><li><strong>Error:</strong> " . ( $error ? $error : "Unknown error" ) . "</li></ul>" .
                    "<br><strong>Ciphers:</strong>" .
                    "<ul>" .
                    "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                    "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                    "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                    "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                    "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                    "<li>✅ TLS 1.3 (2018) - Best</li>" .
                    "</ul>" .
                    "<br><strong>Your ciphers:</strong>" .
                    "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>"
                );
            }

            # #
            #	@panel			All (except DirectAdmin)
            #	@funct			check_mail
            #	@app			Courier IMAP
            #	@desc			Weak Ciphers
            # #

            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Check Courier IMAP weak Ciphers ($courier_cipher_grep)",
                "Cipher list <code style='white-space: wrap;'>[$ciphers]</code>. Due to weaknesses in the SSLv2 cipher you should disable SSLv2 in <i>WHM > <a href='$cpurl/scripts2/mailserversetup' target='_blank'>Mailserver Configuration</a> > IMAP TLS/SSL Cipher List</strong> > Remove +SSLv2 or Add -SSLv2</i>"
            );
        }

        # #
        #	@panel			All (Except DirectAdmin)
        #	@funct			check_mail
        #	@app			Courier POP3D
        # #

        if ( ( -e "$courier_bin_pop3" and $cpconf->{mailserver} eq "courier" ) or IS_DEBUG )
        {
            my @conf;
            my $ciphers;
            my @ciphers_weak;
            my $error;
            $status = 0;

            if ( $courier_bin_pop3 and -e $courier_bin_pop3 )
            {
                open ( my $IN, "<", "$courier_bin_pop3" );
                flock ( $IN, Fcntl::LOCK_SH( ) );
                @conf = <$IN>;
                close ( $IN );
                chomp @conf;
            }
            else
            {
                $error 	= "Config file does not exist: " . ( $courier_bin_pop3 || "undefined path" );
                $status = 2;
            }

            # #
            #	@panel			All (Except DirectAdmin)
            #	@funct			check_mail
            #	@app			Courier POP3D
            #	@note			Grep
            # #

            if ( ( my @ls = grep { $_ =~ /^$courier_cipher_grep/ } @conf ) or IS_DEBUG )
            {
                ( undef, $ciphers ) = split( /\=/,$ls[0] );
                $ciphers =~ s/\s*|\"|\'//g;
                if ( $ciphers eq "" )
                {
                    $status = 1;
                }
                else
                {
                    # #
                    #	@panel			All (Except DirectAdmin)
                    #	@funct			check_mail
                    #	@app			Courier POP3D
                    #	@note			Uses OpenSSL to see if Ciphers are newer or older
                    #					as-of CSF 15.10, we have flagged the following as insecure:
                    #						SSLv3, TLS1, TLS1.1
                    # #

                    if ( -x "/usr/bin/openssl" )
                    {
                        my ( $childin, $childout );
                        my $cmdpid 		= IPC::Open3::open3( $childin, $childout, $childout,
                                                        "/usr/bin/openssl", "ciphers", "-v", $ciphers );
                        my @openssl 	= <$childout>;
                        waitpid( $cmdpid, 0 );
                        chomp @openssl;

                        # Check if OpenSSL returns an error
                        if ( my @ls = grep { /error/i } @openssl )
                        {
                            $error 		= $openssl[0];
                            $status 	= 2;
                        }

                        if ( @ciphers_weak = _ciphers_weak( @openssl ) )
                        {
                            $status 	= 1;
                        }
                    }

                    # #
                    #	@panel			All (except DirectAdmin)
                    #	@funct			check_mail
                    #	@app			Courier POP3D
                    #	@note			openssl not installed
                    # #

                    if ( ! -x "/usr/bin/openssl" )
                    {
                        my $cmd = ConfigServer::Packages::getcommand( all => "openssl" );
                        addline(
                            ( IS_DEBUG ? 1 : $status ),
                            "Mail: Error Analyzing Courier POP3D Ciphers",
                            "<strong>OpenSSL</strong> is not installed, could not evaluate ciphers." .
                            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <code>$cmd</code></div>"
                        );
                    }
                }
            }
            else
            {
                $status = 1 unless $status == 2;
            }

            # #
            #	@panel			All (Except DirectAdmin)
            #	@funct			check_mail
            #	@app			Courier POP3D
            #	@desc			Cannot find Cipher lists
            # #

            if ( $status == 2 or IS_DEBUG )
            {
                addline(
                    ( IS_DEBUG ? 1 : $status ),
                    "Mail: Error Fetching Courier POP3D Ciphers",
                    "This check was unable to verify your current list of ciphers:" .
                    "<br><ul><li><strong>Error:</strong> " . ( $error ? $error : "Unknown error" ) . "</li></ul>" .
                    "<br><strong>Ciphers:</strong>" .
                    "<ul>" .
                    "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                    "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                    "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                    "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                    "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                    "<li>✅ TLS 1.3 (2018) - Best</li>" .
                    "</ul>" .
                    "<br><strong>Your ciphers:</strong>" .
                    "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>"
                );
            }

            addline(
                ( IS_DEBUG ? 1 : $status ),
                "Check Courier POP3D weak Ciphers ($courier_cipher_grep)",
                "Cipher list <code style='white-space: wrap;'>[$ciphers]</code>. Due to weaknesses in the SSLv2 cipher you should disable SSLv2 in <i>WHM > <a href='$cpurl/scripts2/mailserversetup' target='_blank'>Mailserver Configuration</a> > POP3 TLS/SSL Cipher List</strong> > Remove +SSLv2 or Add -SSLv2</i>"
            );
        }
    } # END All CP but DirectAdmin

    return;
}

# #
#	DirectAdmin › Check
# #

sub check_directadmin
{
    addtitle( "DirectAdmin Control Panel" );

    # #
    #	Declare
    # #

    my $proftpd_cipher_grep 	= "TLSCipherSuite";
    my $daconfig_conf_err 		= "DirectAdmin ProFTPD Config Missing";
    my $status 					= 0;

    # #
    #	@panel			DirectAdmin
    #	@funct			check_directadmin
    #	@desc			Check SSL-only login
    # #

    if ( ! $daconfig{ssl} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "DirectAdmin: Enable SSL-only Login",
        "Enable SSL only login to <a href='http://help.directadmin.com/item.php?id=15' target='_blank'>DirectAdmin</a>"
    );

    # #
    #    @panel			DirectAdmin
    #    @funct			check_directadmin
    #    @app			ProFTPD
    #    @desc			Check TLSProtocol settings
    #					Triggers Error:
    #						Desc								Setting
    #						-----------------------------------------------------------------------------------------
    #						TLSv1 is enabled					TLSProtocol TLSv1 TLSv1.2 TLSv1.3
    #						TLSv1.1 is enabled					TLSProtocol TLSv1.1 TLSv1.2
    #						SSLv2 is enabled					TLSProtocol SSLv2 TLSv1.2
    #						TLSProtocol ALL TLSv1				TLSv1 is explicitly enabled even though ALL also includes other protocols
    #	
    #					Satisfies:
    #						TLSv1 and TLSv1.1 are disabled		TLSProtocol ALL -TLSv1 -TLSv1.1
    #						All deprecated protocols disabled	TLSProtocol ALL -TLSv1 -TLSv1.1 -SSLv2 -SSLv3
    #						Only TLS 1.2 and 1.3 enabled		TLSProtocol TLSv1.2 TLSv1.3
    #	
    #	@ref			http://proftpd.org/docs/contrib/mod_tls.html
    #	@note			SSLv3 		Allow only SSLv3
    #					TLSv1 		Allow only TLSv1
    #					TLSv1.1 	Allow only TLSv1.1
    #					TLSv1.2 	Allow only TLSv1.2
    #					TLSv1.3 	Allow only TLSv1.3
    # #

    if ( ( ( $daconfig{ftpconfig} =~ /proftpd.conf/ ) and ( $daconfig{pureftp} != 1 ) or IS_DEBUG ) )
    {
        my @conf;
        my $ciphers;
        my @ciphers_weak;
        my $error;

        # #
        #	@panel			DirectAdmin
        #	@funct			check_directadmin
        #	@app			ProFTPD
        #	@note			Config doesn't exist
        # #

        if ( $daconfig{ftpconfig} and -e $daconfig{ftpconfig} )
        {
            open( my $IN, "<", $daconfig{ftpconfig} );
            flock( $IN, Fcntl::LOCK_SH( ) );
            @conf = <$IN>;
            close( $IN );
            chomp @conf;
        }
        else
        {
            $error 	= "Config file does not exist: " . ( $daconfig{ftpconfig} || "undefined path" );
            $status = 2;
        }

        # #
        #	@panel			DirectAdmin
        #	@funct			check_directadmin
        #	@app			ProFTPD
        #	@note			Grep cipher setting
        # #

        if ( my @ls = grep {$_ =~ /^\s*$proftpd_cipher_grep/} @conf )
        {
            if ( $ls[0] =~ /$proftpd_cipher_grep\s+(.*)$/ ) { $ciphers = $1 }
            $ciphers =~ s/\s*|\"|\'//g;
            if ( $ciphers eq "" )
            {
                $status = 1;
            }
            else
            {
                # #
                #	@panel			DirectAdmin
                #	@funct			check_directadmin
                #	@app			ProFTPD
                #	@note			Uses OpenSSL to see if Ciphers are newer or older
                #					as-of CSF 15.10, we have flagged the following as insecure:
                #						SSLv3, TLS1, TLS1.1
                # #

                if ( -x "/usr/bin/openssl" )
                {
                    my ( $childin, $childout );
                    my $cmdpid 		= IPC::Open3::open3( $childin, $childout, $childout,
                                                    "/usr/bin/openssl", "ciphers", "-v", $ciphers );
                    my @openssl		= <$childout>;
                    waitpid( $cmdpid, 0 );
                    chomp @openssl;

                    # Check if OpenSSL returns an error
                    if ( my @ls = grep { /error/i } @openssl )
                    {
                        $error 		= $openssl[0];
                        $status 	= 2;
                    }

                    if ( @ciphers_weak = _ciphers_weak( @openssl ) )
                    {
                        $status 	= 1;
                    }
                }

                # #
                #	@panel			DirectAdmin
                #	@funct			check_directadmin
                #	@app			ProFTPD
                #	@note			openssl not installed
                # #

                if ( ! -x "/usr/bin/openssl" )
                {
                    my $cmd = ConfigServer::Packages::getcommand( all => "openssl" );
                    addline(
                        ( IS_DEBUG ? 1 : $status ),
                        "Mail: Error Analyzing Proftpd Ciphers",
                        "<strong>OpenSSL</strong> is not installed, could not evaluate ciphers." .
                        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <code>$cmd</code></div>"
                    );
                }
            }
        }
        else
        {
            $status = 1 unless $status == 2;
        }

        # #
        #	@panel			DirectAdmin
        #	@funct			check_directadmin
        #	@app			ProFTPD
        #	@desc			Cannot find Cipher lists
        # #

        if ( $status == 2 or IS_DEBUG )
        {
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "DirectAdmin: Error Fetching Proftpd Ciphers",
                "This check was unable to verify your current list of ciphers:" .
                "<br><ul><li><strong>Error:</strong> " . ( $error ? $error : "Unknown error" ) . "</li></ul>" .
                "<br><strong>Ciphers:</strong>" .
                "<ul>" .
                "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                "<li>✅ TLS 1.3 (2018) - Best</li>" .
                "</ul>" .
                "<br><strong>Your ciphers:</strong>" .
                "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>"
            );
        }

        # #
        #	@panel			DirectAdmin
        #	@funct			check_directadmin
        #	@app			Proftpd
        #	@desc			Weak Ciphers
        # #

        addline(
            ( IS_DEBUG ? 1 : ( $status == 1 ? 1 : 0 ) ),
            "DirectAdmin: Remove Weak ProFTPD Ciphers",
            "Found ProFTPD using weak ciphers in <code>" . ( $daconfig{ftpconfig} || $daconfig_conf_err ) . "</code> for setting <code>$proftpd_cipher_grep</code>. " .
            "These are older cipher suites first made for <code>SSLv3</code>, <code>TLSv1</code> or <code>TLSv1.1</code>, and use weaker encryption ( CBC / SHA-1 ). To fix this, remove the cipher suites listed under <strong>Weak Ciphers</strong>. " .
            "<br><br>After making changes, restart any services associated with Dovecot for these to take effect. " .
            "<br><br><strong>Protocol Versions:</strong>" .
            "<ul>" .
            "<li>❌ SSLv2 (1995) - Deprecated</li>" .
            "<li>❌ SSLv3 (1996) - Deprecated</li>" .
            "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
            "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
            "<li>✅ TLS 1.2 (2008) - Secure</li>" .
            "<li>✅ TLS 1.3 (2018) - Best</li>" .
            "</ul>" .
            "<br><strong>Your Ciphers:</strong>" .
            "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>" .
                "<br><strong>Weak Ciphers:</strong>" .
                "<ul>" . ( @ciphers_weak ? join( '', map { "<li><code>$_</code></li>" } @ciphers_weak ) : $ciphers ? "<li>None found</li>" : "<li>No cipher list is set, so the server default ciphers are used. Set this to a list of TLS 1.2 / TLS 1.3 cipher suites.</li>" ) . "</ul>" .
            "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>" . ( $daconfig{ftpconfig} || $daconfig_conf_err ) . "</code> &gt; <code>$proftpd_cipher_grep ECDHE-ECDSA-AES128-GCM-SHA256:[...]</code></div>"
        );

        if ( $config{VPS} )
        {
            $status = 0;
            if ( my @ls = grep { $_ =~ /^\s*PassivePorts\s+(\d+)\s+(\d+)/ } @conf )
            {
                if ( $config{TCP_IN} !~ /\b$1:$2\b/ ) { $status = 1 }
            }
            else
            {
                $status = 1
            }

            addline(
                ( IS_DEBUG ? 1 : $status ),
                "DirectAdmin: Proftpd VPS PASV",
                "Since the Virtuozzo VPS iptables ip_conntrack_ftp kernel module is currently broken you have to open a PASV port hole in iptables for incoming FTP connections to work correctly. See the csf readme.txt under 'A note about FTP Connection Issues' on how to do this"
            );
        }
    }

    $status = 1;
    my %ips;
    foreach my $key ( keys %g_ipv4 )
    {
        $ips{$key} = 1;
    }

    # #
    #	DirectAdmin › Nameservers
    # #

    my $nameservers;
    for ( my $x = 1; $x < 3; $x++ )
    {
        my $ns = $daconfig{"ns$x"};
        $ns =~ s/\s//g;
        if ( $ns )
        {
            $nameservers .= "<li><code>$ns</code></li>";

            my $ip;
            if ( $ns =~ /^\d+\.\d+\.\d+\.\d+$/ )
            {
                $ip = $ns;
            }
            else
            {
                eval
                {
                    local $SIG{ __DIE__ } 	= undef;
                    local $SIG{'ALRM'} 		= sub { die };
                    alarm( 5 );

					$ip 					= gethostbyname( $ns );
					$ip 					= Socket::inet_ntoa( $ip )
												if defined( $ip );
                    
                    alarm( 0 );
                };

                alarm( 0 );
                if ( ! $ip )
                {
                    my $ns_tag = ( $x == 1 ) ? 'NS' : "NS$x";
                    addline(
                        ( IS_DEBUG ? 1 : $status ),
                        "DirectAdmin: Fix Nameservers",
                        "Unable to resolve nameserver within 5 seconds: <code>$ns</code>" .
                        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/etc/wwwacct.conf</code> › <code>$ns_tag $ns</code></div>"
                    )
                }
            }

            if ( $ip and ! $ips{$ip} )
            {
                $status = 0;
            }
        }
    }

    addline(
        ( IS_DEBUG ? 1 : $status ),
        "DirectAdmin: Fix Nameservers",
        "At least one of the configured nameservers should be located in a topologically and geographically dispersed location on the Internet - See RFC 2182 (Section 3.1)<br /><br /> " .
        "DNS standards recommend that authoritative nameservers: " .
        "<ul>" .
        "<li>Run on different machines</li>" .
        "<li>Be in different networks / subnets</li>" .
        "<li>Ideally be in different data centers or regions</li>" .
        "</ul>" .
        "<strong>Nameservers</strong>:" .
        "<ul>" . ( $nameservers ? $nameservers : "<li>None Found</li>" ) . "</ul>"
    );

    return;
}

# #
#	WHM › Check
# #

sub check_whm 
{
    addtitle( 'WHM Settings Check' );

    # #
    #	WHM › Define
    # #

    my $pureftpd_conf           = "/etc/pure-ftpd.conf";
    my $pureftpd_conf_err       = "Proftpd Config Missing";
    my $proftpd_conf            = "/etc/proftpd.conf";
    my $pureftpd_cipher_grep    = "TLSCipherSuite";
    my $proftpd_cipher_grep     = "TLSCipherSuite";
    my $compiler_c              = "/usr/bin/cc";
    my $status                  = 0;

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Choose the closest matched domain for which 
    #                   that the system has a valid cert when
    #                   redirecting from non SSL to SSL URLs.
    #                   Used to be known as:
    #                       "Always redirect to SSL/TLS"
    #	@key			alwaysredirecttossl
    #	@category		Redirection
    #	@default		1
    # #

    if ( !$cpconf->{alwaysredirecttossl} ) {  $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Enable SSL-Only Login",
        "When a user visits /cpanel, /webmail, /whm, or visits other URLs that redirect to a cPanel service, the system will redirect to an SSL URL for the closest matched domain that the system has a valid certificate. If you disable this option, the system will redirect to the equivalent URL that they visited based on the original request made via HTTPS or HTTP. This option also controls how the system will redirect unencrypted cPanel, Webmail, WHM, and DAV requests to the best matched certificate for the domain when \"Require SSL\" is enabled. When enabled, it will redirect closest matched domain that the system has a valid certificate for. When it is disabled, it will simply redirect equivalent HTTPS URL." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Redirection &gt; Choose the closest matched domain for which that the system has a valid certificate when redirecting from non-SSL to SSL URLs </div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Enable BoxTrapper spam trap
    #	@key			skipboxtrapper
    #	@category		Mail
    #	@default		0
    # #

    $status = 0;
    if ( !$cpconf->{skipboxtrapper} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable Boxtrapper",
        "BoxTrapper is known to cause significant mail delivery issues and can easily result in a server being listed on common Real-time Blackhole Lists (RBLs). Instead of reducing spam, it often increases overall spam volume by generating automated challenge emails that are sent to forged or unsolicited addresses. Strongly recommended to keep BoxTrapper disabled" .
        "<br><br>Requires <strong>EXIM</strong> package to be installed for option to show in settings." .
        "<ul><li><code>apt remove --purge sendmail-bin</code> || <code>yum remove sendmail</code></li>" .
        "<li><code>/usr/local/cpanel/scripts/check_cpanel_pkgs --fix</code></li></ul>" .
        "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Mail &gt; Enable BoxTrapper spam trap</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>skipboxtrapper=1</code></div>"
    );

    $status = 0;
    if ( -e "/var/cpanel/greylist/enabled" ) { $status = 1; }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable GreyListing",
        "Enabling GreyListing can result in legitimate emails being delayed or lost and may interfere with systems that rely on timely email verification, such as password resets." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-red'>DOCS &gt;</div> <a href='https://en.wikipedia.org/wiki/Greylisting#Disadvantages' target='_blank'>Click to view</a></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Allow users to relay mail if they use an IP address through which someone has validated an IMAP or POP3 login within the last hour (Pop-before-SMTP)
    #	@key			popbeforesmtp
    #	@category		Mail
    #	@default		0
    # #

    if ( defined $cpconf->{popbeforesmtp} )
    {
        $status = 0;
        if ( $cpconf->{popbeforesmtp} ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: Disable POP-Before-SMTP",
            "Using pop-before-smtp is considered a security risk and should be disabled. Use SMTP AUTH instead." .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Mail &gt; Allow users to relay mail if they use an IP address through which someone has validated an IMAP or POP3 login</div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>popbeforesmtp=0</code></div>"
        );
    }

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Max hourly emails per domain
    #	@key			maxemailsperhour
    #	@category		Mail
    #	@default		undef
    #	@note			If this value evaluates to zero when your server validates the cpanel.config file, it will convert it to undef. 
    # #

    $status = 0;
    if ( !$cpconf->{maxemailsperhour} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Set Limit Max Emails/Hour",
        "To reduce the risk of abuse from compromised accounts or scripts sending spam, set a limit for maximum emails per hour." .
        "<br><br>Requires <strong>EXIM</strong> package to be installed for option to show in settings." .
        "<ul><li><code>apt remove --purge sendmail-bin</code> || <code>yum remove sendmail</code></li>" .
        "<li><code>/usr/local/cpanel/scripts/check_cpanel_pkgs --fix</code></li></ul>" .
        "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Mail &gt; Max hourly emails per domain</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>maxemailsperhour=[number]</code></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Prevent user "nobody" from sending mail
    #	@key			nobodyspam
    #	@category		Mail
    #	@default		1
    # #

    $status = 0;
    if ( !$cpconf->{nobodyspam} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Prevent User 'Nobody' Email Access",
        "Prevent user 'nobody' from sending mail to prevent unauthorized use of the mail system" .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Mail &gt; Prevent \"nobody\" from sending mail</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>nobodyspam=1</code></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Reset Password for cPanel accounts
    #	@key			resetpass
    #	@category		System
    #	@default		1
    # #

    $status = 0;
    if ( $cpconf->{resetpass} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable Password Reset (Account)",
        "Allowing password resets for cPanel accounts can introduce a security risk if not strictly controlled. Disable this unless required." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; System &gt; Reset Password for cPanel accounts</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>resetpass=0</code></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Reset Password for Subaccounts
    #	@key			resetpass_sub
    #	@category		System
    #	@default		1
    # #

    $status = 0;
    if ( $cpconf->{resetpass_sub} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable Password Reset (Sub-account)",
        "Allowing password resets for subaccounts can also pose a security risk. Disable this unless required." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; System &gt; Reset Password for Subaccounts</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>resetpass_sub=0</code></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			cPanel OpenID Status (SSO)
    # #

    foreach my $openid ( glob "/var/cpanel/authn/openid_connect/*" )
    {
        open ( my $IN, "<", $openid );
        flock ( $IN, Fcntl::LOCK_SH( ) );
        my $line = <$IN>;
        close ( $IN );
        chomp $line;

        my ( $file, $filedir, undef ) 	= File::Basename::fileparse( $openid );

        $status = 0;
        if ( $line =~ /\{"cpanelid"/ ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: cPanelID SSO Provider ( $file )",
            "This SSO provider is enabled. Only enable providers you use, otherwise it can allow unauthorized logins." .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/manage_external_auth/providers' target='_blank'>Manage External Authentications</a> &gt; $file</div>"
        );
    }

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@deprecated		Feature					stunnel
    #					Recommended action		Because cPanel & WHM includes NativeSSL support, no action is necessary.
    #					Deprecation				cPanel & WHM version 11.26
    #					Removal					cPanel & WHM version 82
    #	@ref			https://docs.cpanel.net/knowledge-base/cpanel-product/cpanel-deprecation-plan/
    # #

    if ( defined $cpconf->{nativessl} or IS_DEBUG )
    {
        $status = 0;
        if ( !$cpconf->{nativessl} ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: Enable Native SSL (stunnel)",
            "Enable this option so that the LFD service will track SSL cPanel login attempts" .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; System &gt; Use native SSL support if possible, negating need for Stunnel</div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>nativessl=1</code></div>"
        );
    }

    $status = 0;
    while ( readlink( $compiler_c ) )
    {
        $compiler_c = readlink( $compiler_c );
    }

    if ( $compiler_c !~ /^\// )
    {
        $compiler_c = '/usr/bin/' . $compiler_c;
    }

    my $mode                = substr( sprintf( "%o", ( ( stat( $compiler_c ) )[2] ) ), 2, 4 );
    if ( $mode > 750 )      { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable Compilers",
        "A C compiler can be exploited by attackers and should be disabled if not needed." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweakcompilers' target='_blank'>Compiler Access</a> &gt; System &gt; Disable Compilers</div>"
    );

    # #
    #   @panel          WHM / cPanel
    #   @funct          check_whm
    #   @app            Pure-FTPD / ProFTPD
    #	
    #   PureFTPd has both settings:
    #       - Allow Anonymous Logins
    #       - Allow Anonymous Uploads
    #   
    #   ProFTPD has one setting:
    #       - Allow Anonymous Logins
    # #

    if ( ( -e "$pureftpd_conf" and ( $cpconf->{ftpserver} eq "pure-ftpd" ) and !( -e "/etc/ftpddisable" ) ) or IS_DEBUG )
    {
        $status = 0;
        open ( my $IN, "<", "$pureftpd_conf" );
        flock ( $IN, Fcntl::LOCK_SH( ) );

        my @conf = <$IN>;

        close ( $IN );
        chomp @conf;

        # #
        #	@panel			WHM / cPanel
        #	@funct			check_whm
        #	@app			Pure-FTPd
        #	@desc			Anonymous Login
        # #

        if ( ( my @ls = grep { $_ =~ /^\s*NoAnonymous\s*(no|off)/i } @conf ) or IS_DEBUG ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: Disable Pure-FTPd Anon Logins",
            "Allows anonymous users to login to FTP. Used as an attack vector by hackers and should be disabled unless actively used." .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/ftpconfiguration' target='_blank'>FTP Server Configuration</a> &gt; Allow Anonymous Logins</strong> &gt; No</div>"
        );

        # #
        #	@panel			WHM / cPanel
        #	@funct			check_whm
        #	@app			Pure-FTPd
        #	@desc			Anonymous Uploads
        # #

        $status = 0;
        if ( my @ls = grep {$_ =~ /^\s*AnonymousCantUpload\s*(no|off)/i} @conf ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: Disable Pure-FTPd Anon Uploads",
            "Allows anonymous users to upload to FTP. Used as an attack vector by hackers and should be disabled unless actively used." .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/ftpconfiguration' target='_blank'>FTP Server Configuration</a> &gt; Allow Anonymous Uploads</strong> &gt; No</div>"
        );

        # #
        #	@panel			WHM / cPanel
        #	@funct			check_whm
        #	@app			Pure-FTPd
        #	@desc			TLSCipherSuite
        # #

        $status = 0;
        my $ciphers;
        my @ciphers_weak;
        my $error;
        if  ( my @ls = grep { $_ =~ /^\s*$pureftpd_cipher_grep/ } @conf )
        {
            if ( $ls[0] =~ /$pureftpd_cipher_grep\s+(.*)$/ ) { $ciphers = $1 }
            $ciphers =~ s/\s*|\"|\'//g;
            if ( $ciphers eq "" )
            {
                $status = 1;
            }
            elsif ( $ciphers !~ /SSL/ )
            {
                $status = 0
            }
            else
            {
                # #
                #	@panel			WHM / cPanel
                #	@funct			check_whm
                #	@app			Pure-FTPd
                #	@note			Uses OpenSSL to see if Ciphers are newer or older
                #					as-of CSF 15.10, we have flagged the following as insecure:
                #						SSLv3, TLS1, TLS1.1
                # #

                if ( -x "/usr/bin/openssl" )
                {
                    my ( $childin, $childout );
                    my $cmdpid 		= IPC::Open3::open3( $childin, $childout, $childout,
                                                    "/usr/bin/openssl", "ciphers", "-v", $ciphers );
                    my @openssl 	= <$childout>;
                    waitpid( $cmdpid, 0 );
                    chomp @openssl;

                    # Check if OpenSSL returns an error
                    if ( my @ls = grep { /error/i } @openssl )
                    {
                        $error 		= $openssl[0];
                        $status 	= 2;
                    }

                    if ( @ciphers_weak = _ciphers_weak( @openssl ) )
                    {
                        $status 	= 1;
                    }
                }

                # #
                #	@panel			WHM / cPanel
                #	@funct			check_whm
                #	@app			Pure-FTPd
                #	@note			openssl not installed
                # #

                if ( ! -x "/usr/bin/openssl" )
                {
                    my $cmd = ConfigServer::Packages::getcommand( all => "openssl" );
                    addline(
                        ( IS_DEBUG ? 1 : $status ),
                        "Mail: Error Analyzing Pure-FTPd Ciphers",
                        "<strong>OpenSSL</strong> is not installed, could not evaluate ciphers." .
                        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <code>$cmd</code></div>"
                    );
                }
            }
        }
        else
        {
            $status = 1
        }

        # #
        #	@panel			WHM / cPanel
        #	@funct			check_whm
        #	@app			Pure-FTPd
        #	@desc			Cannot find Cipher lists
        # #

        if ( $status == 2 or IS_DEBUG )
        {
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "WHM: Error Fetching Pure-FTPd Ciphers",
                "This check was unable to verify your current list of ciphers:" .
                "<br><ul><li><strong>Error:</strong> " . ( $error ? $error : "Unknown error" ) . "</li></ul>" .
                "<br><strong>Ciphers:</strong>" .
                "<ul>" .
                "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                "<li>✅ TLS 1.3 (2018) - Best</li>" .
                "</ul>" .
                "<br><strong>Your ciphers:</strong>" .
                "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>"
            );
        }

        # #
        #	@panel			WHM / cPanel
        #	@funct			check_whm
        #	@app			Pure-FTPd
        #	@desc			Weak Ciphers
        # #

        addline(
            ( IS_DEBUG ? 1 : ( $status == 1 ? 1 : 0 ) ),
            "WHM: Remove Weak Pure-FTPd Ciphers",
            "Found Pure-FTPd using weak ciphers in <code>" . ( $pureftpd_conf || $pureftpd_conf_err ) . "</code> for setting <code>$pureftpd_cipher_grep</code>. " .
            "These are older cipher suites first made for <code>SSLv3</code>, <code>TLSv1</code> or <code>TLSv1.1</code>, and use weaker encryption ( CBC / SHA-1 ). To fix this, remove the cipher suites listed under <strong>Weak Ciphers</strong>. " .
            "<br><br>After making changes, restart any services associated with Dovecot for these to take effect. " .
            "<br><br><strong>Protocol Versions:</strong>" .
            "<ul>" .
            "<li>❌ SSLv2 (1995) - Deprecated</li>" .
            "<li>❌ SSLv3 (1996) - Deprecated</li>" .
            "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
            "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
            "<li>✅ TLS 1.2 (2008) - Secure</li>" .
            "<li>✅ TLS 1.3 (2018) - Best</li>" .
            "</ul>" .
            "<br><strong>Your Ciphers:</strong>" .
            "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>" .
                "<br><strong>Weak Ciphers:</strong>" .
                "<ul>" . ( @ciphers_weak ? join( '', map { "<li><code>$_</code></li>" } @ciphers_weak ) : $ciphers ? "<li>None found</li>" : "<li>No cipher list is set, so the server default ciphers are used. Set this to a list of TLS 1.2 / TLS 1.3 cipher suites.</li>" ) . "</ul>" .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/ftpconfiguration' target='_blank'>FTP Server Configuration</a> &gt; TLS Cipher Suite &gt; Remove +SSLv2 or Add -SSLv2</div>"
        );

        # #
        #	@panel			WHM / cPanel
        #	@funct			check_whm
        #	@app			Pure-FTPd
        #	@desc			Login with Root Password
        # #

        $status = 0;
        if ( ! -e "/var/cpanel/conf/pureftpd/root_password_disabled" ) {  $status = 1;  }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: Disable Pure-FTPd Root Logins",
            "Allowing root login via FTP is a considerable security risk and should be disabled." .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/ftpconfiguration' target='_blank'>FTP Server Configuration</a> &gt; Allow Logins with Root Password</strong> &gt; No</div>"
        );
    }

    # #
    #   @panel          WHM / cPanel
    #   @funct          check_whm
    #   @app            ProFTPD
    # #

    if ( -e "/var/cpanel/conf/proftpd/main" and ( $cpconf->{ftpserver} eq "proftpd" ) and !( -e "/etc/ftpddisable" ) )
    {
        $status = 0;
        open ( my $IN, "<", "/var/cpanel/conf/proftpd/main" );
        flock ( $IN, Fcntl::LOCK_SH( ) );
        my @conf = <$IN>;
        close ( $IN );
        chomp @conf;

        # #
        #   @panel          WHM / cPanel
        #   @funct          check_whm
        #   @app            ProFTPD
        #   @desc           Anonymouse Logins
        # #

        if ( my @ls = grep { $_ =~ /^cPanelAnonymousAccessAllowed: 'yes'/i } @conf ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: ProFTPD Anonymous FTP Logins",
            "Used as an attack vector by hackers and should be disabled unless actively used." .
            "<br><small><i>WHM <a href='$cpurl/scripts2/ftpconfiguration' target='_blank'>FTP Server Configuration</a> &gt; Allow Anonymous Logins</strong> &gt; No</i></small>"
        );

        # #
        #   @panel          WHM / cPanel
        #   @funct          check_whm
        #   @app            ProFTPD
        #   @desc           TLSCipherSuite
        # #

        $status = 0;
        my $ciphers;
        my @ciphers_weak;
        my $error;
        if ( my @ls = grep { $_ =~ /^\s*$proftpd_cipher_grep/ } @conf )
        {
            if ( $ls[0] =~ /$proftpd_cipher_grep\:\s+(.*)$/ ) { $ciphers = $1 }
            $ciphers =~ s/\s*|\"|\'//g;
            if ( $ciphers eq "" )
            {
                $status = 1;
            }
            else
            {
                # #
                #   @panel          WHM / cPanel
                #   @funct          check_whm
                #   @app            ProFTPD
                #   @note           Uses OpenSSL to see if Ciphers are newer or older
                #                   as-of CSF 15.10, we have flagged the following as insecure:
                #                       SSLv3, TLS1, TLS1.1
                # #

                if ( -x "/usr/bin/openssl" )
                {
                    my ( $childin, $childout );
                    my $cmdpid 		= IPC::Open3::open3( $childin, $childout, $childout,
                                                    "/usr/bin/openssl", "ciphers", "-v", $ciphers );
                    my @openssl 	= <$childout>;
                    waitpid( $cmdpid, 0 );
                    chomp @openssl;

                    # Check if OpenSSL returns an error
                    if ( my @ls = grep { /error/i } @openssl )
                    {
                        $error 		= $openssl[0];
                        $status 	= 2;
                    }

                    if ( @ciphers_weak = _ciphers_weak( @openssl ) )
                    {
                        $status 	= 1;
                    }
                }

                # #
                #	@panel			WHM / cPanel
                #	@funct			check_whm
                #	@app			ProFTPD
                #	@note			openssl not installed
                # #

                if ( ! -x "/usr/bin/openssl" )
                {
                    my $cmd = ConfigServer::Packages::getcommand( all => "openssl" );
                    addline(
                        ( IS_DEBUG ? 1 : $status ),
                        "Mail: Error Analyzing ProFTPD Ciphers",
                        "<strong>OpenSSL</strong> is not installed, could not evaluate ciphers." .
                        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>CMD</div> <code>$cmd</code></div>"
                    );
                }
            }
        }
        else
        {
            $status = 1
        }

        # #
        #	@panel			WHM / cPanel
        #	@funct			check_whm
        #	@app			ProFTPD
        #	@desc			Cannot find Cipher lists
        # #

        if ( $status == 2 or IS_DEBUG )
        {
            addline(
                ( IS_DEBUG ? 1 : $status ),
                "WHM: Error Fetching ProFTPD Ciphers",
                "This check was unable to verify your current list of ciphers:" .
                "<br><ul><li><strong>Error:</strong> " . ( $error ? $error : "Unknown error" ) . "</li></ul>" .
                "<br><strong>Ciphers:</strong>" .
                "<ul>" .
                "<li>❌ SSLv2 (1995) - Deprecated</li>" .
                "<li>❌ SSLv3 (1996) - Deprecated</li>" .
                "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
                "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
                "<li>✅ TLS 1.2 (2008) - Secure</li>" .
                "<li>✅ TLS 1.3 (2018) - Best</li>" .
                "</ul>" .
                "<br><strong>Your ciphers:</strong>" .
                "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>"
            );
        }

        # #
        #	@panel			WHM / cPanel
        #	@funct			check_whm
        #	@app			ProFTPD
        #	@desc			Weak Ciphers
        # #

        addline(
            ( IS_DEBUG ? 1 : ( $status == 1 ? 1 : 0 ) ),
            "WHM: Remove Weak ProFTPD Ciphers",
            "Found ProFTPD using weak ciphers in <code>/var/cpanel/conf/proftpd/main</code> for setting <code>$proftpd_cipher_grep</code>. " .
            "These are older cipher suites first made for <code>SSLv3</code>, <code>TLSv1</code> or <code>TLSv1.1</code>, and use weaker encryption ( CBC / SHA-1 ). To fix this, remove the cipher suites listed under <strong>Weak Ciphers</strong>. " .
            "<br><br>After making changes, you should re-build and restart Apache for these to take effect. " .
            "<br><br><strong>Protocol Versions:</strong>" .
            "<ul>" .
            "<li>❌ SSLv2 (1995) - Deprecated</li>" .
            "<li>❌ SSLv3 (1996) - Deprecated</li>" .
            "<li>❌ TLS 1.0 (1999) - Deprecated</li>" .
            "<li>❌ TLS 1.1 (2006) - Deprecated</li>" .
            "<li>✅ TLS 1.2 (2008) - Secure</li>" .
            "<li>✅ TLS 1.3 (2018) - Best</li>" .
            "</ul>" .
            "<br><strong>Your Ciphers:</strong>" .
            "<ul><li><code style='white-space: wrap;'>" . ( $ciphers ? $ciphers : "No ciphers found" ) . "</code></li></ul>" .
                "<br><strong>Weak Ciphers:</strong>" .
                "<ul>" . ( @ciphers_weak ? join( '', map { "<li><code>$_</code></li>" } @ciphers_weak ) : $ciphers ? "<li>None found</li>" : "<li>No cipher list is set, so the server default ciphers are used. Set this to a list of TLS 1.2 / TLS 1.3 cipher suites.</li>" ) . "</ul>" .
            "<br><small><i>WHM <a href='$cpurl/scripts2/ftpconfiguration' target='_blank'>FTP Server Configuration</a> &gt; TLS Cipher Suite &gt; Remove +SSLv2 or Add -SSLv2</i></small>"
        );

        # #
        #   @panel          WHM / cPanel
        #   @funct          check_whm
        #   @app            ProFTPD
        #   @desc           Triggered if /proc/vz/veinfo detected: Virtuozzo VPS
        # #

        if ( $config{VPS} )
        {
            $status = 0;
            open ( my $IN, "<", "$proftpd_conf" );
            flock ( $IN, Fcntl::LOCK_SH( ) );

            my @conf = <$IN>;

            close ( $IN );
            chomp @conf;

            if ( my @ls = grep { $_ =~ /^\s*PassivePorts\s+(\d+)\s+(\d+)/ } @conf )
            {
                if ( $config{TCP_IN} !~ /\b$1:$2\b/ ) { $status = 1 }
            }
            else
            {
                $status = 1
            }

            addline(
                ( IS_DEBUG ? 1 : $status ),
                "WHM: ProFTPD VPS PASV",
                "Since the Virtuozzo VPS iptables ip_conntrack_ftp kernel module is currently broken you have to open a PASV port hole in iptables for incoming FTP connections to work correctly. See the csf readme.txt under 'A note about FTP Connection Issues' on how to do this"
            );
        }
    }

    # #
    #   @panel          WHM / cPanel
    #   @funct          check_whm
    #   @desc           Allow Remote Domains
    #   @key            allowremotedomains
    #   @category       Domains
    #   @default        0
    # #

    $status = 0;
    if ( $cpconf->{allowremotedomains} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable Allow Remote Domains",
        "User can park domains that resolve to other servers on this server. You should disable this setting" .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Domains &gt; Allow Remote Domains</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>allowremotedomains=0</code></div>"
    );

    # #
    #   @panel          WHM / cPanel
    #   @funct          check_whm
    #   @desc           Prevent cPanel users from creating specific domains
    #   @key            blockcommondomains
    #   @category       Domains
    #   @default        1
    # #

    $status = 0;
    if ( !$cpconf->{blockcommondomains} ) { $status = 1; }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Enable Block Common Domains",
        "User can park common domain names on this server. You should disable this." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Domains &gt; Prevent cPanel users from creating specific domains</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>blockcommondomains=1</code></div>"
    );

    # #
    #   @panel          WHM / cPanel
    #   @funct          check_whm
    #   @desc           Allow cPanel users to create subdomains across accounts
    #   @key            allowparkonothers
    #   @category       Domains
    #   @default        0
    # #

    $status = 0;
    if ( $cpconf->{allowparkonothers} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable Allow Parked Domains",
        "User can park/addon domains that belong to other users on this server. You should disable." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Domains &gt; Allow cPanel users to create subdomains across accounts</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>allowparkonothers=0</code></div>"
    );

    # #
    #   @panel          WHM / cPanel
    #   @funct          check_whm
    #   @desc           Service subdomains
    #   @key            proxysubdomains
    #   @category       Domains
    #   @default        Warning:
    #                       This value is dynamic. You must perform additional steps to update it manually. 
    #                       Recommend only modifying this value in the interface.
    #                       If setting this value to 0, users may have issues when they set up their email,
    #                       calendars, or contacts.
    # #

    $status = 0;
    if ( $cpconf->{proxysubdomains} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable Service Sub-domains",
        "Add proxy VirtualHost to <code>httpd.conf</code> to automatically redirect unconfigured cpanel, webmail, webdisk, cpcalendars, cpcontacts, and whm subdomains to the correct port (requires mod_rewrite, mod_headers, and mod_proxy). This option can mask a users real IP address and hinder security. You should disable." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Domains &gt; Service subdomains</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>proxysubdomains=0</code></div>"
    );

    if ( -e "/etc/cpupdate.conf" or IS_DEBUG )
    {
        open ( my $IN, "<", "/etc/cpupdate.conf" );
        flock ( $IN, Fcntl::LOCK_SH( ) );
        my @conf = <$IN>;
        close ( $IN );
        chomp @conf;

        $status = 0;
        if  ( ( my @ls = grep { $_ =~ /^CPANEL=(edge|beta|nightly)/i } @conf ) ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: Enable cPanel Stable Release",
            "Running cPanel branches EDGE or BETA on a production server could lead to server instability" .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> Server Configuration &gt; <a href='$cpurl/scripts2/updateconf' target='_blank'>Update Preferences</a></div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/etc/cpupdate.conf</code> › <code>CPANEL=release</code></div>"
        );

        $status = 1;
        if  ( my @ls = grep { $_ =~ /^UPDATES=daily/i } @conf ) { $status = 0 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: Enable cPanel Updates",
            "You have cPanel updating disabled, this can pose a security and stability risk." .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> Server Configuration &gt; <a href='$cpurl/scripts2/updateconf' target='_blank'>Update Preferences</a> &gt; Enabled Automatic Updates</div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/etc/cpupdate.conf</code> › <code>UPDATES=daily</code></div>"
        );

        #	$status = 0;
        #	if (grep {$_ =~ /^SYSUP=/i} @conf) { $status = 1 }
        #	if (grep {$_ =~ /^SYSUP=daily/i} @conf) { $status = 0 }
        #	addline(( IS_DEBUG ? 1 : $status ),"Check package updates","You have package updating disabled, this can pose a security and stability risk. <i>WHM > <a href='$cpurl/scripts2/updateconf' target='_blank'>Update Config</a> >cPanel Package Updates > Automatic</i>" );

        #	$status = 1;
        #	if (my @ls = grep {$_ =~ /^RPMUP=daily/i} @conf) { $status = 0 }
        #	addline(( IS_DEBUG ? 1 : $status ),"Check security updates","You have security updating disabled, this can pose a security and stability risk. <i>WHM > <a href='$cpurl/scripts2/updateconf' target='_blank'>Update Config</a> >Operating System Package Updates > Automatic</i>" );
    }
    else
    {
        addline(
            1,
            "WHM: cPanel Updates Failed",
            "Unable to determine the status of cPanel updates, could not locate <code>/etc/cpupdate.conf</code>"
        );
    }

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Accounts that can access a cPanel user account:
    #	@key			account_login_access
    #	@category		System
    #	@default		owner_root
    #	@options		owner, owner_root, user
    # #

    $status = 1;
    if ( $cpconf->{account_login_access} eq "user" ) { $status = 0 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable Accounts With cPanel Access",
        "This setting specifies who can access a users cPanel account. Account-Owner refers to the particular reseller that owns the user account. Note: Disabling root access here will also disable roots access to the Branding Editor in WHM. Set to option <code>\"user\"</code> to avoid unauthorized access." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Accounts that can access a cPanel user account</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>account_login_access=user</code></div>"
    );

    if ( $status == 0 or IS_DEBUG )
    {
        $status = 0;
        open ( my $IN, "<", "/usr/local/cpanel/3rdparty/etc/php.ini" );
        flock ( $IN, Fcntl::LOCK_SH( ) );
        my @conf = <$IN>;
        close ( $IN );
        chomp @conf;

        if ( my @ls = grep { /^\s*register_globals\s*=\s*on/i } @conf ) { $status = 1; }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: Disable php.ini register_globals",
            "PHP <code>register_globals</code> is considered a high security risk. It is currently enabled in <code>/usr/local/cpanel/3rdparty/etc/php.ini</code> and should be disabled (disabling may break 3rd party PHP cPanel apps)" .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts/command?PFILE=Software' target='_blank'>Software</a> &gt; <a href='$cpurl/scripts2/multiphp_ini_editor' target='_blank'>MultiPHP INI Editor</a></div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/usr/local/cpanel/3rdparty/etc/php.ini</code> › <code>register_globals = off</code></div>"
        );
    }

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Send passwords when creating a new account
    #	@key			emailpasswords
    #	@category		Security
    #	@default		0
    # #

    $status = 0;
    if ( $cpconf->{emailpasswords} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable Email cPanel Passwords",
        "Enabling will send passwords in plaintext over email when creating a new acccount. Enabling this is a security risk." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Send passwords when creating a new account</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>emailpasswords=0</code></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Generate core dumps
    #	@key			coredump
    #	@category		Security
    #	@default		0
    # #

    $status = 0;
    if ( $cpconf->{coredump} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable Generated Core Dumps",
        "Core dumps are generated by WHM/Webmail/cPanel services debugging purposes. They often contain sensitive information but may be necessary for debugging certain types of service crashes. These should not be enabled for production servers." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Generate core dumps</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>coredump=0</code></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Cookie IP validation
    #	@key			cookieipvalidation
    #	@category		Security
    #	@default		strict
    # #

    $status = 1;
    if ( $cpconf->{cookieipvalidation} eq "strict" ) { $status = 0 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Set Cookie IP Validation to Strict",
        "Validate the IP addresses used in all cookie-based logins. This will limit the ability of attackers who capture cPanel session cookies to use them in an exploit of the cPanel or WebHost Manager interfaces. For this setting to have maximum effectiveness, proxydomains should also be disabled." .
        "<ul>" .
        "<li><code>Strict</code>: current IP and cookie IP must match exactly.</li>" .
        "<li><code>Loose</code>: current IP and cookie IP must be within the same /24 network.</li>" .
        "<li><code>Disabled</code>: no cookie IP validation.</li>" .
        "</ul>" .
        "<br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Security &gt; Cookie IP validation</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>cookieipvalidation=strict</code></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Use MD5 passwords with Apache
    #	@key			use_apache_md5_for_htaccess
    #	@category		Security
    #	@default		1
    # #

    $status = 1;
    if ( $cpconf->{use_apache_md5_for_htaccess} ) { $status = 0 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Enable MD5 passwords for Apache",
        "Use MD5 encoded passwords in Apache htpasswd files. When this option is disabled, crypt-encoded passwords are used. Crypt-encoded passwords are limited to a maximum length of 8 characters, while MD5-encoded passwords may be any length." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Security &gt; Use MD5 passwords with Apache</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>use_apache_md5_for_htaccess=1</code></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Blank referrer safety check
    #	@key			referrerblanksafety
    #	@category		Security
    #	@default		0
    # #

    $status = 1;
    if ( $cpconf->{referrerblanksafety} ) { $status = 0 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Blank Referrer Safety",
        "Only permit cpanel/whm/webmail to execute functions when the browser provides a referrer. This will help prevent XSRF attacks but may break integration with other systems, login applications, and billing software. Cookies are required with this option enabled." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Security &gt; Blank referrer safety check</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>referrerblanksafety=1</code></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Referrer safety check
    #	@key			referrersafety
    #	@category		Security
    #	@default		0
    # #

    $status = 1;
    if ( $cpconf->{referrersafety} ) { $status = 0 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Referrer Safety",
        "Only permit cpanel/whm/webmail to execute functions when the browser provided referrer (Domain/IP and Port) exactly matches the destination URL. This will help prevent XSRF attacks but may break integration with other systems, login applications, and billing software. Cookies are required with this option enabled." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Security &gt; Referrer safety check</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>referrersafety=1</code></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			This setting skips HTTP authorization.
    #	@key			skiphttpauth
    #	@category		None
    #	@default		1
    #	@note			Removed from Tweak Settings panel in cPanel v11.42.
    #					Should be set to 0
    # #

    $status = 1;
    if ( $cpconf->{skiphttpauth} ) { $status = 0 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable Skip HTTP Authentication",
        "Determines if HTTP Authentication is required or skipped." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> None</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>skiphttpauth=0</code></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Allow other applications to run the cPanel and admin binaries
    #	@key			skipparentcheck
    #	@category		System
    #	@default		0
    # #

    $status = 0;
    if ( $cpconf->{skipparentcheck} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable cPanel Binariy Access",
        "If this setting is disabled <code>0</code>; only cpsrvd will be able to run cPanel and the admin binaries. You should not enable this." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; System &gt; Allow other applications to run the cPanel and admin binaries</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>skipparentcheck=0</code></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			cpsrvd username domain lookup
    #	@key			cpsrvd-domainlookup
    #	@category		System
    #	@default		0
    # #

    $status = 0;
    if ( $cpconf->{"cpsrvd-domainlookup"} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Domain Lookup Security",
        "Allow usernames to be determined from the account domain name when no username is provided." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; System &gt; cpsrvd username domain lookup</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>cpsrvd-domainlookup=0</code></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			Hide login password from cgi scripts
    #	@key			cgihidepass
    #	@category		Security
    #	@default		0
    # #

    $status = 1;
    if ( $cpconf->{"cgihidepass"} ) { $status = 0 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable Password ENV Variable",
        "Hide login password from cgi scripts." .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; System &gt; Hide login password from cgi scripts</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>cgihidepass=0</code></div>"
    );

    # #
    #	@panel			WHM / cPanel
    #	@funct			check_whm
    #	@desc			SMTP Restrictions
    #					Should be disabled, use CSF instead.
    # #

    $status = 0;
    if ( -e "/var/cpanel/smtpgidonlytweak" ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Disable SMTP Restrictions",
        "This WHM feature will not function when running CSF. Disable the setting at <a href='$cpurl/scripts2/smtpmailgidonly' target='_blank'>WHM</a>, and use the CSF setting <code>SMTP_BLOCK</code>" .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> &gt; Security Center &gt; <a href='$cpurl/scripts2/smtpmailgidonly' target='_blank'>SMTP Restrictions</a> &gt; Disable</div>"
    );

    if ( -e "/etc/wwwacct.conf" )
    {
        $status = 1;
        open ( my $IN, "<", "/etc/wwwacct.conf" );
        flock ( $IN, Fcntl::LOCK_SH( ) );
        my @conf = <$IN>;
        close ( $IN );
        chomp @conf;

        my %ips;
        foreach my $key ( keys %g_ipv4 )
        {
            $ips{$key} = 1;
        }

        my $nameservers;
        my $local 	= 0;
        my $allns 	= 0;
        foreach my $line ( @conf )
        {
            if ( $line =~ /^NS(\d)?\s+(.*)\s*$/ )
            {
                my $ns_tag  = defined( $1 ) ? "NS$1" : 'NS';
                my $ns 	    = $2;
                $ns 	=~ s/\s//g;

                if ( $ns )
                {
                    $allns++;
                    $nameservers .= "<li><code>$ns</code></li>\n";

                    my $ip;
                    if ( ConfigServer::CheckIP::checkip( \$ns ) )
                    {
                        $ip = $ns;
                        if ( $ips{$ip} ) { $local++ }
                    }
                    else
                    {
                        my @ips	= ConfigServer::GetIPs::resolve( $ns );
                        if ( ! scalar @ips )
                        {
                            addline(
                                1,
                                "WHM: Fix Nameservers",
                                "This server could not look up the IP address for nameserver <code>$ns</code>. " .
                                "If the name is correct, check that it has an A record, and that your registrar has glue records for it " .
                                "when the nameserver is inside its own domain ( eg: <code>ns1.example.com</code> for <code>example.com</code> ). " .
                                "<br><br>Test from this server with: <code>host $ns</code>" .
                                "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/etc/wwwacct.conf</code> › <code>$ns_tag $ns</code></div>"
                            );
                        }

                        my $hit	= 0;
                        foreach my $oip ( @ips )
                        {
                            if ( $ips{$oip} ) { $hit = 1 }
                        }

                        if ( $hit ) { $local++ }
                    }
                }
            }
        }

        if ( $local < $allns ) { $status = 0 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: Fix Nameservers",
            "At least one configured nameserver should be located in a topologically and geographically dispersed location on the Internet. See RFC 2182 (Section 3.1)" .
            "<br><br><strong>Current Nameservers</strong>:" .
            "<ul>$nameservers</ul>" .
            "<br><strong>Example Setup in</strong> <code>/etc/wwwacct.conf</code>:" .
            "<ul>" .
            "<li><code>NS ns1.yourdomain.com</code></li>" .
            "<li><code>NS2 ns2.yourdomain.com</code></li>" .
            "<li><code>NS3 ns3.yourdomain.com</code></li>" .
            "<li><code>NS4 ns4.yourdomain.com</code></li>" .
            "</ul>"
        );
    }

    # #
    #	@funct				check_whm
    # #

    if ( -e "/usr/local/cpanel/bin/register_appconfig" )
    {

        # #
        #	@panel			WHM / cPanel
        #	@funct			check_whm
        #	@desc			Allow apps that have not registered with AppConfig to be run when logged in as a reseller to WHM.
        #	@key			permit_unregistered_apps_as_reseller
        #	@category		Security
        #	@default		0
        # #

        $status = 0;
        if ( $cpconf->{permit_unregistered_apps_as_reseller} ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: Disable Unregistered Apps as Reseller",
            "Allows apps and addons that have not registered with AppConfig to run with reseller privileges. Disable to enforce AppConfig registration and privilege controls." .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Security &gt; Allow apps that have not registered with AppConfig to be run when logged in as a reseller to WHM.</div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>permit_unregistered_apps_as_reseller=0</code></div>"
        );

        # #
        #	@panel			WHM / cPanel
        #	@funct			check_whm
        #	@desc			Allow apps that have not registered with AppConfig to be run when logged in as root or a reseller with the "all" ACL in WHM.
        #	@key			permit_unregistered_apps_as_root
        #	@category		Security
        #	@default		0
        # #

        $status = 0;
        if ( $cpconf->{permit_unregistered_apps_as_root} ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: Disable Unregistered Apps as Root",
            "Allows apps and addons that have not registered with AppConfig to run with root or full reseller privileges. Disable to enforce AppConfig registration and privilege controls." .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Security &gt; Allow apps that have not registered with AppConfig to be run when logged in as root or a reseller with the \"all\" ACL in WHM.</div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>permit_unregistered_apps_as_root=0</code></div>"
        );

        # #
        #	@panel			WHM / cPanel
        #	@funct			check_whm
        #	@desc			This setting allows WHM applications and addons to execute even if an ACL list has not been defined.
        #	@key			permit_appconfig_entries_without_acls
        #	@category		Security
        #	@default		0
        # #

        $status = 0;
        if ( $cpconf->{permit_appconfig_entries_without_acls} ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: Disable Applications Without ACLs",
            "Allows WHM apps and addons to run without an ACL list in their AppConfig. Disable to ensure administrative access controls are enforced." .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Security &gt; This setting allows WHM applications and addons to execute even if an ACL list has not been defined.</div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>permit_appconfig_entries_without_acls=0</code></div>"
        );

        # #
        #   @panel          WHM / cPanel
        #   @funct          check_whm
        #   @desc           This setting allows cPanel and Webmail applications and addons to execute even if a feature list has not been defined
        #   @key            permit_appconfig_entries_without_features
        #   @category       Security
        #   @default        0
        # #

        $status = 0;
        if ( $cpconf->{permit_appconfig_entries_without_features} ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: Disable Applications Without Feature Lists",
            "Allows cPanel and Webmail apps and addons to run without a feature list. Disable to enforce AppConfig feature restrictions." .
            "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> <a href='$cpurl/scripts2/tweaksettings' target='_blank'>Tweak Settings</a> &gt; Security &gt; This setting allows cPanel and Webmail applications and addons to execute even if a feature list has not been defined.</div>" .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>permit_appconfig_entries_without_features=0</code></div>"
        );
    }

    # #
    #   @panel              WHM / cPanel
    #   @funct              check_whm
    #   @desc               This setting allows cPanel and Webmail applications and addons to execute even if a feature list has not been defined.
    #   @key                disable-security-tokens
    #   @category           Security
    #   @default            0
    # #

    $status = 0;
    if ( $cpconf->{"disable-security-tokens"} ) { $status = 1 }
    addline(
        ( IS_DEBUG ? 1 : $status ),
        "WHM: Enable Security Tokens",
        "Security Tokens protect WHM/cPanel operations. This should remain enabled (set to <code>0</code>) to prevent privilege escalation or unauthorized actions" .
        "<br><br><div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> None</div>" .
        "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-blue'>SET</div> <code>/var/cpanel/cpanel.config</code> › <code>disable-security-tokens=0</code></div>"
    );

    # #
    #   @panel              WHM / cPanel
    #   @funct              check_whm
    #   @desc               Kill Background Processes
    # #

    $status = 0;
    if ( -e "/var/cpanel/killproc.conf" )
    {
        open ( my $IN, "<", "/var/cpanel/killproc.conf" );
        flock ( $IN, Fcntl::LOCK_SH( ) );

        my @proc = <$IN>;

        close ( $IN );
        chomp @proc;

        if ( @proc < 9 ) { $status = 1 }
        addline(
            ( IS_DEBUG ? 1 : $status ),
            "WHM: Background Process Killer",
            "Allows you to automatically kill background processes." .
            "<div class='tag-location' style='$css_tag_location'><div style='$css_pill_container' class='tag-pill-yellow'>WHM</div> Security Center &gt; <a href='$cpurl/scripts2/dkillproc' target='_blank'>Background Process Killer</a></div>"
        );
    }

    return;
}

# #
#   ServerCheck › Report
#   
#   @funct          report
#   @scope          public
# #

sub report
{
    $verbose        = shift;
    my $config      = ConfigServer::Config->loadconfig();
    %config         = $config->config();
    $cleanreg       = ConfigServer::Slurp->cleanreg;

    $| = 1;

    # #
    #   ServerCheck › Report › Webmin
    # #

    if ( defined $ENV{WEBMIN_VAR} and defined $ENV{WEBMIN_CONFIG} )
    {
        $config{GENERIC}        = 1;
        $config{DIRECTADMIN}    = 0;
    }

    # #
    #   ServerCheck › Report › cPanel
    # #

    elsif ( -e "/usr/local/cpanel/version" )
    {
        use lib "/usr/local/cpanel";
        require Cpanel::Form;
        import Cpanel::Form;
        require Cpanel::Config;
        import Cpanel::Config;
        $cpconf = Cpanel::Config::loadcpconf();     # /var/cpanel/cpanel.config
    }

    # #
    #   ServerCheck › Report › DirectAdmin
    # #

    elsif ( -e "/usr/local/directadmin/conf/directadmin.conf" )
    {
        my ( $childin, $childout );

        my $mypid   = IPC::Open3::open3( $childin, $childout, $childout, "/usr/local/directadmin/directadmin", "c" );
        my @data    = <$childout>;

        waitpid ( $mypid, 0 );
        chomp @data;
    
        foreach my $line ( @data )
        {
            my ( $name, $value )    = split( /\=/,$line );
            $daconfig{lc( $name )}  = $value;
        }
    
        $config{DIRECTADMIN} = 1;
    }

    # #
    #   ServerCheck › Report › Plesk
    # #

    elsif ( -e "/etc/psa/psa.conf" )
    {
        $config{PLESK} = 1;
    }

    $failures   = 0;
    $total      = 0;

    if ( $ENV{cp_security_token} )
    {
        $cpurl = $ENV{cp_security_token}
    }

    $DEBIAN = 0;
    if ( -e "/etc/lsb-release" or -e "/etc/debian_version" )
    {
        $DEBIAN = 1;
    }

    $sysinit = ConfigServer::Service::type();
    if ( $sysinit ne "systemd" )
    {
        $sysinit = "init";
    }

    opendir ( PROCDIR, "/proc" );
    while ( my $pid = readdir( PROCDIR ) )
    {
        if ( $pid !~ /^\d+$/ )
        {
            next;
        }
        push @processes, readlink( "/proc/$pid/exe" );
    }

    # #
    #   ServerCheck › Report › Network
    # #

    my $ethdev  = ConfigServer::GetEthDev->new( );
    %g_ifaces   = $ethdev->ifaces;
    %g_ipv4     = $ethdev->ipv4;
    %g_ipv6     = $ethdev->ipv6;

    # #
    #   ServerCheck › Run › All
    # #

    startoutput;
    check_firewall;
    check_server;
    check_sshtelnet;

    # #
    #   ServerCheck › Run ›  Test Funcs
    #   
    #   Run tests depending on what control panel / distro is being
    #   ran.
    #   
    #   Remove dupes for instances (like debug mode) so that multiple
    #   tests aren't ran multiple times.
    # #

    my @tests_run;

    push @tests_run, qw( check_mail check_apache check_nginx check_php )
        if ( (! $config{DNSONLY} && ! $config{GENERIC}) || $config{DIRECTADMIN} || IS_DEBUG );

    push @tests_run, 'check_whm'
        if ( ( $codename eq 'cpanel' && !$config{DNSONLY} && !$config{GENERIC} ) || IS_DEBUG );

    push @tests_run, 'check_directadmin'
        if ( $config{DIRECTADMIN} || IS_DEBUG );

    my %tests_seen;
    @tests_run = grep { !$tests_seen{$_}++ } @tests_run;

    $_->() for map { \&$_ } @tests_run;

    # #
    #   ServerCheck › Run › All
    # #

    check_services;
    check_dns;
    check_webui;
    endoutput;

    return $output;
}

# #
#   ServerCheck › Ciphers › Weak
#   
#   Reads 'openssl ciphers -v' output, returns cipher suites for protocol
#   column which has SSLv2, SSLv4, TLSv1, and TLSv1.1
#   
#   Protocol column is oldest protocol a sipher suite was made for, not the
#   only one it runs on.
#   
#   @usage      my @weak = _ciphers_weak( @openssl );
#                   >   ( 'AES256-SHA (SSLv3)', 'ECDHE-RSA-AES128-SHA (TLSv1)' )
#   
#   @params     openssl         list            Lines from 'openssl ciphers -v'
#   @return     weak            list            'NAME (PROTOCOL)' for each weak suite
# #

sub _ciphers_weak
{
    my ( @openssl ) = @_;

    my @weak;
    foreach my $line ( @openssl )
    {
        my ( $name, $proto ) = split( ' ', $line );

        next
            if !defined( $proto ) or $name !~ /\A[A-Za-z0-9._-]+\z/;

        push( @weak, "$name ($proto)" )
            if $proto =~ /\A(?:SSLv2|SSLv3|TLSv1|TLSv1\.0|TLSv1\.1)\z/;
    }

    return @weak;
}

1;