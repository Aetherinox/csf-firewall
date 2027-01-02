#!/usr/bin/perl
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
#   @updated            01.01.2027
#   @file               csf.pl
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
#   Declare › Use
# #

use strict;
use File::Basename ( );

# #
#   csf › Module Search Path
#   
#   If csf is running from 'src' folder, load modules from:
#       src/ConfigServer
#   
#   If csf installed, load modules from:
#       /usr/local/csf/lib/ConfigServer
#   
#   @note       Used for ./tests, allows for tests to be ran on local
#               source files, or installed copy.
# #

use lib do
{
    my $dir_src = File::Basename::dirname( __FILE__ );
    -d "$dir_src/ConfigServer" ? $dir_src : "/usr/local/csf/lib";
};

# #
#   Declare › Use
# #

use Fcntl ( );
use IO::Handle;
use IPC::Open3 ( );
use Net::CIDR::Lite ( );
use Socket ( );
use ConfigServer::Config ( );
use ConfigServer::Slurp ( );
use ConfigServer::CheckIP ( );
use ConfigServer::Ports ( );
use ConfigServer::URLGet ( );
use ConfigServer::License ( );
use ConfigServer::Sanity ( );
use ConfigServer::ServerCheck ( );
use ConfigServer::ServerStats ( );
use ConfigServer::Service ( );
use ConfigServer::Messenger ( );
use ConfigServer::RBLCheck ( );
use ConfigServer::GetEthDev ( );
use ConfigServer::Packages ( );
use ConfigServer::Sendmail ( );
use ConfigServer::Logger ( );
use ConfigServer::Colors ( );
use ConfigServer::Secrets ( );
use ConfigServer::LookUpIP ( );
use ConfigServer::LineFilter ( );
use ConfigServer::Sanitize ( );

# #
#   Script › Module Load
#   
#   When another Perl file loads this script, compile its subroutines
#   without running CSF startup or command processing.
# #

return 1
    if caller;

# #
#   Declare › umask
#   
#   Restrict new files (owner access only)
#   
#   Files:      0600
#   Dirs:       0600 (no exec bit); LFD sets the main dirs to 0700
#                   explicitly with chmod in the main loop.
# #

umask( 0177 );

# #
#   Declare › Variables
# #

our 
( 
    $IPTABLESLOCK,      $CSFLOCKFILE
);

our 
(
    $debug,             $verbose,               $version,               $logintarget,           $noowner,
    $warning,           $accept,                $ipscidr,               $ipv6reg,               $ipv4reg,
    $ethdevin,          $ethdevout,             $ipscidr6,              $eth6devin,             $eth6devout,
    $statemodule,       $logouttarget,          $cleanreg,              $slurpreg,              $faststart,
    $urlget,            $statemodulenew,        $statemodule6new,       $cxsreputation,         @warnings
);

our 
(
    %input,             %config,                %ips,                   %ifaces,                %messengerports,
    %sanitydefault,     %blocklists,            %cxsports,              %rollback
);

our 
(
    @ipset,             @faststart4,            @faststart6,            @faststart4nat,         @faststartipset,
    @faststart6nat
);

# #
#	Declare › Colors
# #

my %C = %{ ConfigServer::Colors::colors( ) };

# #
#   Declare › Version
#   
#   read from /etc/csf/version.txt
#       Eg: 16.05
# #

$version    = version( );

# #
#   Declare › Server Addresses
#   
#   Addrs / ranges that belong to this server, so CSF and LFD never
#   block the server itself.
#   
#   $ipscidr        IP4 ranges belonging to this server. Only holds
#                   loopback (127.0.0.0/8); server's own IP4 addrs
#                   are kept in %ips.
#   
#   $ipscidr6       IP6 addrs / ranges belonging to this server.
#                   Starts with loopback (::1/128);
#                   getethdev( ) adds the server's own IP6 addrs when:
#                       IPV6 = "1"
#   
#   Used with %ips:
#       csf     -   'csf -a / -d / -td' refuse to allow / block one
#                   of the server's own addrs;
#               -   Local NS in /etc/resolv.conf don't get extra DNS rules;
#       lfd     -   ignoreip( ) never blocks the server itself.
#               -   Mail sent from the server itself is marked as
#                   LOCALHOSTRELAY (relay tracking).
#               -   Skips itself when sending blocks to the
#                   CLUSTER_SENDTO members.
# #

$ipscidr6   = Net::CIDR::Lite->new;
$ipscidr    = Net::CIDR::Lite->new;

# #
#   Add IPv6 and IPv4 loopback ranges to their CIDR lists.
#   
#   Run each addition separately so that failures in one doesn't stop
#   the other. Disable custom die handle, ignore errors from add().
# #

eval
{
    local $SIG{__DIE__} = undef;
    $ipscidr6->add( "::1/128" );
};

eval
{
    local $SIG{__DIE__} = undef;
    $ipscidr->add( "127.0.0.0/8" );
};

# #
#   Declare › Slurp › Regex
#   
#   $slurpreg       Get regex to split text into separate lines
#   $cleanreg       Get regex to remove line breaks/whitespace around text
# #

$slurpreg 	= ConfigServer::Slurp->slurpreg;
$cleanreg 	= ConfigServer::Slurp->cleanreg;

# #
#   Declare › Faststart
#   
#   Start with faststart disabled
# #

$faststart 	= 0;

process_input( );
load_config( );

# #
#	URLGet Routing
# #

$urlget = ConfigServer::URLGet->new( $config{URLGET}, "csf/$version", $config{URLPROXY} );
if ( !defined $urlget )
{
    if ( -e $config{CURL} or -e $config{WGET} )
    {
        $config{URLGET} = 3;
        $urlget         = ConfigServer::URLGet->new($config{URLGET}, "csf/$version", $config{URLPROXY});
        $warning        .= "$C{yellowl}URLGET$C{greym} set to use $C{yellowl}LWP$C{greym} but perl module is not installed, fallback to using $C{yellowl}CURL/WGET$C{end}\n";
    }
    else
    {
        $config{URLGET} = 1;
        $urlget         = ConfigServer::URLGet->new($config{URLGET}, "csf/$version", $config{URLPROXY});
        $warning        .= "$C{yellowl}URLGET$C{greym} set to use $C{yellowl}LWP$C{greym} but perl module is not installed, reverting to $C{yellowl}HTTP::Tiny$C{end}\n";
    }
}

# #
#	ConfigServer Disabled; throw warning on most CSF flags passed.
# #

if ( ( -e "/etc/csf/csf.disable" ) and ( $input{command} ne "--enable" ) and ( $input{command} ne "-e" ) )
{

    ConfigServer::Logger::logwarn( "CSF and LFD have been $C{redl}disabled$C{greym}! Use $C{yellowl}'csf -e'$C{greym} to re-enable$C{end}" );

    # #
    #   Allow certain commands if CSF disabled; bypass warning
    # #

    my %valid_cmds = map { $_ => 1 } (
        "-v",      "--version",
        "-n",      "--news",
        "-c",      "--check",
        "-p",      "--ports",
        "-h",      "--help",
        "-u",      "--update",
        "-uf",
        "-f",      "--flush",
        "-P",      "--profile",
        "-ap",     "--addport",
        "-rp",     "--removeport",
        "-lp",     "--listports",
    );

    if ( !$valid_cmds{ $input{command} } )
    {
        exit 1;
    }
}

if ( !-e $config{IPTABLES} )
{
    &error( __LINE__, "$config{IPTABLES} $config{IPTABLESWAIT} (iptables binary location) does not exist!" )
}

if ( $config{IPV6} and !( -e $config{IP6TABLES} ) )
{
    &error( __LINE__, "$config{IP6TABLES} $config{IPTABLESWAIT} (ip6tables binary location) does not exist!" )
}

if ( ( -e "/etc/csf/csf.error" ) and ( $input{command} ne "--startf" ) and ( $input{command} ne "-sf" ) and ( $input{command} ne "-q" ) and ( $input{command} ne "--startq" ) and ($input{command} ne "--start") and ($input{command} ne "-s") and ($input{command} ne "--restart") and ($input{command} ne "-r") and ($input{command} ne "--enable") and ($input{command} ne "-e"))
{
    open ( my $IN, "<", "/etc/csf/csf.error" );
    flock ( $IN, Fcntl::LOCK_SH( ) );
    my $error = <$IN>;
    close ( $IN );
    chomp $error;
    print "You have an unresolved error when starting csf:\n$error\n\nYou need to restart csf successfully to remove this warning, or delete /etc/csf/csf.error\n";
    exit 1;
}

if ( $input{command} !~ /^--(stop|initdown|initup)$/ )
{
    if ( -e "/var/lib/csf/csf.4.saved" ) 	{ unlink "/var/lib/csf/csf.4.saved" }
    if ( -e "/var/lib/csf/csf.4.ipsets" )	{ unlink "/var/lib/csf/csf.4.ipsets" }
    if ( -e "/var/lib/csf/csf.6.saved" ) 	{ unlink "/var/lib/csf/csf.6.saved" }
}

# #
#   Command List › SSH Log
#   
#   Write lfd.log with who ended up starting/restarting/stopped
#   csf over ssh.
#   
#   Shows the name they logged in with, even if using sudo.
#       Eg:     csf -r was run over SSH by user bob from 203.0.113.5
# #

if ( $input{command} =~ /\A(?:-s|--start|-r|--restart|-ra|--restartall)\z/ or $input{command} =~ /\A(?:-f|--stop|-e|--enable|-x|--disable)\z/ )
{
    my $ssh_ip = rollback_session( );

    if ( $ssh_ip ne '' )
    {
        my ( $ssh_uid ) = ConfigServer::Slurp::slurp( "/proc/self/loginuid" );
        my $ssh_user;

        $ssh_user = getpwuid( $ssh_uid )
            if defined( $ssh_uid ) and $ssh_uid =~ /\A\d+\z/;

        $ssh_user = getpwuid( $< )
            if !defined( $ssh_user );

        ConfigServer::Logger::logfile( "all", "info", "[SSH] CSF detected command [ $input{command} ] ran over SSH by user [ $ssh_user ] by ip [ $ssh_ip ]" );
    }
}

# #
#	Command List
# #

if 		( ( $input{command} eq "--status" )			or ( $input{command} eq "-l" ) ) 	{ &dostatus }
elsif 	( ( $input{command} eq "--status6" ) 		or ( $input{command} eq "-l6" ) ) 	{ &dostatus6 }
elsif 	( ( $input{command} eq "--version" ) 		or ( $input{command} eq "-v" ) ) 	{ &doversion }
elsif 	( ( $input{command} eq "--news" ) 			or ( $input{command} eq "-n" ) ) 	{ donews( ) }
elsif 	( ( $input{command} eq "--stop" )			or ( $input{command} eq "-f" ) ) 	{ &csflock( "lock" );&dostop(0);&csflock( "unlock" ) }
elsif 	( ( $input{command} eq "--startf" ) 		or ( $input{command} eq "-sf" ) ) 	{ &csflock( "lock" );&dostop(1);&dostart;&csflock( "unlock" ) }
elsif 	( ( $input{command} eq "--start" ) 			or ( $input{command} eq "-s" ) 		or ( $input{command} eq "--restart" ) or ( $input{command} eq "-r" ) ) { if ( $config{LFDSTART} ) { &lfdstart } else { &csflock( "lock" );&dostop(1);&dostart;&csflock( "unlock" ) } }
elsif 	( ( $input{command} eq "--startq" ) 		or ( $input{command} eq "-q" ) ) 	{ &lfdstart }
elsif 	( ( $input{command} eq "--restartall" ) 	or ( $input{command} eq "-ra" ) ) 	{ &dorestartall }
elsif 	( ( $input{command} eq "--add" ) 			or ( $input{command} eq "-a" ) ) 	{ &doadd }
elsif 	( ( $input{command} eq "--deny" )			or ( $input{command} eq "-d" ) ) 	{ &dodeny }
elsif 	( ( $input{command} eq "--denyrm" ) 		or ( $input{command} eq "-dr" ) ) 	{ &dokill }
elsif 	( ( $input{command} eq "--denyf" ) 			or ( $input{command} eq "-df" ) ) 	{ &dokillall }
elsif 	( ( $input{command} eq "--addrm" ) 			or ( $input{command} eq "-ar" ) ) 	{ &doakill }
elsif 	( ( $input{command} eq "--update" ) 		or ( $input{command} eq "-u" ) 		or ( $input{command} eq "-uf" ) ) { &doupdate }
elsif 	( ( $input{command} eq "--disable" ) 		or ( $input{command} eq "-x" ) ) 	{ &csflock( "lock" );&dodisable;&csflock( "unlock" ) }
elsif 	( ( $input{command} eq "--enable" ) 		or ( $input{command} eq "-e" ) ) 	{ &csflock( "lock" );&doenable;&csflock( "unlock" ) }
elsif 	( ( $input{command} eq "--check" ) 			or ( $input{command} eq "-c" ) ) 	{ &docheck }
elsif 	( ( $input{command} eq "--grep" )			or ( $input{command} eq "-g" ) ) 	{ &dogrep }
elsif 	( ( $input{command} eq "--iplookup" )		or ( $input{command} eq "-i" ) ) 	{ &doiplookup }
elsif 	( ( $input{command} eq "--temp" )			or ( $input{command} eq "-t" ) ) 	{ &dotempban }
elsif 	( ( $input{command} eq "--temprm" ) 		or ( $input{command} eq "-tr" ) ) 	{ &dotemprm }
elsif 	( ( $input{command} eq "--temprma" ) 		or ( $input{command} eq "-tra" ) ) 	{ &dotemprma }
elsif 	( ( $input{command} eq "--temprmd" ) 		or ( $input{command} eq "-trd" ) ) 	{ &dotemprmd }
elsif 	( ( $input{command} eq "--tempdeny" )		or ( $input{command} eq "-td" ) ) 	{ &dotempdeny }
elsif 	( ( $input{command} eq "--tempallow" ) 		or ( $input{command} eq "-ta" ) ) 	{ &dotempallow }
elsif 	( ( $input{command} eq "--tempf" ) 			or ( $input{command} eq "-tf" ) ) 	{ &dotempf }
elsif 	( ( $input{command} eq "--mail" )			or ( $input{command} eq "-m" ) ) 	{ &domail }
elsif 	( ( $input{command} eq "--cdeny" ) 			or ( $input{command} eq "-cd" ) ) 	{ &doclusterdeny }
elsif 	( ( $input{command} eq "--ctempdeny" ) 		or ( $input{command} eq "-ctd" ) ) 	{ &doclustertempdeny }
elsif 	( ( $input{command} eq "--callow" ) 		or ( $input{command} eq "-ca" ) ) 	{ &doclusterallow }
elsif 	( ( $input{command} eq "--ctempallow" ) 	or ( $input{command} eq "-cta" ) ) 	{ &doclustertempallow }
elsif 	( ( $input{command} eq "--crm" ) 			or ( $input{command} eq "-cr" ) ) 	{ &doclusterrm }
elsif 	( ( $input{command} eq "--carm" )			or ( $input{command} eq "-car" ) ) 	{ &doclusterarm }
elsif 	( ( $input{command} eq "--cignore" ) 		or ( $input{command} eq "-ci" ) ) 	{ &doclusterignore }
elsif 	( ( $input{command} eq "--cirm" )			or ( $input{command} eq "-cir" ) ) 	{ &doclusterirm }
elsif 	( ( $input{command} eq "--cping" ) 			or ( $input{command} eq "-cp" ) ) 	{ &clustersend( "PING" ) }
elsif 	( ( $input{command} eq "--cgrep" ) 			or ( $input{command} eq "-cg" ) ) 	{ &doclustergrep }
elsif 	( ( $input{command} eq "--cconfig" ) 		or ( $input{command} eq "-cc" ) ) 	{ &docconfig }
elsif	( ( $input{command} eq "--cfile" ) 			or ( $input{command} eq "-cf" ) ) 	{ &docfile }
elsif 	( ( $input{command} eq "--crestart" )		or ( $input{command} eq "-crs" ) ) 	{ &docrestart }
elsif 	( ( $input{command} eq "--watch" ) 			or ( $input{command} eq "-w" ) ) 	{ &dowatch }
elsif 	( ( $input{command} eq "--logrun" ) 		or ( $input{command} eq "-lr" ) ) 	{ &dologrun }
elsif 	( ( $input{command} eq "--ports" ) 			or ( $input{command} eq "-p" ) ) 	{ &doports }
elsif 	( ( $input{command} eq "--addport" ) 		or ( $input{command} eq "-ap" ) ) 	{ &portAdd }
elsif 	( ( $input{command} eq "--removeport" ) 	or ( $input{command} eq "-rp" ) ) 	{ &portRemove }
elsif 	( ( $input{command} eq "--listports" )		or ( $input{command} eq "-lp" ) ) 	{ &portsList }
elsif 	( $input{command} eq "--cloudflare" ) 											{ &docloudflare }
elsif 	( $input{command} eq "--graphs" ) 												{ &dographs }
elsif 	( $input{command} eq "--lfd" ) 													{ &dolfd }
elsif 	( $input{command} eq "--rbl" ) 													{ &dorbls }
elsif 	( $input{command} eq "--initup" ) 												{ &doinitup }
elsif 	( $input{command} eq "--initdown" ) 											{ &doinitdown }
elsif 	( ( $input{command} eq "--profile" ) 		or ( $input{command} eq "-P" ) ) 	{ &doprofile }
elsif 	( $input{command} eq "--mregen" ) 												{ &domessengerv2 }
elsif 	( $input{command} eq "--trace" ) 												{ &dotrace }
elsif 	( ( $input{command} eq "--insiders" ) 		or ( $input{command} eq "-in" ) ) 	{ &doinsiders }
else 	{ &dohelp }

# #
#	Warning › TESTING (Enabled)
#	
#	End-user should not have testing mode enabled; throw warning.
# #

if ( $config{TESTING} )
{
    print "*WARNING* TESTING mode is enabled - do not forget to disable it in the configuration\n"
}

# #
#   Autoupdates › Legacy
#   
#   Older versions of csf used their own cron file for auto updates. This is
#   now done by csget, which runs from:
#       /etc/cron.d/csf-cron
#   
#   Only remove old file if auto updates are disabled, or if csf-cron has
#   the new line below.
# #

if ( -e "/etc/cron.d/csf_update" )
{
    unlink( "/etc/cron.d/csf_update" )
        if !$config{AUTO_UPDATES} or ( -e "/etc/cron.d/csf-cron" and grep { /^[^#]*csget --cron/ } ConfigServer::Slurp::slurp( "/etc/cron.d/csf-cron" ) );
}

# #
#	Warning › Startup
#	
#	Web interface restarts csf with -sf
# #

if ( ( $input{command} eq "--start" )
or ( $input{command} eq "-s" )
or ( $input{command} eq "--startf" )
or ( $input{command} eq "-sf" )
or ( $input{command} eq "--restart" )
or ( $input{command} eq "-r" )
or ( $input{command} eq "--restartall" )
or ( $input{command} eq "-ra" )
or ( $input{command} eq "--enable" )
or ( $input{command} eq "-e" ) )
{

    # #
    #	Print stored warning
    # #

    if ( $warning )
    {
        foreach my $warning_line ( split( /\n/, $warning ) )
        {
            next
                if $warning_line eq "";

            ConfigServer::Logger::logwarn( "$C{yellowl}$warning_line$C{end}" );
        }
    }

    if ( @warnings )
    {
        $_->( ) for @warnings;
    }

    foreach my $key ( keys %config )
    {
        my ( $insane,$range,$default ) = ConfigServer::Sanity::sanity( $key, $config{$key} );
        if ( $insane )
        {
            ConfigServer::Logger::logwarn( "$C{yellowl}$key$C{greym} sanity check. $C{yellowl}$key = $config{$key}$C{end}" );
            ConfigServer::Logger::loglabel( "Recommended range: $range (Default: $default)$C{end}" )
        }
    }

    if ( ! $config{RESTRICT_SYSLOG} )
    {
        ConfigServer::Logger::logwarn( "$C{yellowl}RESTRICT_SYSLOG$C{greym} is disabled. See SECURITY WARNING in $C{yellowl}/etc/csf/csf.conf$C{end}" );
    }

    # #
    #	Warning › LF_MODSEC_PERM (Recommended)
    #	
    #	Ensure the end-user understands the reprocussions of setting
    #   LF_MODSEC_PERM too low.
    #	Send a warning if setting is below recommended.
    # #

    my $lfmodsec_threshold_warn = 3600;
    if ( $config{LF_MODSEC_PERM} && $config{LF_MODSEC_PERM} =~ /^\d+$/ )
    {
        if ( $config{LF_MODSEC_PERM} < $lfmodsec_threshold_warn && $config{LF_MODSEC_PERM} > 1 )
        {
            print "*WARNING* LF_MODSEC_PERM is set to $config{LF_MODSEC_PERM} seconds.\n";
            print "This is extremely short and may not effectively block attackers.\n";
            print "Recommended: \"1\" (permanent) or \"3600\" (1 hour)\n";
        }
    }
}

exit 0;

# #
#   csflock › Acquire or release CSF lock
#	
#   Manages the csf.lock file to prevent concurrent CSF operations.
#   When called with "lock", it opens the lockfile and obtains an
#   exclusive non-blocking lock; otherwise, it releases it.
#	
#   @param      lock    string      "lock" to acquire, anything else to release
#   @return     void
# #

sub csflock
{
    my $lock = shift;
    if ( $lock eq "lock" )
    {
        sysopen ( $CSFLOCKFILE, "/var/lib/csf/csf.lock", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( ) ) or die ( "Error: Unable to open csf lock file: $!" );
        flock ( $CSFLOCKFILE, Fcntl::LOCK_EX( ) | Fcntl::LOCK_NB( ) ) or die "Error: csf is being restarted, try again in a moment: $!";
    }
    else
    {
        close ( $CSFLOCKFILE );
    }

    return;
}

# #
#   Load and init all csf config values. Imports optional mods.
#   Prapare blocklists, set logging, verify required sys bins before
#   firewall rules are built.
#   
#   @return     void
# #

sub load_config
{
    my $config          = ConfigServer::Config->loadconfig();
    %config             = $config->config;
    my %configsetting   = $config->configsetting;
    $ipv4reg            = $config->ipv4reg;
    $ipv6reg            = $config->ipv6reg;
    $warning            .= $config->{warning};

    if ( $config{CLUSTER_SENDTO} or $config{CLUSTER_RECVFROM} )
    {
        require Crypt::CBC;
        import Crypt::CBC;
        require File::Basename;
        import File::Basename;
        require IO::Socket::INET;
        import IO::Socket::INET;
    }

    if ( $config{CF_ENABLE} )
    {
        require ConfigServer::CloudFlare;
        import ConfigServer::CloudFlare;
    }

    # #
    #	Mode > Debug
    # #

    $debug = "";
    if ( $config{DEBUG} >= 1 )
    {
        $debug = "-d"
    }

    $verbose = "";
    if ( $config{VERBOSE} or $config{DEBUG} >= 1 )
    {
        $verbose = "-v"
    }

    $logintarget 	= "LOG --log-prefix";
    $logouttarget 	= "LOG --log-uid --log-prefix";

    if ( ! $config{DROP_UID_LOGGING} )
    {
        $logouttarget = "LOG --log-prefix"
    }

    $accept = "ACCEPT";
    if ( $config{WATCH_MODE} )
    {
        $accept                     = "LOGACCEPT";
        $config{DROP_NOLOG}         = "";
        $config{DROP_LOGGING}       = "1";
        $config{DROP_IP_LOGGING}    = "1";
        $config{DROP_OUT_LOGGING}   = "1";
        $config{DROP_PF_LOGGING}    = "1";
        $config{PS_INTERVAL}        = "0";
        $config{DROP_ONLYRES}       = "0";
    }

    if ( $config{MESSENGER} )
    {
        foreach my $port ( split(/\,/, $config{MESSENGER_HTTPS_IN} ) ) 	{ $messengerports{$port} = 1 }
        foreach my $port ( split(/\,/, $config{MESSENGER_HTML_IN} ) ) 	{ $messengerports{$port} = 1 }
        foreach my $port ( split(/\,/, $config{MESSENGER_TEXT_IN} ) ) 	{ $messengerports{$port} = 1 }
    }
    
    $statemodule = "-m state --state";
    if ( $config{USE_CONNTRACK} )
    {
        $statemodule = "-m conntrack --ctstate"
    }

    if ( $config{LF_SPI} )
    {
        $statemodulenew = "$statemodule NEW";
    }
    else
    {
        $statemodulenew = "";
    }

    if ( $config{IPV6_SPI} )
    {
        $statemodule6new = "$statemodule NEW";
    }
    else
    {
        $statemodule6new = "";
    }

    my @entries = ConfigServer::Slurp::slurp( "/etc/csf/csf.blocklists" );
    foreach my $line ( @entries )
    {
        if ( $line =~ /^Include\s*(.*)$/ )
        {
            my @incfile = ConfigServer::Slurp::slurp( $1 );
            push @entries, @incfile;
        }
    }

    foreach my $line ( @entries )
    {
        $line =~ s/$cleanreg//g;
    
        if 	( $line eq "" )					{ next }
        if 	( $line =~ /^\s*\#|Include/ ) 	{ next }

        my ( $name, $interval, $max, $url) 	= split( /\|/, $line );

        # Trim whitespace
        for ( $name, $interval, $max, $url ) { s/^\s+|\s+$//g; }

        if ( $name =~ /^\w+$/ )
        {
            $name = substr( uc $name, 0, 25 );

            if ( $name =~ /^CXS_/) 							{ $name =~ s/^CXS_/X_CXS_/ }
            if ( !length $interval || $interval < 3600 ) 	{ $interval = 3600 }
            if ( $max eq "" ) 								{ $max = 0 }
    
            $blocklists{$name}{interval} 	= $interval;
            $blocklists{$name}{max} 		= $max;
            $blocklists{$name}{url} 		= $url;
        }
    }

    if ( -e "/etc/cxs/cxs.reputation" and -e "/usr/local/csf/lib/ConfigServer/cxs.pm" )
    {
        require ConfigServer::cxs;
        import ConfigServer::cxs;

        $cxsreputation = 1;
        if ( -e "/etc/cxs/cxs.blocklists" )
        {
            my $all 	= 0;
            my @lines 	= ConfigServer::Slurp::slurp( "/etc/cxs/cxs.blocklists" );
    
            if ( grep { $_ =~ /^CXS_ALL/ } @lines ) { $all = 1 }
    
            foreach my $line ( @lines )
            {
                $line =~ s/$cleanreg//g;
                if ( $line =~ /^(\s|\#|$)/ ) { next }
                my ( $name, $interval, $max, $url ) = split( /\|/, $line );

                # Trim whitespace
                for ( $name, $interval, $max, $url ) { s/^\s+|\s+$//g; }

                if ( $all and $name ne "CXS_ALL" ) { next }
                if ( $name =~ /^\w+$/ )
                {
                    $name 							= substr( uc $name, 0, 25 );
                    if ( $max eq "" ) 				{ $max = 0 }
                    $blocklists{$name}{interval} 	= $interval;
                    $blocklists{$name}{max} 		= $max;
                    $blocklists{$name}{url} 		= $url;
                }
            }
        }

        %cxsports = ConfigServer::cxs::Rports();
    }

    # #
    #	Binaries and Installable Packages
    # #

    my %binaries = (
        IPTABLES         	=> { pkg => "iptables" },
        IPTABLES_SAVE    	=> { pkg => "iptables" },
        IPTABLES_RESTORE 	=> { pkg => "iptables" },
        MODPROBE         	=> { pkg => "kmod" },
        SENDMAIL         	=> { pkg => undef },
        PS               	=> { pkg => "procps" },
        VMSTAT           	=> { pkg => "procps-ng" },
        LS               	=> { pkg => "coreutils" },
        MD5SUM           	=> { pkg => "coreutils" },
        TAR              	=> { pkg => "tar" },
        CHATTR           	=> { pkg => "e2fsprogs" },
        UNZIP            	=> { pkg => "unzip" },
        GUNZIP           	=> { pkg => "gzip" },
        DD               	=> { pkg => "coreutils" },
        TAIL             	=> { pkg => "coreutils" },
        GREP             	=> { pkg => "grep" },
        HOST             	=> { pkg => "bind-utils" },
        CURL             	=> { pkg => "curl" },
        WGET             	=> { pkg => "wget" },
        IPSET            	=> { pkg => "ipset" },
        IFCONFIG         	=> { pkg => "net-tools" },
        NETSTAT          	=> { pkg => "net-tools" },
        IP6TABLES        	=> { pkg => "iptables" },
        IP6TABLES_SAVE   	=> { pkg => "iptables" },
        IP6TABLES_RESTORE	=> { pkg => "iptables" },
        SYSTEMCTL        	=> { pkg => "systemd" },
    );

    # #
    #	List of binaries to check
    # #

    my @binaries = (
        "IPTABLES", 	"IPTABLES_SAVE", 	"IPTABLES_RESTORE",
        "MODPROBE", 	"SENDMAIL", 		"PS",
        "VMSTAT", 		"LS", 				"MD5SUM",
        "TAR", 			"CHATTR", 			"UNZIP",
        "GUNZIP", 		"DD", 				"TAIL",
        "GREP", 		"HOST"
    );

    if ( $config{IPV6} ) 								{ push @binaries, ( "IP6TABLES", "IP6TABLES_SAVE", "IP6TABLES_RESTORE" ) }
    if ( $config{LF_IPSET} ) 							{ push @binaries, ( "IPSET" ) }
    if ( ConfigServer::Service::type() eq "systemd" ) 	{ push @binaries, ( "SYSTEMCTL" ) }

    # #
    #   $hit                0   No missing binary
    #                       1   Missing binary
    #   @bin_missing        stores list of missing binaries to report to end-user
    # #

    my $hit = 0;
    my @bin_missing;

    foreach my $bin ( @binaries )
    {
        if ( $bin eq "SENDMAIL" and $config{LF_ALERT_SMTP} )
        {
            next
        }

        if ( !-e $config{$bin} or !-x $config{$bin} )
        {
            push @bin_missing, $bin;

            push @warnings, sub
            {
                ConfigServer::Logger::logwarn( "Binary location for $C{yellowl}\[ $bin \] \[ $config{$bin} \]$C{greym} in $C{yellowl}/etc/csf/csf.conf$C{greym} is either incorrect, is not installed or is not executable\n" )
            };

            if ( defined $binaries{$bin}{pkg} )
            {
                my $pkg = $binaries{$bin}{pkg};
                my $cmd = ConfigServer::Packages::getcommand( all => $pkg );
                if ( $cmd ne "Unknown" )
                {
                    push @warnings, sub { ConfigServer::Logger::logwarn( "         Install using: $cmd\n" ) };
                }
            }

            $hit = 1;
        }
    }

    my $iphit = 0;
    if ( -e $config{IP} or -e $config{IFCONFIG} ) { $iphit = 1 }
    if ( ! $iphit )
    {
        push @bin_missing, "IP/IFCONFIG";

        $warning .= "$C{greym}Binary location for either [IP] [$config{IP}] or [IFCONFIG] [$config{IFCONFIG}] in /etc/csf/csf.conf must be set correctly, installed and executable.$C{end}\n";
        $hit = 1;
    }

    if ( $hit )
    {
        my $bin_missing = join( ", ", @bin_missing );
        $warning .= "$C{greym}Detected missing or incorrect location for one or more binaries. This will break CSF and LFD functionality [ $C{yellowl}$bin_missing$C{greym} ].$C{end}\n";
    }

    return;
}

sub process_input
{
    # #
    #   Short flags are case sensitive:     -p  ports
    #                                       -P  profile
    #   Long flags are not:                 --STATUS = --status
    # #

    my $command     = defined( $ARGV[0] ) ? $ARGV[0] : '';
    $input{command} = ( $command =~ /^--/ ) ? lc( $command ) : $command;

    for ( my $x = 1;$x < @ARGV ;$x++ )
    {
        $input{argument} .= $ARGV[$x] . " ";
    }

    temp_opts( )
        if $input{command} =~ /\A(?:-c?t[ad]|--c?temp(?:allow|deny))\z/;

    $input{argument} =~ s/[\r\n\0]+/ /g;
    $input{argument} =~ s/\s$//;
    return;
}

# #
#   Input › Temp Allow / Deny Opts
#   
#   Takes '-p' and '-d' out of args for the folowing opts:
#       -p      port to allow / block   (none = rule covers all ports)
#       -d      direction of traffic    (eg: 'in', 'out', 'inout' (both))
#   
#       -ta     temp allow
#       -td     temp deny
#       -cta    temp allow (all servers in cluster)
#       -ctd    temp deny (all servers in cluster)
#   
#   Only check start of each arg:
#       eg: '123123-plll' remains as a comment
#   
#   @ref        https://github.com/Aetherinox/csf-firewall/issues/166
#   
#   @return     void
#                   $input{port}        Ports from -p
#                   $input{inout}       Direction from -d
#                   $input{argument}    IP, ttl, comment
# #

sub temp_opts
{
    my ( undef, $ip, @args ) = @ARGV;
    my @text;

    # #
    #   Pass as 1 arg:
    #       eg: csf -td "1.2.3.4 1h -p 22"
    # #

    ( $ip, @args ) = split( ' ', $ip )
        if defined( $ip ) and !@args;

    # #
    #   No ttl; use def so comment not read as the ttl
    # #

    unshift( @args, 0 )
        if @args and $args[ 0 ] =~ /\A-[pd]/i;

    while ( @args )
    {
        my $arg     = shift( @args );
        $arg        = "$arg " . shift( @args )
                        if $arg =~ /\A-[pd]\z/i and @args and $args[ 0 ] !~ /\A-/;

        if ( !defined( $input{port} ) and $arg =~ s/\A-p\s*([\w,*;]+)// )
        {
            $input{port} = $1;
        }
        elsif ( !defined( $input{inout} ) and $arg =~ s/\A-d\s*(inout|out|in)(?!\S)//i )
        {
            $input{inout} = lc( $1 );
        }

        push( @text, $arg )
            if $arg ne '';
    }

    $input{argument} = join( ' ', grep { defined( $_ ) } $ip, @text );

    return;
}

# #
#	Status › IPv4
# #

sub dostatus
{
    print "iptables filter table\n";
    print "=====================\n";
    &syscommand(__LINE__, 1, "$config{IPTABLES} $config{IPTABLESWAIT} -v -L -n --line-numbers");

    if ( $config{MANGLE} )
    {
        print "\n\n";
        print "iptables mangle table\n";
        print "=====================\n";
        &syscommand(__LINE__, 1, "$config{IPTABLES} $config{IPTABLESWAIT} -v -t mangle -L -n --line-numbers");
    }

    if ( $config{RAW} )
    {
        print "\n\n";
        print "iptables raw table\n";
        print "==================\n";
        &syscommand(__LINE__, 1, "$config{IPTABLES} $config{IPTABLESWAIT} -v -t raw -L -n --line-numbers");
    }

    if ( $config{NAT} )
    {
        print "\n\n";
        print "iptables nat table\n";
        print "==================\n";
        &syscommand(__LINE__, 1, "$config{IPTABLES} $config{IPTABLESWAIT} -v -t nat -L -n --line-numbers");
    }
    
    return;
}

# #
#	Status › IPv6
# #

sub dostatus6
{
    if ($config{IPV6})
    {
        print "ip6tables filter table\n";
        print "======================\n";
        &syscommand(__LINE__, 1, "$config{IP6TABLES} $config{IPTABLESWAIT} -v -L -n --line-numbers");
        if ($config{MANGLE6})
        {
            print "\n\n";
            print "ip6tables mangle table\n";
            print "======================\n";
            &syscommand(__LINE__, 1, "$config{IP6TABLES} $config{IPTABLESWAIT} -v -t mangle -L -n --line-numbers");
        }

        if ($config{RAW6})
        {
            print "\n\n";
            print "ip6tables raw table\n";
            print "===================\n";
            &syscommand(__LINE__, 1, "$config{IP6TABLES} $config{IPTABLESWAIT} -v -t raw -L -n --line-numbers");
        }

        if ($config{NAT6})
        {
            print "\n\n";
            print "ip6tables nat table\n";
            print "===================\n";
            &syscommand(__LINE__, 1, "$config{IP6TABLES} $config{IPTABLESWAIT} -v -t nat -L -n --line-numbers");
        }
    }
    else
    {
        print "csf: IPV6 firewall not enabled\n";
    }

    return;
}

# #
#	Version Information
#	
#	Triggered by commands such as `sudo csf -v`
# #

sub doversion
{
    my $is_tty = -t STDOUT;
    my $control_pnl = ConfigServer::Config->getCodename( );
    my $license_data = ConfigServer::License::status_data(
        license     =>  $config{SPONSOR_LICENSE},
        insiders    =>  $config{SPONSOR_RELEASE_INSIDERS},
    );

    my $license_status          = $license_data->{valid} ? "$C{greenl}Valid$C{end}" : "$C{yellowl}None$C{end}";
    my $release_chan_single     = $license_data->{insiders} ? "Insiders Channel" : "Stable Channel";
    my $release_chan            = $license_data->{insiders}
                                    ? "$C{greyd}Stable Channel$C{greyd} | $C{fuchsial}${release_chan_single}$C{end}"
                                    : "$C{fuchsial}${release_chan_single}$C{greyd} | $C{greyd}Insiders Channel$C{end}";

    # #
    #	Output
    #	
    #	Strip colors if not using terminal.
    #	Control Web Panel (CWP) pulls this status in their web interface.
    # #

    if ( !$is_tty )
    {
        my @lines = (
            "ConfigServer Security & Firewall",
            "v" . ConfigServer::Sanitize::html_plain( $version ) . " (" . ConfigServer::Sanitize::html_plain( $control_pnl ) . ")",
            "License: " . ConfigServer::Sanitize::html_plain( $license_status ),
            "Channel: " . ConfigServer::Sanitize::html_plain( $release_chan_single ),
        );

        print join("\n", @lines) . "\n";

        return;
    }

    ConfigServer::Logger::loglabel	( "" );
    ConfigServer::Logger::loginfo	( "$C{yellowd}ConfigServer Security & Firewall" );
    ConfigServer::Logger::loglabel	( "$C{greenl}v${version}$C{bluel} (${control_pnl}) $C{end}" );
    ConfigServer::Logger::loglabel	( "$C{greyd}License: ${license_status}" );
    ConfigServer::Logger::loglabel	( "${release_chan}" );
    ConfigServer::Logger::loglabel	( "" );

    return;
}

# #
#   News
#   
#   Show the latest news and important security announcements about
#   ConfigServer. The same msg shown in the web ui.
#   
#   Message downloaded once a day by /etc/cron.daily/csget, and is
#   filtered by the Sanitize module before being printed.
#   
#   @syntax         --news, -n
#   @usage          csf --news
#   @return         void
# #

sub donews
{
    my ( $date, @paragraphs ) = ConfigServer::Sanitize::notice_read( );

    if ( !@paragraphs )
    {
        ConfigServer::Logger::loginfo( "There is no news right now$C{end}" );
        return;
    }

    # #
    #   Not in terminal; print plain text
    # #

    if ( !-t STDOUT )
    {
        print join( "\n\n", ( $date ne "" ? $date : ( ) ), @paragraphs ) . "\n";
        return;
    }

    ConfigServer::Logger::loglabel( "" );
    ConfigServer::Logger::loginfo( "$C{yellowd}ConfigServer News" . ( $date ne "" ? " $C{greyd}($date)" : "" ) . "$C{end}" );

    foreach my $paragraph ( @paragraphs )
    {
        ConfigServer::Logger::loglabel( "" );

        # #
        #   Wrap long lines at 76 chars; don't break links
        # #

        while ( $paragraph =~ /\G(.{1,76}|\S+)(?:\s+|\z)/g )
        {
            my $line = $1;
            $line =~ s{(https?://\S*[A-Za-z0-9/])}{$C{bluel}$1$C{end}}g;

            ConfigServer::Logger::loglabel( $line );
        }
    }

    ConfigServer::Logger::loglabel( "" );

    return;
}

sub dolfd
{
    my $lfd = $input{argument};

    if 		( $lfd eq "start" )		{ ConfigServer::Service::startlfd( ) }
    elsif 	( $lfd eq "stop" )		{ ConfigServer::Service::stoplfd( ) }
    elsif 	( $lfd eq "restart" )	{ ConfigServer::Service::restartlfd( ) }
    elsif 	( $lfd eq "status" )	{ ConfigServer::Service::statuslfd( ) }
    else
    {
        ConfigServer::Logger::loginfo( "Invalid flag; lfd service includes the following flags" );
        ConfigServer::Logger::loglabel( "$C{fuchsial}csf $C{bluel}--lfd $C{greyd}\[ $C{yellowl}stop$C{greyd} | $C{yellowl}start$C{greyd} | $C{yellowl}restart$C{greyd} | $C{yellowl}status$C{greyd} \]" );
    }

    return;
}

# #
#	Action › Restart All
#	
#	Triggered via command `csf -ra`
# #

sub dorestartall
{
    &csflock("lock");
    &dostop(1);
    &dostart;
    &csflock("unlock");
    ConfigServer::Service::restartlfd();
    return;
}

# start doinitup
sub doinitup
{
    &csflock("lock");
    if ($config{FASTSTART}) {
        &modprobe;
        if (-e "/var/lib/csf/csf.4.saved") {
            if ($config{LF_IPSET}) {
                if (-x $config{IPSET})
                {
                    ConfigServer::Logger::logpart( "(restoring ipsets) " );

                    open (my $IN, "<", "/var/lib/csf/csf.4.ipsets");
                    flock ($IN, Fcntl::LOCK_SH( ));
                    my @data = <$IN>;
                    close ($IN);
                    chomp @data;
                    my ($childin, $childout);
                    my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, $config{IPSET},"restore");
                    print $childin join("\n",@data)."\n";
                    close $childin;
                    my @results = <$childout>;
                    waitpid ($cmdpid, 0);
                    chomp @results;

                    unlink "/var/lib/csf/csf.4.ipsets";
                }
            }

            ConfigServer::Logger::loginfo( "Restoring iptables" );

            open (my $IN, "<", "/var/lib/csf/csf.4.saved");
            flock ($IN, Fcntl::LOCK_SH( ));
            my @data = <$IN>;
            close ($IN);
            chomp @data;
            my ($childin, $childout);
            my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, $config{IPTABLES_RESTORE});
            print $childin join("\n",@data)."\n";
            close $childin;
            my @results = <$childout>;
            waitpid ($cmdpid, 0);
            my $failed = $?;
            chomp @results;

            unlink "/var/lib/csf/csf.4.saved";

            # #
            #   Saved rules didn't load; start csf normally, or the
            #   server wouldn't have a firewall after reboot
            # #

            if ( $failed )
            {
                &dostop(1);
                &dostart;
                exit 0;
            }
        } else {
            &dostop(1);
            &dostart;
            exit 0;
        }
        if ($config{IPV6}) {
            if ( -e "/var/lib/csf/csf.6.saved" )
            {
                ConfigServer::Logger::loginfo( "Restoring ip6tables" );

                open (my $IN, "<", "/var/lib/csf/csf.6.saved");
                flock ($IN, Fcntl::LOCK_SH( ));
                my @data = <$IN>;
                close ($IN);
                chomp @data;
                my ($childin, $childout);
                my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, $config{IP6TABLES_RESTORE});
                print $childin join("\n",@data)."\n";
                close $childin;
                my @results = <$childout>;
                waitpid ($cmdpid, 0);
                my $failed = $?;
                chomp @results;

                unlink "/var/lib/csf/csf.6.saved";

                if ( $failed )
                {
                    &dostop(1);
                    &dostart;
                    exit 0;
                }
            } else {
                &dostop(1);
                &dostart;
                exit 0;
            }
        }
    } else {
        &dostop(1);
        &dostart;
    }

    license_verify_background();
    &csflock("unlock");

    return;
}

sub doinitdown
{
    if ($config{FASTSTART})
    {
        if (-x $config{IPTABLES_SAVE})
        {
            ConfigServer::Logger::logpart( "(saving iptables) " );

            my ( $ok, $out ) = rollback_run( [ $config{IPTABLES_SAVE} ], undef, 1 );
            my @results = split( /\n/, $out );
            open (my $OUT, ">", "/var/lib/csf/csf.4.saved");
            flock ($OUT, Fcntl::LOCK_EX( ));
            print $OUT join("\n",@results)."\n";
            close ($OUT);

            if ( $config{LF_IPSET} )
            {
                if ( -x $config{IPSET} )
                {
                    ConfigServer::Logger::logpart( "(saving ipsets) " );

                    my ( $ok, $out ) = rollback_run( [ $config{IPSET}, "save" ], undef, 1 );
                    my @results = split( /\n/, $out );
                    open (my $OUT, ">", "/var/lib/csf/csf.4.ipsets");
                    flock ($OUT, Fcntl::LOCK_EX( ));
                    print $OUT join("\n",@results)."\n";
                    close ($OUT);
                }
            }
        }

        if ( $config{IPV6} and -x $config{IP6TABLES_SAVE} )
        {
            ConfigServer::Logger::logpart( "(saving ip6tables) " );

            my ( $ok, $out ) = rollback_run( [ $config{IP6TABLES_SAVE} ], undef, 1 );
            my @results = split( /\n/, $out );
            open (my $OUT, ">", "/var/lib/csf/csf.6.saved");
            flock ($OUT, Fcntl::LOCK_EX( ));
            print $OUT join("\n",@results)."\n";
            close ($OUT);
        }
    }
    return;
}

sub doclusterdeny
{
    my ( $ip, $comment ) = split( /\s/,$input{argument}, 2 );

    if ( !ConfigServer::CheckIP::checkip( \$ip ) )
    {
        print "[$ip] is not a valid PUBLIC IP/CIDR\n";
        return;
    }

    &clustersend("D $ip 1 * inout 3600 $comment");
    return;
}

sub doclustertempdeny
{
    my ( $ip, $timeout, $portdir ) = split( /\s/, $input{argument}, 3 );
    my $inout 		= "in";
    my $ports 		= "";
    my $perm 		= 0;

    if ( $timeout =~ /^(\d*)(m|h|d)/i )
    {
        my $secs 	= $1;
        my $dur 	= $2;
    
        if 			( $dur eq "m" ) { $timeout = $secs * 60 }
        elsif 		( $dur eq "h" ) { $timeout = $secs * 60 * 60 }
        elsif 		( $dur eq "d" ) { $timeout = $secs * 60 * 60 * 24 }
        else 						{ $timeout = $secs }
    }

    my $iptype = ConfigServer::CheckIP::checkip( \$ip );
    if ( !$iptype )
    {
        print "csf: [$ip] is not a valid PUBLIC IP\n";
        return;
    }

    if ( $iptype == 6 and !$config{IPV6} )
    {
        print "failed: [$ip] is valid IPv6; but IPV6 is not enabled in csf.conf\n";
    }

    if ( $timeout =~ /\D/ )
    {
        $portdir 	= join( " ", $timeout, $portdir );
        $timeout 	= 0;
    }

    $ports = $input{port}
        if defined( $input{port} );

    $inout = $input{inout}
        if defined( $input{inout} );

    my $comment     = $portdir;
    $comment        =~ s/^\s*|\s*$//g;

    if ( $comment eq "" ) 						{ $comment = "Manually added: " . ConfigServer::LookUpIP::iplookup( $ip ) }
    if ( !length $timeout || $timeout < 2 ) 	{ $timeout = 3600 }
    if ( $ports eq "" ) 						{ $ports = "*" }

    if ( !ConfigServer::CheckIP::checkip( \$ip ) )
    {
        print "[$ip] is not a valid PUBLIC IP/CIDR\n";
        return;
    }

    &clustersend( "TD $ip $perm $ports $inout $timeout $comment" );

    return;
}

sub doclusterrm
{
    my ( $ip, $comment ) = split( /\s/,$input{argument}, 2 );

    if ( !ConfigServer::CheckIP::checkip( \$ip ) )
    {
        print "[$ip] is not a valid PUBLIC IP/CIDR\n";
        return;
    }

    &clustersend( "R $ip" );
    return;
}

sub doclusterarm
{
    my ( $ip, $comment ) = split( /\s/,$input{argument}, 2 );

    if ( !ConfigServer::CheckIP::checkip(\$ip ) )
    {
        print "[$ip] is not a valid PUBLIC IP/CIDR\n";
        return;
    }

    &clustersend( "AR $ip" );
    return;
}

sub doclusterallow
{
    my ($ip,$comment) = split (/\s/,$input{argument},2);

    if ( !ConfigServer::CheckIP::checkip(\$ip ) )
    {
        print "[$ip] is not a valid PUBLIC IP/CIDR\n";
        return;
    }

    &clustersend( "A $ip 1 * inout 3600 $comment" );
    return;
}

sub doclustertempallow
{
    my ( $ip, $timeout, $portdir ) = split( /\s/, $input{argument}, 3 );
    my $inout 		= "in";
    my $ports 		= "";
    my $perm 		= 0;

    if ( $timeout =~ /^(\d*)(m|h|d)/i )
    {
        my $secs	= $1;
        my $dur		= $2;

        if 			( $dur eq "m" ) { $timeout = $secs * 60 }
        elsif 		( $dur eq "h" ) { $timeout = $secs * 60 * 60 }
        elsif 		( $dur eq "d" ) { $timeout = $secs * 60 * 60 * 24 }
        else 						{ $timeout = $secs }
    }

    my $iptype = ConfigServer::CheckIP::checkip( \$ip );
    if ( !$iptype )
    {
        print "csf: [$ip] is not a valid PUBLIC IP\n";
        return;
    }

    if ( $iptype == 6 and !$config{IPV6} )
    {
        print "failed: [$ip] is valid IPv6; but IPV6 is not enabled in csf.conf\n";
    }
    
    if ( $timeout =~ /\D/ )
    {
        $portdir 	= join( " ", $timeout, $portdir );
        $timeout 	= 0;
    }

    $ports = $input{port}
        if defined( $input{port} );

    $inout = $input{inout}
        if defined( $input{inout} );

    my $comment     = $portdir;
    $comment        =~ s/^\s*|\s*$//g;

    if ( $comment eq "" )                       { $comment = "Manually added: " . ConfigServer::LookUpIP::iplookup( $ip ) }
    if ( !length $timeout || $timeout < 2 )     { $timeout = 3600 }
    if ( $ports eq "" )                         { $ports = "*" }

    if ( !ConfigServer::CheckIP::checkip( \$ip ) )
    {
        print "[$ip] is not a valid PUBLIC IP/CIDR\n";
        return;
    }

    &clustersend( "TA $ip $perm $ports $inout $timeout $comment" );

    return;
}

sub doclusterignore
{
    my ($ip,$comment) = split (/\s/,$input{argument},2);

    if (!ConfigServer::CheckIP::checkip(\$ip)) {
        print "[$ip] is not a valid PUBLIC IP/CIDR\n";
        return;
    }

    &clustersend("I $ip     $comment");
    return;
}
# end doclusterignore
###############################################################################
# start doclusterirm
sub doclusterirm {
    my ($ip,$comment) = split (/\s/,$input{argument},2);

    if (!ConfigServer::CheckIP::checkip(\$ip)) {
        print "[$ip] is not a valid PUBLIC IP/CIDR\n";
        return;
    }

    &clustersend("IR $ip");
    return;
}
# end doclusterirm
###############################################################################
# start docconfig
sub docconfig {
    my ($name,$value) = split (/\s/,$input{argument},2);
    unless ($config{CLUSTER_CONFIG}) {print "No configuration setting requests allowed\n"; return}
    unless ($name) {print "No configuration setting entered\n"; return}

    &clustersend("C $name $value");
    return;
}
# end docconfig
###############################################################################
# start doclustergrep
sub doclustergrep {
    my $ip = $input{argument};
    if (!ConfigServer::CheckIP::checkip(\$ip)) {
        print "[$ip] is not a valid PUBLIC IP/CIDR\n";
        return;
    }

    &clustersend("G $ip");
    return;
}
# end doclustergrep
###############################################################################
# start docfile
sub docfile {
    my $name = $input{argument};
    unless ($config{CLUSTER_CONFIG}) {print "No configuration setting requests allowed\n"; return}
    unless ($name) {print "No file entered\n"; return}

    if (-e $name) {
        open (my $FH, "<", $name);
        flock ($FH, Fcntl::LOCK_SH( ));
        my @data = <$FH>;
        close @data;

        my ($file, $filedir) = File::Basename::fileparse($name);
        my $send = "FILE $file\n";
        foreach my $line (@data) {$send .= $line}

        &clustersend($send);
    } else {
        print "csf: Error [$name] does not exist\n";
    }
    return;
}
# end docfile
###############################################################################
# start docrestart
sub docrestart {
    &clustersend("RESTART");
    return;
}
# end docrestart
###############################################################################
# start clustersend
sub clustersend {
    my $text = shift;

    my $cipher = Crypt::CBC->new( -key => $config{CLUSTER_KEY}, -cipher => 'Blowfish_PP');
    my $encrypted = $cipher->encrypt($text)."END\n";

    foreach my $cip (split(/\,/,$config{CLUSTER_SENDTO})) {
        my $localaddr = "0.0.0.0";
        if ($config{CLUSTER_LOCALADDR}) {$localaddr = $config{CLUSTER_LOCALADDR}}
        my $sock;
        eval {$sock = IO::Socket::INET->new(PeerAddr => $cip, PeerPort => $config{CLUSTER_PORT}, LocalAddr => $localaddr, Timeout => '10') or print "Cluster error connecting to $cip: $!\n";};
        unless (defined $sock) {
            print "Failed to connect to $cip\n";
        } else {
            my $status = send($sock,$encrypted,0);
            unless ($status) {
                print "Failed for $cip: $status\n";
            } else {
                print "Sent request to $cip";
                use IO::Select;
                my $select = IO::Select->new($sock);
                if ($select->can_read(5)) {
                    my $line;
                    while (<$sock>) {$line .= $_}
                    chomp $line;
                    if ($text =~ /^G /) {
                        print ", reply:\n";
                        print "=" x 80;
                        print $line;
                        print "=" x 80;
                        print "\n";
                    } else {
                        print ", replied: [$line]";
                    }
                } else {
                    print ", no reply";
                }
                print "\n";
            }
            shutdown($sock,2);
        }
    }
    return;
}

sub lfdstart
{
    open (my $FH, ">", "/var/lib/csf/csf.restart") or die "Failed to create csf.restart - $!";
    flock ($FH, Fcntl::LOCK_EX( ));
    close ($FH);
    print "lfd will restart csf within the next $config{LF_PARSE} seconds\n";
    return;
}

sub dostop
{
    my $restart = shift;

    ConfigServer::Logger::loginfo( "Flushing firewall rules$C{end}" );

    # #
    #   Save running firewall before being flushed for a restart;
    #   if restart fails, throw error(), and put back the list
    # #

    rollback_save( )
        if $restart;

    # #
    #   Flush iptable rules; set policies back to 'ACCEPT'
    # #

    ConfigServer::Logger::loginfo( "Flushing iptable rules$C{end}" );

    syscommand( __LINE__, "$config{IPTABLES} $verbose --policy INPUT ACCEPT" );
    syscommand( __LINE__, "$config{IPTABLES} $verbose --policy OUTPUT ACCEPT" );
    syscommand( __LINE__, "$config{IPTABLES} $verbose --policy FORWARD ACCEPT" );
    syscommand( __LINE__, "$config{IPTABLES} $verbose --flush" );
    syscommand( __LINE__, "$config{IPTABLES} $verbose --delete-chain" );

    if ( $config{NAT} )
    {
        syscommand( __LINE__, "$config{IPTABLES} $verbose -t nat --flush" );
        syscommand( __LINE__, "$config{IPTABLES} $verbose -t nat --delete-chain" );
    }

    if ( $config{RAW} )
    {
        syscommand( __LINE__, "$config{IPTABLES} $verbose -t raw --flush" );
        syscommand( __LINE__, "$config{IPTABLES} $verbose -t raw --delete-chain" );
    }

    if ( $config{MANGLE} )
    {
        syscommand( __LINE__, "$config{IPTABLES} $verbose -t mangle --flush" );
        syscommand( __LINE__, "$config{IPTABLES} $verbose -t mangle --delete-chain" );
    }

    if ( $config{IPV6} )
    {
        syscommand( __LINE__, "$config{IP6TABLES} $verbose --policy INPUT ACCEPT" );
        syscommand( __LINE__, "$config{IP6TABLES} $verbose --policy OUTPUT ACCEPT" );
        syscommand( __LINE__, "$config{IP6TABLES} $verbose --policy FORWARD ACCEPT" );
        syscommand( __LINE__, "$config{IP6TABLES} $verbose --flush" );
        syscommand( __LINE__, "$config{IP6TABLES} $verbose --delete-chain" );

        if ( $config{NAT6} )
        {
            syscommand( __LINE__, "$config{IP6TABLES} $verbose -t nat --flush" );
            syscommand( __LINE__, "$config{IP6TABLES} $verbose -t nat --delete-chain" );
        }

        if ( $config{RAW6} )
        {
            syscommand( __LINE__, "$config{IP6TABLES} $verbose -t raw --flush" );
            syscommand( __LINE__, "$config{IP6TABLES} $verbose -t raw --delete-chain" );
        }

        if ( $config{MANGLE6} )
        {
            syscommand( __LINE__, "$config{IP6TABLES} $verbose -t mangle --flush" );
            syscommand( __LINE__, "$config{IP6TABLES} $verbose -t mangle --delete-chain" );
        }
    }

    if ( $config{LF_IPSET} )
    {
        syscommand( __LINE__, "$config{IPSET} flush" );
        syscommand( __LINE__, "$config{IPSET} destroy" );
    }

    if ( $config{TESTING} )
    {
        crontab( "remove" );
    }

    return;

}

sub dostart
{

    # #
    #   Triggered with 'csf -e', enables CSF without calling dostop().
    #   
    #   Save here as well so that error( ) knows csf is starting, prevents
    #   us from having a half built firewall running.
    # #

    rollback_save( )
        if !$rollback{saved};

    if ( ConfigServer::Service::type( ) eq "systemd" )
    {
        my ( $childin, $childout );

        my $cmdpid      = IPC::Open3::open3($childin, $childout, $childout, $config{SYSTEMCTL},"is-active","firewalld");
        my @reply       = <$childout>;

        waitpid ( $cmdpid, 0 );
        chomp @reply;

        if ( $reply[ 0 ] eq "active" or $reply[ 0 ] eq "activating" )
        {
            &error( __LINE__, "*Error* firewalld found to be running. You must stop and disable firewalld when using csf" );
            exit 1;
        }
    }

    if ( $config{TESTING} )
    {
        &crontab( "add" );
    }
    else
    {
        &crontab( "remove" );
    }

    if ( -e "/etc/csf/csf.error" )
    {
        unlink ( "/etc/csf/csf.error" );
    }

    getethdev( );
    &modprobe;

    $noowner = 0;
    if ( $config{VPS} and $config{SMTP_BLOCK} )
    {
        my ( $childin, $childout );

        my $cmdpid = IPC::Open3::open3(
            $childin,
            $childout,
            $childout,
            $config{IPTABLES},
            split( ' ', $config{IPTABLESWAIT} ),
            qw( -I OUTPUT -p tcp --dport 9999 -m owner --uid-owner 0 -j ),
            $accept
        );

        my @ipdata = <$childout>;

        waitpid ( $cmdpid, 0 );
        chomp @ipdata;

        if ( $ipdata[ 0 ] =~ /# Warning: iptables-legacy tables present/ )
        {
            shift @ipdata;
        }
    
        if ( $ipdata[ 0 ] =~ /^iptables/ )
        {
            $warning                .= "*WARNING* Cannot use SMTP_BLOCK on this VPS as the Monolithic kernel does not support the iptables module ipt_owner/xt_owner - SMTP_BLOCK disabled\n";
            $config{SMTP_BLOCK}     = 0;
            $noowner                = 1;
        }
        else
        {
            syscommand( __LINE__, "$config{IPTABLES} $config{IPTABLESWAIT} -D OUTPUT -p tcp --dport 9999 -m owner --uid-owner 0 -j $accept", 0 );
        }
    }

    # #
    #	Define › csfpre/post › Defaults
    # #

    my $path        = "PATH=\$PATH:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin";
    my @csfpre      = ();
    my @csfpost     = ();

    # #
    #	Define › csfpre/post › Scripts
    #	
    #	All possible pre/post script paths (if exists)
    # #

    push @csfpre,   "/usr/local/csf/bin/csfpre.sh"      if -e "/usr/local/csf/bin/csfpre.sh";
    push @csfpre,   "/etc/csf/csfpre.sh"                if -e "/etc/csf/csfpre.sh";
    push @csfpost,  "/usr/local/csf/bin/csfpost.sh"     if -e "/usr/local/csf/bin/csfpost.sh";
    push @csfpost,  "/etc/csf/csfpost.sh"               if -e "/etc/csf/csfpost.sh";

    # #
    #	CSFpre › Sanitize and Execute
    #	
    #	csfpre      Init rules BEFORE csf adds its own rulesets
    #	csfpost     Init rules AFTER csf adds its own rulesets
    #	
    #   For each csfpre script found in @csfpre:
    #       › Set exec (chmod 0700)
    #       › Read contents and verify it starts with valid shebang(#!/bin/bash).
    #           If missing; rewrite file + add one.
    #       › Clean each line using $cleanreg before writing it back
    #       › Execute the script using syscommand() in a clean PATH
    #	
    #	@notes      original logic only supported a single csfpre using if/else exists
    #                   csfpre
    #                       /usr/local/csf/bin/csfpre.sh    OR
    #                       /etc/csf/csfpre.sh
    #                   csfpost
    #                       /usr/local/csf/bin/csfpost.sh   OR
    #                   /etc/csf/csfpost.sh
    #               updated logic supports both csfpre locations
    # #

    foreach my $pre ( @csfpre )
    {
        chmod( 0700, $pre );

        my @conf = ConfigServer::Slurp::slurp( $pre );
        if ( $conf[0] !~ /^\#\!/ )
        {
            open( my $CONF, ">", $pre );
            flock( $CONF, Fcntl::LOCK_EX( ) );
            print $CONF "#!/bin/bash\n";
            
            foreach my $line ( @conf )
            {
                $line =~ s/$cleanreg//g;
                print $CONF "$line\n";
            }
            close( $CONF );
        }

        ConfigServer::Logger::loginfo( "Initializing $C{bluel}csfpre$C{greym} script $C{bluel}${pre}$C{end}" );
        &syscommand( __LINE__, [ "/bin/sh", "-c", "$path ; $pre" ] );
    }

    if ($config{WATCH_MODE})
    {
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N LOGACCEPT");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOGACCEPT -j ACCEPT");
        if ($config{IPV6})
        {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N LOGACCEPT");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOGACCEPT -j ACCEPT");
        }
    }

    foreach my $name (keys %blocklists)
    {
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N $name");
        if ($config{IPV6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N $name");
        }
    }

    if ($config{CC_ALLOW_FILTER}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N CC_ALLOWF")}
    if ($config{CC_ALLOW_PORTS}) {
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N CC_ALLOWP");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N CC_ALLOWPORTS");
    }
    if ($config{CC_DENY_PORTS}) {
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N CC_DENYP");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N CC_DENYPORTS");
    }
    if ($config{CC_ALLOW}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N CC_ALLOW")}
    if ($config{CC_DENY}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N CC_DENY")}
    if (scalar(keys %blocklists) > 0 and $config{DROP_IP_LOGGING}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N BLOCKDROP")}
    if (($config{CC_DENY} or $config{CC_ALLOW_FILTER}) and $config{DROP_IP_LOGGING}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N CCDROP")}
    if ($config{IPV6}) {
        if ($config{CC_ALLOW_FILTER}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N CC_ALLOWF")}
        if ($config{CC_ALLOW_PORTS}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N CC_ALLOWP");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N CC_ALLOWPORTS");
        }
        if ($config{CC_DENY_PORTS}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N CC_DENYP");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N CC_DENYPORTS");
        }
        if ($config{CC_ALLOW}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N CC_ALLOW")}
        if ($config{CC_DENY}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N CC_DENY")}
        if (scalar(keys %blocklists) > 0 and $config{DROP_IP_LOGGING}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N BLOCKDROP")}
        if (($config{CC_DENY} or $config{CC_ALLOW_FILTER}) and $config{DROP_IP_LOGGING}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N CCDROP")}
    }

    if ($config{GLOBAL_ALLOW}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N GALLOWIN")}
    if ($config{GLOBAL_ALLOW}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N GALLOWOUT")}
    if ($config{GLOBAL_DENY}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N GDENYIN")}
    if ($config{GLOBAL_DENY}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N GDENYOUT")}
    if ($config{DYNDNS}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N ALLOWDYNIN")}
    if ($config{DYNDNS}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N ALLOWDYNOUT")}
    if ($config{GLOBAL_DYNDNS}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N GDYNIN")}
    if ($config{GLOBAL_DYNDNS}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N GDYNOUT")}
    if ($config{SYNFLOOD}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N SYNFLOOD")}
    if ($config{PORTFLOOD}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N PORTFLOOD")}
    if ($config{CONNLIMIT}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N CONNLIMIT")}
    if ($config{UDPFLOOD}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N UDPFLOOD")}
    if ($config{IPV6}) {
        if ($config{GLOBAL_ALLOW}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N GALLOWIN")}
        if ($config{GLOBAL_ALLOW}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N GALLOWOUT")}
        if ($config{GLOBAL_DENY}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N GDENYIN")}
        if ($config{GLOBAL_DENY}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N GDENYOUT")}
        if ($config{DYNDNS}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N ALLOWDYNIN")}
        if ($config{DYNDNS}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N ALLOWDYNOUT")}
        if ($config{GLOBAL_DYNDNS}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N GDYNIN")}
        if ($config{GLOBAL_DYNDNS}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N GDYNOUT")}
        if ($config{SYNFLOOD}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N SYNFLOOD")}
        if ($config{PORTFLOOD6}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N PORTFLOOD")}
        if ($config{CONNLIMIT6}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N CONNLIMIT")}
        if ($config{UDPFLOOD}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N UDPFLOOD")}
    }

    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N LOGDROPIN");
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N LOGDROPOUT");
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N DENYIN");
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N DENYOUT");
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N ALLOWIN");
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N ALLOWOUT");
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N LOCALINPUT");
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N LOCALOUTPUT");
    if ($config{IPV6}) {
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N LOGDROPIN");
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N LOGDROPOUT");
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N DENYIN");
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N DENYOUT");
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N ALLOWIN");
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N ALLOWOUT");
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N LOCALINPUT");
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N LOCALOUTPUT");
    }

    if ($config{DROP_LOGGING}) {
        my $dports;
        if ($config{DROP_ONLYRES}) {$dports = "--dport 0:1023"}
        $config{DROP_NOLOG} =~ s/\s//g;
        if ($config{DROP_NOLOG} ne "") {
            if ($config{FASTSTART}) {$faststart = 1}
            foreach my $port (split(/\,/,$config{DROP_NOLOG})) {
                if ($port eq "") {next}
                if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid DROP_NOLOG port [$port]")}
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPIN -p tcp --dport $port -j $config{DROP}");
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPIN -p udp --dport $port -j $config{DROP}");
                if ($config{IPV6}) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPIN -p tcp --dport $port -j $config{DROP}");
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPIN -p udp --dport $port -j $config{DROP}");
                }
            }
            if ($config{FASTSTART}) {&faststart("DROP no logging")}
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPIN -p tcp $dports -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *TCP_IN Blocked* '");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPOUT -p tcp --syn -m limit --limit 30/m --limit-burst 5 -j $logouttarget 'Firewall: *TCP_OUT Blocked* '");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPIN -p udp $dports -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *UDP_IN Blocked* '");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPOUT -p udp -m limit --limit 30/m --limit-burst 5 -j $logouttarget 'Firewall: *UDP_OUT Blocked* '");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPIN -p icmp -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *ICMP_IN Blocked* '");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPOUT -p icmp -m limit --limit 30/m --limit-burst 5 -j $logouttarget 'Firewall: *ICMP_OUT Blocked* '");
        if ($config{IPV6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPIN -p tcp $dports -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *TCP6IN Blocked* '");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPOUT -p tcp --syn -m limit --limit 30/m --limit-burst 5 -j $logouttarget 'Firewall: *TCP6OUT Blocked* '");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPIN -p udp $dports -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *UDP6IN Blocked* '");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPOUT -p udp -m limit --limit 30/m --limit-burst 5 -j $logouttarget 'Firewall: *UDP6OUT Blocked* '");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPIN -p icmpv6 -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *ICMP6IN Blocked* '");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPOUT -p icmpv6 -m limit --limit 30/m --limit-burst 5 -j $logouttarget 'Firewall: *ICMP6OUT Blocked* '");
        }
        if (scalar(keys %blocklists) > 0 and $config{DROP_IP_LOGGING}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A BLOCKDROP -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *BLOCK_LIST* '");}
        if (($config{CC_DENY} or $config{CC_ALLOW_FILTER}) and $config{DROP_IP_LOGGING}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CCDROP -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *CC_DENY* '");}
        if ($config{PORTFLOOD}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A PORTFLOOD -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *Port Flood* '");}
        if ($config{IPV6}) {
            if (scalar(keys %blocklists) > 0 and $config{DROP_IP_LOGGING}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A BLOCKDROP -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *BLOCK_LIST* '");}
            if (($config{CC_DENY} or $config{CC_ALLOW_FILTER}) and $config{DROP_IP_LOGGING}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CCDROP -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *CC_DENY* '");}
            if ($config{PORTFLOOD6}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A PORTFLOOD -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *Port Flood* '");}
        }
    }

    if (scalar(keys %blocklists) > 0 and $config{DROP_IP_LOGGING}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A BLOCKDROP -j $config{DROP}");}
    if (($config{CC_DENY} or $config{CC_ALLOW_FILTER}) and $config{DROP_IP_LOGGING}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CCDROP -j $config{DROP}");}
    if ($config{IPV6}) {
        if (scalar(keys %blocklists) > 0 and $config{DROP_IP_LOGGING}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A BLOCKDROP -j $config{DROP}");}
        if (($config{CC_DENY} or $config{CC_ALLOW_FILTER}) and $config{DROP_IP_LOGGING}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CCDROP -j $config{DROP}");}
    }

    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPIN -j $config{DROP}");
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPOUT -j $config{DROP_OUT}");
    if ($config{IPV6}) {
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPIN -j $config{DROP}");
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOGDROPOUT -j $config{DROP_OUT}");
    }

    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOCALOUTPUT $ethdevout -j DENYOUT");
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $ethdevin -j DENYIN");
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I LOCALOUTPUT $ethdevout -j ALLOWOUT");
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I LOCALINPUT $ethdevin -j ALLOWIN");
    if ($config{IPV6}) {
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOCALOUTPUT $ethdevout -j DENYOUT");
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $ethdevin -j DENYIN");
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I LOCALOUTPUT $ethdevout -j ALLOWOUT");
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I LOCALINPUT $ethdevin -j ALLOWIN");
    }

    if ($config{MESSENGER}) {
        if ($config{LF_IPSET}) {
            &ipsetcreate("MESSENGER");
            if ($config{MESSENGER6}) {&ipsetcreate("MESSENGER_6")}
            &domessenger("-m set --match-set MESSENGER src","A")
        }
    }

    &dopacketfilters;
    &doportfilters;

    my $skipin      = 1;
    my $skipout     = 1;
    my $skipin6     = 1;
    my $skipout6    = 1;
    my $dropout     = $config{DROP_OUT};

    if ( $config{DROP_OUT_LOGGING} )
    {
        $dropout = "LOGDROPOUT";
    }

    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I INPUT  -i lo -j $accept");
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT -o lo -j $accept");
    unless ($config{LF_SPI}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout -j $accept")}
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout -j $dropout");
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -j LOGDROPIN");
    if ($config{IPV6}) {
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I INPUT  -i lo -j $accept");
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT -o lo -j $accept");
        unless ($config{IPV6_SPI}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $eth6devout -j $accept")}
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $eth6devout -j $dropout");
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INPUT $eth6devin -j LOGDROPIN");
    }

    if ($config{SMTP_BLOCK}) {
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N SMTPOUTPUT");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT -j SMTPOUTPUT");
        if ($config{IPV6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N SMTPOUTPUT");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT -j SMTPOUTPUT");
        }
        if ($config{FASTSTART}) {$faststart = 1}
        my $dropout = $config{DROP_OUT};
        if ($config{DROP_OUT_LOGGING}) {$dropout = "LOGDROPOUT"}
        $config{SMTP_PORTS} =~ s/\s//g;
        if ($config{SMTP_PORTS} ne "") {
            unless ($config{SMTP_REDIRECT}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I SMTPOUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -j $dropout",1)}
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I SMTPOUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -m owner --uid-owner 0 -j $accept",1);
            if ($config{IPV6}) {
                unless ($config{SMTP_REDIRECT}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I SMTPOUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -j $dropout",1)}
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I SMTPOUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -m owner --uid-owner 0 -j $accept",1);
            }
            foreach my $item (split(/\,/,$config{SMTP_ALLOWUSER})) {
                $item =~ s/\s//g;
                my $uid = (getpwnam($item))[2];
                if ($uid) {
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I SMTPOUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -m owner --uid-owner $uid -j $accept",1);
                    if ($config{IPV6}) {
                        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I SMTPOUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -m owner --uid-owner $uid -j $accept",1);
                    }
                }
            }
            foreach my $item (split(/\,/,$config{SMTP_ALLOWGROUP})) {
                $item =~ s/\s//g;
                my $gid = (getgrnam($item))[2];
                if ($gid) {
                    syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I SMTPOUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -m owner --gid-owner $gid -j $accept",1);
                    if ($config{IPV6}) {
                        syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I SMTPOUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -m owner --gid-owner $gid -j $accept",1);
                    }
                }
            }
            if ($config{SMTP_ALLOWLOCAL}) {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I SMTPOUTPUT -o lo -p tcp -m multiport --dports $config{SMTP_PORTS} -j $accept",1);
                if ($config{IPV6}) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I SMTPOUTPUT -o lo -p tcp -m multiport --dports $config{SMTP_PORTS} -j $accept",1);
                }
            }
            if ($config{SMTP_REDIRECT}) {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -I OUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -j REDIRECT",1);
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -I OUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -m owner --uid-owner 0 -j RETURN",1);
                if ($config{IPV6} and $config{SMTP_REDIRECT6}) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t nat -I OUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -j REDIRECT",1);
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t nat -I OUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -m owner --uid-owner 0 -j RETURN",1);
                }
                foreach my $item (split(/\,/,$config{SMTP_ALLOWUSER})) {
                    $item =~ s/\s//g;
                    my $uid = (getpwnam($item))[2];
                    if ($uid) {
                        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -I OUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -m owner --uid-owner $uid -j RETURN",1);
                        if ($config{IPV6} and $config{SMTP_REDIRECT6}) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t nat -I OUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -m owner --uid-owner $uid -j RETURN",1);
                        }
                    }
                }
                foreach my $item (split(/\,/,$config{SMTP_ALLOWGROUP})) {
                    $item =~ s/\s//g;
                    my $gid = (getgrnam($item))[2];
                    if ($gid) {
                        syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -I OUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -m owner --gid-owner $gid -j RETURN",1);
                        if ($config{IPV6} and $config{SMTP_REDIRECT6}) {
                            syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t nat -I OUTPUT -p tcp -m multiport --dports $config{SMTP_PORTS} -m owner --gid-owner $gid -j RETURN",1);
                        }
                    }
                }
                if ($config{SMTP_ALLOWLOCAL}) {
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -I OUTPUT -o lo -p tcp -m multiport --dports $config{SMTP_PORTS} -j RETURN",1);
                    if ($config{IPV6} and $config{SMTP_REDIRECT6}) {
                        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t nat -I OUTPUT -o lo -p tcp -m multiport --dports $config{SMTP_PORTS} -j RETURN",1);
                    }
                }
            }
        }
        if ($config{FASTSTART}) {&faststart("SMTP Block")}
    }

    if ($config{FASTSTART}) {$faststart = 1}
    unless ($config{DNS_STRICT})
    {
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -p udp --sport 53 -j $accept");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -p tcp --sport 53 -j $accept");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -p udp --dport 53 -j $accept");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -p tcp --dport 53 -j $accept");
        if ($config{IPV6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $eth6devout -p udp --sport 53 -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $eth6devout -p tcp --sport 53 -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $eth6devout -p udp --dport 53 -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $eth6devout -p tcp --dport 53 -j $accept");
        }
    }

    unless ($config{DNS_STRICT_NS})
    {
        foreach my $line (ConfigServer::Slurp::slurp("/etc/resolv.conf"))
        {
            $line =~ s/$cleanreg//g;
            if ($line =~ /^(\s|\#|$)/) {next}
            if ($line =~ /^nameserver\s+($ipv4reg)/) {
                my $ip = $1;
                unless ($ips{$ip} or $ipscidr->find($ip)) {
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -s $ip -p udp --sport 53 -j $accept");
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -s $ip -p tcp --sport 53 -j $accept");
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -s $ip -p udp --dport 53 -j $accept");
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -s $ip -p tcp --dport 53 -j $accept");
                    $skipin += 4;
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -d $ip -p udp --sport 53 -j $accept");
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -d $ip -p tcp --sport 53 -j $accept");
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -d $ip -p udp --dport 53 -j $accept");
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -d $ip -p tcp --dport 53 -j $accept");
                    $skipout += 4;
                }
            }
            if ($line =~ /^nameserver\s+($ipv6reg)/) {
                my $ip = $1;
                unless ($ips{$ip} or $ipscidr6->find($ip)) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -s $ip -p udp --sport 53 -j $accept");
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -s $ip -p tcp --sport 53 -j $accept");
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -s $ip -p udp --dport 53 -j $accept");
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -s $ip -p tcp --dport 53 -j $accept");
                    $skipin6 += 4;
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -d $ip -p udp --sport 53 -j $accept");
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -d $ip -p tcp --sport 53 -j $accept");
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -d $ip -p udp --dport 53 -j $accept");
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -d $ip -p tcp --dport 53 -j $accept");
                    $skipout6 += 4;
                }
            }
        }
    }

    if ($config{FASTSTART})
    {
        &faststart("DNS")
    }

    if ($config{MESSENGER})
    {
        $skipin += 2;
        $skipout += 2;
        if ($config{MESSENGER_HTTPS_IN})
        {
            $skipin += 1;
            $skipout += 1;
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -p tcp --dport $config{MESSENGER_HTTPS} -m limit --limit $config{MESSENGER_RATE} --limit-burst $config{MESSENGER_BURST} -j $accept");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -p tcp --sport $config{MESSENGER_HTTPS} -m limit --limit $config{MESSENGER_RATE} --limit-burst $config{MESSENGER_BURST} -j $accept");
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -p tcp --dport $config{MESSENGER_HTML} -m limit --limit $config{MESSENGER_RATE} --limit-burst $config{MESSENGER_BURST} -j $accept");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -p tcp --dport $config{MESSENGER_TEXT} -m limit --limit $config{MESSENGER_RATE} --limit-burst $config{MESSENGER_BURST} -j $accept");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -p tcp --sport $config{MESSENGER_HTML} -m limit --limit $config{MESSENGER_RATE} --limit-burst $config{MESSENGER_BURST} -j $accept");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -p tcp --sport $config{MESSENGER_TEXT} -m limit --limit $config{MESSENGER_RATE} --limit-burst $config{MESSENGER_BURST} -j $accept");
        if ($config{MESSENGER6})
        {
            $skipin6 += 2;
            $skipout6 += 2;
            if ($config{MESSENGER_HTTPS_IN})
            {
                $skipin6 += 1;
                $skipout6 += 1;
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -p tcp --dport $config{MESSENGER_HTTPS} -m limit --limit $config{MESSENGER_RATE} --limit-burst $config{MESSENGER_BURST} -j $accept");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -p tcp --sport $config{MESSENGER_HTTPS} -m limit --limit $config{MESSENGER_RATE} --limit-burst $config{MESSENGER_BURST} -j $accept");
            }
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -p tcp --dport $config{MESSENGER_HTML} -m limit --limit $config{MESSENGER_RATE} --limit-burst $config{MESSENGER_BURST} -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -p tcp --dport $config{MESSENGER_TEXT} -m limit --limit $config{MESSENGER_RATE} --limit-burst $config{MESSENGER_BURST} -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -p tcp --sport $config{MESSENGER_HTML} -m limit --limit $config{MESSENGER_RATE} --limit-burst $config{MESSENGER_BURST} -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -p tcp --sport $config{MESSENGER_TEXT} -m limit --limit $config{MESSENGER_RATE} --limit-burst $config{MESSENGER_BURST} -j $accept");
        }
    }

    if ( $config{DOCKER} )
    {
        ConfigServer::Logger::loginfo( "Docker integration enabled$C{end}" );

        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N DOCKER");
        if ($config{NAT})
        {
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -N DOCKER");
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -A POSTROUTING -s $config{DOCKER_NETWORK4} ! -o $config{DOCKER_DEVICE} -j MASQUERADE");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A FORWARD -o $config{DOCKER_DEVICE} $statemodule RELATED,ESTABLISHED -j ACCEPT");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A FORWARD -i $config{DOCKER_DEVICE} ! -o $config{DOCKER_DEVICE} -j ACCEPT");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A FORWARD -i $config{DOCKER_DEVICE} -o $config{DOCKER_DEVICE} -j ACCEPT");
        if ($config{IPV6} and $config{NAT6} and $config{DOCKER_NETWORK6} ne "")
        {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N DOCKER");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t nat -A POSTROUTING -s $config{DOCKER_NETWORK6} ! -o $config{DOCKER_DEVICE} -j MASQUERADE");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A FORWARD -o $config{DOCKER_DEVICE} $statemodule RELATED,ESTABLISHED -j ACCEPT");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A FORWARD -i $config{DOCKER_DEVICE} ! -o $config{DOCKER_DEVICE} -j ACCEPT");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A FORWARD -i $config{DOCKER_DEVICE} -o $config{DOCKER_DEVICE} -j ACCEPT");
        }
    }
    else
    {
        ConfigServer::Logger::loginfo( "Docker integration disabled; skipping.$C{end}" );
    }

    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $skipout $ethdevout -j LOCALOUTPUT");
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I INPUT $skipin $ethdevin -j LOCALINPUT");
    if ($config{IPV6})
    {
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $skipout6 $eth6devout -j LOCALOUTPUT");
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I INPUT $skipin6 $eth6devin -j LOCALINPUT");
    }

    $config{ETH_DEVICE_SKIP} =~ s/\s//g;
    if ($config{ETH_DEVICE_SKIP} ne "")
    {
        foreach my $device (split(/\,/,$config{ETH_DEVICE_SKIP}))
        {
            if ($ifaces{$device})
            {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I INPUT  -i $device -j $accept");
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT -o $device -j $accept");
                if ($config{IPV6})
                {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I INPUT  -i $device -j $accept");
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT -o $device -j $accept");
                }
            }
            else
            {
                $warning .= "*WARNING* ETH_DEVICE_SKIP device [$device] not listed in ip/ifconfig\n";
            }
        }
    }

    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose --policy INPUT   DROP",1);
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose --policy OUTPUT  DROP",1);
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose --policy FORWARD DROP",1);
    if ($config{IPV6})
    {
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose --policy INPUT   DROP",1);
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose --policy OUTPUT  DROP",1);
        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose --policy FORWARD DROP",1);
    }

    # #
    #	CSFpost › Sanitize and Execute
    #	
    #	csfpre		Initialize rules BEFORE csf adds its own rulesets
    #	csfpost		Initialize rules AFTER csf adds its own rulesets
    #	
    #   For each csfpost script found in @csfpost:
    #       › Ensure executable (chmod 0700)
    #       › Read contents and verify it starts with  valid shebang(#!/bin/bash).
    #			If missing; rewrite file + add one.
    #       › Clean each line using $cleanreg before writing it back
    #       › Execute the script using syscommand() in a clean PATH
    #	
    #	@notes		original logic only supported a single csfpost using if/else exists
    #					csfpre
    #						/usr/local/csf/bin/csfpre.sh		OR
    #						/etc/csf/csfpre.sh
    #					csfpost
    #						/usr/local/csf/bin/csfpost.sh		OR
    #						/etc/csf/csfpost.sh
    #				updated logic supports both csfpost locations
    # #

    foreach my $post ( @csfpost )
    {
        chmod( 0700, $post );

        my @conf = ConfigServer::Slurp::slurp( $post );
        if ($conf[0] !~ /^\#\!/)
        {
            open( my $CONF, ">", $post );
            flock( $CONF, Fcntl::LOCK_EX( ) );
            print $CONF "#!/bin/bash\n";

            foreach my $line ( @conf )
            {
                $line =~ s/$cleanreg//g;
                print $CONF "$line\n";
            }
            close( $CONF );
        }

        ConfigServer::Logger::loginfo( "Initializing $C{bluel}csfpost$C{greym} script $C{bluel}${post}$C{end}" );
        &syscommand( __LINE__, [ "/bin/sh", "-c", "$path ; $post" ] );
    }

    # #
    #	Give user warning at restart about default username and password
    # #

    if ( $config{UI} )
    {
        ConfigServer::Logger::loginfo( "Checking config file for valid username and password$C{end}" );
        
        if ( $config{UI_USER} eq "" or $config{UI_USER} eq "username" )
        {
            ConfigServer::Logger::logfail( "Cannot enable CSF web interface. Setting $C{redl}UI_USER$C{greym} has default value $C{redl}'username'$C{end}" );
            ConfigServer::Logger::loglabel( "You MUST change the default value." );
            $config{UI} = 0;
        }
        elsif ( $config{UI_PASS} eq "" or $config{UI_PASS} eq "password" )
        {
            ConfigServer::Logger::logfail( "Cannot enable CSF web interface. Setting $C{redl}UI_PASS$C{greym} has default value $C{redl}'password'$C{end}" );
            ConfigServer::Logger::loglabel( "You MUST change the default value." );
            $config{UI} = 0;
        }
        else
        {
            ConfigServer::Logger::logpass( "$C{greend}CSF web interface running on port$C{greym} $C{greenl}$config{UI_PORT}$C{end}" );
        }
    }
    else
    {
        ConfigServer::Logger::loginfo( "CSF web interface disabled; skipping.$C{end}" );
    }

    if ( $config{VPS} )
    {
        open (my $FH, "<", "/proc/sys/kernel/osrelease");
        flock ($FH, Fcntl::LOCK_SH( ));
        my @data = <$FH>;
        close ($FH);
        chomp @data;

        if ($data[0] =~ /^(\d+)\.(\d+)\.(\d+)/)
        {
            my $maj = $1;
            my $mid = $2;
            my $min = $3;
    
            if (($maj > 2) or (($maj > 1) and ($mid > 5) and ($min > 26)))
            {
            }
            else
            {
                my $status = 0;
                if (-e "/etc/pure-ftpd.conf") {
                    my @conf = ConfigServer::Slurp::slurp("/etc/pure-ftpd.conf");
                    if (my @ls = grep {$_ =~ /^PassivePortRange\s+(\d+)\s+(\d+)/} @conf) {
                        if ($ls[0] =~ /^PassivePortRange\s+(\d+)\s+(\d+)/) {
                            if ($config{TCP_IN} !~ /\b$1:$2\b/) {$status = 1}
                        }
                    } else {$status = 1}
                    if ($status) {$warning .= "*WARNING* Since the Virtuozzo VPS iptables ip_conntrack_ftp kernel module is currently broken you have to open a PASV port hole in iptables for incoming FTP connections to work correctly. See the csf readme.txt under 'A note about FTP Connection Issues' on how to do this if you have not already done so.\n"}
                }
                elsif (-e "/etc/proftpd.conf")
                {
                    my @conf = ConfigServer::Slurp::slurp("/etc/proftpd.conf");
                    if (my @ls = grep {$_ =~ /^PassivePorts\s+(\d+)\s+(\d+)/} @conf)
                    {
                        if ($ls[0] =~ /^PassivePorts\s+(\d+)\s+(\d+)/)
                        {
                            if ($config{TCP_IN} !~ /\b$1:$2\b/) {$status = 1}
                        }
                    }
                    else
                    {
                        $status = 1
                    }

                    if ($status)
                    {
                        $warning .= "*WARNING* Since the Virtuozzo VPS iptables ip_conntrack_ftp kernel module is currently broken you have to open a PASV port hole in iptables for incoming FTP connections to work correctly. See the csf readme.txt under 'A note about FTP Connection Issues' on how to do this if you have not already done so.\n"
                    }
                }
            }
        }
    }

    # #
    #   Restart successful; saved firewall no longer needed
    # #

    %rollback = ( );

    license_verify_background();
    return;
}

sub doadd
{
    my ($ip,$comment) = split (/\s/,$input{argument},2);
    my $checkip = ConfigServer::CheckIP::checkip(\$ip);

    getethdev( );

    if ($ips{$ip} or $ipscidr->find($ip) or $ipscidr6->find($ip)) {
        print "add failed: $ip is one of this servers addresses!\n";
        return;
    }

    if ($checkip == 6 and !$config{IPV6}) {
        print "add failed: [$ip] is valid IPv6 but IPV6 is not enabled in csf.conf\n";
        return;
    }

    if (!$checkip and !(($ip =~ /:|\|/) and ($ip =~ /=/))) {
        print "add failed: [$ip] is not a valid PUBLIC IP/CIDR\n";
        return;
    }

    my $hit;
    my @deny = ConfigServer::Slurp::slurp("/etc/csf/csf.deny");
    foreach my $line (@deny) {
        $line =~ s/$cleanreg//g;
        if ($line eq "") {next}
        if ($line =~ /^\s*\#|Include/) {next}
        my ($ipd,$commentd) = split (/\s/,$line,2);
        ConfigServer::CheckIP::checkip(\$ipd);
        if ($ipd eq $ip) {
            $hit = 1;
            last;
        }
    }
    if ( $hit ) {
        print "Removing $ip from csf.deny...\n";
        $input{argument} = $ip;
        &dokill;
    }

    my $allowmatches;
    my @allow = ConfigServer::Slurp::slurp("/etc/csf/csf.allow");
    foreach my $line (@allow) {
        if ($line =~ /^Include\s*(.*)$/) {
            my @incfile = ConfigServer::Slurp::slurp($1);
            push @allow,@incfile;
        }
    }
    foreach my $line (@allow) {
        $line =~ s/$cleanreg//g;
        if ($line eq "") {next}
        if ($line =~ /^\s*\#|Include/) {next}
        my ($ipd,$commentd) = split (/\s/,$line,2);
        ConfigServer::CheckIP::checkip(\$ipd);
        if ($ipd eq $ip) {
            $allowmatches = 1;
            last;
        }
    }

    my $ipstring = quotemeta($ip);
    sysopen (my $ALLOW, "/etc/csf/csf.allow", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( )) or &error(__LINE__,"Could not open /etc/csf/csf.allow: $!");
    flock ($ALLOW, Fcntl::LOCK_EX( )) or &error(__LINE__,"Could not lock /etc/csf/csf.allow: $!");
    my $text = join("", <$ALLOW>);
    @allow = split(/$slurpreg/,$text);
    chomp @allow;
    unless ($allowmatches) {
        if ( $comment eq "" ) {$comment = "Manually allowed: " . ConfigServer::LookUpIP::iplookup($ip)}
        print $ALLOW "$ip \# $comment - ".localtime(time)."\n";
        if ($config{TESTING}) {
            print "Adding $ip to csf.allow only while in TESTING mode (not iptables ACCEPT)\n";
        } else {
            print "Adding $ip to csf.allow and iptables ACCEPT...\n";
            &linefilter($ip, "allow");
        }
    } else {
        print "add failed: $ip is in already in the allow file /etc/csf/csf.allow\n";
    }
    close ($ALLOW) or &error(__LINE__,"Could not close /etc/csf/csf.allow: $!");
    return;
}


sub dodeny
{
    my ($ip,$comment) 	= split (/\s/,$input{argument},2);
    my $checkip 		= ConfigServer::CheckIP::checkip(\$ip);

    getethdev( );

    if ($ips{$ip} or $ipscidr->find($ip) or $ipscidr6->find($ip))
    {
        print "deny failed: [$ip] is one of this servers addresses!\n";
        return;
    }

    if ($checkip == 6 and !$config{IPV6}) {
        print "deny failed: [$ip] is valid IPv6 but IPV6 is not enabled in csf.conf\n";
        return;
    }

    if (!$checkip and !(($ip =~ /:|\|/) and ($ip =~ /=/))) {
        print "deny failed: [$ip] is not a valid PUBLIC IP/CIDR\n";
        return;
    }

    my @allow = ConfigServer::Slurp::slurp("/etc/csf/csf.allow");
    foreach my $line ( @allow )
    {
        if ( $line =~ /^Include\s*(.*)$/ )
        {
            my @incfile = ConfigServer::Slurp::slurp( $1 );
            push @allow,@incfile;
        }
    }

    foreach my $line (@allow) {
        $line =~ s/$cleanreg//g;
        if ($line eq "") {next}
        if ($line =~ /^\s*\#|Include/) {next}
        my ($ipd,$commentd) = split (/\s/,$line,2);
        ConfigServer::CheckIP::checkip(\$ipd);
        if ($ipd eq $ip) {
            print "deny failed: $ip is in the allow file /etc/csf/csf.allow\n";
            return;
        }
        elsif ($ipd =~ /(.*\/\d+)/) {
            my $cidrhit = $1;
            if (ConfigServer::CheckIP::checkip(\$cidrhit)) {
                my $cidr = Net::CIDR::Lite->new;
                eval {local $SIG{__DIE__} = undef; $cidr->add($cidrhit)};
                if ($cidr->find($ip)) {
                    print "deny failed: $ip is in the allow file /etc/csf/csf.allow\n";
                    return;
                }
            }
        }
    }

    my @ignore = ConfigServer::Slurp::slurp("/etc/csf/csf.ignore");
    foreach my $line (@ignore) {
        if ($line =~ /^Include\s*(.*)$/) {
            my @incfile = ConfigServer::Slurp::slurp($1);
            push @ignore,@incfile;
        }
    }

    foreach my $line (@ignore) {
        $line =~ s/$cleanreg//g;
        if ($line eq "") {next}
        if ($line =~ /^\s*\#|Include/) {next}
        my ($ipd,$commentd) = split (/\s/,$line,2);
        ConfigServer::CheckIP::checkip(\$ipd);
        if ($ipd eq $ip) {
            print "deny failed: $ip is in the ignore file /etc/csf/csf.ignore\n";
            return;
        }
        elsif ($ipd =~ /(.*\/\d+)/) {
            my $cidrhit = $1;
            if (ConfigServer::CheckIP::checkip(\$cidrhit)) {
                my $cidr = Net::CIDR::Lite->new;
                eval {local $SIG{__DIE__} = undef; $cidr->add($cidrhit)};
                if ($cidr->find($ip)) {
                    print "deny failed: $ip is in the ignore file /etc/csf/csf.ignore\n";
                    return;
                }
            }
        }
    }

    my $denymatches;
    my @deny = ConfigServer::Slurp::slurp("/etc/csf/csf.deny");
    foreach my $line (@deny)
    {
        if ($line =~ /^Include\s*(.*)$/)
        {
            my @incfile = ConfigServer::Slurp::slurp($1);
            push @deny,@incfile;
        }
    }

    foreach my $line (@deny)
    {
        $line =~ s/$cleanreg//g;
        if ($line eq "") {next}
        if ($line =~ /^\s*\#|Include/) {next}
        my ($ipd,$commentd) = split (/\s/,$line,2);
        ConfigServer::CheckIP::checkip(\$ipd);
        if ($ipd eq $ip)
        {
            $denymatches = 1;
            last;
        }
    }

    sysopen (my $DENY, "/etc/csf/csf.deny", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( )) or &error(__LINE__,"Could not open /etc/csf/csf.deny: $!");
    flock ($DENY, Fcntl::LOCK_EX( )) or &error(__LINE__,"Could not lock /etc/csf/csf.deny: $!");
    my $text = join("", <$DENY>);
    @deny = split(/$slurpreg/,$text);
    chomp @deny;
    if ($config{LF_REPEATBLOCK} and $denymatches < $config{LF_REPEATBLOCK}) {$denymatches = 0}
    if ($denymatches == 0) {
        my $ipcount;
        my @denyips;
        foreach my $line (@deny) {
            $line =~ s/$cleanreg//g;
            if ($line eq "") {next}
            if ($line =~ /^\s*\#|Include/) {next}
            if ($line =~ /do not delete/i) {next}
            my ($ipd,$commentd) = split (/\s/,$line,2);
            $ipcount++;
            push @denyips,$line;
        }
        if (($config{DENY_IP_LIMIT} > 0) and ($ipcount >= $config{DENY_IP_LIMIT})) {
            seek ($DENY, 0, 0);
            truncate ($DENY, 0);
            foreach my $line (@deny) {
                my $hit = 0;
                for (my $x = 0; $x < ($ipcount - $config{DENY_IP_LIMIT})+1;$x++) {
                    if ($line eq $denyips[$x]) {$hit = 1;}
                }
                if ( $hit ) {next}
                print $DENY $line."\n";
            }
            print "csf: DENY_IP_LIMIT ($config{DENY_IP_LIMIT}), the following IP's were removed from /etc/csf/csf.deny:\n";
            for (my $x = 0; $x < ($ipcount - $config{DENY_IP_LIMIT})+1;$x++) {
                print "$denyips[$x]\n";
                my ($kip,undef) = split (/\s/,$denyips[$x],2);
                &linefilter($kip, "deny", "", 1);

#				sysopen (my $TEMPIP, "/var/lib/csf/csf.tempip", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( ));
#				flock ($TEMPIP, Fcntl::LOCK_EX( ));
#				my @data = <$TEMPIP>;
#				chomp @data;
#				seek ($TEMPIP, 0, 0);
#				truncate ($TEMPIP, 0);
#				foreach my $line (@data) {
#					my ($oip,undef,undef,undef) = split(/\|/,$line,4);
#					ConfigServer::CheckIP::checkip(\$oip);
#					if ($oip eq $kip) {next}
#					print $TEMPIP "$line\n";
#				}
#				close ($TEMPIP);
            }

        }

        if ( $comment eq "" ) {$comment = "Manually denied: " . ConfigServer::LookUpIP::iplookup($ip)}
        print $DENY "$ip \# $comment - ".localtime(time)."\n";

        if ($config{TESTING}) {
            print "Adding $ip to csf.deny only while in TESTING mode (not iptables DROP)\n";
        } else {
            print "Adding $ip to csf.deny and iptables DROP...\n";
            &linefilter($ip, "deny");
        }
    } else {
        print "deny failed: $ip is in already in the deny file /etc/csf/csf.deny $denymatches times\n";
    }
    close ($DENY) or &error(__LINE__,"Could not close /etc/csf/csf.deny: $!");
    return;
}
# end dodeny
###############################################################################
# start dokill
sub dokill {
    my $ip = $input{argument};
    my $is_ip = 0;
    if (ConfigServer::CheckIP::checkip(\$ip)) {$is_ip = 1}

    if (!$is_ip and !(($ip =~ /:|\|/) and ($ip =~ /=/))) {
        print "[$ip] is not a valid PUBLIC IP/CIDR\n";
        return;
    }

    getethdev( );

    sysopen (my $DENY, "/etc/csf/csf.deny", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( )) or &error(__LINE__,"Could not open /etc/csf/csf.deny: $!");
    flock ($DENY, Fcntl::LOCK_EX( )) or &error(__LINE__,"Could not lock /etc/csf/csf.deny: $!");
    my $text = join("", <$DENY>);
    my @deny = split(/$slurpreg/,$text);
    chomp @deny;
    seek ($DENY, 0, 0);
    truncate ($DENY, 0);
    my $hit = 0;
    my @remove;
    foreach my $line (@deny) {
        $line =~ s/$cleanreg//g;
        my ($ipd,$commentd) = split (/\s/,$line,2);
        my $ipmatch = $ipd;
        if ($is_ip and $ipd =~ /($ipv4reg|$ipv6reg)/) {
            $ipmatch = $1;
            if ($ipd =~ /(\/\d+)$/) {$ipmatch .= $1}
        }
        ConfigServer::CheckIP::checkip(\$ipd);
        if (uc $ip eq uc $ipmatch) {
            if ($commentd =~ /do not delete/i) {
                print "csf: $ip set as \"do not delete\" - not removed\n";
                $hit = -1;
            } else {
                print "Removing rule...\n";
                push( @remove, $ipd );
                $hit = 1;
                next;
            }
        }
        print $DENY $line."\n";
    }
    close ($DENY) or &error(__LINE__,"Could not close /etc/csf/csf.deny: $!");

    if ($hit and ($config{LF_PERMBLOCK} or $config{LF_NETBLOCK})) {
        sysopen (my $TEMPIP, "/var/lib/csf/csf.tempip", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( ));
        flock ($TEMPIP, Fcntl::LOCK_EX( ));
        my @data = <$TEMPIP>;
        chomp @data;
        seek ($TEMPIP, 0, 0);
        truncate ($TEMPIP, 0);
        foreach my $line (@data) {
            my ($oip,undef,undef,undef) = split(/\|/,$line,4);
            if ($oip eq $ip) {next}
            print $TEMPIP "$line\n";
        }
        close ($TEMPIP);
    }
    elsif ($hit == -1) {}
    elsif (!$hit) {
        print "csf: $ip not found in csf.deny\n";
    }

    # #
    #   Remove rules only after file is saved. If a rule fails, csf
    #   stops here, and a half written file would lose the ips
    #   left in it.
    # #

    for my $ipd ( @remove )
    {
        &linefilter( $ipd, "deny", "", 1 );
    }

    return;
}
# end dokill
###############################################################################
# start dokillall
sub dokillall {

    getethdev( );

    sysopen (my $DENY, "/etc/csf/csf.deny", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( )) or &error(__LINE__,"Could not open /etc/csf/csf.deny: $!");
    flock ($DENY, Fcntl::LOCK_EX( )) or &error(__LINE__,"Could not lock /etc/csf/csf.deny: $!");
    my $text = join("", <$DENY>);
    my @deny = split(/$slurpreg/,$text);
    chomp @deny;
    seek ($DENY, 0, 0);
    truncate ($DENY, 0);
    my $hit = 0;
    my @remove;
    foreach my $line (@deny) {
        $line =~ s/$cleanreg//g;
        if ($line =~ /^(\#|\n|Include)/) {
            print $DENY $line."\n";
        }
        elsif ($line =~ /do not delete/i) {
            print $DENY $line."\n";
            print "csf: skipped line: $line\n";
        }
        else {
            my ($ipd,$commentd) = split (/\s/,$line,2);
            push( @remove, $ipd );
        }
    }

    close ( $DENY ) or &error( __LINE__, "Could not close /etc/csf/csf.deny: $!" );

    # #
    #   Remove rules only after file is saved. If a rule fails, csf
    #   stops here, and a half written file would lose the ips
    #   left in it.
    # #

    for my $ipd ( @remove )
    {
        &linefilter( $ipd, "deny", "", 1 );
    }

    print "csf: all entries removed from csf.deny\n";
    return;
}
# end dokillall
###############################################################################
# start doakill
sub doakill
{
    my $ip = $input{argument};

    if (!ConfigServer::CheckIP::checkip(\$ip) and !(($ip =~ /:|\|/) and ($ip =~ /=/)))
    {
        print "[$ip] is not a valid PUBLIC IP/CIDR\n";
        return;
    }

    getethdev( );

    sysopen (my $ALLOW, "/etc/csf/csf.allow", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( )) or &error(__LINE__,"Could not open /etc/csf/csf.allow: $!");
    flock ($ALLOW, Fcntl::LOCK_EX( )) or &error(__LINE__,"Could not lock /etc/csf/csf.allow: $!");
    my $text = join("", <$ALLOW>);
    my @allow = split(/$slurpreg/,$text);
    chomp @allow;
    seek ($ALLOW, 0, 0);
    truncate ($ALLOW, 0);
    my $hit = 0;
    my @remove;

    foreach my $line (@allow)
    {
        $line =~ s/$cleanreg//g;
        my ($ipd,$commentd) = split (/\s/,$line,2);
        ConfigServer::CheckIP::checkip(\$ipd);
        if (uc $ipd eq uc $ip) {
            print "Removing rule...\n";
            push( @remove, $ipd );
            $hit = 1;
            next;
        }

        print $ALLOW $line."\n";
    }

    close ($ALLOW) or &error(__LINE__,"Could not close /etc/csf/csf.allow: $!");
    unless ( $hit )
    {
        print "csf: $ip not found in csf.allow\n";
    }

    # #
    #   Remove rules only after file is saved. If a rule fails, csf
    #   stops here, and a half written file would lose the ips
    #   left in it.
    # #

    for my $ipd ( @remove )
    {
        &linefilter( $ipd, "allow", "", 1 );
    }

    return;
}

# #
#	Help
# #

sub dohelp
{
    my $control_pnl = ConfigServer::Config->getCodename( );

    ConfigServer::Logger::loglabel   ( "" );
    ConfigServer::Logger::loginfo	( "$C{yellowd}ConfigServer Security & Firewall" );
    ConfigServer::Logger::loglabel	( "$C{greenl}v${version}$C{bluel} (${control_pnl}) $C{end}" );
    ConfigServer::Logger::loglabel	( "" );

    open ( my $IN, "<", "/usr/local/csf/lib/csf.help" );
    flock ($IN, Fcntl::LOCK_SH( ));
    print <$IN>;
    close ($IN);

    return;
}

sub dopacketfilters
{
    if ($config{PACKET_FILTER} and $config{LF_SPI}) {
        if ($config{FASTSTART}) {$faststart = 1}
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N INVDROP");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N INVALID");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVALID $statemodule INVALID -j INVDROP");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags ALL NONE -j INVDROP");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags ALL ALL -j INVDROP");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags SYN,FIN SYN,FIN -j INVDROP");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags SYN,RST SYN,RST -j INVDROP");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags FIN,RST FIN,RST -j INVDROP");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags ACK,FIN FIN -j INVDROP");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags ACK,PSH PSH -j INVDROP");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags ACK,URG URG -j INVDROP");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp ! --syn $statemodulenew -j INVDROP");
        if ($config{IPV6} and $config{IPV6_SPI}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N INVDROP");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -N INVALID");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVALID $statemodule INVALID -j INVDROP");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags ALL NONE -j INVDROP");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags ALL ALL -j INVDROP");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags SYN,FIN SYN,FIN -j INVDROP");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags SYN,RST SYN,RST -j INVDROP");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags FIN,RST FIN,RST -j INVDROP");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags ACK,FIN FIN -j INVDROP");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags ACK,PSH PSH -j INVDROP");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp --tcp-flags ACK,URG URG -j INVDROP");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVALID -p tcp ! --syn $statemodule6new -j INVDROP");
        }
        if ($config{FASTSTART}) {&faststart("Packet Filter")}

        if ($config{DROP_PF_LOGGING}) {
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVDROP $statemodule INVALID -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INVALID* '");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags ALL NONE -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_AN* '");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags ALL ALL -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_AA* '");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags SYN,FIN SYN,FIN -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_SFSF* '");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags SYN,RST SYN,RST -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_SRSR* '");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags FIN,RST FIN,RST -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_FRFR* '");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags ACK,FIN FIN -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_AFF* '");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags ACK,PSH PSH -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_APP* '");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags ACK,URG URG -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_AUU* '");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp ! --syn $statemodulenew -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_NOSYN* '");
            if ($config{IPV6} and $config{IPV6_SPI}) {
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVDROP $statemodule INVALID -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INVALID* '");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags ALL NONE -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_AN* '");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags ALL ALL -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_AA* '");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags SYN,FIN SYN,FIN -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_SFSF* '");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags SYN,RST SYN,RST -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_SRSR* '");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags FIN,RST FIN,RST -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_FRFR* '");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags ACK,FIN FIN -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_AFF* '");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags ACK,PSH PSH -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_APP* '");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp --tcp-flags ACK,URG URG -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_AUU* '");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -p tcp ! --syn $statemodule6new -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *INV_NOSYN* '");
            }
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -j $config{DROP}");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -p tcp -j INVALID");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $ethdevout -p tcp -j INVALID");
        if ($config{IPV6} and $config{IPV6_SPI}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INVDROP -j $config{DROP}");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I INPUT $eth6devin -p tcp -j INVALID");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I OUTPUT $eth6devout -p tcp -j INVALID");
        }
    }
    return;
}
# end dopacketfilters
###############################################################################
# start doportfilters
sub doportfilters {
    my $dropin = $config{DROP};
    my $dropout = $config{DROP_OUT};
    if ($config{DROP_LOGGING}) {$dropin = "LOGDROPIN"}
    if ($config{DROP_LOGGING}) {$dropout = "LOGDROPOUT"}

    my @entries = ConfigServer::Slurp::slurp("/etc/csf/csf.sips");
    foreach my $line (@entries) {
        if ($line =~ /^Include\s*(.*)$/) {
            my @incfile = ConfigServer::Slurp::slurp($1);
            push @entries,@incfile;
        }
    }
    foreach my $line (@entries) {
        $line =~ s/$cleanreg//g;
        if ($line eq "") {next}
        if ($line =~ /^\s*\#|Include/) {next}
        my ($ip,$comment) = split (/\s/,$line,2);
        my $iptype = ConfigServer::CheckIP::checkip(\$ip);
        if ($iptype == 4) {
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $ethdevin -d $ip -j $dropin");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOCALOUTPUT $ethdevout -s $ip -j $dropout");
        }
        elsif ($iptype == 6) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $eth6devin -d $ip -j $dropin");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOCALOUTPUT $eth6devout -s $ip -j $dropout");
        }
    }

    if ($config{GLOBAL_DENY}) {
        if ($config{LF_IPSET}) {
            my $pktin = $config{DROP};
            my $pktout = $config{DROP_OUT};
            if ($config{DROP_IP_LOGGING}) {$pktin = "LOGDROPIN"}
            if ($config{DROP_OUT_LOGGING}) {$pktout = "LOGDROPOUT"}
            &ipsetcreate("chain_GDENY");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A GDENYIN -m set --match-set chain_GDENY src -j $pktin");
            unless ($config{LF_BLOCKINONLY}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A GDENYOUT -m set --match-set chain_GDENY dst -j $pktout")}
            if ($config{IPV6}) {
                &ipsetcreate("chain_6_GDENY");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A GDENYIN -m set --match-set chain_6_GDENY src -j $pktin");
                unless ($config{LF_BLOCKINONLY}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A GDENYOUT -m set --match-set chain_6_GDENY dst -j $pktout")}
            }
        }
        if (-e "/var/lib/csf/csf.gdeny") {
            if ($config{FASTSTART}) {$faststart = 1}
            foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/csf.gdeny")) {
                $line =~ s/$cleanreg//g;
                if ($line =~ /^(\s|\#|$)/) {next}
                my ($ip,$comment) = split (/\s/,$line,2);
                &linefilter($ip, "deny","GDENY");
            }
            if ($config{FASTSTART}) {&faststart("Global Deny")}
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $ethdevin -j GDENYIN");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOCALOUTPUT $ethdevout -j GDENYOUT");
        if ($config{IPV6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $eth6devin -j GDENYIN");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOCALOUTPUT $eth6devout -j GDENYOUT");
        }
    }

    my @deny = ConfigServer::Slurp::slurp("/etc/csf/csf.deny");
    foreach my $line (@deny) {
        if ($line =~ /^Include\s*(.*)$/) {
            my @incfile = ConfigServer::Slurp::slurp($1);
            push @deny,@incfile;
        }
    }
    if ($config{FASTSTART}) {$faststart = 1}
    if ($config{LF_IPSET}) {
        my $pktin = $config{DROP};
        my $pktout = $config{DROP_OUT};
        if ($config{DROP_IP_LOGGING}) {$pktin = "LOGDROPIN"}
        if ($config{DROP_OUT_LOGGING}) {$pktout = "LOGDROPOUT"}
        &ipsetcreate("chain_DENY");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A DENYIN -m set --match-set chain_DENY src -j $pktin");
        unless ($config{LF_BLOCKINONLY}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A DENYOUT -m set --match-set chain_DENY dst -j $pktout")}
        if ($config{IPV6}) {
            &ipsetcreate("chain_6_DENY");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A DENYIN -m set --match-set chain_6_DENY src -j $pktin");
            unless ($config{LF_BLOCKINONLY}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A DENYOUT -m set --match-set chain_6_DENY dst -j $pktout")}
        }
    }
    foreach my $line (@deny) {
        $line =~ s/$cleanreg//g;
        if ($line eq "") {next}
        if ($line =~ /^\s*\#|Include/) {next}
        my ($ip,$comment) = split (/\s/,$line,2);
        &linefilter($ip, "deny");
    }
    if ($config{FASTSTART}) {&faststart("csf.deny")}

    if (! -z "/var/lib/csf/csf.tempban") {
        my $dropin = $config{DROP};
        my $dropout = $config{DROP_OUT};
        if ($config{DROP_IP_LOGGING}) {$dropin = "LOGDROPIN"}
        if ($config{DROP_OUT_LOGGING}) {$dropout = "LOGDROPOUT"}

        sysopen (my $TEMPBAN, "/var/lib/csf/csf.tempban", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( ));
        flock ($TEMPBAN, Fcntl::LOCK_EX( ));
        my @data = <$TEMPBAN>;
        chomp @data;

        my @newdata;
        foreach my $line (@data) {
            my ($time,$ip,$port,$inout,$timeout,$message) = split(/\|/,$line);
            my $iptype = ConfigServer::CheckIP::checkip(\$ip);
            if ($iptype == 6 and !$config{IPV6}) {next}
            if ((((time - $time) < $timeout) and $iptype) or ($message =~ /\(CF:([^\)]+)\)/)) {
                if ($inout =~ /in/) {
                    if ($port) {
                        foreach my $dport (split(/\,/,$port)) {
                            my ($tport,$proto) = split(/\;/,$dport);
                            $dport = $tport;
                            if ($proto eq "") {$proto = "tcp"}
                            if ($iptype == 6) {
                                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A DENYIN $eth6devin -p $proto --dport $dport -s $ip -j $dropin");
                                if ($messengerports{$dport} and $config{MESSENGER6} and $config{MESSENGER_TEMP}) {&domessenger($ip,"A",$dport)}
                            } else {
                                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A DENYIN $ethdevin -p $proto --dport $dport -s $ip -j $dropin");
                                if ($messengerports{$dport} and $config{MESSENGER} and $config{MESSENGER_TEMP}) {&domessenger($ip,"A",$dport)}
                            }
                        }
                    } else {
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A DENYIN $eth6devin -s $ip -j $dropin");
                            if ($config{MESSENGER6} and $config{MESSENGER_TEMP}) {&domessenger($ip,"A")}
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A DENYIN $ethdevin -s $ip -j $dropin");
                            if ($config{MESSENGER} and $config{MESSENGER_TEMP}) {&domessenger($ip,"A")}
                        }
                    }
                }
                if ($inout =~ /out/) {
                    if ($port) {
                        foreach my $dport (split(/\,/,$port)) {
                            my ($tport,$proto) = split(/\;/,$dport);
                            $dport = $tport;
                            if ($proto eq "") {$proto = "tcp"}
                            if ($iptype == 6) {
                                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A DENYOUT $eth6devout -p $proto --dport $dport -d $ip -j $dropout");
                            } else {
                                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A DENYOUT $ethdevout -p $proto --dport $dport -d $ip -j $dropout");
                            }
                        }
                    } else {
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A DENYOUT $eth6devout -d $ip -j $dropout");
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A DENYOUT $ethdevout -d $ip -j $dropout");
                        }
                    }
                }
                push @newdata, $line;
            }
        }
        seek ($TEMPBAN, 0, 0);
        truncate ($TEMPBAN, 0);
        foreach my $line (@newdata) {print $TEMPBAN "$line\n"}
        close ($TEMPBAN);
    }

    if (! -z "/var/lib/csf/csf.tempallow") {
        sysopen (my $TEMPALLOW, "/var/lib/csf/csf.tempallow", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( ));
        flock ($TEMPALLOW, Fcntl::LOCK_EX( ));
        my @data = <$TEMPALLOW>;
        chomp @data;

        my @newdata;
        foreach my $line (@data) {
            my ($time,$ip,$port,$inout,$timeout,$message) = split(/\|/,$line);
            my $iptype = ConfigServer::CheckIP::checkip(\$ip);
            if ($iptype == 6 and !$config{IPV6}) {next}
            if ((((time - $time) < $timeout) and $iptype) or ($message =~ /\(CF:([^\)]+)\)/)) {
                if ($inout =~ /in/) {
                    if ($port) {
                        foreach my $dport (split(/\,/,$port)) {
                            my ($tport,$proto) = split(/\;/,$dport);
                            $dport = $tport;
                            if ($proto eq "") {$proto = "tcp"}
                            if ($iptype == 6) {
                                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I ALLOWIN $eth6devin -p $proto --dport $dport -s $ip -j $accept");
                            } else {
                                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I ALLOWIN $ethdevin -p $proto --dport $dport -s $ip -j $accept");
                            }
                        }
                    } else {
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I ALLOWIN $eth6devin -s $ip -j $accept");
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I ALLOWIN $ethdevin -s $ip -j $accept");
                        }
                    }
                }
                if ($inout =~ /out/) {
                    if ($port) {
                        foreach my $dport (split(/\,/,$port)) {
                            my ($tport,$proto) = split(/\;/,$dport);
                            $dport = $tport;
                            if ($proto eq "") {$proto = "tcp"}
                            if ($iptype == 6) {
                                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I ALLOWOUT $eth6devout -p $proto --dport $dport -d $ip -j $accept");
                            } else {
                                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I ALLOWOUT $ethdevout -p $proto --dport $dport -d $ip -j $accept");
                            }
                        }
                    } else {
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I ALLOWOUT $eth6devout -d $ip -j $accept");
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I ALLOWOUT $ethdevout -d $ip -j $accept");
                        }
                    }
                }
                push @newdata, $line;
            }
        }
        seek ($TEMPALLOW, 0, 0);
        truncate ($TEMPALLOW, 0);
        foreach my $line (@newdata) {print $TEMPALLOW "$line\n"}
        close ($TEMPALLOW);
    }

    if ($config{GLOBAL_ALLOW}) {
        if ($config{LF_IPSET}) {
            &ipsetcreate("chain_GALLOW");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A GALLOWIN -m set --match-set chain_GALLOW src -j $accept");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A GALLOWOUT -m set --match-set chain_GALLOW dst -j $accept");
            if ($config{IPV6}) {
                &ipsetcreate("chain_6_GALLOW");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A GALLOWIN -m set --match-set chain_6_GALLOW src -j $accept");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A GALLOWOUT -m set --match-set chain_6_GALLOW dst -j $accept");
            }
        }
        if (-e "/var/lib/csf/csf.gallow") {
            if ($config{FASTSTART}) {$faststart = 1}
            foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/csf.gallow")) {
                $line =~ s/$cleanreg//g;
                if ($line =~ /^(\s|\#|$)/) {next}
                my ($ip,$comment) = split (/\s/,$line,2);
                &linefilter($ip, "allow","GALLOW");
            }
            if ($config{FASTSTART}) {&faststart("Global Allow")}
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I LOCALINPUT $ethdevin -j GALLOWIN");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I LOCALOUTPUT $ethdevout -j GALLOWOUT");
        if ($config{IPV6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I LOCALINPUT $eth6devin -j GALLOWIN");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I LOCALOUTPUT $eth6devout -j GALLOWOUT");
        }
    }

    $config{CC_ALLOW} =~ s/\s//g;
    if ($config{CC_ALLOW}) {
        foreach my $cc (split(/\,/,$config{CC_ALLOW})) {
            $cc = lc $cc;
            if ($config{LF_IPSET}) {
                &ipsetcreate("cc_$cc");
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOW -m set --match-set cc_$cc src -j $accept");
                if ($config{CC6_LOOKUPS} and $config{IPV6}) {
                    &ipsetcreate("cc_6_$cc");
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOW -m set --match-set cc_6_$cc src -j $accept");
                }
            }
            if (-e "/var/lib/csf/zone/$cc.zone") {
                if ($config{LF_IPSET}) {
                    undef @ipset;
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if ($config{CC_DROP_CIDR} > 0 and $config{CC_DROP_CIDR} < 33) {
                            my ($drop_ip,$drop_cidr) = split(/\//,$ip);
                            if ($drop_cidr eq "") {$drop_cidr = "32"}
                            if ($drop_cidr > $config{CC_DROP_CIDR}) {next}
                        }
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {push @ipset,"add -exist cc_$cc $ip"}
                    }
                    &ipsetrestore("cc_$cc");
                } else {
                    if ($config{FASTSTART}) {$faststart = 1}
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {
                            if ($config{CC_DROP_CIDR} > 0 and $config{CC_DROP_CIDR} < 33) {
                                my ($drop_ip,$drop_cidr) = split(/\//,$ip);
                                if ($drop_cidr eq "") {$drop_cidr = "32"}
                                if ($drop_cidr > $config{CC_DROP_CIDR}) {next}
                            }
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOW -s $ip -j $accept");
                        }
                    }
                    if ($config{FASTSTART}) {&faststart("CC_ALLOW [$cc]")}
                }
            }
            if ($config{CC6_LOOKUPS} and -e "/var/lib/csf/zone/$cc.zone6") {
                if ($config{LF_IPSET}) {
                    undef @ipset;
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone6")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {push @ipset,"add -exist cc_6_$cc $ip"}
                    }
                    &ipsetrestore("cc_6_$cc");
                } else {
                    if ($config{FASTSTART}) {$faststart = 1}
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone6")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOW -s $ip -j $accept");
                        }
                    }
                    if ($config{FASTSTART}) {&faststart("CC_ALLOW [$cc]")}
                }
            }
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I LOCALINPUT $ethdevin -j CC_ALLOW");
        if ($config{IPV6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I LOCALINPUT $ethdevin -j CC_ALLOW");
        }
    }

    if ($config{DYNDNS}) {
        if ($config{LF_IPSET}) {
            &ipsetcreate("chain_ALLOWDYN");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A ALLOWDYNIN -m set --match-set chain_ALLOWDYN src -j $accept");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A ALLOWDYNOUT -m set --match-set chain_ALLOWDYN dst -j $accept");
            if ($config{IPV6}) {
                &ipsetcreate("chain_6_ALLOWDYN");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A ALLOWDYNIN -m set --match-set chain_6_ALLOWDYN src -j $accept");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A ALLOWDYNOUT -m set --match-set chain_6_ALLOWDYN dst -j $accept");
            }
        }
        if (-e "/var/lib/csf/csf.tempdyn") {
            foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/csf.tempdyn")) {
                $line =~ s/$cleanreg//g;
                if ($line =~ /^(\s|\#|$)/) {next}
                my ($ip,$comment) = split (/\s/,$line,2);
                &linefilter($ip, "allow","ALLOWDYN");
            }
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I LOCALINPUT $ethdevin -j ALLOWDYNIN");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I LOCALOUTPUT $ethdevout -j ALLOWDYNOUT");
        if ($config{IPV6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I LOCALINPUT $ethdevin -j ALLOWDYNIN");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I LOCALOUTPUT $ethdevout -j ALLOWDYNOUT");
        }
    }
    if ($config{GLOBAL_DYNDNS}) {
        if ($config{LF_IPSET}) {
            &ipsetcreate("chain_GDYN");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A GDYNIN -m set --match-set chain_GDYN src -j $accept");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A GDYNOUT -m set --match-set chain_GDYN dst -j $accept");
            if ($config{IPV6}) {
                &ipsetcreate("chain_6_GDYN");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A GDYNIN -m set --match-set chain_6_GDYN src -j $accept");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A GDYNOUT -m set --match-set chain_6_GDYN dst -j $accept");
            }
        }
        if (-e "/var/lib/csf/csf.tempgdyn") {
            if ($config{FASTSTART}) {$faststart = 1}
            foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/csf.tempgdyn")) {
                $line =~ s/$cleanreg//g;
                if ($line =~ /^(\s|\#|$)/) {next}
                my ($ip,$comment) = split (/\s/,$line,2);
                &linefilter($ip, "allow","GDYN");
            }
            if ($config{FASTSTART}) {&faststart("Global Dynamic DNS")}
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I LOCALINPUT $ethdevin -j GDYNIN");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I LOCALOUTPUT $ethdevout -j GDYNOUT");
        if ($config{IPV6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I LOCALINPUT $ethdevin -j GDYNIN");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I LOCALOUTPUT $ethdevout -j GDYNOUT");
        }
    }

    my @allow = ConfigServer::Slurp::slurp("/etc/csf/csf.allow");
    foreach my $line (@allow) {
        if ($line =~ /^Include\s*(.*)$/) {
            my @incfile = ConfigServer::Slurp::slurp($1);
            push @allow,@incfile;
        }
    }
    if ($config{FASTSTART}) {$faststart = 1}
    if ($config{LF_IPSET}) {
        &ipsetcreate("chain_ALLOW");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A ALLOWIN -m set --match-set chain_ALLOW src -j $accept");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A ALLOWOUT -m set --match-set chain_ALLOW dst -j $accept");
        if ($config{IPV6}) {
            &ipsetcreate("chain_6_ALLOW");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A ALLOWIN -m set --match-set chain_6_ALLOW src -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A ALLOWOUT -m set --match-set chain_6_ALLOW dst -j $accept");
        }
    }

    foreach my $line (@allow)
    {
        $line =~ s/$cleanreg//g;
        if ($line eq "") {next}
        if ($line =~ /^\s*\#|Include/) {next}
        my ($ip,$comment) = split (/\s/,$line,2);
        &linefilter($ip, "allow");
    }

    if ($config{FASTSTART})
    {
        &faststart("csf.allow")
    }

    foreach my $name (keys %blocklists)
    {
        my $drop = $config{DROP};
        if ($config{DROP_IP_LOGGING}) {$drop = "BLOCKDROP"}
        if ($config{LF_IPSET}) {
            &ipsetcreate("bl_$name");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A $name -m set --match-set bl_$name src -j $drop");
            if ($config{IPV6}) {
                &ipsetcreate("bl_6_$name");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A $name -m set --match-set bl_6_$name src -j $drop");
            }
        }

        if (-e "/var/lib/csf/csf.block.$name")
        {
            if ($config{LF_IPSET})
            {
                undef @ipset;
                my @ipset6;
                foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/csf.block.$name"))
                {
                    $line =~ s/$cleanreg//g;
                    if ($line =~ /^(\s|\#|$)/) {next}
                    my ($ip,$comment) = split (/\s/,$line,2);
                    my $iptype = ConfigServer::CheckIP::checkip(\$ip);
                    if ($iptype == 4)
                    {
                        push @ipset,"add -exist bl_$name $ip";
                    }
                    elsif ($iptype == 6 and $config{IPV6}) {
                        push @ipset6,"add -exist bl_6_$name $ip";
                    }
                }
                &ipsetrestore("bl_$name");
                if ($config{IPV6})
                {
                    @ipset = @ipset6;
                    &ipsetrestore("bl_6_$name");
                }
            }
            else
            {
                if ($config{FASTSTART}) {$faststart = 1}
                foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/csf.block.$name")) {
                    $line =~ s/$cleanreg//g;
                    if ($line =~ /^(\s|\#|$)/) {next}
                    my ($ip,$comment) = split (/\s/,$line,2);
                    my $iptype = ConfigServer::CheckIP::checkip(\$ip);
                    if ($iptype == 4) {
                        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A $name -s $ip -j $drop");
                    }
                    elsif ($iptype == 6 and $config{IPV6}) {
                        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A $name -s $ip -j $drop");
                    }
                }
                if ($config{FASTSTART}) {&faststart("Blocklist $name")}
            }
        }
        $config{LF_BOGON_SKIP} =~ s/\s//g;
        if ($name eq "BOGON" and $config{LF_BOGON_SKIP} ne "") {
            foreach my $device (split(/\,/,$config{LF_BOGON_SKIP})) {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I BOGON -i $device -j RETURN");
            }
        }
        if ($cxsreputation and $name =~ /^CXS_/ and $name ne "CXS_ALL" and $cxsports{$name} ne "")
        {
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT -p tcp -m multiport --dport $cxsports{$name} $ethdevin -j $name");
            if ($config{IPV6}) {
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT -p tcp -m multiport --dport $cxsports{$name} $ethdevin -j $name");
            }
        }
        else
        {
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $ethdevin -j $name");
            if ($config{IPV6})
            {
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $ethdevin -j $name");
            }
        }
    }

    $config{CC_ALLOW_SMTPAUTH} =~ s/\s//g;
    if ($config{SMTPAUTH_RESTRICT}) {
        if ($verbose) {print "csf: Generating /etc/exim.smtpauth\n"}
        sysopen (my $SMTPAUTH, "/etc/exim.smtpauth", Fcntl::O_WRONLY( ) | Fcntl::O_CREAT( ));
        flock ($SMTPAUTH, Fcntl::LOCK_EX( ));
        seek ($SMTPAUTH, 0, 0);
        truncate ($SMTPAUTH, 0);
        print $SMTPAUTH "# DO NOT EDIT THIS FILE\n#\n";
        print $SMTPAUTH "# Modify /etc/csf/csf.smtpauth and then restart csf and then lfd\n\n";
        print $SMTPAUTH "127.0.0.0/8\n";
        print $SMTPAUTH "\"::1\"\n";
        print $SMTPAUTH "\"::1/128\"\n";
        if (-e "/etc/csf/csf.smtpauth") {
            my @entries = ConfigServer::Slurp::slurp("/etc/csf/csf.smtpauth");
            foreach my $line (@entries) {
                if ($line =~ /^Include\s*(.*)$/) {
                    my @incfile = ConfigServer::Slurp::slurp($1);
                    push @entries,@incfile;
                }
            }
            foreach my $line (@entries) {
                $line =~ s/$cleanreg//g;
                if ($line eq "") {next}
                if ($line =~ /^\s*\#|Include/) {next}
                my ($ip,undef) = split (/\s/,$line,2);
                my $status = ConfigServer::CheckIP::checkip(\$ip);
                if ($status == 4) {print $SMTPAUTH "$ip\n"}
                elsif ($status == 6) {print $SMTPAUTH "\"$ip\"\n"}
            }
        }
        foreach my $cc (split(/\,/,$config{CC_ALLOW_SMTPAUTH})) {
            $cc = lc $cc;
            if (-e "/var/lib/csf/zone/$cc.zone") {
                print $SMTPAUTH "\n# IPv4 addresses for [".uc($cc)."]:\n";
                foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone")) {
                    $line =~ s/$cleanreg//g;
                    if ($line =~ /^(\s|\#|$)/) {next}
                    my ($ip,undef) = split (/\s/,$line,2);
                    if ($config{CC_DROP_CIDR} > 0 and $config{CC_DROP_CIDR} < 33) {
                        my ($drop_ip,$drop_cidr) = split(/\//,$ip);
                        if ($drop_cidr eq "") {$drop_cidr = "32"}
                        if ($drop_cidr > $config{CC_DROP_CIDR}) {next}
                    }
                    my $status = ConfigServer::CheckIP::cccheckip(\$ip);
                    if ($status == 4) {print $SMTPAUTH "$ip\n"}
                    elsif ($status == 6) {print $SMTPAUTH "\"$ip\"\n"}
                }
            }
            if ($config{CC6_LOOKUPS} and -e "/var/lib/csf/zone/$cc.zone6") {
                print $SMTPAUTH "\n# IPv6 addresses for [".uc($cc)."]:\n";
                foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone6")) {
                    $line =~ s/$cleanreg//g;
                    if ($line =~ /^(\s|\#|$)/) {next}
                    my ($ip,undef) = split (/\s/,$line,2);
                    my $status = ConfigServer::CheckIP::cccheckip(\$ip);
                    if ($status == 4) {print $SMTPAUTH "$ip\n"}
                    elsif ($status == 6) {print $SMTPAUTH "\"$ip\"\n"}
                }
            }
        }
        close ($SMTPAUTH);
        chmod (0644,"/etc/exim.smtpauth");
    }

    $config{CC_DENY} =~ s/\s//g;
    if ($config{CC_DENY}) {
        foreach my $cc (split(/\,/,$config{CC_DENY})) {
            $cc = lc $cc;
            my $drop = $config{DROP};
            if ($config{DROP_IP_LOGGING}) {$drop = "CCDROP"}
            if ($config{LF_IPSET}) {
                &ipsetcreate("cc_$cc");
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I CC_DENY -m set --match-set cc_$cc src -j $drop");
                if ($config{CC6_LOOKUPS} and $config{IPV6}) {
                    &ipsetcreate("cc_6_$cc");
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I CC_DENY -m set --match-set cc_6_$cc src -j $drop");
                }
            }
            if (-e "/var/lib/csf/zone/$cc.zone") {
                if ($config{LF_IPSET}) {
                    undef @ipset;
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if ($config{CC_DROP_CIDR} > 0 and $config{CC_DROP_CIDR} < 33) {
                            my ($drop_ip,$drop_cidr) = split(/\//,$ip);
                            if ($drop_cidr eq "") {$drop_cidr = "32"}
                            if ($drop_cidr > $config{CC_DROP_CIDR}) {next}
                        }
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {push @ipset,"add -exist cc_$cc $ip"}
                    }
                    &ipsetrestore("cc_$cc");
                } else {
                    if ($config{FASTSTART}) {$faststart = 1}
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if ($config{CC_DROP_CIDR} > 0 and $config{CC_DROP_CIDR} < 33) {
                            my ($drop_ip,$drop_cidr) = split(/\//,$ip);
                            if ($drop_cidr eq "") {$drop_cidr = "32"}
                            if ($drop_cidr > $config{CC_DROP_CIDR}) {next}
                        }
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {
                                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I CC_DENY -s $ip -j $drop");
                        }
                    }
                    if ($config{FASTSTART}) {&faststart("CC_DENY [$cc]")}
                }
            }
            if ($config{CC6_LOOKUPS} and -e "/var/lib/csf/zone/$cc.zone6") {
                if ($config{LF_IPSET}) {
                    undef @ipset;
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone6")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {push @ipset,"add -exist cc_6_$cc $ip"}
                    }
                    &ipsetrestore("cc_6_$cc");
                } else {
                    if ($config{FASTSTART}) {$faststart = 1}
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone6")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {
                                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I CC_DENY -s $ip -j $drop");
                        }
                    }
                    if ($config{FASTSTART}) {&faststart("CC_DENY [$cc]")}
                }
            }
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $ethdevin -j CC_DENY");
        if ($config{IPV6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $ethdevin -j CC_DENY");
        }
    }


    $config{CC_ALLOW_FILTER} =~ s/\s//g;
    if ($config{CC_ALLOW_FILTER}) {
        my $cnt = 0;
        my $cnt6 = 0;
        foreach my $cc (split(/\,/,$config{CC_ALLOW_FILTER})) {
            $cc = lc $cc;
            if ($config{LF_IPSET}) {
                &ipsetcreate("cc_$cc");
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOWF -m set --match-set cc_$cc src -j RETURN");
                if ($config{CC6_LOOKUPS} and $config{IPV6}) {
                    &ipsetcreate("cc_6_$cc");
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOWF -m set --match-set cc_6_$cc src -j RETURN");
                }
            }
            if (-e "/var/lib/csf/zone/$cc.zone") {
                if ($config{LF_IPSET}) {
                    undef @ipset;
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if ($config{CC_DROP_CIDR} > 0 and $config{CC_DROP_CIDR} < 33) {
                            my ($drop_ip,$drop_cidr) = split(/\//,$ip);
                            if ($drop_cidr eq "") {$drop_cidr = "32"}
                            if ($drop_cidr > $config{CC_DROP_CIDR}) {next}
                        }
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {
                            push @ipset,"add -exist cc_$cc $ip";
                            $cnt++;
                        }
                    }
                    &ipsetrestore("cc_$cc");
                } else {
                    if ($config{FASTSTART}) {$faststart = 1}
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {
                            if ($config{CC_DROP_CIDR} > 0 and $config{CC_DROP_CIDR} < 33) {
                                my ($drop_ip,$drop_cidr) = split(/\//,$ip);
                                if ($drop_cidr eq "") {$drop_cidr = "32"}
                                if ($drop_cidr > $config{CC_DROP_CIDR}) {next}
                            }
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOWF -s $ip -j RETURN");
                            $cnt++;
                        }
                    }
                    if ($config{FASTSTART}) {&faststart("CC_ALLOW_FILTER [$cc]")}
                }
            }
            if ($config{CC6_LOOKUPS} and -e "/var/lib/csf/zone/$cc.zone6") {
                if ($config{LF_IPSET}) {
                    undef @ipset;
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone6")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {
                            push @ipset,"add -exist cc_6_$cc $ip";
                            $cnt6++;
                        }
                    }
                    &ipsetrestore("cc_6_$cc");
                } else {
                    if ($config{FASTSTART}) {$faststart = 1}
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone6")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOWF -s $ip -j RETURN");
                            $cnt6++;
                        }
                    }
                    if ($config{FASTSTART}) {&faststart("CC_ALLOW_FILTER [$cc]")}
                }
            }
        }
        my $drop = $config{DROP};
        if ($config{DROP_IP_LOGGING}) {$drop = "CCDROP"}
        if ($cnt > 0) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOWF -j $drop")};
        if ($config{LF_SPI}) {
            if ($config{USE_FTPHELPER}) {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I CC_ALLOWF $ethdevin $statemodule RELATED -m helper --helper ftp -j $accept");

                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I CC_ALLOWF $ethdevin $statemodule ESTABLISHED -j $accept");
            } else {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I CC_ALLOWF $ethdevin $statemodule ESTABLISHED,RELATED -j $accept");
            }
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $ethdevin -j CC_ALLOWF");
        if ($config{IPV6}) {
            if ($cnt6 > 0) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOWF -j $drop")};
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $ethdevin -j CC_ALLOWF");
            if ($config{IPV6_SPI}) {
                if ($config{USE_FTPHELPER}) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I CC_ALLOWF $ethdevin $statemodule RELATED -m helper --helper ftp -j $accept");

                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I CC_ALLOWF $ethdevin $statemodule ESTABLISHED -j $accept");
                } else {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I CC_ALLOWF $ethdevin $statemodule ESTABLISHED,RELATED -j $accept");
                }
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -I CC_ALLOWF $eth6devin -p icmpv6 -j $accept");
            }
        }
    }

    $config{CC_ALLOW_PORTS} =~ s/\s//g;
    if ($config{CC_ALLOW_PORTS}) {
        $config{CC_ALLOW_PORTS_TCP} =~ s/\s//g;
        $config{CC_ALLOW_PORTS_UDP} =~ s/\s//g;
        if ($config{CC_ALLOW_PORTS_TCP} ne "") {
            foreach my $port (split(/\,/,$config{CC_ALLOW_PORTS_TCP})) {
                if ($port eq "") {next}
                if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid CC_ALLOW_PORTS_TCP port [$port]")}
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOWPORTS $ethdevin -p tcp $statemodulenew --dport $port -j $accept");
                if ($config{CC6_LOOKUPS} and $config{IPV6}) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOWPORTS $ethdevin -p tcp $statemodulenew --dport $port -j $accept");
                }
            }
        }
        if ($config{CC_ALLOW_PORTS_UDP} ne "") {
            foreach my $port (split(/\,/,$config{CC_ALLOW_PORTS_UDP})) {
                if ($port eq "") {next}
                if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid CC_ALLOW_PORTS_UDP port [$port]")}
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOWPORTS $ethdevin -p udp $statemodulenew --dport $port -j $accept");
                if ($config{CC6_LOOKUPS} and $config{IPV6}) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOWPORTS $ethdevin -p udp $statemodulenew --dport $port -j $accept");
                }
            }
        }
        my $cnt = 0;
        foreach my $cc (split(/\,/,$config{CC_ALLOW_PORTS})) {
            $cc = lc $cc;
            if ($config{LF_IPSET}) {
                &ipsetcreate("cc_$cc");
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOWP -m set --match-set cc_$cc src -j CC_ALLOWPORTS");
                if ($config{CC6_LOOKUPS} and $config{IPV6}) {
                    &ipsetcreate("cc_6_$cc");
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOWP -m set --match-set cc_6_$cc src -j CC_ALLOWPORTS");
                }
            }
            if (-e "/var/lib/csf/zone/$cc.zone") {
                if ($config{LF_IPSET}) {
                    undef @ipset;
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if ($config{CC_DROP_CIDR} > 0 and $config{CC_DROP_CIDR} < 33) {
                            my ($drop_ip,$drop_cidr) = split(/\//,$ip);
                            if ($drop_cidr eq "") {$drop_cidr = "32"}
                            if ($drop_cidr > $config{CC_DROP_CIDR}) {next}
                        }
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {push @ipset,"add -exist cc_$cc $ip"}
                    }
                    &ipsetrestore("cc_$cc");
                } else {
                    if ($config{FASTSTART}) {$faststart = 1}
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {
                            if ($config{CC_DROP_CIDR} > 0 and $config{CC_DROP_CIDR} < 33) {
                                my ($drop_ip,$drop_cidr) = split(/\//,$ip);
                                if ($drop_cidr eq "") {$drop_cidr = "32"}
                                if ($drop_cidr > $config{CC_DROP_CIDR}) {next}
                            }
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOWP -s $ip -j CC_ALLOWPORTS");
                            $cnt++;
                        }
                    }
                    if ($config{FASTSTART}) {&faststart("CC_ALLOW_PORTS [$cc]")}
                }
            }
            if ($config{CC6_LOOKUPS} and -e "/var/lib/csf/zone/$cc.zone6") {
                if ($config{LF_IPSET}) {
                    undef @ipset;
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone6")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {push @ipset,"add -exist cc_6_$cc $ip"}
                    }
                    &ipsetrestore("cc_6_$cc");
                } else {
                    if ($config{FASTSTART}) {$faststart = 1}
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone6")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CC_ALLOWP -s $ip -j CC_ALLOWPORTS");
                            $cnt++;
                        }
                    }
                    if ($config{FASTSTART}) {&faststart("CC_ALLOW_PORTS [$cc]")}
                }
            }
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $ethdevin -j CC_ALLOWP");
        if ($config{IPV6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $ethdevin -j CC_ALLOWP");
        }
    }

    $config{CC_DENY_PORTS} =~ s/\s//g;
    if ($config{CC_DENY_PORTS}) {
        $config{CC_DENY_PORTS_TCP} =~ s/\s//g;
        $config{CC_DENY_PORTS_UDP} =~ s/\s//g;
        if ($config{CC_DENY_PORTS_TCP} ne "") {
            foreach my $port (split(/\,/,$config{CC_DENY_PORTS_TCP})) {
                if ($port eq "") {next}
                if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid CC_DENY_PORTS_TCP port [$port]")}
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CC_DENYPORTS $ethdevin -p tcp --dport $port -j $config{DROP}");
                if ($config{CC6_LOOKUPS} and $config{IPV6}) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CC_DENYPORTS $ethdevin -p tcp --dport $port -j $config{DROP}");
                }
            }
        }
        if ($config{CC_DENY_PORTS_UDP} ne "") {
            foreach my $port (split(/\,/,$config{CC_DENY_PORTS_UDP})) {
                if ($port eq "") {next}
                if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid CC_DENY_PORTS_UDP port [$port]")}
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CC_DENYPORTS $ethdevin -p udp --dport $port -j $config{DROP}");
                if ($config{CC6_LOOKUPS} and $config{IPV6}) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CC_DENYPORTS $ethdevin -p udp --dport $port -j $config{DROP}");

                }
            }
        }
        my $cnt = 0;
        foreach my $cc (split(/\,/,$config{CC_DENY_PORTS})) {
            $cc = lc $cc;
            if ($config{LF_IPSET}) {
                &ipsetcreate("cc_$cc");
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I CC_DENYP -m set --match-set cc_$cc src -j CC_DENYPORTS");
                if ($config{CC6_LOOKUPS} and $config{IPV6}) {
                    &ipsetcreate("cc_6_$cc");
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I CC_DENYP -m set --match-set cc_6_$cc src -j CC_DENYPORTS");
                }
            }
            if (-e "/var/lib/csf/zone/$cc.zone") {
                if ($config{LF_IPSET}) {
                    undef @ipset;
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if ($config{CC_DROP_CIDR} > 0 and $config{CC_DROP_CIDR} < 33) {
                            my ($drop_ip,$drop_cidr) = split(/\//,$ip);
                            if ($drop_cidr eq "") {$drop_cidr = "32"}
                            if ($drop_cidr > $config{CC_DROP_CIDR}) {next}
                        }
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {push @ipset,"add -exist cc_$cc $ip"}
                    }
                    &ipsetrestore("cc_$cc");
                } else {
                    if ($config{FASTSTART}) {$faststart = 1}
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {
                            if ($config{CC_DROP_CIDR} > 0 and $config{CC_DROP_CIDR} < 33) {
                                my ($drop_ip,$drop_cidr) = split(/\//,$ip);
                                if ($drop_cidr eq "") {$drop_cidr = "32"}
                                if ($drop_cidr > $config{CC_DROP_CIDR}) {next}
                            }
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CC_DENYP -s $ip -j CC_DENYPORTS");
                            $cnt++;
                        }
                    }
                    if ($config{FASTSTART}) {&faststart("CC_DENY_PORTS [$cc]")}
                }
            }
            if ($config{CC6_LOOKUPS} and -e "/var/lib/csf/zone/$cc.zone6") {
                if ($config{LF_IPSET}) {
                    undef @ipset;
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone6")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {push @ipset,"add -exist cc_6_$cc $ip"}
                    }
                    &ipsetrestore("cc_6_$cc");
                } else {
                    if ($config{FASTSTART}) {$faststart = 1}
                    foreach my $line (ConfigServer::Slurp::slurp("/var/lib/csf/zone/$cc.zone6")) {
                        $line =~ s/$cleanreg//g;
                        if ($line =~ /^(\s|\#|$)/) {next}
                        my ($ip,undef) = split (/\s/,$line,2);
                        if (ConfigServer::CheckIP::cccheckip(\$ip)) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CC_DENYP -s $ip -j CC_DENYPORTS");
                            $cnt++;
                        }
                    }
                    if ($config{FASTSTART}) {&faststart("CC_DENY_PORTS [$cc]")}
                }
            }
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $ethdevin -j CC_DENYP");
        if ($config{IPV6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOCALINPUT $ethdevin -j CC_DENYP");
        }
    }

    if ($config{CLUSTER_SENDTO}) {
        foreach my $ip (split(/\,/,$config{CLUSTER_SENDTO})) {
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I LOCALOUTPUT $ethdevout -p tcp -d $ip --dport $config{CLUSTER_PORT} -j $accept");
        }
    }
    if ($config{CLUSTER_RECVFROM}) {
        foreach my $ip (split(/\,/,$config{CLUSTER_RECVFROM})) {
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I LOCALINPUT $ethdevin -p tcp -s $ip --dport $config{CLUSTER_PORT} -j $accept");
        }
    }

    if ($config{SYNFLOOD}) {
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A SYNFLOOD -m limit --limit $config{SYNFLOOD_RATE} --limit-burst $config{SYNFLOOD_BURST} -j RETURN");
        if ($config{DROP_LOGGING}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A SYNFLOOD -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *SYNFLOOD Blocked* '")}
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A SYNFLOOD -j DROP");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -p tcp --syn -j SYNFLOOD");
        if ($config{IPV6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A SYNFLOOD -m limit --limit $config{SYNFLOOD_RATE} --limit-burst $config{SYNFLOOD_BURST} -j RETURN");
            if ($config{DROP_LOGGING}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A SYNFLOOD -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *SYNFLOOD Blocked* '")}
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A SYNFLOOD -j DROP");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I INPUT $ethdevin -p tcp --syn -j SYNFLOOD");
        }
    }

    $config{PORTFLOOD} =~ s/\s//g;
    if ($config{PORTFLOOD}) {
        my $maxrecent = 20;
        if (-e "/sys/module/ipt_recent/parameters/ip_pkt_list_tot") {
            my @new = ConfigServer::Slurp::slurp("/sys/module/ipt_recent/parameters/ip_pkt_list_tot");
            if ($new[0] > 1) {$maxrecent = $new[0]}
        }
        if (-e "/sys/module/xt_recent/parameters/ip_pkt_list_tot") {
            my @new = ConfigServer::Slurp::slurp("/sys/module/xt_recent/parameters/ip_pkt_list_tot");
            if ($new[0] > 1) {$maxrecent = $new[0]}
        }
        foreach my $portflood (split(/\,/,$config{PORTFLOOD})) {
            my ($port,$proto,$count,$seconds) = split(/\;/,$portflood);
            if ((($port < 0) or ($port > 65535)) or ($proto !~ /icmp|tcp|udp/) or ($seconds !~ /\d+/)) {&error(__LINE__,"csf: Incorrect PORTFLOOD setting: [$portflood]")}
            if (($count < 1) or ($count > $maxrecent)) {
                print "WARNING: count in PORTFLOOD setting must be between 1 and $maxrecent: [$portflood]\n";
            } else {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p $proto --dport $port $statemodulenew -m recent --set --name $port");
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p $proto --dport $port $statemodulenew -m recent --update --seconds $seconds --hitcount $count --name $port -j PORTFLOOD");
                if ($config{PORTFLOOD6}) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p $proto --dport $port $statemodulenew -m recent --set --name $port");
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p $proto --dport $port $statemodulenew -m recent --update --seconds $seconds --hitcount $count --name $port -j PORTFLOOD");
                }
            }
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A PORTFLOOD -j $config{DROP}");
        if ($config{PORTFLOOD6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A PORTFLOOD -j $config{DROP}");
        }
    }

    $config{CONNLIMIT} =~ s/\s//g;
    if ($config{CONNLIMIT}) {
        foreach my $connlimit (split(/\,/,$config{CONNLIMIT})) {
            my ($port,$limit) = split(/\;/,$connlimit);
            if (($port < 0) or ($port > 65535) or ($limit < 1) or ($limit !~ /\d+/)) {&error(__LINE__,"csf: Incorrect CONNLIMIT setting: [$connlimit]")}
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p tcp --syn --dport $port -m connlimit --connlimit-above $limit -j CONNLIMIT");
            if ($config{CONNLIMIT6}) {
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p tcp --syn --dport $port -m connlimit --connlimit-above $limit -j CONNLIMIT");
            }
        }
        if ($config{CONNLIMIT_LOGGING}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CONNLIMIT -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *ConnLimit* '");}
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A CONNLIMIT -p tcp -j REJECT --reject-with tcp-reset");
        if ($config{CONNLIMIT6}) {
            if ($config{CONNLIMIT_LOGGING}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CONNLIMIT -m limit --limit 30/m --limit-burst 5 -j $logintarget 'Firewall: *ConnLimit* '");}
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A CONNLIMIT -p tcp -j REJECT --reject-with tcp-reset");
        }
    }

    if ($config{UDPFLOOD}) {
        foreach my $item (split(/\,/,$config{UDPFLOOD_ALLOWUSER})) {
            $item =~ s/\s//g;
            my $uid = (getpwnam($item))[2];
            if ($uid) {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A UDPFLOOD -p udp -m owner --uid-owner $uid -j RETURN",1);
                if ($config{IPV6}) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A UDPFLOOD -p udp -m owner --uid-owner $uid -j RETURN",1);
                }
            }
        }
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A UDPFLOOD -p udp -m owner --uid-owner 0 -j RETURN",1);
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A UDPFLOOD $ethdevout -p udp -m limit --limit $config{UDPFLOOD_LIMIT} --limit-burst $config{UDPFLOOD_BURST} -j RETURN");
        if ($config{UDPFLOOD_LOGGING}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A UDPFLOOD -m limit --limit 30/m --limit-burst 5 -j $logouttarget 'Firewall: *UDPFLOOD* '");}
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A UDPFLOOD $ethdevout -p udp -j $config{DROP_OUT}");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A LOCALOUTPUT $ethdevout -p udp -j UDPFLOOD");
        if ($config{IPV6}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A UDPFLOOD -p udp -m owner --uid-owner 0 -j RETURN",1);
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A UDPFLOOD $ethdevout -p udp -m limit --limit $config{UDPFLOOD_LIMIT} --limit-burst $config{UDPFLOOD_BURST} -j RETURN");
            if ($config{UDPFLOOD_LOGGING}) {&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A UDPFLOOD -m limit --limit 30/m --limit-burst 5 -j $logouttarget 'Firewall: *UDPFLOOD* '");}
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A UDPFLOOD $ethdevout -p udp -j $config{DROP_OUT}");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A LOCALOUTPUT $ethdevout -p udp -j UDPFLOOD");
        }
    }
    my $icmp_in_rate = "";
    my $icmp_out_rate = "";
    if ($config{ICMP_IN_RATE}) {$icmp_in_rate = "-m limit --limit $config{ICMP_IN_RATE}"}
    if ($config{ICMP_OUT_RATE}) {$icmp_out_rate = "-m limit --limit $config{ICMP_OUT_RATE}"}

    if ($config{ICMP_IN}) {
        if ($config{ICMP_IN_RATE}) {
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p icmp --icmp-type echo-request $icmp_in_rate -j $accept");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p icmp --icmp-type echo-request -j $dropin");
        }
    } else {
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p icmp --icmp-type echo-request -j $dropin");
    }
    if ($config{ICMP_TIMESTAMPDROP}) {
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p icmp --icmp-type timestamp-request -j $dropin");
    }
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p icmp -j $accept");

    if ($config{ICMP_OUT}) {
        if ($config{ICMP_OUT_RATE}) {
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout -p icmp --icmp-type echo-request $icmp_out_rate -j $accept");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout -p icmp --icmp-type echo-request -j $dropout");
        }
    } else {
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout -p icmp --icmp-type echo-request -j $dropout");
    }
    if ($config{ICMP_TIMESTAMPDROP}) {
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout -p icmp --icmp-type timestamp-reply -j $dropout");
    }
    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout -p icmp -j $accept");

    if ($config{IPV6}) {
        if ($config{IPV6_ICMP_STRICT}) {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type destination-unreachable -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type packet-too-big -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type time-exceeded -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type parameter-problem -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type echo-request -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type echo-reply -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type router-advertisement -m hl --hl-eq 255 -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type neighbor-solicitation -m hl --hl-eq 255 -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type neighbor-advertisement -m hl --hl-eq 255 -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type redirect -m hl --hl-eq 255 -j $accept");
        } else {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 -j $accept");
        }

        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 -j $accept");
#		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type destination-unreachable -j $accept");
#		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type packet-too-big -j $accept");
#		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type time-exceeded -j $accept");
#		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type parameter-problem -j $accept");
#		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type echo-request -j $accept");
#		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type echo-reply -j $accept");
#		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type router-advertisement -m hl --hl-eq 255 -j $accept");
#		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type neighbor-solicitation -m hl --hl-eq 255 -j $accept");
#		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type neighbor-advertisement -m hl --hl-eq 255 -j $accept");
#		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type redirect -m hl --hl-eq 255 -j $accept");
    }

    if ($config{LF_SPI}) {
        if ($config{USE_FTPHELPER}) {
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t raw -A PREROUTING -p tcp --dport $config{USE_FTPHELPER} -j CT --helper ftp");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t raw -A OUTPUT -p tcp --dport $config{USE_FTPHELPER} -j CT --helper ftp");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin $statemodule RELATED -m helper --helper ftp -j $accept");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout $statemodule RELATED -m helper --helper ftp -j $accept");

            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin $statemodule ESTABLISHED -j $accept");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout $statemodule ESTABLISHED -j $accept");
        } else {
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin $statemodule ESTABLISHED,RELATED -j $accept");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout $statemodule ESTABLISHED,RELATED -j $accept");
        }
    } else {
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p udp -m udp --dport 32768:61000 -j $accept");
        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p tcp -m tcp --dport 32768:61000 ! --syn -j $accept");
    }
    if ($config{IPV6}) {
        if ($config{IPV6_SPI}) {
            if ($config{USE_FTPHELPER}) {
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t raw -A PREROUTING -p tcp --dport $config{USE_FTPHELPER} -j CT --helper ftp");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t raw -A OUTPUT -p tcp --dport $config{USE_FTPHELPER} -j CT --helper ftp");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin $statemodule RELATED -m helper --helper ftp -j $accept");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout $statemodule RELATED -m helper --helper ftp -j $accept");
                
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INPUT $eth6devin $statemodule ESTABLISHED -j $accept");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $eth6devout $statemodule ESTABLISHED -j $accept");
            } else {
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INPUT $eth6devin $statemodule ESTABLISHED,RELATED -j $accept");
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $eth6devout $statemodule ESTABLISHED,RELATED -j $accept");
            }
        } else {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INPUT $eth6devin -p udp -m udp --dport 32768:61000 -j $accept");
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INPUT $eth6devin -p tcp -m tcp --dport 32768:61000 ! --syn -j $accept");
        }
    }

    $config{PORTKNOCKING} =~ s/\s//g;
    if ($config{PORTKNOCKING}) {
        foreach my $portknock (split(/\,/,$config{PORTKNOCKING})) {
            my ($port,$proto,$timeout,$knocks) = split(/\;/,$portknock,4);
            my @steps = split(/\;/,$knocks);
            my $nsteps = @steps;
            if ($nsteps < 3) {
                print "csf: Error - not enough Port Knocks for port $port [$knocks]\n";
                next;
            }
            for (my $step = 1; $step < $nsteps+1; $step++) {
                my $ar = $step - 1;
                if ($step == 1) {
                    if ($config{PORTKNOCKING_LOG}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p $proto --dport $steps[$ar] $statemodulenew -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Knock: *$port\_S$step* '")}
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p $proto --dport $steps[$ar] $statemodulenew -m recent --set --name PK\_$port\_S$step");
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p $proto --dport $steps[$ar] $statemodulenew -j DROP");
                } else {
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -N PK\_$port\_S$step\_IN");
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A PK\_$port\_S$step\_IN -m recent --name PK\_$port\_S".($step - 1)." --remove");
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A PK\_$port\_S$step\_IN -m recent --name PK\_$port\_S$step --set");
                    if ($config{PORTKNOCKING_LOG}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A PK\_$port\_S$step\_IN -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Knock: *$port\_S$step* '")}
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A PK\_$port\_S$step\_IN -j DROP");
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p $proto --dport $steps[$ar] $statemodulenew -m recent --rcheck --seconds $timeout --name PK\_$port\_S".($step - 1)." -j PK\_$port\_S$step\_IN");
                }
            }
            if ($config{PORTKNOCKING_LOG}) {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p $proto --dport $port $statemodulenew -m recent --rcheck --seconds $timeout --name PK\_$port\_S$nsteps -m limit --limit 30/m --limit-burst 5 -j LOG --log-prefix 'Knock: *$port\_IN* '")}
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p $proto --dport $port $statemodulenew -m recent --rcheck --seconds $timeout --name PK\_$port\_S$nsteps -j ACCEPT");
        }
    }

    if ($config{FASTSTART}) {$faststart = 1}
    $config{TCP_IN} =~ s/\s//g;
    if ($config{TCP_IN} ne "") {
        foreach my $port (split(/\,/,$config{TCP_IN})) {
            if ($port eq "") {next}
            if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid TCP_IN port [$port]")}
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p tcp $statemodulenew --dport $port -j $accept");
        }
    }
    if ($config{FASTSTART}) {&faststart("TCP_IN")}

    if ($config{FASTSTART}) {$faststart = 1}
    $config{TCP6_IN} =~ s/\s//g;
    if ($config{IPV6} and $config{TCP6_IN} ne "") {
        foreach my $port (split(/\,/,$config{TCP6_IN})) {
            if ($port eq "") {next}
            if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid TCP6_IN port [$port]")}
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INPUT $eth6devin -p tcp $statemodule6new --dport $port -j $accept");
        }
    }
    if ($config{FASTSTART}) {&faststart("TCP6_IN")}

    if ($config{FASTSTART}) {$faststart = 1}
    $config{TCP_OUT} =~ s/\s//g;
    if ($config{TCP_OUT} ne "") {
        foreach my $port (split(/\,/,$config{TCP_OUT})) {
            if ($port eq "") {next}
            if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid TCP_OUT port [$port]")}
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout -p tcp $statemodulenew --dport $port -j $accept");
        }
    }
    if ($config{FASTSTART}) {&faststart("TCP_OUT")}

    if ($config{FASTSTART}) {$faststart = 1}
    $config{TCP6_OUT} =~ s/\s//g;
    if ($config{IPV6} and $config{TCP6_OUT} ne "") {
        foreach my $port (split(/\,/,$config{TCP6_OUT})) {
            if ($port eq "") {next}
            if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid TCP6_OUT port [$port]")}
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $eth6devout -p tcp $statemodule6new --dport $port -j $accept");
        }
    }
    if ($config{FASTSTART}) {&faststart("TCP6_OUT")}

    if ($config{FASTSTART}) {$faststart = 1}
    $config{UDP_IN} =~ s/\s//g;
    if ($config{UDP_IN} ne "") {
        foreach my $port (split(/\,/,$config{UDP_IN})) {
            if ($port eq "") {next}
            if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid UDP_IN port [$port]")}
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p udp $statemodulenew --dport $port -j $accept");
        }
    }
    if ($config{FASTSTART}) {&faststart("UDP_IN")}

    if ($config{FASTSTART}) {$faststart = 1}
    $config{UDP6_IN} =~ s/\s//g;
    if ($config{IPV6} and $config{UDP6_IN} ne "") {
        foreach my $port (split(/\,/,$config{UDP6_IN})) {
            if ($port eq "") {next}
            if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid UDP6_IN port [$port]")}
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INPUT $eth6devin -p udp $statemodule6new --dport $port -j $accept");
        }
    }
    if ($config{FASTSTART}) {&faststart("UDP6_IN")}

    if ($config{FASTSTART}) {$faststart = 1}
    $config{UDP_OUT} =~ s/\s//g;
    if ($config{UDP_OUT} ne "") {
        foreach my $port (split(/\,/,$config{UDP_OUT})) {
            if ($port eq "") {next}
            if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid UDP_OUT port [$port]")}
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout -p udp $statemodulenew --dport $port -j $accept");
        }
    }
    if ($config{FASTSTART}) {&faststart("UDP_OUT")}

    if ($config{FASTSTART}) {$faststart = 1}
    $config{UDP6_OUT} =~ s/\s//g;
    if ($config{IPV6} and $config{UDP6_OUT} ne "") {
        foreach my $port (split(/\,/,$config{UDP6_OUT})) {
            if ($port eq "") {next}
            if ($port !~ /^[\d:]*$/) {&error(__LINE__,"Invalid UDP6_OUT port [$port]")}
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $eth6devout -p udp $statemodule6new --dport $port -j $accept");
        }
    }
    if ($config{FASTSTART}) {&faststart("UDP6_OUT")}

#	if ($config{IPV6}) {
#		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A INPUT $eth6devin -p udp -m frag --fraglast -j $accept");
#	}

#	my $icmp_in_rate = "";
#	my $icmp_out_rate = "";
#	if ($config{ICMP_IN_RATE}) {$icmp_in_rate = "-m limit --limit $config{ICMP_IN_RATE}"}
#	if ($config{ICMP_OUT_RATE}) {$icmp_out_rate = "-m limit --limit $config{ICMP_OUT_RATE}"}
#
#	if ($config{ICMP_IN}) {
#		&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p icmp --icmp-type echo-request $icmp_in_rate -j $accept");
#		&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout -p icmp --icmp-type echo-reply $icmp_out_rate -j $accept");
#	}
#
#	if ($config{ICMP_OUT}) {
#		&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout -p icmp --icmp-type echo-request $icmp_out_rate -j $accept");
#		&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p icmp --icmp-type echo-reply $icmp_in_rate -j $accept");
#	}
#
#	&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p icmp --icmp-type time-exceeded -j $accept");
#	&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A INPUT $ethdevin -p icmp --icmp-type destination-unreachable -j $accept");
#
#	&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout -p icmp --icmp-type time-exceeded -j $accept");
#	&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A OUTPUT $ethdevout -p icmp --icmp-type destination-unreachable -j $accept");
#
#	if ($config{IPV6}) {
#		if ($config{IPV6_ICMP_STRICT}) {
#			&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type destination-unreachable -j $accept");
#			&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type packet-too-big -j $accept");
#			&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type time-exceeded -j $accept");
#			&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type parameter-problem -j $accept");
#			&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type echo-request -j $accept");
#			&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type echo-reply -j $accept");
#			&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type router-advertisement -m hl --hl-eq 255 -j $accept");
#			&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type neighbor-solicitation -m hl --hl-eq 255 -j $accept");
#			&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type neighbor-advertisement -m hl --hl-eq 255 -j $accept");
#			&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 --icmpv6-type redirect -m hl --hl-eq 255 -j $accept");
#		} else {
#			&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A INPUT $eth6devin -p icmpv6 -j $accept");
#		}
#
#		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 -j $accept");
##		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type destination-unreachable -j $accept");
##		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type packet-too-big -j $accept");
##		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type time-exceeded -j $accept");
##		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type parameter-problem -j $accept");
##		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type echo-request -j $accept");
##		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type echo-reply -j $accept");
##		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type router-advertisement -m hl --hl-eq 255 -j $accept");
##		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type neighbor-solicitation -m hl --hl-eq 255 -j $accept");
##		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type neighbor-advertisement -m hl --hl-eq 255 -j $accept");
##		&syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose  -A OUTPUT $eth6devout -p icmpv6 --icmpv6-type redirect -m hl --hl-eq 255 -j $accept");
#	}

    if (-e "/etc/csf/csf.redirect") {
        my $dnat = 0;
        my @entries = ConfigServer::Slurp::slurp("/etc/csf/csf.redirect");
        foreach my $line (@entries) {
            if ($line =~ /^Include\s*(.*)$/) {
                my @incfile = ConfigServer::Slurp::slurp($1);
                push @entries,@incfile;
            }
        }
        foreach my $line (@entries) {
            $line =~ s/$cleanreg//g;
            if ($line eq "") {next}
            if ($line =~ /^\s*\#|Include/) {next}
            my ($redirect,$comment) = split (/\s/,$line,2);
            my ($ipx,$porta,$ipy,$portb,$proto) = split (/\|/,$redirect);
            unless ($proto eq "tcp" or $proto eq "udp") {&error(__LINE__,"csf: Incorrect csf.redirect  setting ([$proto]): [$line]")}
            unless ($ipx eq "*" or ConfigServer::CheckIP::checkip(\$ipx)) {&error(__LINE__,"csf: Incorrect csf.redirect  setting ([$ipx]): [$line]")}
            unless ($porta eq "*" or $porta > 0 or $porta < 65536) {&error(__LINE__,"csf: Incorrect csf.redirect  setting ([$porta]): [$line]")}
            unless ($ipy eq "*" or ConfigServer::CheckIP::checkip(\$ipy)) {&error(__LINE__,"csf: Incorrect csf.redirect  setting ([$ipy]): [$line]")}
            unless ($portb eq "*" or $portb > 0 or $portb < 65536) {&error(__LINE__,"csf: Incorrect csf.redirect  setting ([$portb]): [$line]")}
            if ($ipy eq "*") {
                if ($ipx eq "*") {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -A PREROUTING $ethdevin -p $proto --dport $porta -j REDIRECT --to-ports $portb")}
                else {&syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -A PREROUTING $ethdevin -p $proto -d $ipx --dport $porta -j REDIRECT --to-ports $portb")}
            } else {
                unless ($dnat) {
                    open (my $OUT,">","/proc/sys/net/ipv4/ip_forward");
                    flock ($OUT, Fcntl::LOCK_EX( ));
                    print $OUT "1";
                    close ($OUT);
                    $dnat = 1;
                }
                if ($ipx ne "*" and $porta eq "*") {
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -A PREROUTING $ethdevin -p $proto -d $ipx -j DNAT --to-destination $ipy");
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -A POSTROUTING $ethdevout -p $proto -d $ipy -j SNAT --to-source $ipx");
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A FORWARD $ethdevin -p $proto -d $ipy  $statemodulenew -j ACCEPT");
                }
                elsif ($ipx ne "*" and $porta ne "*" and $portb ne "*") {
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -A PREROUTING $ethdevin -p $proto -d $ipx --dport $porta -j DNAT --to-destination $ipy:$portb");
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -A POSTROUTING $ethdevout -p $proto -d $ipy -j SNAT --to-source $ipx");
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A FORWARD $ethdevin -p $proto -d $ipy --dport $portb  $statemodulenew -j ACCEPT");
                }
                else {&error(__LINE__,"csf: Invalid csf.redirect format [$line]")}
            }
        }
        if ($dnat and $config{LF_SPI}) {
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A FORWARD $ethdevin $statemodule ESTABLISHED,RELATED -j ACCEPT");
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A FORWARD $ethdevin -j LOGDROPIN");
        }
    }
    return;
}
# end doportfilters
###############################################################################
# start dodisable
sub dodisable {
    open (my $OUT, ">", "/etc/csf/csf.disable");
    flock ($OUT, Fcntl::LOCK_EX( ));
    close ($OUT);
    unless ($config{GENERIC}) {
        sysopen (my $CONF, "/etc/chkserv.d/chkservd.conf", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( )) or &error(__LINE__,"Could not open /etc/chkserv.d/chkservd.conf: $!");
        flock ($CONF, Fcntl::LOCK_EX( )) or &error(__LINE__,"Could not lock /etc/chkserv.d/chkservd.conf: $!");
        my $text = join("", <$CONF>);
        my @conf = split(/$slurpreg/,$text);
        chomp @conf;
        seek ($CONF, 0, 0);
        truncate ($CONF, 0);
        foreach my $line (@conf) {
            if ($line =~ /^lfd:/) {$line = "lfd:0"}
            print $CONF $line."\n";
        }
        close ($CONF) or &error(__LINE__,"Could not close /etc/conf: $!");
    }
    if ($config{DIRECTADMIN}) {
        sysopen (my $CONF, "/usr/local/directadmin/data/admin/services.status", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( )) or &error(__LINE__,"Could not open /usr/local/directadmin/data/admin/services.status: $!");
        flock ($CONF, Fcntl::LOCK_EX( )) or &error(__LINE__,"Could not lock /usr/local/directadmin/data/admin/services.status: $!");
        my $text = join("", <$CONF>);
        my @conf = split(/$slurpreg/,$text);
        chomp @conf;
        seek ($CONF, 0, 0);
        truncate ($CONF, 0);
        foreach my $line (@conf) {
            if ($line =~ /^lfd=/) {$line = "lfd=OFF"}
            print $CONF $line."\n";
        }
        close ($CONF) or &error(__LINE__,"Could not close /usr/local/directadmin/data/admin/services.status: $!");
    }

    ConfigServer::Service::stoplfd();
    &dostop(0);

    ConfigServer::Logger::logpass( "CSF and LFD have been $C{redl}disabled$C{greym}! Use $C{greend}'csf -e'$C{greym} to re-enable$C{end}" );

    return;
}
# end dodisable
###############################################################################
# start doenable
sub doenable
{
    unless (-e "/etc/csf/csf.disable")
    {
        ConfigServer::Logger::logfail( "CSF and LFD are not $C{redl}disabled$C{greym}!$C{end}" );
        exit 0;
    }

    unlink ("/etc/csf/csf.disable");
    &dostart;
    ConfigServer::Service::startlfd();
    unless ($config{GENERIC})
    {
        sysopen (my $CONF, "/etc/chkserv.d/chkservd.conf", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( )) or &error(__LINE__,"Could not open /etc/chkserv.d/chkservd.conf: $!");
        flock ($CONF, Fcntl::LOCK_EX( )) or &error(__LINE__,"Could not lock /etc/chkserv.d/chkservd.conf: $!");
        my $text = join("", <$CONF>);
        my @conf = split(/$slurpreg/,$text);
        chomp @conf;
        seek ($CONF, 0, 0);
        truncate ($CONF, 0);
        foreach my $line (@conf) {
            if ($line =~ /^lfd:/) {$line = "lfd:1"}
            print $CONF $line."\n";
        }
        close ($CONF) or &error(__LINE__,"Could not close /etc/conf: $!");
        open (my $OUT, ">", "/etc/chkserv.d/lfd");
        flock ($OUT, Fcntl::LOCK_EX( ));
        print $OUT "service[lfd]=x,x,x,service lfd restart,lfd,root\n";
        close ($OUT);
    }
    if ($config{DIRECTADMIN}) {
        sysopen (my $CONF, "/usr/local/directadmin/data/admin/services.status", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( )) or &error(__LINE__,"Could not open /usr/local/directadmin/data/admin/services.status: $!");
        flock ($CONF, Fcntl::LOCK_EX( )) or &error(__LINE__,"Could not lock /usr/local/directadmin/data/admin/services.status: $!");
        my $text = join("", <$CONF>);
        my @conf = split(/$slurpreg/,$text);
        chomp @conf;
        seek ($CONF, 0, 0);
        truncate ($CONF, 0);
        foreach my $line (@conf) {
            if ($line =~ /^lfd=/) {$line = "lfd=ON"}
            print $CONF $line."\n";
        }
        close ($CONF) or &error(__LINE__,"Could not close /usr/local/directadmin/data/admin/services.status: $!");
    }

    ConfigServer::Logger::logpass( "CSF and LFD have been $C{greenl}enabled$C{greym}! Use $C{greenl}'csf -x'$C{greym} to disable$C{end}" );

    return;
}
# end doenable
###############################################################################
# start crontab
sub crontab {
    my $act = shift;
    my @crontab = ConfigServer::Slurp::slurp("/etc/crontab");
    my $hit = 0;
    my @newcrontab;
    foreach my $line (@crontab) {
        if ($line =~ /csf(\.pl)? -f/) {
            $hit = 1;
            if ($act eq "add") {
                push @newcrontab, $line;
            }
        } else {
            push @newcrontab, $line;
        }
    }
    if (($act eq "add") and !( $hit )) {
        push @newcrontab, "*/$config{TESTING_INTERVAL} * * * * root /usr/sbin/csf -f > /dev/null 2>&1";
    }

    if (($act eq "remove") and !( $hit )) {
        # don't do anything
    } else {
        sysopen (my $CRONTAB, "/etc/crontab", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( )) or die "Could not open /etc/crontab: $!";
        flock ($CRONTAB, Fcntl::LOCK_EX( )) or die "Could not lock /etc/crontab: $!";
        seek ($CRONTAB, 0, 0);
        truncate ($CRONTAB, 0);
        foreach my $line (@newcrontab) {
            print $CRONTAB $line."\n";
        }
        close ($CRONTAB) or die "Could not close /etc/crontab: $!";
    }
    return;
}

sub error
{
    my $line = shift;
    my $error = shift;
    my $verbose;

    if ( $config{DEBUG} >= 1 )
    {
        $verbose = "--verbose";
    }

    # #
    #   Error › Single Command
    #   
    #   Single command failed (eg: csf -dr / csf -ar).
    #   CSF not restarting. 
    #   
    #   CSF still running, leave it be.
    #   
    #   $restart        1           csf was starting or restarting
    #                   undef       csf was running a single command
    # #

    my $restart = $rollback{saved};
    if ( !$restart )
    {
        if ( $error !~ /numiptent/ )
        {
            print "Error: $error, at line $line\n";
            print "Only the command above failed. The firewall was not changed.\n";

            ConfigServer::Logger::logfile( "error", "csf command failed; firewall was not changed. Error: $error, at line $line" );
            exit 1;
        }
    }

    # #
    #   Error › Remove Firewall
    #   
    #   Removes all firewall rules; allows all traffic.
    #   Uses system() and not syscommand(). With FASTSTART, syscommand()
    #   only adds cmds to a list, and would never run here.
    # #

    my @verbose     = defined( $verbose ) ? ( $verbose ) : ( );
    my @firewalls   = ( [ @config{ qw( IPTABLES NAT RAW MANGLE ) } ] );

    push( @firewalls, [ @config{ qw( IP6TABLES NAT6 RAW6 MANGLE6 ) } ] )
        if $config{IPV6};

    for my $fw ( @firewalls )
    {
        my ( $iptables, $nat, $raw, $mangle ) = @{$fw};
        for my $chain ( "INPUT", "OUTPUT", "FORWARD" )
        {
            system( $iptables, @verbose, "--policy", $chain, "ACCEPT" );
        }

        my @tables = ( "filter" );
        push( @tables, "nat" )
            if $nat;

        push( @tables, "raw" )
            if $raw;

        push( @tables, "mangle" )
            if $mangle;

        for my $table ( @tables )
        {
            system( $iptables, @verbose, "-t", $table, "--flush" );
            system( $iptables, @verbose, "-t", $table, "--delete-chain" );
        }
    }

    if ( $config{LF_IPSET} )
    {
        system( $config{IPSET}, "flush" );
        system( $config{IPSET}, "destroy" );
    }

    # #
    #   Error › Rollback
    #   
    #   Restart failed, put back the firewall that was running before,
    #   make sure admin can still connect to the server.
    #   
    #   Does NOT create /etc/csf/csf.error, since that would stop lfd.
    #   
    #   If there is no firewall to put back, or if putting it back 
    #   fails, the server would be left open, and the admin can't
    #   be locked out.
    # #

    if ( $restart and rollback_usable( $error ) and rollback_restore( ) )
    {
        print "Error: $error, at line $line\n";
        print "*WARNING* Your changes were NOT applied. Previous firewall rules have been restored.\n";
        print "*WARNING* Fix the error above, then restart csf.\n";

        # #
        #   Lfd and cron hide messages above, so we additionally write to lfd.log
        # #

        ConfigServer::Logger::logfile( "error", "csf restart failed; changes were not applied, previous firewall put back. Error: $error, at line $line" );

        if ( $config{TESTING} )
        {
            crontab( "add" );
        }

        exit 1;
    }

    print "Error: $error, at line $line\n";
    open (my $OUT,">", "/etc/csf/csf.error");
    flock ($OUT, Fcntl::LOCK_EX( ));
    print $OUT "Error: $error, at line $line in /usr/sbin/csf\n";
    close ($OUT);
    if ($config{TESTING}) {&crontab("remove")}
    exit 1;
}

# #
#   Rollback › Run
#   
#   Run single command, get the output.
#   
#   Can also send text to the command, which is how the rules are 
#   given to iptables-restore.
#   
#   Doesn't use shell, pecial chars in a rule can't run anything else.
#   
#   @params     cmd             arrayref    Cmd and args
#               input           str|undef   Text to send to the cmd
#                                               str             Text is sent
#                                               undef           Nothing is sent
#               no_warn         bool        (Optional) If warnings are left out of the output
#                                               1               Left out; use when saving rules, or a
#                                                               warning ends up in the middle of a rule
#                                               0               Included (default)
#   @return     ok              bool        If the cmd worked
#                                               1               Cmd ran and worked
#                                               0               Cmd not found, did not start, or failed
#               output          str         What the cmd printed
#                                               str             Output, or the reason it failed
#                                               ''              Cmd printed nothing
# #

sub rollback_run
{
    my ( $cmd, $input, $no_warn ) = @_;

    return ( 0, "command not found" )
        if !defined( $cmd->[ 0 ] ) or !-x $cmd->[ 0 ];

    # #
    #   iptables-restore can quit when it hits a bad rule, while csf
    #   is still sending the rest. Without this line, it would kill csf.
    # #

    local $SIG{PIPE} = 'IGNORE';

    my ( $childin, $childout );
    my $childerr;

    local *ROLLBACK_NULL;
    if ( $no_warn and open( ROLLBACK_NULL, '>', '/dev/null' ) )
    {
        $childerr = '>&ROLLBACK_NULL';
    }

    my $pid = eval { IPC::Open3::open3( $childin, $childout, $childerr, @{ $cmd } ) };
    return ( 0, "cannot run [ $cmd->[ 0 ] ]: $@" )
        if !$pid;

    print {$childin} $input
        if defined( $input );
    close( $childin );

    my $output = do { local $/; <$childout> };
    waitpid( $pid, 0 );

    return ( $? == 0 ? 1 : 0, defined( $output ) ? $output : '' );
}

# #
#   Rollback › Save
#   
#   Saves a copy of the running firewall into memory, so that it
#   can be restored if something screws up.
#   
#   Leave out warnings that iptables can print, since one warning
#   in the copy makes the restore fail.
#       Eg:     '# Warning: iptables-legacy tables present'
#   
#   Saves to:
#       $rollback{saved}    1           This sub was run
#       $rollback{ipv4}     str         Ip4 rules
#                           undef       Could not get Ip4 rules
#       $rollback{ipv6}     str         Ip6 rules
#                           undef       Ip6 is off, or could not get rules
#       $rollback{ipset}    str         IP lists (ipset)
#                           undef       LF_IPSET is off, or could not get lists
#   
#   @return     void
# #

sub rollback_save
{
    ConfigServer::Logger::loginfo( "Rollback is saving a copy of your current firewall rules.$C{end}" );
    
    %rollback       = ( saved => 1 );
    my $re_rule     = qr/^(?:[*:\[-]|COMMIT)/;

    my ( $ok, $out )        = rollback_run( [ $config{IPTABLES_SAVE} ], undef, 1 );
    $rollback{ipv4}         = join( '', map { "$_\n" } grep { /$re_rule/ } split( /\n/, $out ) )
                                if $ok;

    if ( $config{IPV6} )
    {
        ( $ok, $out )       = rollback_run( [ $config{IP6TABLES_SAVE} ], undef, 1 );
        $rollback{ipv6}     = join( '', map { "$_\n" } grep { /$re_rule/ } split( /\n/, $out ) )
                                if $ok;
    }

    if ( $config{LF_IPSET} )
    {
        ( $ok, $out )       = rollback_run( [ $config{IPSET}, 'save' ], undef, 1 );
        $rollback{ipset}    = join( '', map { "$_\n" } grep { /^(?:create|add) / } split( /\n/, $out ) )
                                if $ok;
    }

    return;
}

# #
#   Rollback › Usable
#   
#   Check if the saved firewall can be used.
#   
#   It can NOT be used if:
#       -   ROLLBACK_ENABLE = "0" in csf.conf.
#       -   It's not the csf firewall. A csf firewall always has the
#           chain LOCALINPUT; rules from docker or firewalld do not.
#       -   The VPS has no room for more iptable rules (numiptent).
#           Server must be left open, or all connections get blocked.
#       -   Rules are already being restored, another try would loop.
#   
#   @params     error           str         The err that csf stopped on
#   @return                     bool        If saved firewall can be used
#                                               1               Can be used
#                                               0               Can't be used
# #

sub rollback_usable
{
    my ( $error ) = @_;

    return 0
        if !$config{ROLLBACK_ENABLE};

    return 0
        if $rollback{restoring} or ( defined( $error ) and $error =~ /numiptent/ );

    return ( defined( $rollback{ipv4} ) and $rollback{ipv4} =~ /^:LOCALINPUT /m ) ? 1 : 0;
}

# #
#   Rollback › Open
#   
#   Remove all rules, allow all traffic.
#   
#   Used when putting the firewall back ends up failing part way.
#   Without this, the server could block everything, including the
#   admin.
#   
#   @params     save            str         Saved rules; show which tables are used
#               restore         str         Path to iptables-restore or ip6tables-restore
#   @return     void
# #

sub rollback_open
{
    my ( $save, $restore ) = @_;

    my %chains =
    (
        filter  => [ qw( INPUT FORWARD OUTPUT ) ],
        nat     => [ qw( PREROUTING INPUT OUTPUT POSTROUTING ) ],
        mangle  => [ qw( PREROUTING INPUT FORWARD OUTPUT POSTROUTING ) ],
        raw     => [ qw( PREROUTING OUTPUT ) ],
    );

    for my $table ( qw( filter nat mangle raw ) )
    {
        next
            if $table ne 'filter' and $save !~ /^\*$table$/m;

        rollback_run( [ $restore ], "*$table\n" . join( '', map { ":$_ ACCEPT [0:0]\n" } @{ $chains{ $table } } ) . "COMMIT\n" );
    }

    return;
}

# #
#   Rollback › Ports
#   
#   Open ports that are in csf.conf, but not in the firewall that was
#   put back.
#       Eg:     Admin changes the ssh port to '2222', and the restart
#               fails. The old firewall does not know port 2222, so 
#               admin would be locked out.
#   
#   Ports are added after the block list, so blocked ips would stay
#   blocked.
#   
#   @params     save            str         Saved rules
#               iptables        str         Path to iptables / ip6tables
#               ports           str         Ports from TCP_IN / TCP6_IN
#               type            str         Name shown in messages
#                                               IPv4            Ports are from TCP_IN
#                                               IPv6            Ports are from TCP6_IN
#   @return     void
# #

sub rollback_ports
{
    my ( $save, $iptables, $ports, $type ) = @_;

    my @wait = split( ' ', defined( $config{IPTABLESWAIT} ) ? $config{IPTABLESWAIT} : '' );
    for my $port ( split( /,/, defined( $ports ) ? $ports : '' ) )
    {
        $port =~ s/\s//g;

        next
            if $port !~ /\A\d+(?::\d+)?\z/;

        next
            if $save =~ /^-A (?:INPUT|LOCALINPUT) (?!.*-s ).*-p tcp .*--dport $port .*-j (?:LOG)?ACCEPT$/m;

        my ( $ok, $out ) = rollback_run( [ $iptables, @wait, qw( -A LOCALINPUT ! -i lo -p tcp --dport ), $port, qw( -j ACCEPT ) ] );
        print $ok
            ? "Opened $type TCP port $port from csf.conf; the previous firewall did not have it.\n"
            : "*WARNING* Could not open $type TCP port $port: $out\n";
    }

    return;
}

# #
#   Rollback › Session
#   
#   Fetch the IP for the admin who ran csf over ssh.
#   
#   Looks at the app that started csf, then the app that started
#   that one, and so on, until it finds the ssh server.
#   
#   Does NOT use the env var SSH_CONNECTION, since sudo removes it
#   and any user can change it.
#   
#   @return     ip              str         IP of the admin
#                                               str             IP addr
#                                               ''              Not ran over SSH (cron, lfd, web ui, tmux, screen)
# #

sub rollback_session
{
    my $pid = getppid( );

    # #
    #   This usually takes 3 - 6 steps; 50 is a limit so that it
    #   can't loop forever.
    # #

    for ( 1 .. 50 )
    {
        last
            if !$pid or $pid !~ /\A\d+\z/ or $pid <= 1;

        open( my $fh, '<', "/proc/$pid/stat" )
            or last;
    
        my $stat = <$fh>;
        close( $fh );

        my ( $name, $parent ) = defined( $stat ) ? $stat =~ /\A\d+ \((.*)\) \S (\d+) /s : ( );
        last
            if !defined( $parent );

        if ( $name =~ /\A(?:sshd|dropbear)/ )
        {
            my $ip = rollback_peer( $pid );
            return $ip
                if $ip ne '';
        }

        $pid = $parent;
    }

    return '';
}

# #
#   Rollback › Peer
#   
#   Get the ip that is associated to a program. Used on SSH server to 
#   figure out who is logged in
#   
#   @params     pid             int         PID of program
#   @return     ip              str         IP on the other end of a connection
#                                               str             IP addr
#                                               ''              No connection found
# #

sub rollback_peer
{
    my ( $pid ) = @_;

    my %conns;

    for my $file ( '/proc/net/tcp', '/proc/net/tcp6' )
    {
        open( my $fh, '<', $file ) or next;

        while ( my $line = <$fh> )
        {
            my @f = split( ' ', $line );

            next
                if @f < 10 or $f[ 3 ] ne '01';

            my ( $hex ) = split( /:/, $f[ 2 ] );
            $conns{ $f[ 9 ] } = $hex;
        }

        close( $fh );
    }

    opendir( my $dh, "/proc/$pid/fd" ) or return '';
    my @fds = sort { $a <=> $b } grep { /\A\d+\z/ } readdir( $dh );
    closedir( $dh );

    for my $fd ( @fds )
    {
        my $link = readlink( "/proc/$pid/fd/$fd" );

        next
            if !defined( $link ) or $link !~ /\Asocket:\[(\d+)\]\z/ or !defined( $conns{ $1 } );

        # #
        #   Linux lists the ip as hex; turn it into normal text
        # #

        my $ip = ConfigServer::CheckIP::addr_hex_to_ip( $conns{ $1 }, undef, { host_order => 1 } );

        return ConfigServer::CheckIP::addr_normalize( $ip )
            if defined( $ip );
    }

    return '';
}

# #
#   Rollback › Allow
#   
#   Make sure admin can still connect after the old firewall is
#   restored.
#   
#   Allows:
#       -   admin IP who ran csf over ssh. Allows every tcp port,
#           that way it works even if the ssh port is changed.
#       -   Ips in csf.allow that the old firewall does not have yet
#   
#   Rules are added one at a time, a bad one does not stop the rest.
#   
#   @note   An IP is allowed through an iptables rule, no IPs are
#           added to any of the CSF allow/whitelist files.
#   
#   @return     void
# #

sub rollback_allow
{
    my @wait    = split( ' ', defined( $config{IPTABLESWAIT} ) ? $config{IPTABLESWAIT} : '' );
    my $ip      = rollback_session( );

    if ( $ip ne '' and ( $ip !~ /:/ or $config{IPV6} ) )
    {
        my $iptables    = $ip =~ /:/ ? $config{IP6TABLES} : $config{IPTABLES};
        my @rule        = ( qw( ! -i lo -s ), $ip, qw( -p tcp -j ACCEPT ) );

        # #
        #   Remove rules first, in case an earlier failed restart added them
        # #

        rollback_run( [ $iptables, @wait, qw( -D LOCALINPUT ), @rule ] );

        my ( $ok, $out ) = rollback_run( [ $iptables, @wait, qw( -I LOCALINPUT 1 ), @rule ] );
        print $ok
            ? "Your IP $ip stays allowed until the next restart of csf.\n"
            : "*WARNING* Could not allow your IP $ip: $out\n";
    }

    # #
    #   Ips that the old firewall already allows; don't need to add them again
    # #

    my %have;
    for my $line ( split( /\n/, join( "\n", map { defined( $_ ) ? $_ : '' } @rollback{ qw( ipv4 ipv6 ipset ) } ) ) )
    {
        $have{ $1 } = 1
            if $line =~ /^-A ALLOWIN (?!.*--dport)(?!.*--sport).*-s (\S+?)(?:\/32|\/128)? /
            or $line =~ /^add chain_(?:6_)?ALLOW (\S+)/;
    }

    my @allow = ConfigServer::Slurp::slurp( "/etc/csf/csf.allow" );
    for my $line ( @allow )
    {
        push( @allow, ConfigServer::Slurp::slurp( $1 ) )
            if $line =~ /^Include\s*(.*)$/;
    }

    # #
    #   Change these settings; only while adding the ips below:
    #       faststart   0       Add each rule now, not as a single batch
    #       TESTING     0       Skip a bad rule, do not stop with an err
    #       LF_IPSET    0       Add as normal rule; old firewall might not have 
    #                           ipsets.
    # #

    $faststart              = 0;
    local $config{TESTING}  = 0;
    local $config{LF_IPSET} = 0;

    for my $line ( @allow )
    {
        $line =~ s/$cleanreg//g;
        next
            if $line eq '' or $line =~ /^\s*\#|Include/;

        my ( $entry ) = split( /\s/, $line, 2 );
        linefilter( $entry, "allow" )
            if defined( $entry ) and $entry ne '' and !$have{ lc( $entry ) };
    }

    return;
}

# #
#   Rollback › Restore
#   
#   Restore the firewall that was saved by our rollback_save() sub.
#   IP lists (ipsets) should go first, since rules need these to exist.
#   
#   @return                     bool        If the IPv4 firewall was put back
#                                               1               Put back. If ip6 failed, print warning;
#                                                               ip6 left open
#                                               0               Failed. Server left open
# #

sub rollback_restore
{
    $rollback{restoring} = 1;

    my @wait = split( ' ', defined( $config{IPTABLESWAIT} ) ? $config{IPTABLESWAIT} : '' );

    if ( defined( $rollback{ipset} ) and $rollback{ipset} =~ /\S/ )
    {
        my ( $ok, $out ) = rollback_run( [ $config{IPSET}, 'restore', '-exist' ], $rollback{ipset} );
        print "*WARNING* Could not restore the previous ipsets: $out\n"
            if !$ok;
    }

    my ( $ok, $out ) = rollback_run( [ $config{IPTABLES_RESTORE}, @wait ], $rollback{ipv4} );
    if ( !$ok )
    {
        print "*WARNING* Could not restore the previous IPv4 firewall: $out\n";
        rollback_open( $rollback{ipv4}, $config{IPTABLES_RESTORE} );
        return 0;
    }

    rollback_ports( $rollback{ipv4}, $config{IPTABLES}, $config{TCP_IN}, "IPv4" );

    if ( $config{IPV6} and defined( $rollback{ipv6} ) and $rollback{ipv6} =~ /^:LOCALINPUT /m )
    {
        ( $ok, $out ) = rollback_run( [ $config{IP6TABLES_RESTORE}, @wait ], $rollback{ipv6} );
        if ( $ok )
        {
            rollback_ports( $rollback{ipv6}, $config{IP6TABLES}, $config{TCP6_IN}, "IPv6" );
        }
        else
        {
            print "*WARNING* Could not restore the previous IPv6 firewall; IPv6 is open: $out\n";
            rollback_open( $rollback{ipv6}, $config{IP6TABLES_RESTORE} );
        }
    }

    rollback_allow( );

    return 1;
}

# start version
sub version
{
    open (my $IN, "<", "/etc/csf/version.txt") or die "Unable to open version.txt: $!";
    flock ($IN, Fcntl::LOCK_SH( ));
    my $myv = <$IN>;
    close ($IN);
    chomp $myv;
    return $myv;
}

# #
#   csf › Network › Get Interfaces
#   
#   Find every network interface and IP on this server, set which
#   interface the firewall rules apply toward.
#   
#   Saves:
#       %ifaces         All network interfaces
#       %ips            All ip4 on this server
#       $ipscidr6       All ip6 on this server; only if ip6 enabled.
#                           Skip addresses that can't be added.
#   
#   Sets interface used by iptables rules:
#       ETH_DEVICE      Blank       All ip4 interfaces except lo
#                       Set         Only interface specified
#       ETH6_DEVICE     Blank       Same as ETH_DEVICE
#                       Set         Only interface specified
#   
#   An alias in ETH_DEVICE is removed, since iptables can't use them:
#       eth0:1  =>  eth0
#   
#   @sets       $ethdevin       $ethdevout          Ip4 in / out
#               $eth6devin      $eth6devout         Ip5 in / out
#   @return     none
# #

sub getethdev
{
    my $ethdev      = ConfigServer::GetEthDev->new();
    my %g_ifaces    = $ethdev->ifaces;
    my %g_ipv4      = $ethdev->ipv4;
    my %g_ipv6      = $ethdev->ipv6;

    foreach my $key ( keys %g_ifaces )
    {
        $ifaces{$key} = 1;
    }

    foreach my $key ( keys %g_ipv4 )
    {
        $ips{$key} = 1;
    }

    if ( $config{IPV6} )
    {
        foreach my $key ( keys %g_ipv6 )
        {
            eval
            {
                local $SIG{__DIE__} = undef;
                $ipscidr6->add($key);
            };
        }
    }

    ( $config{ETH_DEVICE}, undef ) = split ( /:/, $config{ETH_DEVICE}, 2 );

    if ( $config{ETH_DEVICE} eq "" )
    {
        $ethdevin       = "! -i lo";
        $ethdevout      = "! -o lo";
    }
    else
    {
        $ethdevin       = "-i $config{ETH_DEVICE}";
        $ethdevout      = "-o $config{ETH_DEVICE}";
    }

    if ( $config{ETH6_DEVICE} eq "" )
    {
        $eth6devin      = $ethdevin;
        $eth6devout     = $ethdevout;
    }
    else
    {
        $eth6devin      = "-i $config{ETH6_DEVICE}";
        $eth6devout     = "-o $config{ETH6_DEVICE}";
    }
    return;
}

# #
#   csf › Filter Rules › Line
#
#   Validate simple rule (IP/CIDR), or advanced rule.
#   Add/remove iptables firewall rule.
#   
#   Rule Sources:
#       GLOBAL_ALLOW        /etc/csf/csf.conf
#                           Downloaded rules cached in 
#                               /var/lib/csf/csf.gallow
#   
#       GLOBAL_DENY         /etc/csf/csf.conf
#                           Downloaded rules cached in
#                               /var/lib/csf/csf.gdeny
#   
#       GLOBAL_DYNDNS       /etc/csf/csf.conf
#                           Downloaded hosts cached in 
#                               /var/lib/csf/csf.gdyndns
#                           Resolved rules cached in
#                               /var/lib/csf/csf.tempgdyn
#   
#       DYNDNS              /etc/csf/csf.conf
#                           Hostnames loaded from
#                               /etc/csf/csf.dyndns (+ Include files)
#                           Resolved rules cached in
#                               /var/lib/csf/csf.tempdyn
#   
#   @note       Sub exists in both:
#                   lfd.pl
#                   csf.pl
#       
#	@params		line		str         IP addr, CIDR, or advanced rule
#				ad			str         Rule action: 'allow' or 'deny'
#				chain		str         (Optional) Chain name prefix
#				delete		int|undef	Remove rule when true
#	@return		result		undef		Rule processed, rejected, or skipped
# #

sub linefilter
{
    my $line 		= shift;
    my $ad 			= shift;
    my $chain 		= shift;
    my $delete 		= shift;
    my $pktin 		= "$accept";
    my $pktout 		= "$accept";
    my $localin 	= "ALLOWIN";
    my $localout 	= "ALLOWOUT";
    my $inadd 		= "-I";

    #ConfigServer::Logger::logwarn( "linefilter: Started line [ $line ]" );

    if ($ad eq "deny")
    {
        $inadd 		= "-A";
        $pktin 		= $config{DROP};
        $pktout 	= $config{DROP_OUT};

        if ($config{DROP_IP_LOGGING})
        {
            $pktin = "LOGDROPIN"
        }

        if ($config{DROP_OUT_LOGGING})
        {
            $pktout = "LOGDROPOUT"
        }

        $localin	= "DENYIN";
        $localout	= "DENYOUT";
    }

    my $chainin 	= $chain."IN";
    my $chainout 	= $chain."OUT";

    $line =~ s/\n|\r//g;
    $line = lc $line;
    if ($line =~ /^\#/) {return}
    if ($line =~ /^Include/) {return}
    if ($line eq "") {return}

    my $checkip 	= ConfigServer::CheckIP::checkip(\$line);
    my $iptables 	= $config{IPTABLES};
    my $ipv4 		= 1;
    my $ipv6 		= 0;
    my $linein 		= $ethdevin;
    my $lineout 	= $ethdevout;

    if ($checkip == 6)
    {
        if ($config{IPV6})
        {
            $iptables = $config{IP6TABLES};
            $linein = $eth6devin;
            $lineout = $eth6devout;
            $ipv4 = 0;
            $ipv6 = 1;
        }
        else
        {
            return
        }
    }

    if ($checkip) {
        if ($chain) {
            if ($config{LF_IPSET}) {
                if ($ipv4) {&ipsetadd("chain_$chainin",$line)}
                else {&ipsetadd("chain_6_${chainin}",$line)}
            } else {
                &syscommand(__LINE__,"$iptables $config{IPTABLESWAIT} $verbose -A $chainin $linein -s $line -j $pktin");
                if (($ad eq "deny" and !$config{LF_BLOCKINONLY}) or ($ad ne "deny")) {&syscommand(__LINE__,"$iptables $config{IPTABLESWAIT} $verbose -A $chainout $lineout -d $line -j $pktout")}
            }
        } else {
            if ($delete) {
                if ($config{LF_IPSET}) {
                    if ($ipv4) {&ipsetdel("chain_$localin",$line)}
                    else {&ipsetdel("chain_6_${localin}",$line)}
                } else {
                    &syscommand(__LINE__,"$iptables $config{IPTABLESWAIT} $verbose -D $localin $linein -s $line -j $pktin");
                    if (($ad eq "deny" and !$config{LF_BLOCKINONLY}) or ($ad ne "deny")) {&syscommand(__LINE__,"$iptables $config{IPTABLESWAIT} $verbose -D $localout $lineout -d $line -j $pktout")}
                }
                if (($ad eq "deny") and ($ipv4 and $config{MESSENGER} and $config{MESSENGER_PERM})) {&domessenger($line,"D")}
                if (($ad eq "deny") and ($ipv6 and $config{MESSENGER6} and $config{MESSENGER_PERM})) {&domessenger($line,"D")}
            } else {
                if ($config{LF_IPSET}) {
                    if ($ipv4) {&ipsetadd("chain_$localin",$line)}
                    else {&ipsetadd("chain_6_${localin}",$line)}
                } else {
                    &syscommand(__LINE__,"$iptables $config{IPTABLESWAIT} $verbose $inadd $localin $linein -s $line -j $pktin");
                    if (($ad eq "deny" and !$config{LF_BLOCKINONLY}) or ($ad ne "deny")) {&syscommand(__LINE__,"$iptables $config{IPTABLESWAIT} $verbose $inadd $localout $lineout -d $line -j $pktout")}
                }
                if (($ad eq "deny") and ($ipv4 and $config{MESSENGER} and $config{MESSENGER_PERM})) {&domessenger($line,"A")}
                if (($ad eq "deny") and ($ipv6 and $config{MESSENGER6} and $config{MESSENGER_PERM})) {&domessenger($line,"A")}
            }
        }
    }
    elsif ( $line =~ /\:|\|/ )
    {
        if ( $line !~ /\|/ )
        {
            $line =~ s/\:/\|/g
        }

        # #
        #   Field format / parsing order docs in LineFilter.pm.
        # #

        my ( $parsed, $parse_error ) = ConfigServer::LineFilter::parse_advanced_rule(
            $line,
        );

        return
            if !defined( $parsed );

        $line           = $parsed->{line};

        # #
        #   @note       UID or GID fields are validated before the IP field.
        #               lfd.pl validates UID/GID owner fields, but does NOT apply owner firewall rules.
        #               lfd.pl applies IP/CIDR and IP/port rules (via sub iptablescmd())
        #               csf.pl applies UID/GID firewall rules (via sub syscommand())
        #               Both lfd.pl/csf.pl use the same sub LineFilter::parse_advanced_rule().
        # #

        my $sip         = $parsed->{sip};
        my $dip         = $parsed->{dip};
        my $sport       = $parsed->{sport};
        my $dport       = $parsed->{dport};
        my $protocol    = $parsed->{protocol};
        my $inout       = $parsed->{inout};
        my $uid         = $parsed->{uid};
        my $gid         = $parsed->{gid};
        my $iptype      = $parsed->{iptype};

        if ($uid or $gid)
        {
            if ($config{VPS} and $noowner)
            {
                print "Cannot use UID or GID rules [$ad: $line] on this VPS as the Monolithic kernel does not support the iptables module ipt_owner/xt_owner - rule skipped\n";
            } else
            {
                if ($chain)
                {
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A $chainout $lineout $protocol $dport -m owner $uid $gid -j $pktout");
                    if ($config{IPV6}) {
                        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A $chainout $lineout $protocol $dport -m owner $uid $gid -j $pktout");
                    }
                }
                else
                {
                    if ($delete)
                    {
                        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D $localout $lineout $protocol $dport -m owner $uid $gid -j $pktout");
                        if ($config{IPV6}) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D $localout $lineout $protocol $dport -m owner $uid $gid -j $pktout");
                        }
                    }
                    else
                    {
                        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose $inadd $localout $lineout $protocol $dport -m owner $uid $gid -j $pktout");
                        if ($config{IPV6}) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose $inadd $localout $lineout $protocol $dport -m owner $uid $gid -j $pktout");
                        }
                    }
                }
            }
        }
        elsif (($sip or $dip) and ($dport or $sport))
        {
            my $iptables = $config{IPTABLES};
            if ($iptype == 6)
            {
                if ($config{IPV6})
                {
                    $iptables = $config{IP6TABLES};
                }
                else
                {
                    return;
                }
            }

            if (($inout eq "") or ($inout eq "in"))
            {
                my $bport = $dport;
                $bport =~ s/--dport //o;
                my $bip = $sip;
                $bip =~ s/-s //o;

                if ($chain)
                {
                    &syscommand(__LINE__,"$iptables $config{IPTABLESWAIT} $verbose -A $chainin $linein $protocol $dip $sip $dport $sport -j $pktin");
                }
                else
                {
                    if ($delete)
                    {
                        &syscommand(__LINE__,"$iptables $config{IPTABLESWAIT} $verbose -D $localin $linein $protocol $dip $sip $dport $sport -j $pktin");
                        if ($messengerports{$bport} and ($ad eq "deny") and ($ipv4 and $config{MESSENGER} and $config{MESSENGER_PERM})) {&domessenger($bip,"D","$bport")}
                        if ($messengerports{$bport} and ($ad eq "deny") and ($ipv6 and $config{MESSENGER6} and $config{MESSENGER_PERM})) {&domessenger($bip,"D","$bport")}
                    }
                    else
                    {
                        &syscommand(__LINE__,"$iptables $config{IPTABLESWAIT} $verbose $inadd $localin $linein $protocol $dip $sip $dport $sport -j $pktin");
                        if ($messengerports{$bport} and ($ad eq "deny") and ($ipv4 and $config{MESSENGER} and $config{MESSENGER_PERM})) {&domessenger($bip,"A","$bport")}
                        if ($messengerports{$bport} and ($ad eq "deny") and ($ipv6 and $config{MESSENGER6} and $config{MESSENGER_PERM})) {&domessenger($bip,"A","$bport")}
                    }
                }
            }

            if ($inout eq "out")
            {
                if ($chain)
                {
                    &syscommand(__LINE__,"$iptables $config{IPTABLESWAIT} $verbose -A $chainout $lineout $protocol $dip $sip $dport $sport -j $pktout");
                }
                else
                {
                    if ($delete)
                    {
                        &syscommand(__LINE__,"$iptables $config{IPTABLESWAIT} $verbose -D $localout $lineout $protocol $dip $sip $dport $sport -j $pktout");
                    }
                    else
                    {
                        &syscommand(__LINE__,"$iptables $config{IPTABLESWAIT} $verbose $inadd $localout $lineout $protocol $dip $sip $dport $sport -j $pktout");
                    }
                }
            }
        }
    }
    return;
}

# #
#	License › Verify
#	
#	Recheck SPONSOR_LICENSE with a detached process when csf starts.
#   Never waits on license server. Runs once per csf process.
# #

sub license_verify_background
{
    my $started = ConfigServer::License::verify_background(
        license     =>  $config{SPONSOR_LICENSE},
        urlget      =>  $urlget,
        config      =>  \%config,
    );

    ConfigServer::Logger::loginfo( "Verifying sponsor license" )
        if $started;

    return;
}

# #
#	Update
# #

sub doupdate
{
    my $force = 0;
    my $actv  = "";

    if ( $input{command} eq "-uf" )
    {
        $force = 1;
    }
    else
    {
        my $url = "https://$config{DOWNLOADSERVER}/csf/version.txt";
        if ( $config{URLGET_SSL_DISABLED} == 1 )
        {
            $url = "http://$config{DOWNLOADSERVER}/csf/version.txt";
        }

        # #
        #   Insiders Release Channel
        #   
        #   This should NOT be used on production servers.
        #   
        #   Enabled by defining the following in your csf.conf:
        #       SPONSOR_RELEASE_INSIDERS = "1"
        # #

        ( $url ) = ConfigServer::License::url_channel_insiders( $url, \%config );

        my ($status, $text) = $urlget->urlget($url);
        if ( $status )
        {
            ConfigServer::Logger::logfail( "An error occurred performing the CSF update: $C{redl}" . ConfigServer::Secrets::redact_obj_str( $text ) . "$C{greym}$C{end}" );
            exit 1;
        }

        $actv = $text;
    }

    # #
    #	Normalize version string (allow suffixes like -insiders, -beta)
    # #

    $actv =~ s/^\s+|\s+$//g;                      # Trim whitespace
    my ($actv_num) = $actv =~ /^([\d.]+)/;        # Extract numeric portion (e.g. "15.07" from "15.07-insiders")
    my ($curr_num) = $version =~ /^([\d.]+)/;     # Current version numeric portion

    if ( ( defined $actv_num && $actv_num ne '' ) || $force )
    {
        my $newer = 0;

        # #
        #	Compare numeric parts
        # #

        my @a = split /\./, ( defined( $curr_num ) ? $curr_num : '0' );
        my @b = split /\./, ( defined( $actv_num ) ? $actv_num : '0' );

        for (my $i = 0; $i < @a || $i < @b; $i++)
        {
            my $c = defined( $a[$i] ) ? $a[$i] : 0;
            my $n = defined( $b[$i] ) ? $b[$i] : 0;
            if ($n > $c) { $newer = 1; last; }
            if ($n < $c) { $newer = 0; last; }
        }

        if ( $newer or $force )
        {
            local $| = 1;

            unless ( $force )
            {
                ConfigServer::Logger::loginfo( "Updating CSF from $C{bluel}${version}$C{greym} to $C{bluel}${actv}$C{end}" );
            }

            if ( -e "/usr/src/csf.tgz" )
            {
                unlink( "/usr/src/csf.tgz" ) or die $!;
            }

            ConfigServer::Logger::loginfo( "Preparing to get newest CSF package$C{end}" );

            my $url = "https://$config{DOWNLOADSERVER}/csf.tgz";
            if ( $config{URLGET_SSL_DISABLED} == 1 )
            {
                $url = "http://$config{DOWNLOADSERVER}/csf.tgz";
            }

            my $insiders;
            ( $url, $insiders ) = ConfigServer::License::url_channel_insiders( $url, \%config );

            if ( $insiders )
            {
                ConfigServer::Logger::loginfo( "Using $C{bluel}Insiders Channel$C{greym} to download update$C{end}" );
            }
            else
            {
                ConfigServer::Logger::loginfo( "Using $C{bluel}Stable Channel$C{greym} to download update$C{end}" );
            }

            my $url_log = ConfigServer::License::url_redact( $url );

            ConfigServer::Logger::loginfo( "Downloading CSF update from $C{bluel}${url_log}$C{end}" );

            my ( $status, $text ) = $urlget->urlget( $url, "/usr/src/csf.tgz" );

            # #
            #   CSF update download failed; curl/wget returned error (eg: 500)
            # #

            if ( $status )
            {
                ConfigServer::Logger::logfail( "Could not download the CSF update, nothing was changed: $C{bluel}" . ConfigServer::Secrets::redact_obj_str( $text ) . "$C{end}" );
                unlink( "/usr/src/csf.tgz" );
                exit 1;
            }

            # #
            #   Downloaded file doesn't exist; or 0 bytes
            # #

            if ( ! -s "/usr/src/csf.tgz" )
            {
                ConfigServer::Logger::logfail( "The downloaded CSF update is missing or empty; nothing was changed.$C{end}" );
                unlink( "/usr/src/csf.tgz" );
                exit 1;
            }

            # #
            #   Downloaded file not a real .tgz archive. Server possibly sent json err.
            # #

            if ( system( "tar -tzf /usr/src/csf.tgz >/dev/null 2>&1" ) != 0 )
            {
                ConfigServer::Logger::logfail( "The downloaded CSF update is not a valid .tgz archive; nothing was changed. $C{end}" );
                unlink( "/usr/src/csf.tgz" );
                exit 1;
            }

            # #
            #   Download valid; unpack, run install.sh
            #   Stops before restarting services if install fails for some reason
            #   
            #   CSF_UPDATE tells installer to skip its own restart, since csf
            #   and lfd are restarted below.
            # #

            if ( -s "/usr/src/csf.tgz" )
            {
                ConfigServer::Logger::loginfo( "Unpacking new CSF package $C{bluel}/usr/src/csf.tgz$C{end}" );
                if ( system( "cd /usr/src && tar -xzf csf.tgz && cd csf && CSF_UPDATE=1 sh install.sh" ) != 0 )
                {
                    ConfigServer::Logger::logfail( "The CSF update could not be installed; services were not restarted$C{end}" );
                    exit 1;
                }

                ConfigServer::Logger::loginfo( "Performing housekeeping on temp files$C{end}" );
                system("rm -Rfv /usr/src/csf*");

                ConfigServer::Logger::loginfo( "Please wait, restarting CSF and LFD services$C{end}" );
                system("/usr/sbin/csf -r");
                ConfigServer::Service::restartlfd();

                ConfigServer::Logger::logpass( "Update complete! View changelog at $C{bluel}https://$config{DOWNLOADSERVER}/csf/changelog.txt$C{end}" );
            }
        }
        else
        {
            if (-t STDOUT)
            {
                ConfigServer::Logger::logwarn( "You are already running the latest CSF version: $C{yellowl}${version}$C{end}" );
            } ##no critic
        }
    }
    else
    {
        ConfigServer::Logger::logfail( "Unable to verify the latest version of CSF at this time.$C{end}" );
        ConfigServer::Logger::loglabel( "Reach out to the development team if this error continues" );
    }

    return;
}

# end doupdate

# #
#	Check for Updates
#		Stable				https://$config{DOWNLOADSERVER}/csf/version.txt
#		Insiders			https://$config{DOWNLOADSERVER}/csf/version.txt?channel=insiders
# #

sub docheck
{
    # Stable Release Channel
    my $url = "https://$config{DOWNLOADSERVER}/csf/version.txt";
    if ( $config{URLGET_SSL_DISABLED} == 1 )
    {
        $url = "http://$config{DOWNLOADSERVER}/csf/version.txt";
    }

    # Insiders Release Channel
    ( $url ) = ConfigServer::License::url_channel_insiders( $url, \%config );

    my ($status, $text) = $urlget->urlget($url);
    if ($status)
    {
        print "Oops: " . ConfigServer::Secrets::redact_obj_str( $text ) . "\n";
        exit 1;
    }

    my $actv = $text;
    my $up = 0;

    if ($actv ne "")
    {
        # Split version into numeric and optional suffix
        my ($num_version, $suffix) = split /-/, $actv, 2;    # "15.07-insiders" → "15.07", "insiders"

        # Compare numeric versions
        my $current = $version;                              # current version
        my $newer = 0;

        # #
        #	Split numeric parts by dot
        # #

        my @current_parts = split /\./, $current;
        my @new_parts     = split /\./, $num_version;

        for (my $i = 0; $i < @new_parts || $i < @current_parts; $i++)
        {
            my $n = defined( $new_parts[$i] ) ? $new_parts[$i] : 0;
            my $c = defined( $current_parts[$i] ) ? $current_parts[$i] : 0;
            if ($n > $c) { $newer = 1; last; }
            if ($n < $c) { $newer = 0; last; }
        }

        if ( $newer )
        {
            ConfigServer::Logger::loginfo( "$C{bgYellowDark} A newer version of CSF is available! $C{end}" );
            ConfigServer::Logger::loglabel( "Current: $C{bluel}v${version}" );
            ConfigServer::Logger::loglabel( "Available: $C{greenl}v${actv}" );
        }
        else
        {
            ConfigServer::Logger::logpass( "$C{bgBlueDark} You are already running the latest version! $C{end}" );
            ConfigServer::Logger::loglabel( "Current: $C{bluel}v${version}" );
        }
    }
    else
    {
        print "Unable to verify the latest version of csf at this time\n";
    }

    return;
}

###############################################################################
# start doiplookup
sub doiplookup {
    if (ConfigServer::CheckIP::checkip(\$input{argument})) {
        print ConfigServer::LookUpIP::iplookup($input{argument})."\n";
    } else {
        print "lookup failed: [$input{argument}] is not a valid PUBLIC IP\n";
    }
    return;
}
# end doiplookup
###############################################################################
# start dogrep
sub dogrep {
    my $ipmatch = $input{argument};
    ConfigServer::CheckIP::checkip(\$ipmatch);
    my $ipstring = quotemeta($ipmatch);
    my $mhit = 0;
    my $head = 0;
    my $oldchain = "INPUT";
    my $table = "filter";
    my ($chain,$rest);
    format GREP =
@<<<<< @<<<<<<<<<<<<<<< @*
$table, $chain, $rest
.
    local $~ = "GREP";
    
    my $command = "echo 'filter table:\n' ; $config{IPTABLES} $config{IPTABLESWAIT} -v -L -n --line-numbers";
    if ($config{NAT}) {$command .= " ; echo 'nat table:\n' ; $config{IPTABLES} $config{IPTABLESWAIT} -v -t nat -L -n --line-numbers"}
    if ($config{MANGLE}) {$command .= " ;echo 'mangle table:\n' ;  $config{IPTABLES} $config{IPTABLESWAIT} -v -t mangle -L -n --line-numbers"}
    if ($config{RAW}) {$command .= " ; echo 'raw table:\n' ; $config{IPTABLES} $config{IPTABLESWAIT} -v -t raw -L -n --line-numbers"}
    my ($childin, $childout);
    my $pid = IPC::Open3::open3($childin, $childout, $childout, $command);
    my @output = <$childout>;
    waitpid ($pid, 0);
    chomp @output;
    if ($output[0] =~ /# Warning: iptables-legacy tables present/) {shift @output}
    foreach my $line (@output) {
        if ($line =~ /^Chain\s([\w\_]*)\s/) {$chain = $1}
        if ($line =~ /^(\S+) table:$/) {$table = $1}
        if ($chain eq "acctboth") {next}
        if (!$head and ($line =~ /^num/)) {print "\nTable  Chain            $line\n"; $head = 1}
        if ($line !~ /\d+/) {next}
        my (undef,undef,undef,$action,undef,undef,undef,undef,$source,$destination,$options) = split(/\s+/,$line,11);
    
        my $hit = 0;
        if ($line =~ /\b$ipstring\b/i) {
            $hit = 1;
        } else {
            if (($source =~ /\//) and ($source ne "0.0.0.0/0")) {
                if (ConfigServer::CheckIP::checkip(\$source)) {
                    my $cidr = Net::CIDR::Lite->new;
                    eval {local $SIG{__DIE__} = undef; $cidr->add($source)};
                    if ($cidr->find($ipmatch)) {$hit = 1}
                }
            }
            if (!$hit and ($destination =~ /\//) and ($destination ne "0.0.0.0/0")) {
                if (ConfigServer::CheckIP::checkip(\$destination)) {
                    my $cidr = Net::CIDR::Lite->new;
                    eval {local $SIG{__DIE__} = undef; $cidr->add($destination)};
                    if ($cidr->find($ipmatch)) {$hit = 1}
                }
            }
        }
        if ( $hit ) {
            $rest = $line;
            if ($oldchain ne $chain) {print "\n"}
            write;
            $oldchain = $chain;
            $mhit = 1;
        }
    }
    unless ($mhit) {
        print "No matches found for $ipmatch in iptables\n";
    }

    if ($config{LF_IPSET} and ConfigServer::CheckIP::checkip(\$ipmatch)) {
        print "\n";
        my $mhit = 0;
        my $head = 0;
        my $oldchain = "INPUT";
        my ($childin, $childout);
        my $pid = IPC::Open3::open3($childin, $childout, $childout, $config{IPSET}, "-n", "list");
        my @output = <$childout>;
        waitpid ($pid, 0);
        chomp @output;
        my %sets;
        foreach my $line (@output) {$sets{$line} = 1}
        foreach my $chain (keys %sets) {
            my $option;
            my $cc;
            my $country;

            if ($chain =~ /^cc_(\w+)$/) {
                $cc = $1;
                $country = uc $cc;
                if ($config{CC_DENY} =~ /$cc/i) {$option = "CC_DENY"}
                if ($config{CC_ALLOW} =~ /$cc/i) {$option = "CC_ALLOW"}
                if ($config{CC_ALLOW_FILTER} =~ /$cc/i) {$option = "CC_ALLOW_FILTER"}
                if ($config{CC_ALLOW_PORTS} =~ /$cc/i) {$option = "CC_ALLOW_PORTS"}
                if ($config{CC_DENY_PORTS} =~ /$cc/i) {$option = "CC_DENY_PORTS"}
            }
            if ($chain =~ /^cc_6_(\w+)$/) {
                $cc = $1;
                $country = uc $cc;
                if ($config{CC_DENY} =~ /$cc/i) {$option = "CC_DENY"}
                if ($config{CC_ALLOW} =~ /$cc/i) {$option = "CC_ALLOW"}
                if ($config{CC_ALLOW_FILTER} =~ /$cc/i) {$option = "CC_ALLOW_FILTER"}
                if ($config{CC_ALLOW_PORTS} =~ /$cc/i) {$option = "CC_ALLOW_PORTS"}
                if ($config{CC_DENY_PORTS} =~ /$cc/i) {$option = "CC_DENY_PORTS"}
            }

            if ($chain =~ /^bl_(\w+)$/) {
                $cc = $1;
                $option = "$cc file:/etc/csf/csf.blocklists";
            }
            if ($chain =~ /^bl_6_(\w+)$/) {
                $cc = $1;
                $option = "$cc file:/etc/csf/csf.blocklists";
            }

            if ($chain =~ /^chain_(\w+)$/) {
                $cc = $1;
                if ($cc eq "DENY") {$option = " File:/etc/csf/csf.deny"}
                if ($cc eq "ALLOW") {$option = " File:/etc/csf/csf.allow"}
                if ($cc eq "GDENY") {$option = "GLOBAL_DENY"}
                if ($cc eq "GALLOW") {$option = "GLOBAL_ALLOW"}
                if ($cc eq "ALLOWDYN") {$option = "DYNDNS"}
                if ($cc eq "GDYN") {$option = "GLOBAL_DYNDNS"}
            }
            if ($chain =~ /^chain_6_(\w+)$/) {
                $cc = $1;
                if ($cc eq "DENY") {$option = " File:/etc/csf/csf.deny"}
                if ($cc eq "ALLOW") {$option = " File:/etc/csf/csf.allow"}
                if ($cc eq "GDENY") {$option = "GLOBAL_DENY"}
                if ($cc eq "GALLOW") {$option = "GLOBAL_ALLOW"}
                if ($cc eq "ALLOWDYN") {$option = "DYNDNS"}
                if ($cc eq "GDYN") {$option = "GLOBAL_DYNDNS"}
            }
        
            my $hit = 0;
            my ($childin, $childout);
            my $pid = IPC::Open3::open3($childin, $childout, $childout, $config{IPSET}, "test", "$chain", "$ipmatch");
            my @output = <$childout>;
            waitpid ($pid, 0);
            chomp @output;
            my $line = $output[0];
            if ($line =~ /is in set/) {$hit = 1}

            if ( $hit ) {
                $rest = $line;
                if ($oldchain ne $chain) {print "\n"}
                print "IPSET: Set:$chain Match:$ipmatch";
                if ($option) {
                    print " Setting:$option";
                    if ($country) {print " Country:$country"}
                }
                print "\n";
                $oldchain = $chain;
                $mhit = 1;
            }
        }
        unless ($mhit) {
            print "IPSET: No matches found for $ipmatch\n";
        }
    }

    if ($config{IPV6}) {
        my $mhit = 0;
        my $head = 0;
        $table = "filter";
        my $oldchain = "INPUT";
        print "\n\nip6tables:\n";
        my $command = "echo 'filter table:\n' ; $config{IP6TABLES} $config{IPTABLESWAIT} -v -L -n --line-numbers";
        if ($config{NAT6}) {$command .= " ; echo 'nat table:\n' ; $config{IP6TABLES} $config{IPTABLESWAIT} -v -t nat -L -n --line-numbers"}
        if ($config{MANGLE6}) {$command .= " ; echo 'mangle table:\n' ; $config{IP6TABLES} $config{IPTABLESWAIT} -v -t mangle -L -n --line-numbers"}
        if ($config{RAW6}) {$command .= " ; echo 'raw table:\n' ; $config{IP6TABLES} $config{IPTABLESWAIT} -v -t raw -L -n --line-numbers"}
        my ($childin, $childout);
        my $pid = IPC::Open3::open3($childin, $childout, $childout, $command);
        my @output = <$childout>;
        waitpid ($pid, 0);
        chomp @output;
        if ($output[0] =~ /# Warning: iptables-legacy tables present/) {shift @output}
        foreach my $line (@output) {
            if ($line =~ /^Chain\s([\w\_]*)\s/) {$chain = $1}
            if ($line =~ /^(\S+) table:$/) {$table = $1}
            if ($chain eq "acctboth") {next}
            if (!$head and ($line =~ /^num/)) {print "\nTable  Chain            $line\n"; $head = 1}

            if ($line !~ /\d+/) {next}
            my (undef,undef,undef,$action,undef,undef,undef,$source,$destination,$options) = split(/\s+/,$line,11);
        
            my $hit = 0;
            if ($line =~ /\b$ipstring\b/i) {
                $hit = 1;
            } else {
                if (($source =~ /\//) and ($source ne "::/0")) {
                    if (ConfigServer::CheckIP::checkip(\$source)) {
                        my $cidr = Net::CIDR::Lite->new;
                        eval {local $SIG{__DIE__} = undef; $cidr->add($source)};
                        if ($cidr->find($ipmatch)) {$hit = 1}
                    }
                }
                if (!$hit and ($destination =~ /\//) and ($destination ne "::/0")) {
                    if (ConfigServer::CheckIP::checkip(\$destination)) {
                        my $cidr = Net::CIDR::Lite->new;
                        eval {local $SIG{__DIE__} = undef; $cidr->add($destination)};
                        if ($cidr->find($ipmatch)) {$hit = 1}
                    }
                }
            }
            if ( $hit ) {
                $rest = $line;
                if ($oldchain ne $chain) {print "\n"}
                write;
                $oldchain = $chain;
                $mhit = 1;
            }
        }
        unless ($mhit) {
            print "No matches found for $ipmatch in ip6tables\n";
        }
    }

    open (my $IN, "<", "/var/lib/csf/csf.tempallow");
    flock ($IN, Fcntl::LOCK_SH( ));
    my @tempallow = <$IN>;
    close ($IN);
    chomp @tempallow;
    foreach my $line (@tempallow) {
        my ($time,$ipd,$port,$inout,$timeout,$message) = split(/\|/,$line);
        ConfigServer::CheckIP::checkip(\$ipd);
        if ($ipd eq $ipmatch) {
            print "\nTemporary Allows: IP:$ipd Port:$port Dir:$inout TTL:$timeout ($message)\n";
        }
        elsif ($ipd =~ /(.*\/\d+)/) {
            my $cidrhit = $1;
            if (ConfigServer::CheckIP::checkip(\$cidrhit)) {
                my $cidr = Net::CIDR::Lite->new;
                eval {local $SIG{__DIE__} = undef; $cidr->add($cidrhit)};
                if ($cidr->find($ipmatch)) {
                    print "\nTemporary Allows: IP:$ipd Port:$port Dir:$inout TTL:$timeout ($message)\n";
                }
            }
        }
    }
    my @allow = ConfigServer::Slurp::slurp("/etc/csf/csf.allow");
    foreach my $line (@allow) {
        if ($line =~ /^Include\s*(.*)$/) {
            my @incfile = ConfigServer::Slurp::slurp($1);
            push @allow,@incfile;
        }
    }
    foreach my $line (@allow) {
        $line =~ s/$cleanreg//g;
        if ($line eq "") {next}
        if ($line =~ /^\s*\#|Include/) {next}
        my ($ipd,$commentd) = split (/\s/,$line,2);
        ConfigServer::CheckIP::checkip(\$ipd);
        if ($ipd eq $ipmatch) {
            print "\ncsf.allow: $line\n";
        }
        elsif ($ipd =~ /(.*\/\d+)/) {
            my $cidrhit = $1;
            if (ConfigServer::CheckIP::checkip(\$cidrhit)) {
                my $cidr = Net::CIDR::Lite->new;
                eval {local $SIG{__DIE__} = undef; $cidr->add($cidrhit)};
                if ($cidr->find($ipmatch)) {
                    print "\nPermanent Allows (csf.allow): $line\n"
                }
            }
        }
    }
    open (my $TEMPBAN, "<", "/var/lib/csf/csf.tempban");
    flock ($TEMPBAN, Fcntl::LOCK_SH( ));
    my @tempdeny = <$TEMPBAN>;
    close ($TEMPBAN);
    chomp @tempdeny;
    foreach my $line (@tempdeny) {
        my ($time,$ipd,$port,$inout,$timeout,$message) = split(/\|/,$line);
        ConfigServer::CheckIP::checkip(\$ipd);
        if ($ipd eq $ipmatch) {
            print "\nTemporary Blocks: IP:$ipd Port:$port Dir:$inout TTL:$timeout ($message)\n";
        }
        elsif ($ipd =~ /(.*\/\d+)/) {
            my $cidrhit = $1;
            if (ConfigServer::CheckIP::checkip(\$cidrhit)) {
                my $cidr = Net::CIDR::Lite->new;
                eval {local $SIG{__DIE__} = undef; $cidr->add($cidrhit)};
                if ($cidr->find($ipmatch)) {
                    print "\nTemporary Blocks: IP:$ipd Port:$port Dir:$inout TTL:$timeout ($message)\n";
                }
            }
        }
    }
    my @deny = ConfigServer::Slurp::slurp("/etc/csf/csf.deny");
    foreach my $line (@deny) {
        if ($line =~ /^Include\s*(.*)$/) {
            my @incfile = ConfigServer::Slurp::slurp($1);
            push @deny,@incfile;
        }
    }
    foreach my $line (@deny) {
        $line =~ s/$cleanreg//g;
        if ($line eq "") {next}
        if ($line =~ /^\s*\#|Include/) {next}
        my ($ipd,$commentd) = split (/\s/,$line,2);
        ConfigServer::CheckIP::checkip(\$ipd);
        if ($ipd eq $ipmatch) {
            print "\ncsf.deny: $line\n";
        }
        elsif ($ipd =~ /(.*\/\d+)/) {
            my $cidrhit = $1;
            if (ConfigServer::CheckIP::checkip(\$cidrhit)) {
                my $cidr = Net::CIDR::Lite->new;
                eval {local $SIG{__DIE__} = undef; $cidr->add($cidrhit)};
                if ($cidr->find($ipmatch)) {
                    print "\nPermanent Blocks (csf.deny): $line\n"
                }
            }
        }
    }
    return;
}
# end dogrep
###############################################################################
# start dotempban
sub dotempban {
    my ($ip,$deny,$ports,$inout,$time,$timeout,$message);
    format TEMPBAN =
@<<<< @<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<< @|||||| @<<<< @<<<<<<<<<<<<<<< @*
$deny, $ip,                                   $ports,  $inout,$time,$message
.
    local $~ = "TEMPBAN";
    if ((! -z "/var/lib/csf/csf.tempban") or (! -z "/var/lib/csf/csf.tempallow")) {
        print "\nA/D   IP address                               Port   Dir   Time To Live     Comment\n";
        if (! -z "/var/lib/csf/csf.tempban") {
            sysopen (my $IN, "/var/lib/csf/csf.tempban", Fcntl::O_RDWR( ));
            flock ($IN, Fcntl::LOCK_SH( ));
            my @data = <$IN>;
            chomp @data;
            close ($IN);

            foreach my $line (@data) {
                if ($line eq "") {next}
                ($time,$ip,$ports,$inout,$timeout,$message) = split(/\|/,$line);
                $time = $timeout - (time - $time);
                if ($ports eq "") {$ports = "*"}
                if ($inout eq "") {$inout = " *"}
                if ($time < 1) {
                    $time = "<1";
                } else {
                    my $days = int($time/(24*60*60));
                    my $hours = ($time/(60*60))%24;
                    my $mins = ($time/60)%60;
                    my $secs = $time%60;
                    $days = $days < 1 ? '' : $days .'d ';
                    $hours = $hours < 1 ? '' : $hours .'h ';
                    $mins = $mins < 1 ? '' : $mins . 'm ';
                    $time = $days . $hours . $mins . $secs . 's'; 
                }
                $deny = "DENY";
                foreach (split(/,/,$ports)) {write}
            }
        }
        if (! -z "/var/lib/csf/csf.tempallow") {
            sysopen (my $IN, "/var/lib/csf/csf.tempallow", Fcntl::O_RDWR( ));
            flock ($IN, Fcntl::LOCK_SH( ));
            my @data = <$IN>;
            chomp @data;
            close ($IN);

            foreach my $line (@data) {
                if ($line eq "") {next}
                ($time,$ip,$ports,$inout,$timeout,$message) = split(/\|/,$line);
                $time = $timeout - (time - $time);
                if ($ports eq "") {$ports = "*"}
                if ($inout eq "") {$inout = " *"}
                if ($time < 1) {
                    $time = "<1";
                } else {
                    my $days = int($time/(24*60*60));
                    my $hours = ($time/(60*60))%24;
                    my $mins = ($time/60)%60;
                    my $secs = $time%60;
                    $days = $days < 1 ? '' : $days .'d ';
                    $hours = $hours < 1 ? '' : $hours .'h ';
                    $mins = $mins < 1 ? '' : $mins . 'm ';
                    $time = $days . $hours . $mins . $secs . 's'; 
                }
                $deny = "ALLOW";
                foreach (split(/,/,$ports)) {write}
            }
        }
    } else {
        print "csf: There are no temporary IP entries\n";
    }
    return;
}


sub dotempdeny
{
    my $cftemp 		= shift;
    my ( $ip, $timeout, $portdir ) = split( /\s/, $input{argument}, 3 );
    my $inout 		= "in";
    my $port 		= "";

    if ( $timeout =~ /^(\d*)(m|h|d)/i )
    {
        my $secs	= $1;
        my $dur		= $2;

        if 			( $dur eq "m" ) { $timeout = $secs * 60 }
        elsif 		( $dur eq "h" ) { $timeout = $secs * 60 * 60 }
        elsif 		( $dur eq "d" ) { $timeout = $secs * 60 * 60 * 24 }
        else 						{ $timeout = $secs }
    }

    my $iptype = ConfigServer::CheckIP::checkip( \$ip );
    if ( !$iptype )
    {
        print "csf: [$ip] is not a valid PUBLIC IP\n";
        return;
    }

    if ( $iptype == 6 and !$config{IPV6} )
    {
        print "failed: [$ip] is valid IPv6; but IPV6 is not enabled in csf.conf\n";
    }

    getethdev( );

    if ($ips{$ip} or $ipscidr->find($ip) or $ipscidr6->find($ip))
    {
        print "deny failed: [$ip] is one of this servers addresses!\n";
        return;
    }

    if ( $timeout =~ /\D/ )
    {
        $portdir    = join( " ", $timeout, $portdir );
        $timeout    = 0;
    }

    $port = $input{port}
        if defined( $input{port} );

    $inout = $input{inout}
        if defined( $input{inout} );

    my $comment     = $portdir;
    $comment        =~ s/^\s*|\s*$//g;

    if ( $comment eq "" ) { $comment = "Manually added: " . ConfigServer::LookUpIP::iplookup( $ip ) }

    my @deny = ConfigServer::Slurp::slurp( "/etc/csf/csf.deny" );
    foreach my $line ( @deny )
    {
        if ( $line =~ /^Include\s*(.*)$/ )
        {
            my @incfile = ConfigServer::Slurp::slurp( $1 );
            push @deny, @incfile;
        }
    }
    my $ipstring = quotemeta($ip);
    if (grep {$_ =~ /^$ipstring\b/} @deny) {
        print "csf: $ip is already permanently blocked\n";
        exit 0;
    }
    open (my $IN, "<", "/var/lib/csf/csf.tempban");
    flock ($IN, Fcntl::LOCK_SH( ));
    @deny = <$IN>;
    close ($IN);
    chomp @deny;

    if ( grep {$_ =~ /\b$ip\|$port\|\b/} @deny )
    {
        print "csf: $ip is already temporarily blocked\n";
        exit 0;
    }

    my $dropin 									= $config{DROP};
    my $dropout 								= $config{DROP_OUT};

    if ( $config{DROP_IP_LOGGING} ) 			{ $dropin = "LOGDROPIN" }
    if ( $config{DROP_OUT_LOGGING} ) 			{ $dropout = "LOGDROPOUT" }
    if ( !length $timeout || $timeout < 2 ) 	{ $timeout = 3600 }
    if ( $port =~ /\*/ ) 						{ $port = "" }

    if ($inout =~ /in/) {
        if ($port) {
            foreach my $dport (split(/\,/,$port)) {
                my ($tport,$proto) = split(/\;/,$dport);
                $dport = $tport;
                if ($proto eq "") {$proto = "tcp"}
                if ($iptype == 6) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A DENYIN $eth6devin -p $proto --dport $dport -s $ip -j $dropin");
                    if ($messengerports{$dport} and $config{MESSENGER6} and $config{MESSENGER_TEMP}) {&domessenger($ip,"A",$dport)}
                } else {
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A DENYIN $ethdevin -p $proto --dport $dport -s $ip -j $dropin");
                    if ($messengerports{$dport} and $config{MESSENGER} and $config{MESSENGER_TEMP}) {&domessenger($ip,"A",$dport)}
                }
            }
        } else {
            if ($iptype == 6) {
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A DENYIN $eth6devin -s $ip -j $dropin");
                if ($config{MESSENGER6} and $config{MESSENGER_TEMP}) {&domessenger($ip,"A")}
            } else {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A DENYIN $ethdevin -s $ip -j $dropin");
                if ($config{MESSENGER} and $config{MESSENGER_TEMP}) {&domessenger($ip,"A")}
            }
        }
    }
    if ($inout =~ /out/) {
        if ($port) {
            foreach my $dport (split(/\,/,$port)) {
                my ($tport,$proto) = split(/\;/,$dport);
                $dport = $tport;
                if ($proto eq "") {$proto = "tcp"}
                if ($iptype == 6) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A DENYOUT $eth6devout -p $proto --dport $dport -d $ip -j $dropout");
                } else {
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A DENYOUT $ethdevout -p $proto --dport $dport -d $ip -j $dropout");
                }
            }
        } else {
            if ($iptype == 6) {
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -A DENYOUT $eth6devout -d $ip -j $dropout");
            } else {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -A DENYOUT $ethdevout -d $ip -j $dropout");
            }
        }
    }

    if ($config{CF_ENABLE} and $cftemp) {$comment .= " (CF_ENABLE)"}

    sysopen (my $OUT, "/var/lib/csf/csf.tempban", Fcntl::O_WRONLY( ) | Fcntl::O_APPEND( ) | Fcntl::O_CREAT( )) or &error(__LINE__,"Error: Can't append out file: $!");
    flock ($OUT, Fcntl::LOCK_EX( ));
    print $OUT time."|$ip|$port|$inout|$timeout|$comment\n";
    close ($OUT);

    if ($port eq "") {$port = "*"}
    if ($inout eq "in") {$inout = "inbound"}
    if ($inout eq "out") {$inout = "outbound"}
    if ($inout eq "inout") {$inout = "in and outbound"}
    print "csf: $ip blocked on port $port for $timeout seconds $inout\n";
    return;
}

sub dotempallow
{
    my $cftemp 		= shift;
    my ( $ip, $timeout, $portdir ) = split( /\s/, $input{argument}, 3 );
    my $inout 		= "inout";
    my $port 		= "";

    if ( $timeout =~ /^(\d*)(m|h|d)/i )
    {
        my $secs	= $1;
        my $dur		= $2;
    
        if 			( $dur eq "m" ) { $timeout = $secs * 60 }
        elsif 		( $dur eq "h" ) { $timeout = $secs * 60 * 60 }
        elsif 		( $dur eq "d" ) { $timeout = $secs * 60 * 60 * 24 }
        else 						{ $timeout = $secs }
    }

    my $iptype = ConfigServer::CheckIP::checkip( \$ip );
    if ( !$iptype )
    {
        print "csf: [$ip] is not a valid PUBLIC IP\n";
        return;
    }

    if ( $iptype == 6 and !$config{IPV6} )
    {
        print "failed: [$ip] is valid IPv6; but IPV6 is not enabled in csf.conf\n";
    }

    if ( $timeout =~ /\D/ )
    {
        $portdir 	= join( " ", $timeout, $portdir );
        $timeout 	= 0;
    }

    $port = $input{port}
        if defined( $input{port} );

    $inout = $input{inout}
        if defined( $input{inout} );

    my $comment     = $portdir;
    $comment        =~ s/^\s*|\s*$//g;
    
    if ( $comment eq "" ) { $comment = "Manually added: " . ConfigServer::LookUpIP::iplookup( $ip ) }

    my @allow = ConfigServer::Slurp::slurp( "/etc/csf/csf.allow" );
    foreach my $line ( @allow )
    {
        if ( $line =~ /^Include\s*(.*)$/ )
        {
            my @incfile = ConfigServer::Slurp::slurp( $1 );
            push @allow, @incfile;
        }
    }

    if ( grep {$_ =~ /^$ip\b/} @allow )
    {
        print "csf: $ip is already permanently allowed\n";
        exit 0;
    }

    open (my $IN, "<", "/var/lib/csf/csf.tempallow");
    flock ($IN, Fcntl::LOCK_SH( ));
    @allow = <$IN>;
    close ($IN);
    chomp @allow;

    if ( grep {$_ =~ /\b$ip\|$port\|\b/} @allow )
    {
        print "csf: $ip is already temporarily allowed\n";
        exit 0;
    }

    if ( !length $timeout || $timeout < 2 ) 	{ $timeout = 3600 }
    if ( $port =~ /\*/ )						{ $port = "" }

    getethdev( );

    if ($inout =~ /in/) {
        if ($port) {
            foreach my $dport (split(/\,/,$port)) {
                my ($tport,$proto) = split(/\;/,$dport);
                $dport = $tport;
                if ($proto eq "") {$proto = "tcp"}
                if ($iptype == 6) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I ALLOWIN $eth6devin -p $proto --dport $dport -s $ip -j $accept");
                } else {
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I ALLOWIN $ethdevin -p $proto --dport $dport -s $ip -j $accept");
                }
            }
        } else {
            if ($iptype == 6) {
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I ALLOWIN $eth6devin -s $ip -j $accept");
            } else {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I ALLOWIN $ethdevin -s $ip -j $accept");
            }
        }
    }
    if ($inout =~ /out/) {
        if ($port) {
            foreach my $dport (split(/\,/,$port)) {
                my ($tport,$proto) = split(/\;/,$dport);
                $dport = $tport;
                if ($proto eq "") {$proto = "tcp"}
                if ($iptype == 6) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I ALLOWOUT $eth6devout -p $proto --dport $dport -d $ip -j $accept");
                } else {
                    &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I ALLOWOUT $ethdevout -p $proto --dport $dport -d $ip -j $accept");
                }
            }
        } else {
            if ($iptype == 6) {
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -I ALLOWOUT $eth6devout -d $ip -j $accept");
            } else {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -I ALLOWOUT $ethdevout -d $ip -j $accept");
            }
        }
    }

    if ($config{CF_ENABLE} and $cftemp) {$comment .= " (CF_ENABLE)"}

    sysopen (my $OUT, "/var/lib/csf/csf.tempallow", Fcntl::O_WRONLY( ) | Fcntl::O_APPEND( ) | Fcntl::O_CREAT( )) or &error(__LINE__,"Error: Can't append out file: $!");
    flock ($OUT, Fcntl::LOCK_EX( ));
    print $OUT time."|$ip|$port|$inout|$timeout|$comment\n";
    close ($OUT);

    if ($port eq "") {$port = "*"}
    if ($inout eq "in") {$inout = "inbound"}
    if ($inout eq "out") {$inout = "outbound"}
    if ($inout eq "inout") {$inout = "in and outbound"}
    print "csf: $ip allowed on port $port for $timeout seconds $inout\n";
    return;
}

sub dotemprm
{
    my $ip = $input{argument};

    if ( $ip eq "" )
    {
        print "csf: No IP specified\n";
        return;
    }

    my $iptype = ConfigServer::CheckIP::checkip( \$ip );
    if ( !$iptype )
    {
        print "csf: [$ip] is not a valid PUBLIC IP\n";
        return;
    }

    if ( $iptype == 6 and !$config{IPV6} )
    {
        print "failed: [$ip] is valid IPv6 but IPV6 is not enabled in csf.conf\n";
    }

    getethdev( );

    if (! -z "/var/lib/csf/csf.tempban")
    {
        my $unblock = 0;
        sysopen (my $TEMPBAN, "/var/lib/csf/csf.tempban", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( ));
        flock ($TEMPBAN, Fcntl::LOCK_EX( ));
        my @data = <$TEMPBAN>;
        chomp @data;

        my @newdata;
        foreach my $line (@data) {
            my ($time,$thisip,$port,$inout,$timeout,$message) = split(/\|/,$line);
            if ($thisip eq $ip) {
                my $dropin = $config{DROP};
                my $dropout = $config{DROP_OUT};
                if ($config{DROP_IP_LOGGING}) {$dropin = "LOGDROPIN"}
                if ($config{DROP_OUT_LOGGING}) {$dropout = "LOGDROPOUT"}

                if ($inout =~ /in/) {
                    if ($port) {
                        foreach my $dport (split(/\,/,$port)) {
                            my ($tport,$proto) = split(/\;/,$dport);
                            $dport = $tport;
                            if ($proto eq "") {$proto = "tcp"}
                            if ($iptype == 6) {
                                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D DENYIN $eth6devin -p $proto --dport $dport -s $ip -j $dropin");
                                if ($messengerports{$dport} and $config{MESSENGER6} and $config{MESSENGER_TEMP}) {&domessenger($ip,"D",$dport)}
                            } else {
                                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D DENYIN $ethdevin -p $proto --dport $dport -s $ip -j $dropin");
                                if ($messengerports{$dport} and $config{MESSENGER} and $config{MESSENGER_TEMP}) {&domessenger($ip,"D",$dport)}
                            }
                        }
                    } else {
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D DENYIN $eth6devin -s $ip -j $dropin");
                            if ($config{MESSENGER6} and $config{MESSENGER_TEMP}) {&domessenger($ip,"D")}
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D DENYIN $ethdevin -s $ip -j $dropin");
                            if ($config{MESSENGER} and $config{MESSENGER_TEMP}) {&domessenger($ip,"D")}
                        }
                    }
                }
                if ($inout =~ /out/) {
                    if ($port) {
                        foreach my $dport (split(/\,/,$port)) {
                            my ($tport,$proto) = split(/\;/,$dport);
                            $dport = $tport;
                            if ($proto eq "") {$proto = "tcp"}
                            if ($iptype == 6) {
                                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D DENYOUT $eth6devout -p $proto --dport $dport -d $ip -j $dropout");
                            } else {
                                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D DENYOUT $ethdevout -p $proto --dport $dport -d $ip -j $dropout");
                            }
                        }
                    } else {
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D DENYOUT $eth6devout -d $ip -j $dropout");
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D DENYOUT $ethdevout -d $ip -j $dropout");
                        }
                    }
                }
                if ($config{CF_ENABLE} and $message =~ /\(CF_ENABLE\)/) {ConfigServer::CloudFlare::action("remove",$ip,$config{CF_BLOCK})}
                print "csf: $ip temporary block removed\n";
                $unblock = 1;
            } else {
                push @newdata, $line;
            }
        }
        seek ($TEMPBAN, 0, 0);
        truncate ($TEMPBAN, 0);
        foreach my $line (@newdata) {print $TEMPBAN "$line\n"}
        close ($TEMPBAN);
        unless ($unblock) {
            print "csf: $ip not found in temporary bans\n";
        }
    } else {
        print "csf: There are no temporary IP bans\n";
    }
    if (! -z "/var/lib/csf/csf.tempallow") {
        my $unblock = 0;
        sysopen (my $TEMPALLOW, "/var/lib/csf/csf.tempallow", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( ));
        flock ($TEMPALLOW, Fcntl::LOCK_EX( ));
        my @data = <$TEMPALLOW>;
        chomp @data;

        my @newdata;
        foreach my $line (@data) {
            my ($time,$thisip,$port,$inout,$timeout,$message) = split(/\|/,$line);
            if ($thisip eq $ip) {
                if ($inout =~ /in/) {
                    if ($port) {
                        foreach my $dport (split(/\,/,$port)) {
                            my ($tport,$proto) = split(/\;/,$dport);
                            $dport = $tport;
                            if ($proto eq "") {$proto = "tcp"}
                            if ($iptype == 6) {
                                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D ALLOWIN $eth6devin -p $proto --dport $dport -s $ip -j $accept");
                            } else {
                                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D ALLOWIN $ethdevin -p $proto --dport $dport -s $ip -j $accept");
                            }
                        }
                    } else {
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D ALLOWIN $eth6devin -s $ip -j $accept");
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D ALLOWIN $ethdevin -s $ip -j $accept");
                        }
                    }
                }
                if ($inout =~ /out/) {
                    if ($port) {
                        foreach my $dport (split(/\,/,$port)) {
                            my ($tport,$proto) = split(/\;/,$dport);
                            $dport = $tport;
                            if ($proto eq "") {$proto = "tcp"}
                            if ($iptype == 6) {
                                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D ALLOWOUT $eth6devout -p $proto --dport $dport -d $ip -j $accept");
                            } else {
                                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D ALLOWOUT $ethdevout -p $proto --dport $dport -d $ip -j $accept");
                            }
                        }
                    } else {
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D ALLOWOUT $eth6devout -d $ip -j $accept");
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D ALLOWOUT $ethdevout -d $ip -j $accept");
                        }
                    }
                }
                if ($config{CF_ENABLE} and $message =~ /\(CF_ENABLE\)/) {ConfigServer::CloudFlare::action("remove",$ip,"whitelist")}
                print "csf: $ip temporary allow removed\n";
                $unblock = 1;
            } else {
                push @newdata, $line;
            }
        }
        seek ($TEMPALLOW, 0, 0);
        truncate ($TEMPALLOW, 0);
        foreach my $line (@newdata) {print $TEMPALLOW "$line\n"}
        close ($TEMPALLOW);
        unless ($unblock) {
            print "csf: $ip not found in temporary allows\n";
        }
    } else {
        print "csf: There are no temporary IP allows\n";
    }
    return;
}

sub dotemprmd
{
    my $ip = $input{argument};

    if ( $ip eq "" )
    {
        print "csf: No IP specified\n";
        return;
    }

    my $iptype = ConfigServer::CheckIP::checkip( \$ip );
    if ( !$iptype )
    {
        print "csf: [$ip] is not a valid PUBLIC IP\n";
        return;
    }

    if ( $iptype == 6 and !$config{IPV6} )
    {
        print "failed: [$ip] is valid IPv6 but IPV6 is not enabled in csf.conf\n";
    }

    getethdev( );

    if (! -z "/var/lib/csf/csf.tempban")
    {
        my $unblock = 0;
        sysopen (my $TEMPBAN, "/var/lib/csf/csf.tempban", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( ));
        flock ($TEMPBAN, Fcntl::LOCK_EX( ));
        my @data = <$TEMPBAN>;
        chomp @data;

        my @newdata;
        foreach my $line (@data) {
            my ($time,$thisip,$port,$inout,$timeout,$message) = split(/\|/,$line);
            if ($thisip eq $ip) {
                my $dropin = $config{DROP};
                my $dropout = $config{DROP_OUT};
                if ($config{DROP_IP_LOGGING}) {$dropin = "LOGDROPIN"}
                if ($config{DROP_OUT_LOGGING}) {$dropout = "LOGDROPOUT"}

                if ($inout =~ /in/) {
                    if ($port) {
                        foreach my $dport (split(/\,/,$port)) {
                            my ($tport,$proto) = split(/\;/,$dport);
                            $dport = $tport;
                            if ($proto eq "") {$proto = "tcp"}
                            if ($iptype == 6) {
                                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D DENYIN $eth6devin -p $proto --dport $dport -s $ip -j $dropin");
                                if ($messengerports{$dport} and $config{MESSENGER6} and $config{MESSENGER_TEMP}) {&domessenger($ip,"D",$dport)}
                            } else {
                                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D DENYIN $ethdevin -p $proto --dport $dport -s $ip -j $dropin");
                                if ($messengerports{$dport} and $config{MESSENGER} and $config{MESSENGER_TEMP}) {&domessenger($ip,"D",$dport)}
                            }
                        }
                    } else {
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D DENYIN $eth6devin -s $ip -j $dropin");
                            if ($config{MESSENGER6} and $config{MESSENGER_TEMP}) {&domessenger($ip,"D")}
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D DENYIN $ethdevin -s $ip -j $dropin");
                            if ($config{MESSENGER} and $config{MESSENGER_TEMP}) {&domessenger($ip,"D")}
                        }
                    }
                }
                if ($inout =~ /out/) {
                    if ($port) {
                        foreach my $dport (split(/\,/,$port)) {
                            my ($tport,$proto) = split(/\;/,$dport);
                            $dport = $tport;
                            if ($proto eq "") {$proto = "tcp"}
                            if ($iptype == 6) {
                                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D DENYOUT $eth6devout -p $proto --dport $dport -d $ip -j $dropout");
                            } else {
                                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D DENYOUT $ethdevout -p $proto --dport $dport -d $ip -j $dropout");
                            }
                        }
                    } else {
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D DENYOUT $eth6devout -d $ip -j $dropout");
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D DENYOUT $ethdevout -d $ip -j $dropout");
                        }
                    }
                }
                if ($config{CF_ENABLE} and $message =~ /\(CF_ENABLE\)/) {ConfigServer::CloudFlare::action("remove",$ip,$config{CF_BLOCK})}
                print "csf: $ip temporary block removed\n";
                $unblock = 1;
            } else {
                push @newdata, $line;
            }
        }
        seek ($TEMPBAN, 0, 0);
        truncate ($TEMPBAN, 0);
        foreach my $line (@newdata) {print $TEMPBAN "$line\n"}
        close ($TEMPBAN);
        unless ($unblock) {
            print "csf: $ip not found in temporary bans\n";
        }
    } else {
        print "csf: There are no temporary IP bans\n";
    }

    return;
}

sub dotemprma
{
    my $ip = $input{argument};

    if ( $ip eq "" )
    {
        print "csf: No IP specified\n";
        return;
    }

    my $iptype = ConfigServer::CheckIP::checkip( \$ip );
    if ( !$iptype )
    {
        print "csf: [$ip] is not a valid PUBLIC IP\n";
        return;
    }

    if ( $iptype == 6 and !$config{IPV6} )
    {
        print "failed: [$ip] is valid IPv6 but IPV6 is not enabled in csf.conf\n";
    }

    getethdev( );

    if (! -z "/var/lib/csf/csf.tempallow")
    {
        my $unblock = 0;
        sysopen (my $TEMPALLOW, "/var/lib/csf/csf.tempallow", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( ));
        flock ($TEMPALLOW, Fcntl::LOCK_EX( ));
        my @data = <$TEMPALLOW>;
        chomp @data;

        my @newdata;
        foreach my $line (@data) {
            my ($time,$thisip,$port,$inout,$timeout,$message) = split(/\|/,$line);
            if ($thisip eq $ip) {
                if ($inout =~ /in/) {
                    if ($port) {
                        foreach my $dport (split(/\,/,$port)) {
                            my ($tport,$proto) = split(/\;/,$dport);
                            $dport = $tport;
                            if ($proto eq "") {$proto = "tcp"}
                            if ($iptype == 6) {
                                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D ALLOWIN $eth6devin -p $proto --dport $dport -s $ip -j $accept");
                            } else {
                                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D ALLOWIN $ethdevin -p $proto --dport $dport -s $ip -j $accept");
                            }
                        }
                    } else {
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D ALLOWIN $eth6devin -s $ip -j $accept");
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D ALLOWIN $ethdevin -s $ip -j $accept");
                        }
                    }
                }
                if ($inout =~ /out/) {
                    if ($port) {
                        foreach my $dport (split(/\,/,$port)) {
                            my ($tport,$proto) = split(/\;/,$dport);
                            $dport = $tport;
                            if ($proto eq "") {$proto = "tcp"}
                            if ($iptype == 6) {
                                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D ALLOWOUT $eth6devout -p $proto --dport $dport -d $ip -j $accept");
                            } else {
                                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D ALLOWOUT $ethdevout -p $proto --dport $dport -d $ip -j $accept");
                            }
                        }
                    } else {
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D ALLOWOUT $eth6devout -d $ip -j $accept");
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D ALLOWOUT $ethdevout -d $ip -j $accept");
                        }
                    }
                }
                if ($config{CF_ENABLE} and $message =~ /\(CF_ENABLE\)/) {ConfigServer::CloudFlare::action("remove",$ip,"whitelist")}
                print "csf: $ip temporary allow removed\n";
                $unblock = 1;
            } else {
                push @newdata, $line;
            }
        }
        seek ($TEMPALLOW, 0, 0);
        truncate ($TEMPALLOW, 0);
        foreach my $line (@newdata) {print $TEMPALLOW "$line\n"}
        close ($TEMPALLOW);
        unless ($unblock) {
            print "csf: $ip not found in temporary allows\n";
        }
    } else {
        print "csf: There are no temporary IP allows\n";
    }
    return;
}
# end dotemprma
###############################################################################
# start dotempf
sub dotempf
{
    getethdev( );
    if ( ! -z "/var/lib/csf/csf.tempban" )
    {
        sysopen (my $TEMPBAN, "/var/lib/csf/csf.tempban", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( ));
        flock ($TEMPBAN, Fcntl::LOCK_EX( ));
        my @data = <$TEMPBAN>;
        chomp @data;

        foreach my $line (@data) {
            if ($line eq "") {next}
            my ($time,$ip,$port,$inout,$timeout,$message) = split(/\|/,$line);
            my $iptype = ConfigServer::CheckIP::checkip(\$ip);
            if ($iptype == 6 and !$config{IPV6}) {next}
            my $dropin = $config{DROP};
            my $dropout = $config{DROP_OUT};
            if ($config{DROP_IP_LOGGING}) {$dropin = "LOGDROPIN"}
            if ($config{DROP_OUT_LOGGING}) {$dropout = "LOGDROPOUT"}

            if ($inout =~ /in/) {
                if ($port) {
                    foreach my $dport (split(/\,/,$port)) {
                        my ($tport,$proto) = split(/\;/,$dport);
                        $dport = $tport;
                        if ($proto eq "") {$proto = "tcp"}
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D DENYIN $eth6devin -p $proto --dport $dport -s $ip -j $dropin");
                            if ($messengerports{$dport} and $config{MESSENGER6} and $config{MESSENGER_TEMP}) {&domessenger($ip,"D",$dport)}
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D DENYIN $ethdevin -p $proto --dport $dport -s $ip -j $dropin");
                            if ($messengerports{$dport} and $config{MESSENGER} and $config{MESSENGER_TEMP}) {&domessenger($ip,"D",$dport)}
                        }
                    }
                } else {
                    if ($iptype == 6) {
                        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D DENYIN $eth6devin -s $ip -j $dropin");
                        if ($config{MESSENGER6} and $config{MESSENGER_TEMP}) {&domessenger($ip,"D")}
                    } else {
                        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D DENYIN $ethdevin -s $ip -j $dropin");
                        if ($config{MESSENGER} and $config{MESSENGER_TEMP}) {&domessenger($ip,"D")}
                    }
                }
            }
            if ($inout =~ /out/) {
                if ($port) {
                    foreach my $dport (split(/\,/,$port)) {
                        my ($tport,$proto) = split(/\;/,$dport);
                        $dport = $tport;
                        if ($proto eq "") {$proto = "tcp"}
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D DENYOUT $eth6devout -p $proto --dport $dport -d $ip -j $dropout");
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D DENYOUT $ethdevout -p $proto --dport $dport -d $ip -j $dropout");
                        }
                    }
                } else {
                    if ($iptype == 6) {
                        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D DENYOUT $eth6devout -d $ip -j $dropout");
                    } else {
                        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D DENYOUT $ethdevout -d $ip -j $dropout");
                    }
                }
            }
            if ($config{CF_ENABLE} and $message =~ /\(CF_ENABLE\)/) {ConfigServer::CloudFlare::action("remove",$ip,$config{CF_BLOCK})}
            print "csf: $ip temporary block removed\n";
        }
        seek ($TEMPBAN, 0, 0);
        truncate ($TEMPBAN, 0);
        close ($TEMPBAN);
    } else {
        print "csf: There are no temporary IP bans\n";
    }
    if (! -z "/var/lib/csf/csf.tempallow") {
        sysopen (my $TEMPALLOW, "/var/lib/csf/csf.tempallow", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( ));
        flock ($TEMPALLOW, Fcntl::LOCK_EX( ));
        my @data = <$TEMPALLOW>;
        chomp @data;

        foreach my $line (@data) {
            if ($line eq "") {next}
            my ($time,$ip,$port,$inout,$timeout,$message) = split(/\|/,$line);
            my $iptype = ConfigServer::CheckIP::checkip(\$ip);
            if ($iptype == 6 and !$config{IPV6}) {next}
            if ($inout =~ /in/) {
                if ($port) {
                    foreach my $dport (split(/\,/,$port)) {
                        my ($tport,$proto) = split(/\;/,$dport);
                        $dport = $tport;
                        if ($proto eq "") {$proto = "tcp"}
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D ALLOWIN $eth6devin -p $proto --dport $dport -s $ip -j $accept");
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D ALLOWIN $ethdevin -p $proto --dport $dport -s $ip -j $accept");
                        }
                    }
                } else {
                    if ($iptype == 6) {
                        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D ALLOWIN $eth6devin -s $ip -j $accept");
                    } else {
                        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D ALLOWIN $ethdevin -s $ip -j $accept");
                    }
                }
            }
            if ($inout =~ /out/) {
                if ($port) {
                    foreach my $dport (split(/\,/,$port)) {
                        my ($tport,$proto) = split(/\;/,$dport);
                        $dport = $tport;
                        if ($proto eq "") {$proto = "tcp"}
                        if ($iptype == 6) {
                            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D ALLOWOUT $eth6devout -p $proto --dport $dport -d $ip -j $accept");
                        } else {
                            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D ALLOWOUT $ethdevout -p $proto --dport $dport -d $ip -j $accept");
                        }
                    }
                } else {
                    if ($iptype == 6) {
                        &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -D ALLOWOUT $eth6devout -d $ip -j $accept");
                    } else {
                        &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -D ALLOWOUT $ethdevout -d $ip -j $accept");
                    }
                }
            }
            if ($config{CF_ENABLE} and $message =~ /\(CF_ENABLE\)/) {ConfigServer::CloudFlare::action("remove",$ip,"whitelist")}
            print "csf: $ip temporary allow removed\n";
        }
        seek ($TEMPALLOW, 0, 0);
        truncate ($TEMPALLOW, 0);
        close ($TEMPALLOW);
    } else {
        print "csf: There are no temporary IP allows\n";
    }
    return;
}
# end dotempf
###############################################################################
# start dowatch
sub dowatch {
    print "csf: --watch, -w is no longer supported. Use --trace instead\n";
    return;
}
# end dowatch
###############################################################################
# start dotrace
sub dotrace {
    my $cmd = $ARGV[1];
    my $ip = $ARGV[2];

    if ($ip eq "") {
        print "csf: No IP specified\n";
        return;
    }

    my $checkip = ConfigServer::CheckIP::checkip(\$ip);
    unless ($checkip) {
        print "csf: [$ip] is not a valid PUBLIC IP\n";
        return;
    }

    if ($cmd eq "add") {
        if ($checkip == 4) {
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t raw -I PREROUTING -p tcp --syn --source $ip -j TRACE");
        } else {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t raw -I PREROUTING -p tcp --syn --source $ip -j TRACE");
        }
        print "csf: Added trace for $ip\n";
    }
    elsif ($cmd eq "remove") {
        if ($checkip == 4) {
            &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t raw -D PREROUTING -p tcp --syn --source $ip -j TRACE");
        } else {
            &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t raw -D PREROUTING -p tcp --syn --source $ip -j TRACE");
        }
        print "csf: Removed trace for $ip\n";
    }
    else {
        print "csf: Error, use [add|remove] [ip]\n";
    }

    return;
}
# end dotrace
###############################################################################
# start dologrun
sub dologrun {
    if ($config{LOGSCANNER}) {
        open (my $OUT, ">", "/var/lib/csf/csf.logrun") or &error(__LINE__,"Could not create /var/lib/csf/csf.logrun: $!");
        flock ($OUT, Fcntl::LOCK_EX( ));
        close ($OUT);
    } else {
        print "Option LOGSCANNER needs to be enabled in csf.conf for this feature\n";
    }
    return;
}
# end dologrun
###############################################################################
# start domessenger
sub domessenger {
    my $ip = shift;
    my $delete = shift;
    my $ports = shift;
    if ($ports eq "") {$ports = "$config{MESSENGER_HTTPS_IN},$config{MESSENGER_HTML_IN},$config{MESSENGER_TEXT_IN}"}
    my $iptype = ConfigServer::CheckIP::checkip(\$ip);

    if ($config{CC_MESSENGER_ALLOW} or $config{CC_MESSENGER_DENY}) {
        my ($cc,$asn) = ConfigServer::LookUpIP::iplookup($ip,1);
        ($asn,undef) = split(/\s+/,$asn);

        if ($config{CC_MESSENGER_ALLOW}) {
            my $allow = 0;
            if ($cc ne "" and $config{CC_MESSENGER_ALLOW} =~ /$cc/i) {$allow = 1}
            if ($asn ne "" and $config{CC_MESSENGER_ALLOW} =~ /$asn/i) {$allow = 1}
            unless ($allow) {return 1}
        }

        if ($config{CC_MESSENGER_DENY}) {
            if ($cc ne "" and $config{CC_MESSENGER_DENY} =~ /$cc/i) {return 1}
            if ($asn ne "" and $config{CC_MESSENGER_DENY} =~ /$asn/i) {return 1}
        }
    }

    my $del = "-A";
    if ($delete eq "D") {$del = "-D"}

    my %textin;
    my %htmlin;
    my %httpsin;
    foreach my $port (split(/\,/,$config{MESSENGER_HTTPS_IN})) {$httpsin{$port} = 1}
    foreach my $port (split(/\,/,$config{MESSENGER_HTML_IN})) {$htmlin{$port} = 1}
    foreach my $port (split(/\,/,$config{MESSENGER_TEXT_IN})) {$textin{$port} = 1}

    my $textports;
    my $htmlports;
    my $httpsports;
    foreach my $port (split(/\,/,$ports)) {
        if ($httpsin{$port}) {
            if ($httpsports eq "") {$httpsports = "$port"} else {$httpsports .= ",$port"}
        }
        if ($htmlin{$port}) {
            if ($htmlports eq "") {$htmlports = "$port"} else {$htmlports .= ",$port"}
        }
        if ($textin{$port}) {
            if ($textports eq "") {$textports = "$port"} else {$textports .= ",$port"}
        }
    }

    if ($config{LF_IPSET}) {
        if ($ip =~ /^-m set/) {
            my $ip6 = $ip;
            $ip6 =~ s/MESSENGER src/MESSENGER_6 src/g;
            if ($httpsports ne "") {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -A PREROUTING $ethdevin -p tcp $ip -m multiport --dports $httpsports -j REDIRECT --to-ports $config{MESSENGER_HTTPS}");
                if ($config{MESSENGER6}) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t nat -A PREROUTING $ethdevin -p tcp $ip6 -m multiport --dports $httpsports -j REDIRECT --to-ports $config{MESSENGER_HTTPS}");
                }
            }
            if ($htmlports ne "") {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -A PREROUTING $ethdevin -p tcp $ip -m multiport --dports $htmlports -j REDIRECT --to-ports $config{MESSENGER_HTML}");
                if ($config{MESSENGER6}) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t nat -A PREROUTING $ethdevin -p tcp $ip6 -m multiport --dports $htmlports -j REDIRECT --to-ports $config{MESSENGER_HTML}");
                }
            }
            if ($textports ne "") {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat -A PREROUTING $ethdevin -p tcp $ip -m multiport --dports $textports -j REDIRECT --to-ports $config{MESSENGER_TEXT}");
                if ($config{MESSENGER6}) {
                    &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t nat -A PREROUTING $ethdevin -p tcp $ip6 -m multiport --dports $textports -j REDIRECT --to-ports $config{MESSENGER_TEXT}");
                }
            }
        } else {
            if ($delete eq "D") {
                if ($iptype == 4) {
                    &ipsetdel("MESSENGER",$ip);
                }
                if ($iptype == 6 and $config{MESSENGER6}) {
                    &ipsetdel("MESSENGER_6",$ip);
                }
            } else {
                if ($iptype == 4) {
                    &ipsetadd("MESSENGER",$ip);
                }
                if ($iptype == 6 and $config{MESSENGER6}) {
                    &ipsetadd("MESSENGER_6",$ip);
                }
            }
        }
    } else {
        if ($httpsports ne "") {
            if ($iptype == 4) {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} -t nat $del PREROUTING $ethdevin -p tcp -s $ip -m multiport --dports $httpsports -j REDIRECT --to-ports $config{MESSENGER_HTTPS}");
            }
            if ($iptype == 6 and $config{MESSENGER6}) {
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} -t nat $del PREROUTING $ethdevin -p tcp -s $ip -m multiport --dports $httpsports -j REDIRECT --to-ports $config{MESSENGER_HTTPS}");
            }
        }
        if ($htmlports ne "") {
            if ($iptype == 4) {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat $del PREROUTING $ethdevin -p tcp -s $ip -m multiport --dports $htmlports -j REDIRECT --to-ports $config{MESSENGER_HTML}");
            }
            if ($iptype == 6 and $config{MESSENGER6}) {
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t nat $del PREROUTING $ethdevin -p tcp -s $ip -m multiport --dports $htmlports -j REDIRECT --to-ports $config{MESSENGER_HTML}");
            }
        }
        if ($textports ne "") {
            if ($iptype == 4) {
                &syscommand(__LINE__,"$config{IPTABLES} $config{IPTABLESWAIT} $verbose -t nat $del PREROUTING $ethdevin -p tcp -s $ip -m multiport --dports $textports -j REDIRECT --to-ports $config{MESSENGER_TEXT}");
            }
            if ($iptype == 6 and $config{MESSENGER6}) {
                &syscommand(__LINE__,"$config{IP6TABLES} $config{IPTABLESWAIT} $verbose -t nat $del PREROUTING $ethdevin -p tcp -s $ip -m multiport --dports $textports -j REDIRECT --to-ports $config{MESSENGER_TEXT}");
            }
        }
    }
    return;
}
# end domessenger
###############################################################################
# start domail
sub domail {
    my $output = ConfigServer::ServerCheck::report();

    if ($input{argument}) {
        my $message = "From: root\n";
        $message .= "To: root\n";
        $message .= "Subject: Server Check on [hostname]\n";
        $message .= "MIME-Version: 1.0\n";
        $message .= "Content-Type: text/html\n";
        $message .= "\n";
        $message .= $output;
        my @message = split(/\n/,$message);
        ConfigServer::Sendmail::relay($input{argument}, "", @message);
    } else {
        print $output;
        print "\n";
    }
    return;
}
# end domail
###############################################################################
# start dorbls
sub dorbls {
    my ($failures, $output) = ConfigServer::RBLCheck::report(1,"",0);
    my $failure_s = "failure";
    if ($failures ne 1) {$failure_s .= "s"}
    if ($failures eq "") {$failures = 0}
    if ($input{argument}) {
        my $message = "From: root\n";
        $message .= "To: root\n";
        $message .= "Subject: RBL Check on [hostname]: [$failures] $failure_s\n";
        $message .= "MIME-Version: 1.0\n";
        $message .= "Content-Type: text/html\n";
        $message .= "\n";
        $message .= $output;
        my @message = split(/\n/,$message);
        ConfigServer::Sendmail::relay($input{argument}, "", @message);
    } else {
        print $output;
        print "\n";
    }
    return;
}
# end dorbls
###############################################################################
# start doprofile
sub doprofile {
    my $cmd = $ARGV[1];
    my $profile1 = $ARGV[2];
    my $profile2 = $ARGV[3];
    my $stamp = time;

    $profile1 =~ s/\W/_/g;
    $profile2 =~ s/\W/_/g;

    if ($cmd eq "list") {
        my @profiles = sort glob("/usr/local/csf/profiles/*");
        my @backups = reverse glob("/var/lib/csf/backup/*");
        print "\n";
        print "Configuration Profiles\n";
        print "======================\n";
        foreach my $profile (@profiles) {
            my ($file, undef) = File::Basename::fileparse($profile);
            $file =~ s/\.conf$//;
            print "$file\n";
        }
        print "\n";

        print "Configuration Backups\n";
        print "=====================\n";
        foreach my $backup (@backups) {
            my ($file, undef) = File::Basename::fileparse($backup);
            my ($stamp,undef) = split(/_/,$file);
            print $file." (".localtime($stamp).")\n";
        }
        print "\n";
    }
    elsif ($cmd eq "backup") {
        unless ($profile1) {$profile1 = "backup"}
        print "Creating backup...\n";
        system("/bin/cp","-avf","/etc/csf/csf.conf","/var/lib/csf/backup/${stamp}_${profile1}");
    }
    elsif ($cmd eq "restore") {
        if (-e "/var/lib/csf/backup/$profile1") {
            print "Restoring backup...\n";
            system("/bin/cp","-avf","/var/lib/csf/backup/${profile1}","/etc/csf/csf.conf");
            print "You should now restart csf and then lfd\n";
        } else {
            print "File [$profile1] not found in /var/lib/csf/backup/\n";
        }
    }
    elsif ($cmd eq "apply") {
        if (-e "/usr/local/csf/profiles/${profile1}.conf") {
            my %apply;
            print "Creating backup...\n";
            system("/bin/cp","-avf","/etc/csf/csf.conf","/var/lib/csf/backup/${stamp}_pre_${profile1}");
            print "Applying profile...\n";
            open (my $IN, "<", "/usr/local/csf/profiles/${profile1}.conf") or die $!;
            flock ($IN, Fcntl::LOCK_SH( )) or die $!;
            my @applyconfig = <$IN>;
            close ($IN);
            chomp @applyconfig;
            foreach my $line (@applyconfig) {
                if ($line =~ /^\#/) {next}
                if ($line !~ /=/) {next}
                my ($name,$value) = split (/=/,$line,2);
                $name =~ s/\s//g;
                if ($value =~ /\"(.*)\"/) {$value = $1}
                $apply{$name} = $value;
            }

            sysopen (my $CONF, "/etc/csf/csf.conf", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( )) or die "Unable to open file: $!";
            flock ($CONF, Fcntl::LOCK_SH( ));
            my @confdata = <$CONF>;
            close ($CONF);
            chomp @confdata;

            sysopen (my $OUT, "/etc/csf/csf.conf", Fcntl::O_WRONLY( ) | Fcntl::O_CREAT( )) or die "Unable to open file: $!";
            flock ($OUT, Fcntl::LOCK_EX( ));
            seek ($OUT, 0, 0);
            truncate ($OUT, 0);
            for (my $x = 0; $x < @confdata;$x++) {
                if (($confdata[$x] !~ /^\#/) and ($confdata[$x] =~ /=/)) {
                    my ($name,$value) = split (/=/,$confdata[$x],2);
                    $name =~ s/\s//g;
                    if ($value =~ /\"(.*)\"/) {$value = $1}
                    if (defined $apply{$name} and ($apply{$name} ne $value)) {$value = $apply{$name}}
                    print $OUT "$name = \"$value\"\n";
                } else {
                    print $OUT "$confdata[$x]\n";
                }
            }
            close ($OUT);

            print "[$profile1] has been applied. You should now restart csf and then lfd\n";
        } else {
            print "[$profile1] is not a valid profile\n";
        }
    }
    elsif ($cmd eq "keep") {
        if ($profile1 =~ /^\d+$/) {
            my @backups = reverse glob("/var/lib/csf/backup/*");
            for ($profile1..(@backups -1)) {
                system("/bin/rm","-fv",$backups[$_]);
            }
        } else {
            print "You must specify the number of backups to keep\n";
        }
    } 
    elsif ($cmd eq "diff") {
        my $firstfile = "/var/lib/csf/backup/$profile1";
        my $secondfile = "/var/lib/csf/backup/$profile2";
        if (-e "/usr/local/csf/profiles/${profile1}.conf") {
            $firstfile = "/usr/local/csf/profiles/${profile1}.conf";
        }
        if (-e "/usr/local/csf/profiles/${profile2}.conf") {
            $secondfile = "/usr/local/csf/profiles/${profile2}.conf";
        }
        if (-e $firstfile) {
            if (-e $secondfile or $profile2 eq "" or $profile2 eq "current") {
                my %config1;
                open (my $IN, "<",$firstfile) or die $!;
                flock ($IN, Fcntl::LOCK_SH( )) or die $!;
                my @configdata = <$IN>;
                close ($IN);
                chomp @configdata;
                foreach my $line (@configdata) {
                    if ($line =~ /^\#/) {next}
                    if ($line !~ /=/) {next}
                    my ($name,$value) = split (/=/,$line,2);
                    $name =~ s/\s//g;
                    if ($value =~ /\"(.*)\"/) {$value = $1}
                    $config1{$name} = $value;
                }

                my $PROFILE;
                if ($profile2 eq "" or $profile2 eq "current") {
                    $profile2 = "current";
                    open ($PROFILE, "<", "/etc/csf/csf.conf") or die $!;
                } else {
                    open ($PROFILE, "<", $secondfile) or die $!;
                }
                flock ($PROFILE, Fcntl::LOCK_SH( )) or die $!;
                @configdata = sort <$PROFILE>;
                close ($PROFILE);
                chomp @configdata;

                print "[SETTING]\t[$profile1]\t[$profile2]\n\n";
                foreach my $line (@configdata) {
                    if ($line =~ /^\#/) {next}
                    if ($line !~ /=/) {next}
                    my ($name,$value) = split (/=/,$line,2);
                    $name =~ s/\s//g;
                    if ($value =~ /\"(.*)\"/) {$value = $1}
                    if (defined $config1{$name} and ($config1{$name} ne $value)) {
                        print "[$name]\t[$config1{$name}]\t[$value]\n";
                    }
                }
            } else {
                print "File [$profile2] not found in /var/lib/csf/backup/\n";
            }
        } else {
            print "File [$profile1] not found in /var/lib/csf/backup/\n";
        }
    } 
    else
    {
        ConfigServer::Logger::loginfo( "Missing or invalid option; profile command includes the following options" );
        ConfigServer::Logger::loglabel( "$C{fuchsial}csf $C{bluel}--profile $C{yellowl}list$C{end}" );
        ConfigServer::Logger::loglabel( "$C{fuchsial}csf $C{bluel}--profile $C{yellowl}backup $C{greyd}\[ name \]$C{end}" );
        ConfigServer::Logger::loglabel( "$C{fuchsial}csf $C{bluel}--profile $C{yellowl}restore $C{greyd}<backup>$C{end}" );
        ConfigServer::Logger::loglabel( "$C{fuchsial}csf $C{bluel}--profile $C{yellowl}apply $C{greyd}<profile>$C{end}" );
        ConfigServer::Logger::loglabel( "$C{fuchsial}csf $C{bluel}--profile $C{yellowl}keep $C{greyd}<number>$C{end}" );
        ConfigServer::Logger::loglabel( "$C{fuchsial}csf $C{bluel}--profile $C{yellowl}diff $C{greyd}<first> [ second | current ]$C{end}" );
    }

    return;
}

# #
#	Ports › Add
#	
#	Allows a user to add a port using a console command, instead of editing the config.
#	
#	@syntax			--addport <protocol>:<port>
#	@usage			--addport TCP_IN:9985
# #

sub portAdd
{
    # Get args
    my $arg = defined( $input{argument} ) ? $input{argument} : '';

    # #
    #	Expect format: PROTOCOL:PORT
    #	
    #	Accepted Formats:
    #		<protocol>:<port>
    #		<protocol>=<port>
    #	
    #	Example
    #		TCP_IN:2525
    # #

    unless ( $arg =~ /^(\w+)[:=](\d+)$/ )
    {
        ConfigServer::Logger::loglabel( "" );
        ConfigServer::Logger::logfail( "Invalid format provided. Command requires format $C{yellowl}<protocol>:<port>$C{end}" );
        ConfigServer::Logger::loginfo( "Usage: csf --addport <protocol>:<port>" );
        ConfigServer::Logger::loglabel( "       $C{fuchsial}csf $C{bluel}--addport $C{navy}\[ $C{yellowl}TCP_IN $C{navy}|$C{yellowl} TCP_OUT $C{navy}|$C{yellowl} UDP_IN $C{navy}|$C{yellowl} UDP_OUT$C{navy} \]$C{greym}:$C{greenl}PORT$C{end}" );
        ConfigServer::Logger::loglabel( "       $C{fuchsial}csf $C{bluel}--addport $C{yellowl}TCP_IN$C{greym}:$C{greenl}8080$C{end}" );
        ConfigServer::Logger::loglabel( "       $C{fuchsial}csf $C{bluel}--addport $C{yellowl}UDP_IN$C{greym}:$C{greenl}5353$C{end}" );
        ConfigServer::Logger::loglabel( "" );
        
        return;
    }

    my ($protocol, $port) 	= ($1, $2);
    my $conf_file 			= '/etc/csf/csf.conf';

    # #
    #	Read csf.conf
    # #

    open my $fh, '<', $conf_file or do
    {
        ConfigServer::Logger::logfail( "Cannot open $C{redl}$conf_file$C{greym} - returned error: $C{redl}$!$C{greym}$C{end}" );
        return;
    };
    my @lines = <$fh>;
    close $fh;

    my $found = 0;
    for my $line ( @lines )
    {
        if ($line =~ /^$protocol\s*=\s*"(.*?)"/)
        {
            my $ports = $1;

            # #
            #	Add port if not already exists in csf.conf
            # #

            if ( $ports !~ /\b\Q$port\E\b/ )
            {
                $ports .= ",$port";
                $line = "$protocol = \"$ports\"\n";

                ConfigServer::Logger::loglabel( "" );
                ConfigServer::Logger::logpass( "Successfully added port $C{greenl}${protocol}:${port}$C{greym} in $C{greenl}${conf_file}$C{end}" );
                ConfigServer::Logger::loglabel( "" );
            }
            else
            {
                ConfigServer::Logger::loglabel( "" );
                ConfigServer::Logger::logwarn( "Port $C{yellowl}${protocol}:${port}$C{greym} already $C{greenl}allowed$C{greym} in $C{yellowl}${conf_file}$C{end}" );
                ConfigServer::Logger::loglabel( "" );
            }

            $found = 1;
            last;
        }
    }

    # #
    #	Specified incorrect protocol
    #		› TCP_IN
    #		› TCP_OUT
    #		› UDP_IN
    #		› UDP_OUT
    # #

    unless ( $found )
    {
        ConfigServer::Logger::loglabel ( "" );
        ConfigServer::Logger::logfail( "Protocol $C{redl}${protocol}$C{greym} not found in $C{redl}${conf_file}$C{end}" );
        ConfigServer::Logger::loglabel( "       $C{bluel}Options: $C{yellowl}TCP_IN$C{navy},$C{yellowl} TCP_OUT$C{navy},$C{yellowl} UDP_IN$C{navy},$C{yellowl} UDP_OUT$C{end}" );
        ConfigServer::Logger::loglabel ( "" );
        ConfigServer::Logger::loginfo( "Usage: csf --addport <protocol>:<port>" );
        ConfigServer::Logger::loglabel( "       $C{fuchsial}csf $C{bluel}--addport $C{navy}\[ $C{yellowl}TCP_IN $C{navy}|$C{yellowl} TCP_OUT $C{navy}|$C{yellowl} UDP_IN $C{navy}|$C{yellowl} UDP_OUT$C{navy} ]$C{greym}:$C{greenl}PORT$C{end}" );
        ConfigServer::Logger::loglabel( "       $C{fuchsial}csf $C{bluel}--addport $C{yellowl}TCP_IN$C{greym}:$C{greenl}8080$C{end}" );
        ConfigServer::Logger::loglabel( "       $C{fuchsial}csf $C{bluel}--addport $C{yellowl}UDP_IN$C{greym}:$C{greenl}5353$C{end}" );
        ConfigServer::Logger::loglabel ( "" );

        return;
    }

    # #
    #	Output / write changes
    # #

    open my $fh_out, '>', $conf_file or die "Cannot write $conf_file: $!";
    print $fh_out @lines;
    close $fh_out;
}

# #
#   Ports › Remove
#	
#   Allows a user to remove a port using a console command, 
#   instead of editing the config.
#	
#   @syntax         --removeport <protocol>:<port>
#   @usage          --removeport TCP_IN:9985
# #

sub portRemove
{
    my $arg = defined( $input{argument} ) ? $input{argument} : '';

    # #
    #	Expect format: PROTOCOL:PORT
    #	
    #	Accepted Formats:
    #		<protocol>:<port>
    #		<protocol>=<port>
    #	
    #	Example
    #		TCP_IN:2525
    # #

    unless ( $arg =~ /^(\w+)[:=](\d+)$/ )
    {
        ConfigServer::Logger::loglabel( "" );
        ConfigServer::Logger::logfail( "Invalid format provided. Command requires format $C{yellowl}<protocol>:<port>$C{end}" );
        ConfigServer::Logger::loginfo( "Usage: csf --removeport <protocol>:<port>" );
        ConfigServer::Logger::loglabel( "       $C{fuchsial}csf $C{bluel}--removeport $C{navy}\[ $C{yellowl}TCP_IN $C{navy}|$C{yellowl} TCP_OUT $C{navy}|$C{yellowl} UDP_IN $C{navy}|$C{yellowl} UDP_OUT$C{navy} ]$C{greym}:$C{greenl}PORT$C{end}" );
        ConfigServer::Logger::loglabel( "       $C{fuchsial}csf $C{bluel}--removeport $C{yellowl}TCP_IN$C{greym}:$C{greenl}8080$C{end}" );
        ConfigServer::Logger::loglabel( "       $C{fuchsial}csf $C{bluel}--removeport $C{yellowl}UDP_IN$C{greym}:$C{greenl}5353$C{end}" );
        ConfigServer::Logger::loglabel( "" );

        return;
    }

    my ($protocol, $port) 	= ($1, $2);
    my $conf_file 			= '/etc/csf/csf.conf';

    # #
    #	Read csf.conf
    # #

    open my $fh, '<', $conf_file or do
    {
        ConfigServer::Logger::logfail( "Cannot open $C{redl}$conf_file$C{greym} - returned error: $C{redl}$!$C{greym}$C{end}" );
        return;
    };
    my @lines = <$fh>;
    close $fh;

    my $found_protocol 		= 0;
    my $found_port     		= 0;

    for my $line ( @lines )
    {
        if ( $line =~ /^$protocol\s*=\s*"(.*?)"/ )
        {
            $found_protocol = 1;
            my $ports 		= $1;

            # Split list into array
            my @plist = split /\s*,\s*/, $ports;

            # Check if port exists
            unless ( grep { $_ eq $port } @plist )
            {
                ConfigServer::Logger::logwarn( "Port $C{yellowl}${protocol}:${port}$C{greym} is already $C{redl}BLOCKED$C{greym} and not added in $C{yellowl}${conf_file}$C{end}" );
                last;
            }

            # Remove port
            @plist = grep { $_ ne $port } @plist;

            # Rebuild port list
            my $new_ports 	= join(",", @plist);
            $line 			= "$protocol = \"$new_ports\"\n";
            $found_port 	= 1;

            ConfigServer::Logger::loglabel( "" );
            ConfigServer::Logger::logpass( "Successfully removed port $C{greenl}${protocol}:${port}$C{greym} from $C{greenl}${conf_file}$C{end}" );
            ConfigServer::Logger::loglabel( "" );

            last;
        }
    }

    # #
    #	Specified incorrect protocol
    #		› TCP_IN
    #		› TCP_OUT
    #		› UDP_IN
    #		› UDP_OUT
    # #

    unless ( $found_protocol )
    {
        ConfigServer::Logger::loglabel( "" );
        ConfigServer::Logger::logfail( "Protocol $C{redl}${protocol}$C{greym} not found in $C{redl}${conf_file}$C{end}" );
        ConfigServer::Logger::loglabel( "       $C{bluel}Options: $C{yellowl}TCP_IN$C{navy},$C{yellowl} TCP_OUT$C{navy},$C{yellowl} UDP_IN$C{navy},$C{yellowl} UDP_OUT$C{end}" );
        ConfigServer::Logger::loglabel( "" );

        return;
    }

    # #
    #	Output / write changes
    # #

    open my $fh_out, '>', $conf_file or die "Cannot write $conf_file: $!";
    print $fh_out @lines;
    close $fh_out;
}

# #
#   Ports › List
#	
#   Lists all ports assigned to each protocol in csf.conf
#	
#   @syntax         --listports
#   @usage          csf --listports
# #

sub portsList
{
    my $conf_file = '/etc/csf/csf.conf';

    # #
    #	Read csf.conf
    # #

    open my $fh, '<', $conf_file or do
    {
        ConfigServer::Logger::logfail( "Cannot open $C{redl}$conf_file$C{greym} - returned error: $C{redl}$!$C{greym}$C{end}" );
        return;
    };
    my @lines = <$fh>;
    close $fh;

    ConfigServer::Logger::loglabel( "" );
    ConfigServer::Logger::loginfo( "Configured CSF Ports:" );
    ConfigServer::Logger::loglabel( "The following are a list of the whitelisted ports configured in your $C{yellowd}${conf_file}$C{end}" );
    ConfigServer::Logger::loglabel( "" );

    # #
    #	Loop port protocols
    # #

    for my $protocol (qw(TCP_IN TCP_OUT UDP_IN UDP_OUT)) 
    {
        my ($line) = grep { /^$protocol\s*=/ } @lines;

        if ($line) 
        {
            # Extract port list
            my ($ports) = $line =~ /^$protocol\s*=\s*"(.*?)"/;
            $ports = "" if !defined( $ports );

            # Clean whitespace and display
            $ports =~ s/\s+//g;

            ConfigServer::Logger::loglabel( "$C{bluel}$protocol$C{greym}: $C{yellowl}$ports$C{end}" );
        }
        else
        {
            ConfigServer::Logger::loglabel( "$C{bluel}$protocol$C{greym}: $C{redl}Not found$C{end}" );
        }
    }

    ConfigServer::Logger::loglabel( "" );
}

# end doprofile
###############################################################################
# start doports
sub doports
{
    my ($fport,$fopen,$fconn,$fpid,$fexe,$fcmd);
    format PORTS =
@<<<<<<<<< @<<< @<<<< @<<<<<<<<<<<<<<<<<<< @<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<... @*
$fport,    $fopen,$fconn,$fpid,            $fcmd,                                  $fexe
.
    local $~ = "PORTS";

    print "Ports listening for external connections and the executables running behind them:\n";
    print "Port/Proto Open Conn  PID/User             Command Line                            Executable\n";
    my %listen = ConfigServer::Ports->listening;
    my %ports = ConfigServer::Ports->openports;
    foreach my $protocol (sort keys %listen) {
        foreach my $port (sort {$a <=> $b} keys %{$listen{$protocol}}) {
            foreach my $pid (sort {$a <=> $b} keys %{$listen{$protocol}{$port}}) {
                $fport = "$port/$protocol";
                if ($ports{$protocol}{$port}) {$fopen = "4"} else {$fopen = "-"}
                if ($config{IPV6} and $ports{$protocol."6"}{$port}) {$fopen .= "/6"} else {$fopen .= "/-"}
                $fpid = "($pid/".$listen{$protocol}{$port}{$pid}{user}.")";
                $fexe = $listen{$protocol}{$port}{$pid}{exe};
                $fcmd = $listen{$protocol}{$port}{$pid}{cmd};
                $fconn = $listen{$protocol}{$port}{$pid}{conn};
                write;
            }
        }
    }
    return;
}

# #
#	Insiders Program / Sponsor
#	
#	Returns the status of the end-users Sponsorship status and if they are
#	subscribed to the insider's release channel.
# #

sub doinsiders
{
    print "\n  Checking CSF sponsorship and Insiders access\n";

    my $license = defined( $config{SPONSOR_LICENSE} ) ? $config{SPONSOR_LICENSE} : '';

    if ( $license ne '' )
    {
        print " Connecting to license server ...\n";
    }

    my $data = ConfigServer::License::verify_data(
        license     =>  $license,
        insiders    =>  $config{SPONSOR_RELEASE_INSIDERS},
        urlget      =>  $urlget,
        config      =>  \%config,
    );

    print "\n";
    print "      Status ..................... $data->{status_label}\n";
    print "      Sponsorship License ........ $data->{license_label}\n";
    print "      Insiders Channel ........... $data->{insiders_label}\n";
    print "      Message .................... $data->{message_label}\n";
    print "\n";

    return;
}

# start domessengerv2
sub domessengerv2
{
    print "csf - MESSENGERV2 /etc/apache2/conf.d/csf_messenger.conf regeneration:\n\n";
    ConfigServer::Messenger::messengerv2();
    print "\n...Done.\n";

    return;
}

# #
#   Fetch errors from Cloudflare module, show to user.
# #

sub cloudflare_err
{
    my @errors = ConfigServer::CloudFlare::errors( );
    foreach my $err ( @errors )
    {
        ConfigServer::Logger::logfail( "$C{redl}CloudFlare$C{white}: ${err}$C{end}" );
    }

    return scalar @errors;
}

# #
#   @test       Note:       Run cloudflare cmd to trigger this sub
#                           Add Temp Block      csf --cloudflare tempadd deny 192.0.2.124 configserver.dev test.configserver.dev
#                           Rem Temp Block      csf -tr 192.0.2.124
#   
#               Note:       Test tempadd with https package
#                           dnf install -y perl-LWP-Protocol-https
#                           csf -ra
#                           csf --cloudflare tempadd deny 192.0.2.126 configserver.dev
#                           grep -i cloudflare /var/log/lfd.log | tail -2
#                           csf -tr 192.0.2.126
# #

sub docloudflare
{
    my $cmd         = $ARGV[ 1 ];
    my $setting     = $ARGV[ 2 ];
    my $value       = $ARGV[ 3 ];
    my $valuemore   = $ARGV[ 4 ];

    my $valuelist;
    my $valuemorelist;

    # #
    #   Join domain args with commas. Shell splits on spaces.
    #   List without a separator:   "a.dev b.dev"
    #       Becomes:                "a.devb.dev"
    #   
    #   @accepts    a.dev b.dev  |  a.dev, b.dev  |  a.dev,b.dev
    #   @ref        https://github.com/Aetherinox/csf-firewall/issues/154
    # #

    foreach my $i ( 3..$#ARGV )
    {
        $valuelist .= $ARGV[ $i ] . ","
    }
    
    foreach my $i ( 4..$#ARGV )
    {
        $valuemorelist .= $ARGV[ $i ] . ","
    }

    $valuelist      =~ s/,$// if defined $valuelist;
    $valuemorelist  =~ s/,$// if defined $valuemorelist;

    if ( !$config{CF_ENABLE} )
    {
        ConfigServer::Logger::logfail( "$C{redl}CloudFlare:$C{white} To use this feature, enable it by opening $C{yellowl}/etc/csf/csf.conf$C{white} and setting:$C{end}" );
        ConfigServer::Logger::loglabel( "       $C{greenm}CF_ENABLE $C{bluel}=$C{yellowl} \"1\" $C{end}" );
        ConfigServer::Logger::loglabel( "" );
        ConfigServer::Logger::loglabel( "$C{greym}Then, open $C{yellowl}/etc/csf/csf.cloudflare$C{greym} and configure your Cloudflare account:$C{end}" );
        ConfigServer::Logger::loglabel( "       $C{greenm}DOMAIN:domain.com:USER:myuser:CFACCOUNT:sales\@domain.com:CFAPIKEY:12345abcdef6789$C{end}" );
        ConfigServer::Logger::loglabel( "" );
        exit 1;
    }

    if ( $cmd eq "list" )
    {
        my %modes;
        unless ( $setting eq "all" or $setting eq "block" or $setting eq "challenge" or $setting eq "whitelist" )
        {
            ConfigServer::Logger::logfail( "$C{redm}CloudFlare:$C{white} Invalid list type.$C{end}" );
            ConfigServer::Logger::loglabel( "Must be: $C{yellowl}block$C{greym}, $C{yellowl}challenge$C{greym}, $C{yellowl}whitelist$C{greym}, $C{yellowl}all$C{end}" );
            exit 1;
        }

        my ($ip,$domain, $mode,$date,$comment);
        format CLOUDFLARE =
@<<<<<<<<<<<<<<< @<<<<<<<<<<<<<<<<<<< @<<<<<<<<< @<<<<<<<<<<<<<<<<<<<<<<<< @*
$ip,             $domain,             $mode,     $date,                    $comment
.
        local $~ = "CLOUDFLARE";

        print "Target           Local User           Mode       Date                      Notes\n";
        print "======           ==========           ====       ====                      =====\n";

        my @domains = ConfigServer::CloudFlare::action( "getlist", "", "", "", $valuelist );
        &cloudflare_err;

        foreach my $domainkey ( @domains )
        {
            foreach my $key ( sort {$domainkey->{$a}{created_on} <=> $domainkey->{$b}{created_on}} keys %{$domainkey} )
            {
                if ( $domainkey->{$key}{success} )
                {
                    if ( $setting eq "all" or $domainkey->{$key}{mode} eq $setting )
                    {
                        $ip         = $key;
                        $date       = localtime( $domainkey->{$key}{created_on} );
                        $comment    = $domainkey->{$key}{notes};
                        $domain     = $domainkey->{$key}{domain};
                        $mode       = $domainkey->{$key}{mode};

                        write;
                    }
                }
                else
                {
                    print $domainkey->{$key}{domain} . "\n";
                }
            }
        }
    }
    elsif ( $cmd eq "add" )
    {
        my $mode;
        if ( $setting eq "block" )
        {
            $mode = "block"
        }
        elsif ( $setting eq "challenge" )
        {
            $mode = "challenge"
        }
        elsif ( $setting eq "whitelist" )
        {
            $mode = "whitelist"
        }
        else
        {
            ConfigServer::Logger::logfail( "$C{redm}CloudFlare:$C{white} Invalid $C{redm}${cmd}$C{white} type.$C{end}" );
            ConfigServer::Logger::loglabel ( "Must be: $C{yellowl}block$C{greym}, $C{yellowl}challenge$C{greym}, $C{yellowl}whitelist$C{end}" );
            exit 1;
        }

        my $status = ConfigServer::CloudFlare::action( "add", $value, $mode, "", $valuemorelist );
        &cloudflare_err;
    }
    elsif ( $cmd eq "del" )
    {
        my $status = ConfigServer::CloudFlare::action( "del", $setting, "whitelist", "", $valuelist );
        &cloudflare_err;
    }
    elsif ( $cmd eq "tempadd" )
    {
        my $mode;
        if ( $setting eq "deny" )
        {
            $mode = "block"
        }
        elsif ( $setting eq "allow" )
        {
            $mode = "whitelist"
        }
        else
        {
            ConfigServer::Logger::logfail( "$C{redm}CloudFlare:$C{white} Invalid $C{redm}${cmd}$C{white} option.$C{end}" );
            ConfigServer::Logger::loglabel( "Must be: $C{yellowl}allow$C{white}, $C{yellowl}deny$C{end}" );
            exit 1;
        }

        $input{argument} = "$value $config{CF_TEMP}";

        if ( $setting eq "deny" )
        {
            my $status = ConfigServer::CloudFlare::action( "deny", $value, $mode, "", $valuemorelist, 1 );
            if ( &cloudflare_err )
            {
                ConfigServer::Logger::logfail( "$C{redl}CloudFlare:$C{white} Deny failed; adding only local temp block via iptables$C{end}" );
            }

            &dotempdeny( "cf" );
        }
        elsif ( $setting eq "allow" )
        {
            my $status = ConfigServer::CloudFlare::action( "allow", $value, $mode, "", $valuemorelist, 1 );
            if ( &cloudflare_err )
            {
                ConfigServer::Logger::logfail( "$C{redl}CloudFlare:$C{white} Allow failed; adding only local temp allow via iptables$C{end}" );
            }

            &dotempallow( "cf" );
        }
    }
    else
    {
        ConfigServer::Logger::logfail( "$C{redm}CloudFlare:$C{white} Invalid command$C{end}" );
        ConfigServer::Logger::loglabel( "Must be: $C{yellowl}list$C{white}, $C{yellowl}remove$C{white}, $C{yellowl}add$C{white}, $C{yellowl}tempadd$C{end}" );
        exit 1;
    }

    return;
}
# end docloudflare
###############################################################################
# start dographs
sub dographs {
    my ($type, $dir) = split(/\s/,$input{argument});
    my %types = ("load" => 1,
                 "cpu" => 1,
                 "mem" => 1,
                 "net" => 1,
                 "disk" => 1,
                 "diskw" => 1,
                 "email" => 1,
                 "temp" => 1,
                 "mysqldata" => 1,
                 "mysqlqueries" => 1,
                 "mysqlslowqueries" => 1,
                 "mysqlconns" => 1,
                 "apachecpu" => 1,
                 "apacheconn" => 1,
                 "apachework" => 1);
    if ($dir !~ /\/$/) {$dir .= "/"}
    
    unless ($config{ST_ENABLE}) {
        print "ST_ENABLE is disabled\n";
        exit 1;
    }
    unless ($config{ST_SYSTEM}) {
        print "ST_SYSTEM is disabled\n";
        exit 1;
    }
    if (!defined ConfigServer::ServerStats::init()) {
        print "Perl module GD::Graph is not installed/working\n";
        exit 1;
    }

    if ($type eq "" and $dir eq "") {
        print "Valid graph types:\n";
        foreach my $key (keys %types) {print "$key "}
        print "\n";
        print "Usage: csf [graph type] [directory]\n";
        exit 1;
    }

    if ($type eq "" or !$types{$type}) {
        print "Invalid graph type. Choose one of:\n";
        foreach my $key (keys %types) {print "$key "}
        print "\n";
        print "Usage: csf [graph type] [directory]\n";
        exit 1;
    }
    if ($dir eq "" or !(-d $dir)) {
        print "You must specify a valid directory in which to create the graphs and html pages\n";
        print "Usage: csf [graph type] [directory]\n";
        exit 1;
    }

    print "Creating html pages and images...\n";

    ConfigServer::ServerStats::charts($config{CC_LOOKUPS},$dir);
    open (my $CHARTS, ">", $dir."/charts.html");
    flock ($CHARTS, Fcntl::LOCK_EX( ));
    print $CHARTS ConfigServer::ServerStats::charts_html($config{CC_LOOKUPS},"");
    close ($CHARTS);

    ConfigServer::ServerStats::graphs($type,$config{ST_SYSTEM_MAXDAYS},$dir);
    open (my $GRAPHS, ">", $dir."/graphs.html");
    flock ($GRAPHS, Fcntl::LOCK_EX( ));
    print $GRAPHS ConfigServer::ServerStats::graphs_html("");
    close ($GRAPHS);

    print "Created charts.html, graphs.html and their images in $dir\n";
    return;
}
# end dographs
###############################################################################
# start loadmodule

sub loadmodule
{
    my $module = shift;
    my @output;

    eval {
        local $SIG{__DIE__} = undef;
        local $SIG{'ALRM'} = sub {die};
        alarm(5);
        my ($childin, $childout);
        my $pid = IPC::Open3::open3($childin, $childout, $childout, $config{MODPROBE},$module);
        @output = <$childout>;
        waitpid ($pid, 0);
        alarm(0);
    };
    alarm(0);

    return @output;
}

# #
#	System Command
#	
#	noAscii:		1		:	no ASCII color codes
#									&syscommand( __LINE__, 1, "$config{IPTABLES} -v -L -n --line-numbers" );
#					0		:	apply ASCII color codes
#									&syscommand( __LINE__, 0, "$config{IPTABLES} -v -L -n --line-numbers" );
#					empty	:	apply ASCII color codes
#									&syscommand( __LINE__, "$config{IPTABLES} -v -L -n --line-numbers" );
#	
#	command:		str		:	split into args; no shell
#					array	:	args used as-is
#									&syscommand( __LINE__, [ "/bin/sh", "-c", "$path ; $pre" ] );
# #

sub syscommand
{
    my $line			= shift;
    my $noAscii			= 0;
    my $command;
    my $force;

    if ( defined $_[0] && $_[0] =~ /^(?:0|1)$/ )
    {
        $noAscii 		= shift;
        $command  		= shift;
        $force    		= shift;
    }
    else
    {
        $command  		= shift;
        $force    		= shift;
    }

    # #
    #   Run without a shell, values from csf.conf can't run other cmds.
    #   Any scripts that need shell pass their own args as an array.
    # #

    my @cmd;
    if ( ref( $command ) eq "ARRAY" )
    {
        @cmd        = @{ $command };
        $command    = join( " ", @cmd );
    }
    else
    {
        @cmd        = ConfigServer::Config::command_args( $command );
    }

    my $status			= 0;
    my $iptableslock	= 0;

    if ( $command =~ /^($config{IPTABLES}|$config{IP6TABLES})/ )
    {
        $iptableslock = 1
    }

    if ($faststart)
    {
        if ($command =~ /^$config{IPTABLES}\s+(.*)$/)
        {
            my $fastcmd = $1;
            $fastcmd =~ s/-v//;
            $fastcmd =~ s/--wait//;
            if ($fastcmd =~ /-t\s+nat/)
            {
                $fastcmd =~ s/-t\s+nat//;
                push @faststart4nat,$fastcmd;
            }
            else
            {
                push @faststart4,$fastcmd;
            }
        }

        if ($command =~ /^$config{IP6TABLES}\s+(.*)$/)
        {
            my $fastcmd = $1;
            $fastcmd =~ s/-v//;
            $fastcmd =~ s/--wait//;
    
            if ($fastcmd =~ /-t\s+nat/)
            {
                $fastcmd =~ s/-t\s+nat//;
                push @faststart6nat,$fastcmd;
            }
            else
            {
                push @faststart6,$fastcmd;
            }
        }
        return;
    }

    if ($config{VPS})
    {
        $status = &checkvps
    }

    if ($status)
    {
        &error($line,$status);
    }
    else
    {
        if ($config{DEBUG} >= 1)
        {
            print "debug[$line]: Command:$command\n";
        }

        if ( !@cmd )
        {
            ConfigServer::Logger::logwarn( "Skipped invalid command from line $line [$command]" );
            return;
        }

        if ($iptableslock) {&iptableslock("lock")}
        my @output;

        if ($iptableslock and $config{WAITLOCK})
        {
            eval
            {
                local $SIG{__DIE__} = undef;
                local $SIG{'ALRM'} = sub {die "alarm\n"};
                alarm($config{WAITLOCK_TIMEOUT});
                my ($childin, $childout);
                my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, @cmd);
                @output = <$childout>;
                waitpid ($cmdpid, 0);
                alarm(0);
            };

            alarm(0);
            if ($@ eq "alarm\n")
            {
                &error(__LINE__,"*Error* timeout after iptables --wait for $config{WAITLOCK_TIMEOUT} seconds - WAITLOCK");
            }
        }
        else
        {
            my ($childin, $childout);
            my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, @cmd);
            @output = <$childout>;
            waitpid ($cmdpid, 0);
        }

        if ($iptableslock)
        {
            &iptableslock("unlock")
        }

        chomp @output;
        if ($output[0] =~ /# Warning: iptables-legacy tables present/)
        {
            shift @output
        }
    
        # #
        #	Output
        # #
        
        foreach my $line (@output)
        {
            if ($line =~ /^Using intrapositioned negation/) { next }

            # #
            #   Scripts such as csfpre.sh, csfpost.sh print their own clrs.
            #   Remove clr codes if CSF has clrs turned off (cron, pipe, NO_COLOR)
            # #

            $line =~ s/\e\[[0-9;]*[A-Za-z]//g
                if $C{end} eq '';

            # #
            #   Lines starting with \r already have their own tag (INFO, PASS);
            #   print without adding indent.
            # #

            if ( $line =~ s/^(?:\e\[[0-9;]*m)*\r// )
            {
                print "$line\n";
                next;
            }

            if ($noAscii)
            {
                print "$line\n";
            }
            else
            {
                ConfigServer::Logger::loglabel( $line );
            }
        }

        if ($output[0] =~ /(^iptables: Unknown error 4294967295)|(xtables lock)/ and !$config{WAITLOCK})
        {
            my $cnt = 0;
            my $repeat = 6;
            while ($cnt < $repeat)
            {
                sleep 1;
                if ($config{DEBUG} >= 1) {print "debug[$line]: Retry (".($cnt+1).") [$command] due to [$output[0]]"}
                if ($iptableslock) {&iptableslock("lock")}
                my ($childin, $childout);
                my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, @cmd);
                my @output = <$childout>;
                waitpid ($cmdpid, 0);
                if ($iptableslock) {&iptableslock("unlock")}
                chomp @output;
                if ($output[0] =~ /# Warning: iptables-legacy tables present/) {shift @output}
                $cnt++;
                if ($output[0] =~ /(^iptables: Unknown error 4294967295)|(xtables lock)/ and $cnt == $repeat) {&error($line,"Error processing command for line [$line] ($repeat times): [$output[0]]");}
                unless ($output[0] =~ /(^iptables: Unknown error 4294967295)|(xtables lock)/) {$cnt = $repeat}
            }
        }

        if ($output[0] =~ /^(iptables|xtables|Bad|Another)/ and ($config{TESTING} or $force))
        {
            if ($output[0] =~ /iptables: No chain\/target\/match by that name/)
            {
                &error($line,"iptables command [$command] failed, you appear to be missing a required iptables module")
            }
            else
            {
                &error($line,"iptables command [$command] failed");
            }
        }

        if ($output[0] =~ /^(ip6tables|Bad|Another)/ and ($config{TESTING} or $force))
        {
            if ($output[0] =~ /ip6tables: No chain\/target\/match by that name/)
            {
                &error($line,"ip6tables command [$command] failed, you appear to be missing a required ip6tables module")
            }
            else
            {
                &error($line,"ip6tables command [$command] failed");
            }
        }

        if ($output[0] =~ /xtables lock/)
        {
            $warning .= "iptables command [$command] failed due to xtables lock, enable WAITLOCK in csf.conf\n\n";
        }

        if ($output[0] =~ /^(iptables|xtables|ip6tables|Bad|Another)/)
        {
            $warning .= "*ERROR* line:[$line]\nCommand:[$command]\nError:[$output[0]]\nYou should check through the main output carefully\n\n";
        }
    }
    return;
}

# end syscommand
###############################################################################
# start iptableslock
sub iptableslock {
    my $lock = shift;
    my $iptablesx = shift;
    if ($lock eq "lock") {
        sysopen ($IPTABLESLOCK, "/var/lib/csf/lock/command.lock", Fcntl::O_RDWR( ) | Fcntl::O_CREAT( ));
        flock ($IPTABLESLOCK, Fcntl::LOCK_EX( ));
        autoflush $IPTABLESLOCK 1;
        seek ($IPTABLESLOCK, 0, 0);
        truncate ($IPTABLESLOCK, 0);
        print $IPTABLESLOCK $$;
    } else {
        close ($IPTABLESLOCK);
    }
    return;
}
# end iptableslock
###############################################################################
# start checkvps
sub checkvps {
    if (-e "/proc/user_beancounters" and !(-e "/proc/vz/version")) {
        open (my $INVPS, "<", "/proc/user_beancounters");
        flock ($INVPS, Fcntl::LOCK_SH( ));
        my @data = <$INVPS>;
        close ($INVPS);
        chomp @data;

        foreach my $line (@data) {
            if ($line =~ /^\s*numiptent\s+(\d*)\s+(\d*)\s+(\d*)\s+(\d*)/) {
                if ($1 > $4 - 10) {return "The VPS iptables rule limit (numiptent) is too low ($1/$4) - stopping firewall to prevent iptables blocking all connections"}
            }
        }
    }
    return 0;
}
# end checkvps
###############################################################################
# start modprobe
sub modprobe {
    if (-e $config{MODPROBE}) {
        my @modules = ("ip_tables","ipt_multiport","iptable_filter","ipt_limit","ipt_LOG","ipt_REJECT","ipt_conntrack","ip_conntrack","ip_conntrack_ftp","iptable_mangle","ipt_REDIRECT","iptable_nat");

        unless (&loadmodule("xt_multiport")) {
            @modules = ("ip_tables","xt_multiport","iptable_filter","xt_limit","ipt_LOG","ipt_REJECT","ip_conntrack_ftp","iptable_mangle","xt_conntrack","ipt_REDIRECT","iptable_nat","nf_conntrack_ftp","nf_nat_ftp");
        }

        if ($config{SMTP_BLOCK}) {
            push @modules,"ipt_owner";
            push @modules,"xt_owner";
        }
        if ($config{PORTFLOOD} or $config{PORTFLOOD6} or $config{PORTKNOCKING}) {
            push @modules,"ipt_recent ip_list_tot=1000 ip_list_hash_size=0";
        }
        if ($config{CONNLIMIT}) {
            push @modules,"xt_connlimit";
        }

        foreach my $module (@modules) {&loadmodule($module)}
    }
    return;
}
# end modprobe
###############################################################################
# start faststart
sub faststart
{
    my $text = shift;

    # #
    #	Module › IPV4
    # #

    while ( @faststart4 )
    {
        if ( $verbose )
        {
            ConfigServer::Logger::loginfo( "FASTSTART loading (IPv4) $C{bluel}${text}$C{end}" );
        }

        my $status;
        if ($config{VPS}) {$status = &fastvps(scalar @faststart4)}
        if ($status) {&error(__LINE__,$status)}
        if ($config{DEBUG} >= 2) {print join("\n",@faststart4)."\n"};
        &iptableslock("lock");
        my ($childin, $childout);
        my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, $config{IPTABLES_RESTORE}, split( ' ', $config{IPTABLESWAIT} ), "-n" );
        my @lines = ( "*filter", @faststart4, "COMMIT" );
        print $childin join( "\n", @lines ) . "\n";
        close $childin;
        my @results = <$childout>;
        waitpid ($cmdpid, 0);
        chomp @results;
        if ($results[0] =~ /# Warning: iptables-legacy tables present/) {shift @results}
        if ( $results[ 0 ] =~ /^(iptables|ip6tables|xtables|Bad|Another)/ )
        {
            my $cmd;
            if ( $results[ 1 ] =~ /^Error occurred at line: (\d+)$/ )
            {
                $cmd = $lines[ $1 - 1 ];
            }

            # #
            #   Any bad line in csf.deny only stops that one ip from
            #   being blocked. Remove the bad rule, load the rest again.
            #   
            #   Does not skip rules from csf.allow. A skipped line
            #   there could lock the admin out, so error( ) puts
            #   the old firewall back.
            # #

            my $rules_i = scalar( @faststart4 );
            @faststart4 = grep { $_ ne $cmd } @faststart4
                if $text eq "csf.deny" and defined( $cmd );

            if ( scalar( @faststart4 ) < $rules_i )
            {
                $warning .= "Skipped a bad rule in /etc/csf/csf.deny: [$cmd] $results[ 0 ]\n";
                ConfigServer::Logger::logfile( "warn", "Skipped a bad rule in /etc/csf/csf.deny: [$cmd] $results[ 0 ]" );
                &iptableslock( "unlock", 1 );
                next;
            }

            &error( __LINE__, "FASTSTART: ($text IPv4) [$cmd] [$results[0]]. Try restarting csf with FASTSTART disabled" );
        }
        &iptableslock("unlock",1);
        last;
    }

    # #
    #	Module › IPV4 › NAT
    # #

    if (@faststart4nat)
    {
        if ($verbose)
        {
            ConfigServer::Logger::loginfo( "FASTSTART loading (IPv4-NAT) $C{bluel}${text}$C{end}" );
        }

        my $status;
        if ($config{VPS}) {$status = &fastvps(scalar @faststart4nat)}
        if ($status) {&error(__LINE__,$status)}
        if ($config{DEBUG} >= 2) {print join("\n",@faststart4nat)."\n"};
        &iptableslock("lock");
        my ($childin, $childout);
        my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, $config{IPTABLES_RESTORE}, split( ' ', $config{IPTABLESWAIT} ), "-n");
        my @lines = ( "*nat", @faststart4nat, "COMMIT" );
        print $childin join( "\n", @lines ) . "\n";
        close $childin;
        my @results = <$childout>;
        waitpid ($cmdpid, 0);
        chomp @results;
        if ($results[0] =~ /# Warning: iptables-legacy tables present/) {shift @results}
        if ( $results[ 0 ] =~ /^(iptables|ip6tables|xtables|Bad|Another)/ )
        {
            my $cmd;
            if ( $results[ 1 ] =~ /^Error occurred at line: (\d+)$/ )
            {
                $cmd = $lines[ $1 - 1 ];
            }
            &error( __LINE__, "FASTSTART: ($text IPv4nat) [$cmd] [$results[0]]. Try restarting csf with FASTSTART disabled" );
        }
        &iptableslock("unlock",1);
    }

    # #
    #	Module › IPV6
    # #

    while (@faststart6 and $config{IPV6})
    {
        if ($verbose)
        {
            ConfigServer::Logger::loginfo( "FASTSTART loading (IPv6) $C{bluel}${text}$C{end}" );
        }
    
        my $status;
        if ($config{VPS}) {$status = &fastvps(scalar @faststart6)}
        if ($status) {&error(__LINE__,$status)}
        if ($config{DEBUG} >= 2) {print join("\n",@faststart6)."\n"};
        &iptableslock("lock");
        my ($childin, $childout);
        my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, $config{IP6TABLES_RESTORE}, split( ' ', $config{IPTABLESWAIT} ), "-n");
        my @lines = ( "*filter", @faststart6, "COMMIT" );
        print $childin join( "\n", @lines ) . "\n";
        close $childin;
        my @results = <$childout>;
        waitpid ($cmdpid, 0);
        chomp @results;
        if ($results[0] =~ /# Warning: iptables-legacy tables present/) {shift @results}
        if ( $results[ 0 ] =~ /^(iptables|ip6tables|xtables|Bad|Another)/ )
        {
            my $cmd;
            if ( $results[ 1 ] =~ /^Error occurred at line: (\d+)$/ )
            {
                $cmd = $lines[ $1 - 1 ];
            }

            # #
            #   A bad line in csf.deny only stops that one IP from being
            #   blocked. Remove the bad rule, and load the rest again.
            #   
            #   Does not skip rules from csf.allow. A skipped line there could
            #   lock the admin out, so error( ) puts the old firewall back.
            # #

            my $rules_i = scalar( @faststart6 );
            @faststart6 = grep { $_ ne $cmd } @faststart6
                if $text eq "csf.deny" and defined( $cmd );

            if ( scalar( @faststart6 ) < $rules_i )
            {
                $warning .= "Skipped a bad rule in /etc/csf/csf.deny: [$cmd] $results[ 0 ]\n";
                ConfigServer::Logger::logfile( "warn", "Skipped a bad rule in /etc/csf/csf.deny: [$cmd] $results[ 0 ]" );
                &iptableslock( "unlock", 1 );
                next;
            }

            &error( __LINE__, "FASTSTART: ($text IPv6) [$cmd] [$results[0]]. Try restarting csf with FASTSTART disabled" );
        }
        &iptableslock("unlock",1);
        last;
    }

    # #
    #	Module › IPV6 › NAT
    # #

    if (@faststart6nat and $config{IPV6})
    {
        if ($verbose)
        {
            ConfigServer::Logger::loginfo( "FASTSTART loading (IPv6-NAT) $C{bluel}${text}$C{end}" );
        }
    
        my $status;
        if ($config{VPS}) {$status = &fastvps(scalar @faststart6nat)}
        if ($status) {&error(__LINE__,$status)}
        if ($config{DEBUG} >= 2) {print join("\n",@faststart6nat)."\n"};
        &iptableslock("lock");
        my ($childin, $childout);
        my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, $config{IP6TABLES_RESTORE}, split( ' ', $config{IPTABLESWAIT} ), "-n");
        my @lines = ( "*nat", @faststart6nat, "COMMIT" );
        print $childin join( "\n", @lines ) . "\n";
        close $childin;
        my @results = <$childout>;
        waitpid ($cmdpid, 0);
        chomp @results;
        if ($results[0] =~ /# Warning: iptables-legacy tables present/) {shift @results}
        if ( $results[ 0 ] =~ /^(iptables|ip6tables|xtables|Bad|Another)/ )
        {
            my $cmd;
            if ( $results[ 1 ] =~ /^Error occurred at line: (\d+)$/ )
            {
                $cmd = $lines[ $1 - 1 ];
            }
            &error( __LINE__, "FASTSTART: ($text IPv6nat) [$cmd] [$results[0]]. Try restarting csf with FASTSTART disabled" );
        }
        &iptableslock("unlock",1);
    }

    # #
    #	Module › IPSET
    # #

    if (@faststartipset)
    {
        if ($verbose)
        {
            ConfigServer::Logger::loginfo( "FASTSTART loading (IPSET) $C{bluel}${text}$C{end}" );
        }
    
        my ($childin, $childout);
        my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, $config{IPSET},"restore");
        print $childin join("\n",@faststartipset)."\n";
        close $childin;
        my @results = <$childout>;
        waitpid ($cmdpid, 0);
        chomp @results;
        if ($results[0] =~ /^ipset/) {
            print "FASTSTART: (IPSET) Error:[$results[0]]. Try restarting csf with FASTSTART disabled";
        }
    }
    undef @faststart4;
    undef @faststart4nat;
    undef @faststart6;
    undef @faststart6nat;
    undef @faststartipset;
    $faststart = 0;
    return;
}
# end faststart
###############################################################################
# start fastvps
sub fastvps {
    my $size = shift;
    if (-e "/proc/user_beancounters" and !(-e "/proc/vz/version")) {
        open (my $INVPS, "<", "/proc/user_beancounters");
        flock ($INVPS, Fcntl::LOCK_SH( ));
        my @data = <$INVPS>;
        close ($INVPS);
        chomp @data;

        foreach my $line (@data) {
            if ($line =~ /^\s*numiptent\s+(\d*)\s+(\d*)\s+(\d*)\s+(\d*)/) {
                if ($1 > $4 - ($size + 10)) {return "The VPS iptables rule limit (numiptent) is too low to add $size rules ($1/$4) - *IPs not added*"}
            }
        }
    }
    return 0;
}
# end fastvps
###############################################################################
# start ipsetcreate
sub ipsetcreate {
    my $set = shift;
    $SIG{PIPE} = 'IGNORE';
    my $family = "inet";
    if ($set =~ /_6/) {$family = "inet6"}
    if ($verbose) {print "csf: IPSET creating set $set\n"}
    my ($childin, $childout);
    my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, $config{IPSET},"create","-exist",$set,"hash:net","family",$family,"hashsize",$config{LF_IPSET_HASHSIZE},"maxelem",$config{LF_IPSET_MAXELEM});
    close $childin;
    my @results = <$childout>;
    waitpid ($cmdpid, 0);
    chomp @results;
    if ($results[0] =~ /^ipset/) {
        print "IPSET: [$results[0]]\n";
        $warning .= "*ERROR* IPSET: [$results[0]]\n";
    }
    return;
}
# end ipsetcreate
###############################################################################
# start ipsetrestore
sub ipsetrestore {
    my $set = shift;
    $SIG{PIPE} = 'IGNORE';
    if ($verbose) {print "csf: IPSET loading set $set with ".scalar(@ipset)." entries\n"}
    my ($childin, $childout);
    my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, $config{IPSET},"restore");
    print $childin join("\n",@ipset)."\n";
    close $childin;
    my @results = <$childout>;
    waitpid ($cmdpid, 0);
    chomp @results;
    if ($results[0] =~ /^ipset/) {
        print "IPSET: [$results[0]]\n";
        $warning .= "*ERROR* IPSET: [$results[0]]\n";
    }
    undef @ipset;
    return;
}
# end ipsetrestore
###############################################################################
# start ipsetadd
sub ipsetadd {
    my $set = shift;
    my $ip = shift;
    $SIG{PIPE} = 'IGNORE';
    if ($set =~ /^chain(_6)?_NEW(\w+)$/) {$set = "chain".$1."_".$2}
    if ($set =~ /^(\w+)(IN|OUT)$/) {$set = $1}
    if ($set =~ /^bl(_6)?_NEW(\w+)$/) {$set = "bl".$1."_".$2}
    if ($set eq "" or $ip eq "") {return}
    if ($faststart) {
        push @faststartipset, "add -exist $set $ip";
        return;
    }
    if ($verbose) {print "csf: IPSET adding [$ip] to set [$set]\n"}
    my ($childin, $childout);
    my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, $config{IPSET},"add","-exist",$set,$ip);
    close $childin;
    my @results = <$childout>;
    waitpid ($cmdpid, 0);
    chomp @results;
    if ($results[0] =~ /^ipset/) {
        print "IPSET: [$results[0]]\n";
        $warning .= "*ERROR* IPSET: [$results[0]]\n";
    }
    return;
}
# end ipsetadd
###############################################################################
# start ipsetdel
sub ipsetdel {
    my $set = shift;
    my $ip = shift;
    $SIG{PIPE} = 'IGNORE';
    if ($set =~ /^chain(_6)?_NEW(\w+)$/) {$set = "chain".$1."_".$2}
    if ($set =~ /^(\w+)(IN|OUT)$/) {$set = $1}
    if ($set =~ /^bl(_6)?_NEW(\w+)$/) {$set = "bl".$1."_".$2}
    if ($set eq "" or $ip eq "") {return}
    if ($verbose) {print "csf: IPSET deleting [$ip] from set [$set]\n"}
    my ($childin, $childout);
    my $cmdpid = IPC::Open3::open3($childin, $childout, $childout, $config{IPSET},"del",$set,$ip);
    close $childin;
    my @results = <$childout>;
    waitpid ($cmdpid, 0);
    chomp @results;
    if ($results[0] =~ /^ipset/) {
        print "IPSET: [$results[0]]\n";
        $warning .= "*ERROR* IPSET: [$results[0]]\n";
    }
    return;
}
# end ipsetadd
###############################################################################
