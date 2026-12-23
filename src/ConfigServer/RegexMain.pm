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
#   @updated            12.14.2026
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

package ConfigServer::RegexMain;

# #
#   Declare › Use
#   
#   @note       /usr/local/csf/bin/regex.custom.pm is loaded using
#               require, and runs inside this package.
#   
#               It can only call short names of a sub imported below:
#                   eg: checkip, slurp, logfile, open3
#               
#               Do not change these to empty imports (); or any 
#               custom rules that call short names will die:
#                   Undefined subroutine ConfigServer::RegexMain::<name>
# #

use strict;
use lib '/usr/local/csf/lib';
use IPC::Open3 qw( open3 );
use ConfigServer::Config ();
use ConfigServer::CheckIP qw( checkip );
use ConfigServer::Slurp qw( slurp );
use ConfigServer::Logger qw( logfile );
use ConfigServer::GetEthDev ();

# #
#	Declare › Export
# #

use Exporter    qw( import );
our @ISA         = qw( Exporter );
our @EXPORT_OK   = qw( );

# #
#	Declare › Version
# #

our $VERSION    = '16.02';

# #
#	Declare › Vars
# #

our (
    %config,    %cpconfig,      $slurpreg,      $cleanreg,      %globlogs,
    %brd,       %ips
);

# #
#	Declare › CSF Config
# #

my $config      = ConfigServer::Config->loadconfig();
%config         = $config->config;

# #
#	Declare › Slurp
# #

$slurpreg   = ConfigServer::Slurp->slurpreg;
$cleanreg   = ConfigServer::Slurp->cleanreg;

if (-e "/etc/wwwacct.conf")
{
    foreach my $line ( ConfigServer::Slurp::slurp("/etc/wwwacct.conf" ) )
    {
        $line =~ s/$cleanreg//g;
        if ( $line =~ /^(\s|\#|$)/ ) { next }
        my ($name, $value)  = split( / /, $line, 2 );
        $cpconfig{$name}    = $value;
    }
}

if (-e "/usr/local/cpanel/version")
{
    foreach my $line ( ConfigServer::Slurp::slurp( "/usr/local/cpanel/version" ) )
    {
        $line =~ s/$cleanreg//g;
        if ( $line =~ /\d/ ) { $cpconfig{version} = $line }
    }
}

if ( $config{LF_APACHE_ERRPORT} == 0 )
{
    my $apachebin = "";

    if (-e "/usr/local/apache/bin/httpd") {$apachebin = "/usr/local/apache/bin/httpd"}
    elsif (-e "/usr/sbin/httpd") {$apachebin = "/usr/sbin/httpd"}
    elsif (-e "/usr/sbin/apache2") {$apachebin = "/usr/sbin/apache2"}
    elsif (-e "/usr/sbin/httpd2") {$apachebin = "/usr/sbin/httpd2"}

    if ( -e $apachebin )
    {
        my ( $childin, $childout );
        my $mypid   = IPC::Open3::open3( $childin, $childout, $childout, $apachebin, "-v" );
        my @version = <$childout>;
    
        waitpid ($mypid, 0);
        chomp @version;
        $version[ 0 ] =~ /Apache\/(\d+)\.(\d+)\.(\d+)/;
    
        my $mas = $1;
        my $maj = $2;
        my $min = $3;
    
        if ( "$mas.$maj" < 2.4 )
        {
            $config{LF_APACHE_ERRPORT} = 1
        }
    }
}

if ( $config{LF_APACHE_ERRPORT} != 1 )
{
    $config{LF_APACHE_ERRPORT} = 2;
}

ConfigServer::Logger::logfile( "debug:1", "info", "LF_APACHE_ERRPORT: Set to [$config{LF_APACHE_ERRPORT}]" );

my $ethdev  = ConfigServer::GetEthDev->new();
%brd        = $ethdev->brd;
%ips        = $ethdev->ipv4;

# #
#	Declare › Regex › SSH Src Address
#   
#   When SSH login fails, sshd logs the username the client typed;
#   along with the address the client connected from:
#       Eg: Invalid user aeth from 10.10.10.10 port 22
#   
#   Client can pick any username, including one that looks like an
#   address, because you know, why not:
#       Eg: Invalid user x from 8.8.8.8 port 22 from 10.10.10.10 port 22
#   
#   Real address always the last in the log line. This stops attacker
#   from avoiding a block, or from grabbing someone else's IP.
#   
# #
# #

sub sshd_split_source
{
    my ( $text ) = @_;

    $text =~ s/\s+$//;                  # trailing spaces
    $text =~ s/ \[preauth\]$//;         # [preauth]
    $text =~ s/ ssh\d$//;               # ssh1 / ssh2 / ssh3
    $text =~ s/ port \d{1,5}$//;        # port 22

    return
        if $text !~ s/ from (\S+)$//;

    return ( $1, $text );
}

# #
#   Dovecot › Failed Login
#   
#   Reads failed login from any Dovecot version. Old and new versions
#   write the reason in:
#       old     (1 auth attempts)
#       1.x     (auth failed, 1 attempts)
#       2.x     (auth failed, 1 attempts in 2 secs)
#       2.4     (auth failed, 1 attempts in 2 secs) (auth_failed)
#       proxy   (proxy dest auth failed)
#   
#   Username picked by the client, and could have a fake rip= in it.
#   The real one is always the last in the str.
#   
#   @param      line        str                     Log line
#   @return                 list                    ( service, ip, user )
#                                                       service: imap, pop3, submission, managesieve
#                                                   ( ) if not a failed login
# #

sub dovecot_failed
{
    my ( $line ) = @_;

    return
        if $line !~ /^(?:\S*[^\s:]\s+){1,4}(?:dovecot(?:\[\d+\])?: )?(imap|pop3|submission|managesieve)-login(?:\[\d+\])?: [^<>]*?\((?:auth failed, \d+ attempts[^()]*|[1-9]\d* authentication attempts|proxy dest auth failed)\)(?: \(\w+\))?: (.*)$/;

    my ( $service, $text ) = ( $1, $2 );
    return
        if $text !~ /^(?:.*, )?rip=([^\s,]+)/;

    my $ip      = $1;
    my $user    = $text =~ /^user=<(.*?)>, / ? $1 : "";

    return ( $service, $ip, $user );
}

if ( -e "/usr/local/csf/bin/regex.custom.pm" )
{
    require "/usr/local/csf/bin/regex.custom.pm"; ##no critic
}

sub processline
{
    my $line            = shift;
    my $lgfile          = shift;
    my $globlogs_ref    = shift;

    %globlogs           = %{$globlogs_ref};
    $line               =~ s/\n//g;
    $line               =~ s/\r//g;

    if (-e "/usr/local/csf/bin/regex.custom.pm")
    {
        my ($text,$ip,$app,$trigger,$ports,$temp,$cf) = ConfigServer::RegexMain::custom_line( $line, $lgfile );
        if ($text) {
            return ($text,$ip,$app,$trigger,$ports,$temp,$cf);
        }
    }

    # #
    #	OpenSSH ( Redhat )
    # #

    if (($config{LF_SSHD}) and (($lgfile eq "/var/log/messages") or ($lgfile eq "/var/log/secure") or ($globlogs{SSHD_LOG}{$lgfile})) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sshd(?:-[0-9A-Za-z_]+)?\[\d+\]: pam_unix\(sshd:auth\): authentication failure; logname=\S* uid=\S* euid=\S* tty=\S* ruser=\S* rhost=(\S+)\s+(user=(\S+))?/))
    {
        my $ip      = $3;
        my $acc     = $5;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SSH login from","$ip|$acc","sshd")} else {return}
    }

    if (($config{LF_SSHD}) and (($lgfile eq "/var/log/messages") or ($lgfile eq "/var/log/secure") or ($globlogs{SSHD_LOG}{$lgfile})) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sshd(?:-[0-9A-Za-z_]+)?\[\d+\]: Failed none for (?:invalid user )?(.*)$/))
    {
        my ( $ip, $acc ) = sshd_split_source( $3 );
        return
            if !defined( $ip );
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SSH login from","$ip|$acc","sshd")} else {return}
    }

    if (($config{LF_SSHD}) and (($lgfile eq "/var/log/messages") or ($lgfile eq "/var/log/secure") or ($globlogs{SSHD_LOG}{$lgfile})) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sshd(?:-[0-9A-Za-z_]+)?\[\d+\]: Failed password for (?:invalid user |illegal user )?(.*)$/))
    {
        my ( $ip, $acc ) = sshd_split_source( $3 );
        return
            if !defined( $ip );
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SSH login from","$ip|$acc","sshd")} else {return}
    }

    if (($config{LF_SSHD}) and (($lgfile eq "/var/log/messages") or ($lgfile eq "/var/log/secure") or ($globlogs{SSHD_LOG}{$lgfile})) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sshd(?:-[0-9A-Za-z_]+)?\[\d+\]: Failed keyboard-interactive(?:\/pam)? for (?:invalid user )?(.*)$/))
    {
        my ( $ip, $acc ) = sshd_split_source( $3 );
        return
            if !defined( $ip );
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SSH login from","$ip|$acc","sshd")} else {return}
    }

    if (($config{LF_SSHD}) and (($lgfile eq "/var/log/messages") or ($lgfile eq "/var/log/secure") or ($globlogs{SSHD_LOG}{$lgfile})) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sshd(?:-[0-9A-Za-z_]+)?\[\d+\]: Invalid user (.*)$/))
    {
        my ( $ip, $acc ) = sshd_split_source( $3 );
        return
            if !defined( $ip );
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SSH login from","$ip|$acc","sshd")} else {return}
    }

    if (($config{LF_SSHD}) and (($lgfile eq "/var/log/messages") or ($lgfile eq "/var/log/secure") or ($globlogs{SSHD_LOG}{$lgfile})) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sshd(?:-[0-9A-Za-z_]+)?\[\d+\]: User (.*) from (\S+)\s* not allowed because not listed in AllowUsers\s*$/))
    {
        my $ip      = $4;
        my $acc     = $3;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SSH login from","$ip|$acc","sshd")} else {return}
    }

    if (($config{LF_SSHD}) and (($lgfile eq "/var/log/messages") or ($lgfile eq "/var/log/secure") or ($globlogs{SSHD_LOG}{$lgfile})) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sshd(?:-[0-9A-Za-z_]+)?\[\d+\]: Did not receive identification string from (\S+)/))
    {
        my $ip      = $3;
        my $acc     = "";
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SSH login from","$ip|$acc","sshd")} else {return}
    }

    if (($config{LF_SSHD}) and (($lgfile eq "/var/log/messages") or ($lgfile eq "/var/log/secure") or ($globlogs{SSHD_LOG}{$lgfile})) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sshd(?:-[0-9A-Za-z_]+)?\[\d+\]: refused connect from (\S+)/))
    {
        my $ip      = $3;
        my $acc     = "";
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SSH login from","$ip|$acc","sshd")} else {return}
    }

    if (($config{LF_SSHD}) and (($lgfile eq "/var/log/messages") or ($lgfile eq "/var/log/secure") or ($globlogs{SSHD_LOG}{$lgfile})) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sshd(?:-[0-9A-Za-z_]+)?\[\d+\]: error: maximum authentication attempts exceeded for (?:invalid user )?(.*)$/))
    {
        my ( $ip )  = sshd_split_source( $3 );
        my $acc     = "";
        return
            if !defined( $ip );
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SSH login from","$ip|$acc","sshd")} else {return}
    }

    # #
    #	Debian/Ubuntu
    # #

    if (($config{LF_SSHD}) and (($lgfile eq "/var/log/messages") or ($lgfile eq "/var/log/secure") or ($globlogs{SSHD_LOG}{$lgfile})) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sshd(?:-[0-9A-Za-z_]+)?\[\d+\]: Illegal user (.*)$/))
    {
        my ( $ip, $acc ) = sshd_split_source( $3 );
        return
            if !defined( $ip );
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SSH login from","$ip|$acc","sshd")} else {return}
    }

    # #
    #	Gentoo
    # #

    if (($config{LF_SSHD}) and (($lgfile eq "/var/log/messages") or ($lgfile eq "/var/log/secure") or ($globlogs{SSHD_LOG}{$lgfile})) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sshd(?:-[0-9A-Za-z_]+)?\[\d+\]: error: PAM: Authentication failure for (?:illegal user )?(.*)$/))
    {
        my ( $ip, $acc ) = sshd_split_source( $3 );
        return
            if !defined( $ip );
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SSH login from","$ip|$acc","sshd")} else {return}
    }

    # #
    #	courier-imap
    # #

    if (($config{LF_POP3D}) and ($globlogs{POP3D_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ pop3d(-ssl)?: LOGIN FAILED, user=(\S*), ip=\[(\S+)\]\s*$/))
    {
        my $ip      = $4;
        my $acc     = $3;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed POP3 login from","$ip|$acc","pop3d")} else {return}
    }

    if (($config{LF_IMAPD}) and ($globlogs{IMAPD_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ imapd(-ssl)?: LOGIN FAILED, user=(\S*), ip=\[(\S+)\]\s*$/))
    {
        my $ip      = $4;
        my $acc     = $3;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed IMAP login from","$ip|$acc","imapd")} else {return}
    }

    # #
    #	uw-imap
    # #

    if (($config{LF_POP3D}) and ($globlogs{POP3D_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ ipop3d\[\d+\]: Login failed user=(\S*) auth=\S+ host=\S+ \[(\S+)\]\s*$/))
    {
        my $ip      = $3;
        my $acc     = $2;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed POP3 login from","$ip|$acc","pop3d")} else {return}
    }

    if (($config{LF_IMAPD}) and ($globlogs{IMAPD_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ imapd\[\d+\]: Login failed user=(\S*) auth=\S+ host=\S+ \[(\S+)\]\s*$/)) {
        my $ip      = $3;
        my $acc     = $2;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed IMAP login from","$ip|$acc","imapd")} else {return}
    }

    # #
    #   Dovecot › All Versions
    #   
    #   IMAP, POP3, submission (sendmail), and ManageSieve (mailfilter).
    #   
    #   Submissions written to the mail log, which is sometimes not
    #   the same file as 'SMTPAUTH_LOG'; so check both
    # #

    if ( $globlogs{POP3D_LOG}{$lgfile} or $globlogs{IMAPD_LOG}{$lgfile} or $globlogs{SMTPAUTH_LOG}{$lgfile} )
    {
        my ( $service, $ip, $acc ) = dovecot_failed( $line );
        if ( defined( $service ) )
        {
            my ( $enabled, $name, $app ) =
                  $service eq "pop3"        ? ( ( $config{LF_POP3D} and $globlogs{POP3D_LOG}{$lgfile} ), "POP3", "pop3d" )
                : $service eq "submission"  ? ( $config{LF_SMTPAUTH}, "SMTP AUTH", "smtpauth" )
                : ( ( $config{LF_IMAPD} and $globlogs{IMAPD_LOG}{$lgfile} ), "IMAP", "imapd" );

            return
                if !$enabled;

            $ip =~ s/^::ffff://;

            return
                if !ConfigServer::CheckIP::checkip( \$ip );

            return ( "Failed $name login from", "$ip|$acc", $app );
        }

        # #
        #   Dovecot 1.x; client left without trying a passwd
        # #

        return
            if $line =~ / (?:imap|pop3)-login(?:\[\d+\])?: (?:Info: )?(?:Disconnected|Aborted login): (?:method=\S+, )?rip=/;
    }

    # #
    #	Dovecot
    # #

    if (($config{LF_POP3D}) and ($globlogs{POP3D_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ dovecot(\[\d+\])?: pop3-login: ((?:Disconnected|Login aborted): )?(Aborted login( by logging out)?|Connection closed|Disconnected|Disconnected: Inactivity|Inactivity(?: during authentication)?|Too many invalid commands|Logged out)(:\s*\S+\sfailed: Connection reset by peer)?(\s*\((?:auth failed|auth service reported temporary failure), \d+ attempts( in \d+ secs)?\))?(?:\s*\(\S+\))?: (user=(<\S*>)?, )?(method=\S+, )?rip=(\S+), lip=/))
    {
        ConfigServer::Logger::logfile( "debug:1", "info", "Checking dovecot regex for LF_POP3D" );

        my $ip      = $12;
        my $acc     = $10;
        $ip         =~ s/^::ffff://;
        $acc        =~ s/^<|>$//g;

        if ( ConfigServer::CheckIP::checkip( \$ip ) )
        {
            return ( "Failed POP3 login from", "$ip|$acc", "pop3d" );
        }
        else
        {
            return;
        }
    }

    if (($config{LF_IMAPD}) and ($globlogs{IMAPD_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ dovecot(\[\d+\])?: imap-login: ((?:Disconnected|Login aborted): )?(Aborted login( by logging out)?|Connection closed|Disconnected|Disconnected: Inactivity|Inactivity(?: during authentication)?|Too many invalid commands|Logged out)(:\s*\S+\sfailed: Connection reset by peer)?(\s*\((?:auth failed|auth service reported temporary failure), \d+ attempts( in \d+ secs)?\))?(?:\s*\(\S+\))?: (user=(<\S*>)?, )?(method=\S+, )?rip=(\S+), lip=/))
    {
        ConfigServer::Logger::logfile( "debug:1", "info", "Checking dovecot regex for LF_IMAPD" );

        my $ip      = $12;
        my $acc     = $10;
        $ip         =~ s/^::ffff://;
        $acc        =~ s/^<|>$//g;

        if ( ConfigServer::CheckIP::checkip( \$ip ) )
        {
            ConfigServer::Logger::logfile( "debug:1", "info", "Triggered checkip : $ip" );
            return ( "Failed IMAP login from", "$ip|$acc", "imapd" )
        }
        else { return }
    }

    if (($config{LF_POP3D}) and ($globlogs{POP3D_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) pop3-login(\[\d+\])?: Info: (?:Login aborted: )?(Aborted login( by logging out)?|Connection closed|Disconnected|Disconnected: Inactivity|Inactivity(?: during authentication)?|Too many invalid commands|Logged out)(\s*\((?:auth failed|auth service reported temporary failure), \d+ attempts( in \d+ secs)?\))?(?:\s*\(\S+\))?: (user=(<\S*>)?, )?(method=\S+, )?rip=(\S+), lip=/))
    {
        ConfigServer::Logger::logfile( "debug:1", "info", "Checking pop3-login regex for LF_POP3D" );
        
        my $ip      = $10;
        my $acc     = $8;
        $ip         =~ s/^::ffff://;
        $acc        =~ s/^<|>$//g;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed POP3 login from","$ip|$acc","pop3d")} else {return}
    }

    if (($config{LF_IMAPD}) and ($globlogs{IMAPD_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) imap-login(\[\d+\])?: Info: (?:Login aborted: )?(Aborted login( by logging out)?|Connection closed|Disconnected|Disconnected: Inactivity|Inactivity(?: during authentication)?|Too many invalid commands|Logged out)(\s*\((?:auth failed|auth service reported temporary failure), \d+ attempts( in \d+ secs)?\))?(?:\s*\(\S+\))?: (user=(<\S*>)?, )?(method=\S+, )?rip=(\S+), lip=/))
    {
        ConfigServer::Logger::logfile( "debug:1", "info", "Checking imap-login regex for LF_IMAPD" );

        my $ip      = $10;
        my $acc     = $8;
        $ip         =~ s/^::ffff://;
        $acc        =~ s/^<|>$//g;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed IMAP login from","$ip|$acc","imapd")} else {return}
    }

    # #
    #   Kerio Mailserver
    # #

    if (($config{LF_POP3D}) and ($globlogs{POP3D_LOG}{$lgfile}) and ($line =~ /^\S+ \S+ POP3(\[\d+\])?: User (\S*) doesn\'t exist\. Attempt from IP address (\S+)\s*$/)) {
        my $ip      = $3;
        my $acc     = $2;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed POP3 login from","$ip|$acc","pop3d")} else {return}
    }

    if (($config{LF_POP3D}) and ($globlogs{POP3D_LOG}{$lgfile}) and ($line =~ /^\S+ \S+ POP3(\[\d+\])?: Invalid password for user (\S*)\. Attempt from IP address (\S+)\s*$/)) {
        my $ip      = $3;
        my $acc     = $2;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed POP3 login from","$ip|$acc","pop3d")} else {return}
    }

    if (($config{LF_IMAPD}) and ($globlogs{IMAPD_LOG}{$lgfile}) and ($line =~ /^\S+ \S+ IMAP(\[\d+\])?: User (\S*) doesn\'t exist\. Attempt from IP address (\S+)\s*$/)) {
        my $ip      = $3;
        my $acc     = $2;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed IMAP login from","$ip|$acc","imapd")} else {return}
    }

    if (($config{LF_IMAPD}) and ($globlogs{IMAPD_LOG}{$lgfile}) and ($line =~ /^\S+ \S+ IMAP(\[\d+\])?: Invalid password for user (\S*)\. Attempt from IP address (\S+)\s*$/)) {
        my $ip      = $3;
        my $acc     = $2;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed IMAP login from","$ip|$acc","imapd")} else {return}
    }

    if (($config{LF_SMTPAUTH}) and ($globlogs{SMTPAUTH_LOG}{$lgfile}) and ($line =~ /^\S+ \S+ smtp(\[\d+\])?: User (\S*) doesn\'t exist\. Attempt from IP address (\S+)\s*$/)) {
        my $ip      = $3;
        my $acc     = $2;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) )
        {
            return ( "Failed SMTP AUTH login from", "$ip|$acc", "smtpauth" );
        }
        else
        {
            return;
        }
    }

    # #
    #   Pure-ftpd
    #   Nov 10 04:28:04 w212 pure-ftpd[3269638]: (?@152.57.198.52) [WARNING] Authentication failed for user [www]
    # #

    if (($config{LF_FTPD}) and ($globlogs{FTPD_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ pure-ftpd(\[\d+\])?: \(\?\@(\S+)\) \[WARNING\] Authentication failed for user \[(\S*)\]/)) {
        my $ip      = $3;
        my $acc     = $4;
        $ip         =~ s/^::ffff://;
        $ip         =~ s/\_/\:/g;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed FTP login from","$ip|$acc","ftpd")} else {return}
    }

    # #
    #   Proftpd
    # #

    if (($config{LF_FTPD}) and ($globlogs{FTPD_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ proftpd\[\d+\]:? \S+ \([^\[]+\[(\S+)\]\)( -)?:? - no such user \'(\S*)\'/)) {
        my $ip      = $2;
        my $acc     = $4;
        $ip         =~ s/^::ffff://;
        $acc        =~ s/:$//g;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed FTP login from","$ip|$acc","ftpd")} else {return}
    }

    if (($config{LF_FTPD}) and ($globlogs{FTPD_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ proftpd\[\d+\]:? \S+ \([^\[]+\[(\S+)\]\)( -)?:? USER (\S*) no such user found from/)) {
        my $ip      = $2;
        my $acc     = $4;
        $ip         =~ s/^::ffff://;
        $acc        =~ s/:$//g;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed FTP login from","$ip|$acc","ftpd")} else {return}
    }

    if (($config{LF_FTPD}) and ($globlogs{FTPD_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ proftpd\[\d+\]:? \S+ \([^\[]+\[(\S+)\]\)( -)?:? - SECURITY VIOLATION/)) {
        my $ip      = $2;
        my $acc     = "";
        $ip         =~ s/^::ffff://;
        $acc        =~ s/:$//g;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed FTP login from","$ip|$acc","ftpd")} else {return}
    }

    if (($config{LF_FTPD}) and ($globlogs{FTPD_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ proftpd\[\d+\]:? \S+ \([^\[]+\[(\S+)\]\)( -)?:? - USER (\S*) \(Login failed\): Incorrect password/)) {
        my $ip      = $2;
        my $acc     = $4;
        $ip         =~ s/^::ffff://;
        $acc        =~ s/:$//g;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed FTP login from","$ip|$acc","ftpd")} else {return}
    }

    # #
    #   Vsftpd
    # #

    if (($config{LF_FTPD}) and ($globlogs{FTPD_LOG}{$lgfile}) and ($line =~ /^\S+\s+\S+\s+\d+\s+\S+\s+\d+ \[pid \d+] \[(.*)\] FAIL LOGIN: Client "(\S+)"\s*$/)) {
        my $ip      = $2;
        my $acc     = $1;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed FTP login from","$ip|$acc","ftpd")} else {return}
    }

    if (($config{LF_FTPD}) and ($globlogs{FTPD_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ vsftpd\[\d+\]: pam_unix\(\S+\): authentication failure; logname=\S*\s+\S+\s+\S+\s+\S+\s+ruser=\S*\s+rhost=(\S+)(\s+user=(\S*))?/)) {
        my $ip      = $2;
        my $acc     = $4;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed FTP login from","$ip|$acc","ftpd")} else {return}
    }

    if (($config{LF_FTPD}) and ($globlogs{FTPD_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ vsftpd\(pam_unix\)\[\d+\]: authentication failure; logname=\S*\s+\S+\s+\S+\s+\S+\s+ruser=\S*\s+rhost=(\S+)(\s+user=(\S*))?/)) {
        my $ip      = $2;
        my $acc     = $4;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed FTP login from","$ip|$acc","ftpd")} else {return}
    }

    # #
    #   Apache htaccess
    # #

    if (($config{LF_HTACCESS}) and ($globlogs{HTACCESS_LOG}{$lgfile}) and ($line =~ /^\[\S+\s+\S+\s+\S+\s+\S+\s+\S+\] \[(\S*:)?error\] (\[pid \d+(:tid \d+)?\] )?\[(client|remote) (\S+)\] (\w+: )?user (\S*)(( not found:)|(: authentication failure for))/)) {
        my $ip      = $5;
        my $acc     = $7;
        $ip         =~ s/^::ffff://;

        if ( $config{LF_APACHE_ERRPORT} == 2 and $ip =~ /(.*):\d+$/ )
        {
            $ip = $1
        }
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed web page login from","$ip|$acc","htpasswd")} else {return}
    }

    # #
    #   nginx
    # #

    if (($config{LF_HTACCESS}) and ($globlogs{HTACCESS_LOG}{$lgfile}) and ($line =~ /^\S+ \S+ \[error\] \S+ \*\S+ no user\/password was provided for basic authentication, client: (\S+),/)) {
        my $ip      = $1;
        my $acc     = "";
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed web page login from","$ip|$acc","htpasswd")} else {return}
    }

    if (($config{LF_HTACCESS}) and ($globlogs{HTACCESS_LOG}{$lgfile}) and (scalar( () = $line =~ /, client: /g ) == 1) and ($line =~ /^\S+ \S+ \[error\] \S+ \*\S+ user \"(\S*)\": password mismatch, client: (\S+),/)) {
        my $ip      = $2;
        my $acc     = $1;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed web page login from","$ip|$acc","htpasswd")} else {return}
    }

    if (($config{LF_HTACCESS}) and ($globlogs{HTACCESS_LOG}{$lgfile}) and (scalar( () = $line =~ /, client: /g ) == 1) and ($line =~ /^\S+ \S+ \[error\] \S+ \*\S+ user \"(\S*)\" was not found, client: (\S+),/)) {
        my $ip      = $2;
        my $acc     = $1;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed web page login from","$ip|$acc","htpasswd")} else {return}
    }

    if (($config{LF_HTACCESS}) and ($globlogs{HTACCESS_LOG}{$lgfile}) and (scalar( () = $line =~ /, client: /g ) == 1) and ($line =~ /^\S+ \S+ \[error\] \S+ \*\S+ user \"(\S*)\" was not found in \".*?\", client: (\S+),/)) {
        my $ip      = $2;
        my $acc     = $1;
        $ip =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed web page login from","$ip|$acc","htpasswd")} else {return}
    }

    # #
    #   cxs Apache
    # #

    if (($config{LF_CXS}) and ($globlogs{MODSEC_LOG}{$lgfile}) and ($line =~ /^\[\S+\s+\S+\s+\S+\s+\S+\s+\S+\] \[(\S*:)?error\] (\[pid \d+(:tid \d+)?\] )?\[(client|remote) (\S+)\]( \[client \S+\])? (\w+: )?ModSecurity:(( \[[^]]+\])*)? Access denied with code \d\d\d \(phase 2\)\. File \"[^\"]*\" rejected by the approver script \"\/etc\/cxs\/cxscgi\.sh\"/)) {
        my $ip      = $5;
        my $acc     = "";
        my $domain  = "";
    
        if ( $line =~ /\] \[hostname "([^\"]+)"\] \[/ )
        {
            $domain = $1
        }
    
        $ip =~ s/^::ffff://;
    
        if ( $config{LF_APACHE_ERRPORT} == 2 and $ip =~ /(.*):\d+$/ )
        {
            $ip = $1
        }
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "cxs mod_security triggered by","$ip|$acc|$domain","cxs")} else {return}
    }

    # #
    #   cxs Litespeed
    # #

    if (($config{LF_CXS}) and ($globlogs{MODSEC_LOG}{$lgfile}) and ($line =~ /^\[\S+\s+\S+\s+\S+\s+\S+\s+\S+\] \[(\S*:)?error\] (\[pid \d+(:tid \d+)?\] )?\[(client|remote) (\S+)\]( \[client \S+\])? (\w+: )?ModSecurity:(( \[[^]]+\])*)? Access denied with code \d\d\d, \[Rule: 'FILES_TMPNAMES' '\@inspectFile \/etc\/cxs\/cxscgi\.sh'\] \[id "1010101"\]/)) {
        my $ip      = $5;
        my $acc     = "";
        my $domain  = "";
    
        if ( $line =~ /\] \[hostname "([^\"]+)"\] \[/ )
        {
            $domain = $1
        }
    
        $ip =~ s/^::ffff://;
    
        if ( $config{LF_APACHE_ERRPORT} == 2 and $ip =~ /(.*):\d+$/ )
        {
            $ip = $1
        }
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "cxs mod_security triggered by","$ip|$acc|$domain","cxs")} else {return}
    }

    # #
    #   mod_security v1
    # #

    if (($config{LF_MODSEC}) and ($globlogs{MODSEC_LOG}{$lgfile}) and ($line =~ /^\[\S+\s+\S+\s+\S+\s+\S+\s+\S+\] \[error\] \[(client|remote) (\S+)\] mod_security: Access denied/)) {
        my $ip      = $2;
        my $acc     = "";
        my $domain  = "";
    
        if ( $line =~ /\] \[hostname "([^\"]+)"\] \[/ )
        {
            $domain = $1
        }
    
        $ip =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "mod_security triggered by","$ip|$acc|$domain","mod_security")} else {return}
    }

    # #
    #   mod_security v2 (apache)
    # #

    if (($config{LF_MODSEC}) and ($globlogs{MODSEC_LOG}{$lgfile}) and ($line =~ /^\[\S+\s+\S+\s+\S+\s+\S+\s+\S+\] \[(\S*:)?error\] (\[pid \d+(:tid \d+)?\] )?\[(client|remote) (\S+)\]( \[client \S+\])? (\w+: )?ModSecurity:(( \[[^]]+\])*)? Access denied/)) {
        my $ip      = $5;
        my $acc     = "";
        my $domain  = "";
    
        if ( $line =~ /\] \[hostname "([^\"]+)"\] \[/ )
        {
            $domain = $1
        }
    
        $ip =~ s/^::ffff://;
    
        if ( $config{LF_APACHE_ERRPORT} == 2 and $ip =~ /(.*):\d+$/ )
        {
            $ip = $1
        }
    
        my $ruleid = "unknown";
        if ($line =~ /\[id "(\d+)"\]/) {$ruleid = $1}
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "mod_security (id:$ruleid) triggered by","$ip|$acc|$domain","mod_security")} else {return}
    }

    # #
    #   mod_security v2 (nginx)
    # #

    if (($config{LF_MODSEC}) and ($globlogs{MODSEC_LOG}{$lgfile}) and ($line =~ /^\S+ \S+ \[\S+\] \S+ (?:\*\d+ )?\[(client|remote) (\S+)\] ModSecurity:(( \[[^]]+\])*)? Access denied/)) {
        my $ip      = $2;
        my $acc     = "";
        my $domain  = "";
    
        if ( $line =~ /\] \[hostname "([^\"]+)"\] \[/ )
        {
            $domain = $1
        }
    
        $ip =~ s/^::ffff://;
        my $ruleid = "unknown";
        if ($line =~ /\[id "(\d+)"\]/) {$ruleid = $1}
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "mod_security (id:$ruleid) triggered by","$ip|$acc|$domain","mod_security")} else {return}
    }

    # #
    #   BIND
    # #

    if (($config{LF_BIND}) and ($globlogs{BIND_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ named\[\d+\]: client( \S+)? (\S+)\#\d+(\s\(\S+\))?\:( view external\:)? (update|zone transfer|query \(cache\)) \'[^\']*\' denied(?: \([^)]*\))?$/)) {
        my $ip  = $3;
        my $acc = "";
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "bind triggered by","$ip|$acc","bind")} else {return}
    }

    # #
    #   suhosin
    # #

    if (($config{LF_SUHOSIN}) and ($globlogs{SUHOSIN_LOG}{$lgfile})and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ suhosin\[\d+\]: ALERT - .* \(attacker \'(\S+)\'/)) {
        my $ip  = $2;
        my $acc = "";
        $ip     =~ s/^::ffff://;
    
        if ( $line !~ /script tried to increase memory_limit/ )
        {
            if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Suhosin triggered by","$ip|$acc","suhosin")} else {return}
        }
    }

    # #
    #   cPanel/WHM
    # #

    if (($config{LF_CPANEL}) and ($globlogs{CPANEL_LOG}{$lgfile}) and ($line =~ /^\[\S+\s+\S+\s+\S+\] \w+ \[\w+] (\S+) - (\S+) \"[^\"]+\" FAILED LOGIN/)) {
        my $ip  = $1;
        my $acc = $2;
        $ip     =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed cPanel login from","$ip|$acc","cpanel")} else {return}
    }

    if (($config{LF_CPANEL}) and ($globlogs{CPANEL_LOG}{$lgfile}) and ($line =~ /^(\S+) - (\S+)? \[\S+ \S+\] \"[^\"]*\" FAILED LOGIN/)) {
        my $ip  = $1;
        my $acc = $2;
        $ip     =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed cPanel login from","$ip|$acc","cpanel")} else {return}
    }

    # #
    #   Webmin
    # #

    if (($config{LF_WEBMIN}) and ($globlogs{WEBMIN_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ webmin\[\d+\]: Invalid login as (.*) from (\S+)\s*$/)) {
        my $ip  = $3;
        my $acc = $2;
        $ip     =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed Webmin login from","$ip|$acc","webmin")} else {return}
    }

    # #
    #   DirectAdmin
    # #

    if (($config{LF_DIRECTADMIN}) and ($globlogs{DIRECTADMIN_LOG}{$lgfile}) and ($line =~ /^\S+ \'(\S+)\' \d+ (failed login attempts\. Account|failed login attempt on account) \'(\S+)\'/)) {
        my $ip  = $1;
        my $acc = $3;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed DirectAdmin login from","$ip|$acc","directadmin")} else {return}
    }

    if (($config{LF_DIRECTADMIN}) and ($globlogs{DIRECTADMIN_LOG_R}{$lgfile}) and ($line =~ /^\[\S+\s+\S+\s+\S+\]: (<\S+> )?IMAP Error: Login failed for (.*) from (\S+)\. AUTHENTICATE PLAIN: Authentication failed\. in \/var\/www\/html\/roundcubemail/)) {
        my $ip  = $3;
        my $acc = $2;
        $ip     =~ s/^::ffff://;
        $acc    =~ s/ against \S+$//;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed DirectAdmin Roundcube login from","$ip|$acc","directadmin")} else {return}
    }

    if (($config{LF_DIRECTADMIN}) and ($globlogs{DIRECTADMIN_LOG_S}{$lgfile}) and ($line =~ /^\S+\s+\S+ \[LOGIN_ERROR\] (\S+)( \(\S+\))? from (\S+): Unknown user or password incorrect\.\s*$/)) {
        my $ip  = $3;
        my $acc = $1;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed DirectAdmin SquirrelMail login from","$ip|$acc","directadmin")} else {return}
    }

    # #
    #   Jun 12 10:58:00 phpmyadmin: user denied: bill (mysql-denied) from 192.168.254.10
    # #

    if (($config{LF_DIRECTADMIN}) and ($globlogs{DIRECTADMIN_LOG_P}{$lgfile}) and ($line =~ /^\S+\s+\S+\s+\S+: pma auth user='(\S+)' status='mysql-denied' ip='(\S+)'\s*$/)) {
        my $ip  = $2;
        my $acc = $1;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed DirectAdmin phpMyAdmin login from","$ip|$acc","directadmin")} else {return}
    }

    if (($config{LF_DIRECTADMIN}) and ($globlogs{DIRECTADMIN_LOG_P}{$lgfile}) and ($line =~ /^\S+\s+\S+\s+\S+ phpmyadmin: user denied: (\S+) \(mysql-denied\) from (\S+)\s*$/)) {
        my $ip  = $2;
        my $acc = $1;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed DirectAdmin phpMyAdmin login from","$ip|$acc","directadmin")} else {return}
    }

    # #
    #   Exim SMTP AUTH
    # #

    if (($config{LF_SMTPAUTH}) and ($globlogs{SMTPAUTH_LOG}{$lgfile}) and ($line =~ /^\S+\s+\S+\s+(\[\d+\] )?(\S+) authenticator failed for (?:H=)?(?:\S+ )?(\((?:(?! 535 Incorrect authentication data).)*?\) )?\[(\S+)\](:\S*:?)?( I=\S+| \d+\:)?(?: Ci=\S+)? 535 Incorrect authentication data( \(set_id=(\S+)\))?\s*$/)) {
        my $ip  = $4;
        my $acc = $8;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SMTP AUTH login from","$ip|$acc","smtpauth")} else {return}
    }

    # #
    #   Exim Syntax Errors
    # #

    if (($config{LF_EXIMSYNTAX}) and ($globlogs{SMTPAUTH_LOG}{$lgfile}) and ($line =~ /^\S+\s+\S+\s+(\[\d+\] )?SMTP call from (\S+ )?\[(\S+)\](:\S*:?)?( I=\S+)? dropped: too many syntax or protocol errors/)) {
        my $ip  = $3;
        my $acc = "";
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Exim syntax errors from","$ip|$acc","eximsyntax")} else {return}
    }

    if (($config{LF_EXIMSYNTAX}) and ($globlogs{SMTPAUTH_LOG}{$lgfile}) and ($line =~ /^\S+\s+\S+\s+(\[\d+\] )?SMTP protocol error in \"[^\"]+\" H=\S+ (\S+ )?\[(\S+)\](:\S*:?)?( I=\S+)? AUTH command used when not advertised/)) {
        my $ip  = $3;
        my $acc = "";
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Exim syntax errors from","$ip|$acc","eximsyntax")} else {return}
    }

    # #
    #   mod_qos
    # #

    if (($config{LF_QOS}) and ($globlogs{HTACCESS_LOG}{$lgfile}) and ($line =~ /^\[\S+\s+\S+\s+\S+\s+\S+\s+\S+\] \[(\S*:)?error\] (\[pid \d+(:tid \d+)?\] )?\[(client|remote) (\S+)\] (\w+: )?mod_qos\(\d+\): access denied,/)) {
        my $ip  = $5;
        my $acc = "";
        $ip     =~ s/^::ffff://;
    
        if ( $config{LF_APACHE_ERRPORT} == 2 and $ip =~ /(.*):\d+$/ )
        {
            $ip = $1
        }
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "mod_qos triggered by","$ip|$acc","mod_qos")} else {return}
    }

    # #
    #   Apache symlink race condition
    # #

    if (($config{LF_SYMLINK}) and ($globlogs{MODSEC_LOG}{$lgfile}) and ($line =~ /^\[\S+\s+\S+\s+\S+\s+\S+\s+\S+\] \[(\S*:)?error\] (\[pid \d+(:tid \d+)?\] )?\[(client|remote) (\S+)\] (\w+: )?Caught race condition abuser/)) {
        my $ip  = $5;
        my $acc = "";
        $ip     =~ s/^::ffff://;
    
        if ( $config{LF_APACHE_ERRPORT} == 2 and $ip =~ /(.*):\d+$/ )
        {
            $ip = $1
        }
    
        if ($line !~ /\/cgi-sys\/suspendedpage\.cgi$/)
        {
            if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "symlink race condition triggered by","$ip|$acc","symlink")} else {return}
        }
    }

    # #
    #   Courier-imap (Plesk)
    # #

    if (($config{LF_POP3D}) and ($globlogs{POP3D_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ (courier-)?pop3(?:d|s)(-ssl)?(\[\d+\])?: LOGIN FAILED, user=(\S*), ip=\[(\S+)\]\s*$/)) {
        my $ip  = $6;
        my $acc = $5;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed POP3 login from","$ip|$acc","pop3d")} else {return}
    }

    if (($config{LF_IMAPD}) and ($globlogs{IMAPD_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ (courier-)?imap(?:d|s)(-ssl)?(\[\d+\])?: LOGIN FAILED, user=(\S*), ip=\[(\S+)\]\s*$/)) {
        my $ip  = $6;
        my $acc = $5;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed IMAP login from","$ip|$acc","imapd")} else {return}
    }

    # #
    #   Qmail SMTP AUTH (Plesk)
    # #

    if (($config{LF_SMTPAUTH}) and ($globlogs{SMTPAUTH_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ smtp_auth(?:\[\d+\])?: FAILED: (\S*) - password incorrect from \S+ \[(\S+)\]\s*$/)) {
        my $ip  = $3;
        my $acc = $2;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SMTP AUTH login from","$ip|$acc","smtpauth")} else {return}
    }

    # #
    #   Postfix SMTP AUTH (Plesk)
    # #

    if (($config{LF_SMTPAUTH}) and ($globlogs{SMTPAUTH_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ postfix\/([\w-]+\/)?smtpd(?:\[\d+\])?: warning: \S+\[(\S+)\]: SASL (?:(?i)LOGIN|PLAIN|(?:CRAM|DIGEST)-MD5) authentication failed/)) {
        my $ip  = $3;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SMTP AUTH login from","$ip","smtpauth")} else {return}
    }

    # #
    #   InterWorx (dovecot, proftpd, qmail)
    # #

    if (($config{LF_POP3D}) and ($globlogs{POP3D_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) pop3-login(\[\d+\])?: Info: (?:Login aborted: )?(Aborted login|Connection closed|Disconnected|Disconnected: Inactivity|Inactivity(?: during authentication)?|Too many invalid commands|Logged out)( \((?:auth failed|auth service reported temporary failure), \d+ attempts( in \d+ secs)?\))?(?:\s*\(\S+\))?: (user=(<\S*>)?, )?(method=\S+, )?rip=(\S+), lip=/)) {
        my $ip  = $9;
        my $acc = $7;
        $ip     =~ s/^::ffff://;
        $acc    =~ s/^<|>$//g;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed POP3 login from","$ip|$acc","pop3d")} else {return}
    }

    if (($config{LF_IMAPD}) and ($globlogs{IMAPD_LOG}{$lgfile}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) imap-login(\[\d+\])?: Info: (?:Login aborted: )?(Aborted login|Connection closed|Disconnected|Disconnected: Inactivity|Inactivity(?: during authentication)?|Too many invalid commands|Logged out)( \((?:auth failed|auth service reported temporary failure), \d+ attempts( in \d+ secs)?\))?(?:\s*\(\S+\))?: (user=(<\S*>)?, )?(method=\S+, )?rip=(\S+), lip=/)) {
        my $ip  = $9;
        my $acc = $7;
        $ip     =~ s/^::ffff://;
        $acc    =~ s/^<|>$//g;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed IMAP login from","$ip|$acc","imapd")} else {return}
    }

    if (($config{LF_FTPD}) and ($globlogs{FTPD_LOG}{$lgfile}) and ($line =~ /^\S+ \S+ \S+ proftpd\[\d+\]:? \S+ \(\S+?[^\[]+\[(\S+)\]\)( -)?:? USER (\S*): no such user found from/)) {
        my $ip  = $1;
        my $acc = $3;
        $ip     =~ s/^::ffff://;
        $acc    =~ s/:$//g;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed FTP login from","$ip|$acc","ftpd")} else {return}
    }

    if (($config{LF_FTPD}) and ($globlogs{FTPD_LOG}{$lgfile}) and ($line =~ /^\S+ \S+ \S+ proftpd\[\d+\]:? \S+ \(\S+?[^\[]+\[(\S+)\]\)( -)?:? USER (\S*) \(Login failed\): Incorrect password/)) {
        my $ip  = $1;
        my $acc = $3;
        $ip     =~ s/^::ffff://;
        $acc    =~ s/:$//g;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed FTP login from","$ip|$acc","ftpd")} else {return}
    }

    if (($config{LF_SMTPAUTH}) and ($globlogs{SMTPAUTH_LOG}{$lgfile}) and ($line =~ /^\S+ qmail-smtpd\[\d+\]: AUTH failed \[(\S+)\] (\S+)/)) {
        my $ip  = $1;
        my $acc = $2;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed SMTP AUTH login from","$ip|$acc","smtpauth")} else {return}
    }

    if (($config{LF_INTERWORX}) and ($globlogs{INTERWORX_LOG}{$lgfile}) and ($line =~ /^\S+ \S+ (\S+) (\S+) (\S+)/)) {
        my $iw  = "SiteWorx";
        if ( $1 eq "NW" ) { $iw = "NodeWorx" }
        my $ip  = $2;
        my $acc = $3;
        $ip =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed $iw login from","$ip|$acc","interworx")} else {return}
    }

    # #
    #   CWP
    # #

    if (($config{LF_CWP}) and ($globlogs{CWP_LOG}{$lgfile}) and ($line =~ /^\S+\s+\S+\s+(\S+)\s+Failed Login from:\s+(\S+) on:/)) {
        my $ip = $2;
        my $acc = $1;
        $ip =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed CWP login from","$ip|$acc","cwp")} else {return}
    }

    # #
    #   VestaCP
    # #

    if (($config{LF_VESTA}) and ($globlogs{VESTA_LOG}{$lgfile}) and ($line =~ /^\S+\s+\S+\s+(\S+)\s+(\S+) failed to login/)) {
        my $ip = $2;
        my $acc = $1;
        $ip =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "Failed VestaCP login from","$ip|$acc","vesta")} else {return}
    }

    return;
}

sub processloginline
{
    my $line = shift;

    # #
    #   Courier IMAP
    # #

    if (($config{LT_POP3D}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ pop3d(-ssl)?: LOGIN, user=(\S*), ip=\[(\S+)\], port=\S+/)) {
        my $ip  = $4;
        my $acc = $3;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "pop3d", $acc, $ip ) } else { return }
    }

    if (($config{LT_IMAPD}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ imapd(-ssl)?: LOGIN, user=(\S*), ip=\[(\S+)\], port=\S+/)) {
        my $ip  = $4;
        my $acc = $3;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "imapd", $acc, $ip ) } else { return }
    }

    # #
    #   dovecot
    # #

    if (($config{LT_POP3D}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ dovecot(\[\d+\])?: pop3-login: (?:Login|Logged in): user=<(\S*)>, method=\S+, rip=(\S+), lip=/)) {
        my $ip  = $4;
        my $acc = $3;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "pop3d", $acc, $ip ) } else { return }
    }

    if (($config{LT_IMAPD}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ dovecot(\[\d+\])?: imap-login: (?:Login|Logged in): user=<(\S*)>, method=\S+, rip=(\S+), lip=/)) {
        my $ip  = $4;
        my $acc = $3;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "imapd", $acc, $ip ) } else { return }
    }

    # #
    #   InterWorx (dovecot)
    # #

    if (($config{LT_POP3D}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) pop3-login: Info: (?:Login|Logged in): user=<(\S*)>, method=\S+, rip=(\S+), lip=/)) {
        my $ip  = $3;
        my $acc = $2;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "pop3d", $acc, $ip ) } else { return }
    }
    if (($config{LT_IMAPD}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) imap-login: Info: (?:Login|Logged in): user=<(\S*)>, method=\S+, rip=(\S+), lip=/)) {
        my $ip  = $3;
        my $acc = $2;
        $ip     =~ s/^::ffff://;
    
        if ( ConfigServer::CheckIP::checkip( \$ip ) ) { return ( "imapd", $acc, $ip ) } else { return }
    }

    return;
}

sub processsshline
{
    my $line = shift;

    if (($config{LF_SSH_EMAIL_ALERT}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sshd(?:-[0-9A-Za-z_]+)?\[\d+\]: Accepted (\S+) for (\S+) from (\S+) port \S+/)) {
        my $ip  = $5;
        my $acc = $4;
        my $how = $3;
        $ip     =~ s/^::ffff://;
    
        if (ConfigServer::CheckIP::checkip(\$ip)) {return ($acc,$ip,$how)} else {return}
    }
}

sub processsuline
{
    my $line = shift;

    # #
    #   RH + Debian/Ubuntu
    # #

    if (($config{LF_SU_EMAIL_ALERT}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?su(\[\d+\])?: pam_unix\(su(-l)?:session\): session opened for user\s+(\S+)\s+by\s+(\S+)\s*$/)) {
        return ($5,$6,"Successful login");
    }

    if (($config{LF_SU_EMAIL_ALERT}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?su(\[\d+\])?: pam_unix\(su(-l)?:auth\): authentication failure; logname=\S*\s+\S+\s+\S+\s+\S+\s+ruser=(\S+)+\s+\S+\s+user=(\S+)\s*$/)) {
        return ($6,$5,"Failed login");
    }

    if (($config{LF_SU_EMAIL_ALERT}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?su(\[\d+\])?: pam_unix\(su(-l)?:session\): session opened for user\s+(\S+)\s+by\s+(\S+)\s*$/)) {
        return ($5,$6,"Successful login");
    }

    if (($config{LF_SU_EMAIL_ALERT}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?su(\[\d+\])?: pam_unix\(su(-l)?:auth\): authentication failure; logname=\S*\s+\S+\s+\S+\s+\S+\s+ruser=(\S+)+\s+\S+\s+user=(\S+)\s*$/)) {
        return ($6,$5,"Failed login");
    }

    if (($config{LF_SU_EMAIL_ALERT}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?su\(pam_unix\)\[\d+\]: session opened for user\s+(\S+)\s+by\s+(\S+)\s*$/)) {
        return ($3,$4,"Successful login");
    }

    if (($config{LF_SU_EMAIL_ALERT}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?su\(pam_unix\)\[\d+\]: authentication failure; logname=\S*\s+\S+\s+\S+\s+\S+\s+ruser=(\S+)+\s+\S+\s+user=(\S+)\s*$/)) {
        return ($4,$3,"Failed login");
    }

    return;
}

sub processsudoline
{
    my $line = shift;

    if (($config{LF_SUDO_EMAIL_ALERT}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sudo(\[\d+\])?: pam_unix\(sudo(-l)?:auth\): authentication failure; logname=\S*\s+\S+\s+\S+\s+\S+\s+ruser=(\S+)+\s+\S+\s+user=(\S+)\s*$/)) {
        return ($6,$5,"Failed login");
    }

    if (($config{LF_SUDO_EMAIL_ALERT}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sudo\(pam_unix\)\[\d+\]: authentication failure; logname=\S*\s+\S+\s+\S+\s+\S+\s+ruser=(\S+)+\s+\S+\s+user=(\S+)\s*$/)) {
        return ($4,$3,"Failed login");
    }

    if (($config{LF_SUDO_EMAIL_ALERT}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) (\S+ )?sudo(\[\d+\])?:\s+(\S+)\s+:\s+(.*)$/)) {
        my $from    = $4;
        my @items   = split( /\s+;\s+/, $5 );
        if ( $items[ 0 ] =~ /^TTY/ )
        {
            if ( $items[ 2 ] =~ /^USER=(\S+)$/ )
            {
                return ( $1, $from, "Successful login" );
            }
        }
        elsif ( $items[ 0 ] =~ /^user NOT in sudoers/ )
        {
            if ( $items[ 3 ] =~ /^USER=(\w+)$/ )
            {
                return ( $1, $from, "Failed login" );
            }
        }
    }
    return;
}

sub processconsoleline
{
    my $line = shift;

    if (($config{LF_CONSOLE_EMAIL_ALERT}) and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ login(\[\d+\])?: ROOT LOGIN/)) {
        return 1;
    }
}

sub processcpanelline
{
    my $line = shift;

    if ($config{LF_CPANEL_ALERT} and ($line =~ /^(\S+)\s+\-\s+(\w+)\s+\[[^\]]+\]\s\"[^\"]+\"\s200\s/)) {
        my $ip  = $1;
        my $acc = $2;
        $ip     =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) )
        {
            return ( $ip, $acc )
        } else { return }
    }
}

sub processwebminline
{
    my $line = shift;

    if ($config{LF_WEBMIN_EMAIL_ALERT} and ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ webmin\[\d+\]: Successful login as (\S+) from (\S+)/)) {
        my $ip  = $3;
        my $acc = $2;
        $ip     =~ s/^::ffff://;
        if (ConfigServer::CheckIP::checkip(\$ip)) {return ($acc,$ip)} else {return}
    }
}

sub scriptlinecheck
{
    my $line = shift;

    if ($config{LF_SCRIPT_ALERT}) {
        my $fulldir;
        if ($line =~ /^\S+\s+\S+\s+(\[\d+\]\s)?cwd=(.*) \d+ args:/) {$fulldir = $2}
        elsif ($line =~ /^\S+\s+\S+\s+(\[\d+\]\s)?\S+ H=localhost (.*)PWD=(.*)  REMOTE_ADDR=\S+$/) {$fulldir = $3}
        if ($fulldir ne "") {
            my (undef,$dir,undef) = split(/\//,$fulldir);
            if ($dir eq "home") {return $fulldir}
            if ($cpconfig{HOMEDIR} and ($fulldir =~ /^$cpconfig{HOMEDIR}/)) {return $fulldir}
            if ($cpconfig{HOMEMATCH} and ($dir =~ /$cpconfig{HOMEMATCH}/)) {return $fulldir}
        }
    }
}

sub relaycheck
{
    my $line    = shift;

    my $tline   = $line;
    $tline      =~ s/".*"/""/g;
    my @bits    = split( /\s+/, $tline );
    my $ip;

    if ($tline !~ /^\S+\s+\S+\s+(\[\d+\]\s)?\S+ <=/) {return}

    # #
    #   Exim
    # #

    if ($tline =~ / U=(\S+) P=local /) {
        return ($1, "LOCALRELAY");
    }

    if ($tline =~ / H=[^=]*\[(\S+)\]/) {
        $ip = $1;
        unless (ConfigServer::CheckIP::checkip(\$ip) or $ip eq "127.0.0.1" or $ip eq "::1") {return}
    } else {
        return;
    }

    if (($tline =~ / A=(courier_plain|courier_login|dovecot_plain|dovecot_login|fixed_login|fixed_plain|login|plain):/) and ($tline =~ / P=(esmtpa|esmtpsa) /)) {
        return ($ip, "AUTHRELAY");
    }

    if ($tline =~ / P=(smtp|esmtp|esmtps) /) {
        return ($ip, "RELAY");
    }

}

sub pslinecheck
{
    my $line = shift;
    if ($line !~ /^(\S+|\S+\s+\d+\s+\S+) \S+ kernel:\s(\[[^\]]+\]\s)?Firewall:/) {return}

    # #
    #   ICMP err can include part of the packet that caused the err.
    #   Skip log lines which have '[SRC=]' so that the copied packet
    #   does not count toward port scan detection.
    # #

    if ( $line =~ /\[SRC=/ ) { return }
    if ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ kernel:\s(\[[^\]]+\]\s)?Firewall: \*INVALID\*/ and $config{PS_PORTS} !~ /INVALID/) {return}

    if ( $line =~ /IN=\S+.*SRC=(\S+).*DST=(\S+).*PROTO=(\w+).*DPT=(\d+)/ )
    {
        my $ip      = $1;
        my $dst     = $2;
        my $proto   = $3;
        my $port    = $4;
        $ip         =~ s/^::ffff://;

        if ($config{PS_PORTS} !~ /BRD/ and $proto eq "UDP" and $brd{$dst} and !$ips{$dst}) {return}
        if ($config{PS_PORTS} !~ /OPEN/)
        {
            my $hit = 0;
            if ($proto eq "TCP" and $line =~ /kernel:\s(\[[^\]]+\]\s)?Firewall: \*TCP_IN Blocked\*/) {
                foreach my $ports (split(/\,/,$config{TCP_IN})) {
                    if ($ports =~ /\:/) {
                        my ($start,$end) = split(/\:/,$ports);
                        if ($port >= $start and $port <= $end) {$hit = 1}
                    }
                    elsif ($port == $ports) {$hit = 1}
                    if ($hit) {last}
                }

                if ( $hit )
                {
                    ConfigServer::Logger::logfile( "debug:1", "info", "Port Scan ignored TCP_IN port: $ip:$port" );
                    return;
                }
            }
            elsif ($proto eq "UDP" and $line =~ /kernel:\s(\[[^\]]+\]\s)?Firewall: \*UDP_IN Blocked\*/) {
                foreach my $ports (split(/\,/,$config{UDP_IN})) {
                    if ($ports =~ /\:/) {
                        my ($start,$end) = split(/\:/,$ports);
                        if ($port >= $start and $port <= $end) {$hit = 1}
                    }
                    elsif ($port == $ports) {$hit = 1}
                    if ($hit) {last}
                }

                if ( $hit )
                {
                    ConfigServer::Logger::logfile( "debug:1", "info", "Port Scan ignored UDP_IN port: $ip:$port" );
                    return;
                }
            }
        }

        if ( ConfigServer::CheckIP::checkip( \$ip ) )
        {
            return ( $ip, $port )
        } else { return }

    }

    if ( $line =~ /IN=\S+.*SRC=(\S+).*PROTO=(ICMP)/ )
    {
        my $ip      = $1;
        my $port    = $2;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) )
        {
            return ( $ip, $port )
        } else { return }
    }

    if ( $line =~ /IN=\S+.*SRC=(\S+).*PROTO=(ICMPv6)/ )
    {
        my $ip      = $1;
        my $port    = $2;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) )
        {
            return ( $ip, $port )
        } else { return }
    }
}

sub uidlinecheck
{
    my $line = shift;
    if ($line !~ /^(\S+|\S+\s+\d+\s+\S+) \S+ kernel(\[\d+\])?:\s(\[[^\]]+\]\s)?Firewall:/) {return}
    if ($line =~ /OUT=\S+.*DPT=(\S+).*UID=(\d+)/) {return ($1,$2)}
}

sub portknockingcheck
{
    my $line = shift;
    if ($line !~ /^(\S+|\S+\s+\d+\s+\S+) \S+ kernel(\[\d+\])?:\s(\[[^\]]+\]\s)?Knock: \*\d+_IN\*/) {return}

    if ($line =~ /SRC=(\S+).*DPT=(\d+)/) {
        my $ip      = $1;
        my $port    = $2;
        $ip         =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) )
        {
            return ( $ip, $port )
        } else { return }
    }
}

sub processdistftpline
{
    my $line = shift;

    # #
    #   pure-ftpd
    # #

    if ( $line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ pure-ftpd(\[\d+\])?: \(\?\@(\S+)\) \[INFO\] (\S*) is now logged in$/ )
    {
        my $ip  = $3;
        my $acc = $4;
        $ip     =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) )
        {
            return ( $ip, $acc )
        } else { return }
    }

    # #
    #   proftpd
    # #

    if ( $line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ proftpd\[\d+\]: \S+ \([^\[]+\[(\S+)\]\) - USER (\S*): Login successful\.\s*$/ )
    {
        my $ip  = $2;
        my $acc = $3;
        $ip     =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) )
        {
            return ( $ip, $acc )
        } else { return }
    }

    # #
    #   InterWorx proftpd
    # #

    if ( $line =~ /^\S+ \S+ \S+ proftpd\[\d+\]:? \S+ \(\S+?[^\[]+\[(\S+)\]\)( -)?:? USER (\S*): Login successful/ )
    {
        my $ip  = $1;
        my $acc = $3;
        $ip     =~ s/^::ffff://;

        if ( ConfigServer::CheckIP::checkip( \$ip ) )
        {
            return ( $ip, $acc )
        } else { return }
    }
}

sub processdistsmtpline
{
    my $line    = shift;

    my $tline   = $line;
    $tline      =~ s/".*"/""/g;
    my @bits    = split( /\s+/, $tline );
    my $ip;

    # #
    #   postfix
    # #

    if ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ postfix\/([\w-]+\/)?smtpd(?:\[\d+\])?: \w+: client=\S+\[(\S+)\], sasl_method=(?:(?i)LOGIN|PLAIN|(?:CRAM|DIGEST)-MD5), sasl_username=(\S+)$/) {
        $ip = $3; my $account = $4; $ip =~ s/^::ffff://;
        if (ConfigServer::CheckIP::checkip(\$ip) and $ip ne "127.0.0.1" and $ip ne "::1") {return ($ip,$account)} else {return}
    }

    # #
    #   InterWorx qmail
    # #

    if ($line =~ /^\S+ qmail-smtpd\[\d+\]: AUTH successful \[(\S+)\] (\S+)/) {
        $ip = $1; my $account = $2; $ip =~ s/^::ffff://;
        if (ConfigServer::CheckIP::checkip(\$ip) and $ip ne "127.0.0.1" and $ip ne "::1") {return ($ip,$account)} else {return}
    }
    
    # #
    #   exim
    # #

    if ($tline !~ /^\S+\s+\S+\s+(\[\d+\]\s)?\S+ <=/) {return}

    if ($tline =~ / U=(\S+) P=local /) {return}

    if ($tline =~ / H=[^=]*\[(\S+)\]/) {
        $ip = $1;
        unless (ConfigServer::CheckIP::checkip(\$ip) or $ip eq "127.0.0.1" or $ip eq "::1") {return}
    } else {
        return;
    }

    if (($tline =~ / A=(courier_plain|courier_login|dovecot_plain|dovecot_login|fixed_login|fixed_plain|login|plain):(\S+)/)){
        my $account = $2;
        if (($tline =~ / P=(esmtpa|esmtpsa) /)) {return ($ip, $account)}
    }
}

sub loginline404
{
    my $line = shift;
    if ($line =~ /^\[\S+\s+\S+\s+\S+\s+\S+\s+\S+\] \[(\S*:)?(error|info)\] (\[pid \d+(:tid \d+)?\] )?\[(client|remote) (\S+)\] (\w+: )?File does not exist\:/) {
        my $ip  = $6;
        $ip     =~ s/^::ffff://;
        if ( $config{LF_APACHE_ERRPORT} == 2 and $ip =~ /(.*):\d+$/ )
        {
            $ip = $1
        }
        if (ConfigServer::CheckIP::checkip(\$ip)) {return ($ip)} else {return}
    }
}

sub loginline403
{
    my $line = shift;
    if ($line =~ /^\[\S+\s+\S+\s+\S+\s+\S+\s+\S+\] \[(\S*:)?error\] (\[pid \d+(:tid \d+)?\] )?\[(client|remote) (\S+)\] (\w+: )?client denied by server configuration\:/) {
        my $ip  = $5;
        $ip     =~ s/^::ffff://;
        if ( $config{LF_APACHE_ERRPORT} == 2 and $ip =~ /(.*):\d+$/ )
        {
            $ip = $1
        }
        if (ConfigServer::CheckIP::checkip(\$ip)) {return ($ip)} else {return}
    }
}

sub loginline401
{
    my $line = shift;
    if ($line =~ /^\[\S+\s+\S+\s+\S+\s+\S+\s+\S+\] \[(\S*:)?error\] (\[pid \d+(:tid \d+)?\] )?\[(client|remote) (\S+)\] (\w+: )?user \S*(?: not found|: authentication failure for "[^"]*"):/) {
        my $ip  = $5;
        $ip     =~ s/^::ffff://;
        if ( $config{LF_APACHE_ERRPORT} == 2 and $ip =~ /(.*):\d+$/ )
        {
            $ip = $1
        }
        if (ConfigServer::CheckIP::checkip(\$ip)) {return ($ip)} else {return}
    }
}

sub statscheck
{
    my $line = shift;
    if ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ kernel:\s(\[[^\]]+\]\s)?(Firewall|Knock):/) {return 1}
}

sub syslogcheckline
{
    my $line            = shift;
    my $syslogcheckcode = shift;

    if ($line =~ /^(\S+|\S+\s+\d+\s+\S+) \S+ lfd\[\d+\]: SYSLOG check \[(\S+)\]\s*$/) {
        if ($2 eq $syslogcheckcode) {return 1} else {return}
    }
}

1;
