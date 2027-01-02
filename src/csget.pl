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
#   @file               csget.pl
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
#   CSGet › Usage
#   
#   Script location:
#       /etc/cron.daily/csget
#   
#   Started once an hour with a line in:
#       /etc/cron.d/csf-cron
#   
#   Checks the UTC hour, and only does something if it's time to:
#       Check for versions, news        00:00, 06:00, 12:00, 18:00 UTC
#       Auto update                     once a day at AUTO_UPDATES_UTC
#   
#   Line above replaces the daily run from /etc/cron.daily; which is skipped,
#   unless the line is missing.
#   
#   Requires:
#       DEBIAN/UBUNTU               sudo apt update
#                                   sudo apt install libdevel-trace-perl
#   
#       REDHAT                      sudo dnf install -y perl-App-cpanminus
#                                   sudo cpanm Devel::Trace
#                                   sudo dnf install perl-Devel-Trace
#   
#   By default, script sleeps for X seconds in fork/daemon mode:
#       0 - 6 hours ( rand(60*60*6) = up to 21600 s )
#       
#   After sleep, it connects to CSF API, gets current ver of CSF from URL:
#       https://download.configserver.dev/csf/version.txt
#       https://raw.githubusercontent.com/Aetherinox/csf-firewall/main/api/templates/versions/csf/version.txt
#       
#   After latest version is fetched from @downloadserver, file is created 
#   which stores the latest version from the website in:
#       /var/lib/configserver/csf.txt
#   Eg:
#       16.04
#       
#   If you run the script with the cmd below; a process is created
#   with a random duration between 0-6 hours.
#       sudo perl /etc/cron.daily/csget
#   
#   1.  To immediately run the script, with no lingering process:
#           sudo perl -d:Trace /etc/cron.daily/csget --nodaemon
#       All output logged to:
#           /var/log/csf/csget_daemon.log
#       
#   2.  To run the script with 0-6h delay, as a child process:
#           sudo perl -d:Trace /etc/cron.daily/csget --debug
#       All output logged to:
#           /var/log/csf/csget_debug.log
#   
#       Search for active copies of the process:
#           ps aux | grep Config
#           root     3830870  0.0  0.1  22280  8980 ?        S    15:41   0:00 ConfigServer Version Check
#           sudo kill -9 3830870
#   
#   This script has x2 log files:
#       --debug=false       /var/log/csf/csget_daemon.log
#       --debug=true        /var/log/csf/csget_debug.log
#   
#   @usage      sudo perl /etc/cron.daily/csget
#                   Normal cron run, no debug.
#                   Fork in bg, wait 0-6 hrs, then check for updates.
#                   Logs: /var/log/csf/csfget_daemon.log
#   
#               sudo perl /etc/cron.daily/csget --nodaemon
#                   Fork in bg. Skip wait, check for update now.
#   
#               sudo perl /etc/cron.daily/csget --nodaemon --response; echo "exit: $?"
#                   Run now in fg, print logs to screen.
#                   Exit 0 = success, 1 = fail
#   
#               sudo perl /etc/cron.daily/csget --nodaemon --debug
#                   Run now in fg, verbose output.
#                   Logs: /var/log/csf/csfget_debug.log
#   
#               sudo perl /etc/cron.daily/csget --diag
#                   Show paths, fetch tool, server url
#   
#               sudo perl /etc/cron.daily/csget --version
#                   Show version of CSF installed
#   
#               sudo perl /etc/cron.daily/csget --help
#                   Show help menu / options
#   
#               sudo perl /etc/cron.daily/csget --list
#               sudo perl /etc/cron.daily/csget --kill
#                   List / stop running csget proc
#   
#               sudo perl -c /etc/cron.daily/csget
#                   Check syntax errors
#   
#               sudo perl -w /etc/cron.daily/csget --nodaemon --response
#                   Run with extra perl warnings
#   
#               sudo perl -d:Trace /etc/cron.daily/csget --nodaemon --response
#                   Print every line as it runs. Requires Devel::Trace.
# #

# #
#   Notes
#   
#   This module attempts to fetch the latest version of CSF using one
#   of three methods below:
#       ›   curl    /usr/bin/curl
#       ›   wget    /usr/bin/wget
#       ›   GET     /usr/bin/GET
#                       Alias of '/usr/bin/lwp-request'
# #

use strict;
use warnings;
use File::Basename;
use POSIX ( );
use lib '/usr/local/csf/lib';

# #
#   Notice › SSL
#   
#   As of CSF v16.04, CSGet now enforces SSL / HTTPS when downloading
#   updates for CSF.
#   
#   If you cannot use curl / wget with SSL for some reason, a constant
#   has been provided below in order to override / disable SSL. Do not
#   use it unless you absolutely have to. You can set the constant to
#   either:
#       "1"     SSL enabled (default / recommended)
#       "0"     SSL disabled
#                   curl    -k
#                   wget    --no-check-certificate
#                   GET     PERL_LWP_SSL_VERIFY_HOSTNAME=0
# #

use constant SSL_ENABLED => 1;

# #
#   GET (lwp-request) has no cli flag for SSL verification;
#   it reads this env var. Set here so every GET call
#   this script makes inherits it.
# #

$ENV{PERL_LWP_SSL_VERIFY_HOSTNAME} = SSL_ENABLED ? 1 : 0;

# #
#   Declare › Colors
# #

my %C = eval
{
    require ConfigServer::Colors;
    %{ ConfigServer::Colors::colors( ) };
};

if ( !%C )
{
    %C = map { $_ => '' } qw(
        end bold dim uline blink
        white greyl greym greyd
        redl redm redd
        purplel purplem purpled
        bluel bluem blued
        fuchsial fuchsiam fuchsiad
        orangel orangem oranged
        yellowl yellowm yellowd
        greenl greenm greend
        navy olive peach cyan
        bgEnd fgEnd
        bgVerbose bgDebug bgInfo bgOk bgWarn bgDanger bgError
    );
}

# #
#   Declare › Colors › Debug
# #

sub colors_debug
{
    my @clr_tests = qw(
        bold dim uline blink
        white greyl greym greyd
        redl redm redd
        purplel purplem purpled
        bluel bluem blued
        fuchsial fuchsiam fuchsiad
        orangel orangem oranged
        yellowl yellowm yellowd
        greenl greenm greend
        navy olive peach cyan
        bgVerbose bgDebug bgInfo bgOk bgWarn bgDanger bgError
    );

    for my $clr ( @clr_tests )
    {
        printf "%-12s %sThis full sentence demonstrates the %s terminal style.%s\n",
            $clr,
            $C{$clr},
            $clr,
            $C{end};
    }
}

# #
#   Declare › Flag › Debug
#   
#       "0"     NORMAL MODE
#                   Disable logging, enable daemonization/fork block;
#                   logs to /var/log/csf/csget_daemon.log
#       "1"     DEBUG MODE
#                   Enable logging, disable daemonization/fork block;
#                   logs to /var/log/csf/csget_debug.log
# #

our $FLAG_DEBUG = 0;

# #
#   Declare › Flag › No Sleep
#   
#       "0"     Script sleeps
#       "1"     Script runs immediately
# #

my $FLAG_NOSLEEP = 0;

# #
#   Declare › Flag › Return Response
#   
#       "0"     When complete or failed, return nothing
#       "1"     When complete or failed, return response
# #

my $FLAG_RETRESP = 0;

# #
#   Declare › Log Paths
# #

our $app_name           = "CSF CSGET Perl Updater";
our $app_desc           = "A perl script which allows for automated update checks for the official CSF servers.";
our $app_repo           = "https://github.com/Aetherinox/csf-firewall";
our $proc_name          = "ConfigServer Version Check";
our $proc_path          = "/etc/cron.daily/" . File::Basename::basename( $0 ) . "";
our $log_dir            = '/var/log/csf';
our $log_file_debug     = "$log_dir/csget_debug.log";
our $log_file_daemon    = "$log_dir/csget_daemon.log";
our $log_dbg;
my %versions;
my $version_file        = "/etc/csf/version.txt";
my %config_vals;
my $config_file         = "/etc/csf/csf.conf";
my $get_bin;
my $get_cmd;
my $get_method          = "none";
my $get_status          = 0;
my $col_width_left      = 32;

# #
#   Diag Module
#   
#   On dev servers, install module with:
#       RHEL/AlmaLinux      sudo dnf install perl-Diagnostics
#       Debian/Ubuntu       sudo apt install libdiagnostics-perl
# #

eval
{
    require diagnostics;
    diagnostics->import();
};

if ( $@ )
{
    print "\n" if $FLAG_DEBUG;
    warn "  $C{yellowl}Diagnostics$C{redl} perl module not found; continuing without it. You can install this perl module using the commands:$C{end}\n" if $FLAG_DEBUG;
    warn "      $C{greyd}sudo dnf install perl-Diagnostics$C{end}\n" if $FLAG_DEBUG;
    warn "      $C{greyd}sudo apt install libdiagnostics-perl$C{end}\n" if $FLAG_DEBUG;
    print "\n" if $FLAG_DEBUG;
}

# #
#   Declare › Secrets Module
#   
#   Package redacts license keys, passwds, tokens, urls. Keep
#   secrets out of prints and logs.
#   
#   If module can't be loaded, use fallback sub:
#       secret_redact_fallback()
# #

our $secrets_module = eval
{
    require ConfigServer::Secrets;
    1;
} ? 1 : 0;

our @secret_values;                 # trimmed secret vals from /etc/csf/csf.conf
our $secret_redact_busy = 0;        # protect against recursion (__warn__)

# #
#   Declare › Download Servers & Structure
#   
#   https://download.configserver.dev,
#   https://raw.githubusercontent.com/Aetherinox/csf-firewall/main/api/templates/versions
#       csf
#           changelog.txt
#           install.txt
#           license.txt
#           readme.txt
#           version.txt
# #

my @downloadservers =
(
        "https://download.configserver.dev"
    #   "https://raw.githubusercontent.com/Aetherinox/csf-firewall/main/api/templates/versions"
);

# #
#   Declare › Fetch Types
#   
#   Map fetch packages to their cmd
# #

my %fetch =
(
    curl    => SSL_ENABLED
                ? "/usr/bin/curl -q -fsSL --proto =https --proto-redir =https -m 120 -o"
                : "/usr/bin/curl -skLf -m 120 -o",
    wget    => SSL_ENABLED
                ? "/usr/bin/wget -q --check-certificate -T 120 -O"
                : "/usr/bin/wget -q --no-check-certificate -T 120 -O",
    get     => "/usr/bin/GET -t 120"
);

# #
#   Declare › Source Version File
#   
#   Get Version Info
#       csf     ConfigServer and Firewall                   Free
#       cmm     ConfigServer Mail Manage                    Free
#       cse     ConfigServer Explorer                       Free
#       cmq     ConfigServer Mail Queues                    Free
#       cmc     ConfigServer Modsecurity Control            Free
#       cxs     ConfigServer Exploit Scanner                Commercial
#       osm     Outgoing Spam Monitor                       Commercial
#       msfe    MailScanner Front-End                       Commercial
# #

if ( -e "/etc/csf/csf.pl" )
{
    $versions{ "/csf/version.txt" } = "/var/lib/configserver/csf.txt"
}

if ( -e "/etc/cxs/cxs.pl" )
{
    $versions{ "/cxs/version.txt" } = "/var/lib/configserver/cxs.txt"
}

if ( -e "/usr/local/cpanel/whostmgr/docroot/cgi/configserver/cmm.cgi" )
{
    $versions{ "/cmm/cmmversion.txt" } = "/var/lib/configserver/cmm.txt"
}

if ( -e "/usr/local/cpanel/whostmgr/docroot/cgi/configserver/cse.cgi" )
{
    $versions{ "/cse/cseversion.txt" } = "/var/lib/configserver/cse.txt"
}

if ( -e "/usr/local/cpanel/whostmgr/docroot/cgi/configserver/cmq.cgi" )
{
    $versions{ "/cmq/cmqversion.txt" } = "/var/lib/configserver/cmq.txt"
}

if ( -e "/usr/local/cpanel/whostmgr/docroot/cgi/configserver/cmc.cgi" )
{
    $versions{ "/cmc/cmcversion.txt" } = "/var/lib/configserver/cmc.txt"
}

if ( -e "/etc/osm/osmd.pl" )
{
    $versions{ "/osm/osmversion.txt" } = "/var/lib/configserver/osm.txt"
}

if ( -e "/usr/msfe/version.txt" )
{
    $versions{ "/version.txt" } = "/var/lib/configserver/msinstall.txt"
}

if ( -e "/usr/msfe/msfeversion.txt" )
{
    $versions{ "/msfeversion.txt" } = "/var/lib/configserver/msfe.txt"
}

# #
#   Process Name
#   
#   ps aux | grep perl
#   root   120546  0.0  0.1 ... ConfigServer Version Check
# #

$0 = $proc_name;            # change process name

# #
#   Version › Compare
#   
#   Compare two version numbers
# #

sub version_is_newer
{
    my ( $new, $old ) = @_;

    my @new_parts   = split /\./, $new;
    my @old_parts   = split /\./, $old;

    # Pad shorter array with zeros
    my $len         = @new_parts > @old_parts ? @new_parts : @old_parts;
    $#new_parts     = $len - 1;
    $#old_parts     = $len - 1;

    $_ ||= 0 for @new_parts, @old_parts;

    for my $i ( 0..$len - 1 )
    {
        return 1
            if $new_parts[ $i ] > $old_parts[ $i ];
        return 0
            if $new_parts[ $i ] < $old_parts[ $i ];
    }

    return 0; # same version
}

# #
#   Version › Read File
#   
#   Read CSF version from file
# #

sub version_read
{
    my ( $file ) = @_;

    open( my $fh, '<', $file ) or die "Cannot open $file: $!";
    my $line = readline( $fh );
    close( $fh );
    chomp( $line );
    $line =~ s/^\s+|\s+$//g;   # trim whitespace

    # Validate version format
    if ( $line !~ /^\d+(\.\d+){0,3}$/ )
    {
        die "Invalid version format in $file: '$line'\n";
    }

    return $line;
}

# #
#   Run › Command without Shell
#   
#   Run command w/o shell. Send stdout / stderr to files.
#   The url (and license in it) is passed as a single arg; quotes or
#   ';' in csf.conf values can't run shell cmds.
#   
#   @params     out         str         File for stdout
#               err         str         File for stderr
#               append      int         Append status
#                                           1           append
#                                           0           overwrite
#               cmd         list        Cmd and args
#   @return     raw         int         Raw status, same as system( )
#                                           -1          fork failed
# #

sub exec_noshell
{
    my ( $out, $err, $append, @cmd ) = @_;

    my $pid = fork( );
    return -1
        if !defined( $pid );

    if ( $pid == 0 )
    {
        my $mode = $append ? '>>' : '>';
        open( STDOUT, $mode, $out ) or POSIX::_exit( 127 );
        open( STDERR, $mode, $err ) or POSIX::_exit( 127 );

        exec { $cmd[ 0 ] } @cmd or POSIX::_exit( 127 );
    }

    waitpid( $pid, 0 );
    return $?;
}

# #
#   News › Download
#   
#   Get a short release announcement which is shown in the csf web ui.
#   Only saves the file; which is then filtered by DisplayUI when shown.
#   
#   Ensure saved file does not end with .txt extension, otherwise it
#   will be deleted when csget starts.
#   
#   Skip if SSL disabled; someone could change the message.
#   
#   Server returns:
#       Message     Replace old message
#       Empty       Delete old message
#       Error       Keep old message
#   
#   @params     server      str         Download server
#   @return     ok          int         Download status
#                                           1           Success
#                                           0           Failed
# #

sub news_download
{
    my ( $server ) = @_;

    return 0
        if !SSL_ENABLED;

    my $file    = "/var/lib/configserver/csf.notice";
    my $tmp     = "$file.tmp";
    my $url     = "$server/csf/notice.txt";
    my @cmd     = split( ' ', $get_cmd );

    unlink( $tmp );

    my $raw     = $get_method eq "get"
                    ? exec_noshell( $tmp, "/dev/null", 0, @cmd, $url )
                    : exec_noshell( "/dev/null", "/dev/null", 0, @cmd, $tmp, $url );

    if ( $raw != 0 )
    {
        unlink( $tmp );
        log_dbg( "[INFO]: No notice downloaded from [ $C{bluel}\"$url\"$C{greym} ]; status = [ $C{bluel}\"$raw\"$C{greym} ]" );
        return 0;
    }

    if ( -s $tmp )
    {
        rename( $tmp, $file );
        log_dbg( "[PASS]: Downloaded notice from [ $C{greenl}\"$url\"$C{greym} ]" );
    }
    else
    {
        unlink( $tmp, $file );
        log_dbg( "[INFO]: Notice is empty; removed old notice" );
    }

    return 1;
}

# #
#   Get CSGet Process PIDs
#   
#   @usage          fetch_csget_pids()
#   @returns        List of PIDs for all csget processes, excluding 
#                       current script and parent sudo
# #

sub fetch_csget_pids
{
    my $self_pid    = $$;
    my $parent_pid  = getppid( );

    # Get PIDs by script path and by $0 name
    my @pids_path   = map { chomp; $_ } `pgrep -f "$proc_path" 2>/dev/null`;
    my @pids_name   = map { chomp; $_ } `pgrep -f '\Q$proc_name\E' 2>/dev/null`;

    # Merge unique PIDs
    my %seen;
    my @pids        = grep { !$seen{$_}++ } (@pids_path, @pids_name);

    # Remove current script and parent sudo
    @pids           = grep { $_ =~ /^\d+$/ && $_ != $self_pid && $_ != $parent_pid } @pids;

    return @pids;
}

# #
#   Secrets › Redact › Fallback
#   
#   Only used if package 'ConfigServer::Secrets' can't load.
#       -   Replace known secret values from /etc/csf/csf.conf
#       -   strip query str and frags from urls
#       -   redact secret values in name=value pairs
# #

sub secret_redact_fallback
{
    my ( $str ) = @_;

    $str =~ s{([A-Za-z][A-Za-z0-9+.-]*://[^\s?#"'<>\]\)]*)[?#][^\s"'<>\]\)]*}{$1}g;
    for my $secret ( sort { length( $b ) <=> length( $a ) } @secret_values )
    {
        $str =~ s/\Q$secret\E/[REDACTED]/g;
    }

    $str =~ s{
        \b([A-Za-z0-9_-]*(?:license|key|token|secret|pass|passwd|password|auth))
        (\s*[=:]\s*)
        (?!\[REDACTED\])
        ("[^"]*"|'[^']*'|[^\s&;,"'\]]+)
    }{ $1 . $2 . '[REDACTED]' }gexi;

    return $str;
}

# #
#   Secrets › Redact › Pick
#   
#   Redact using package ConfigServer::Secrets, or use fallback if
#   perl module missing
# #

sub secret_redact_pick
{
    my ( $text ) = @_;

    if ( $secrets_module and !$secret_redact_busy )
    {
        local $secret_redact_busy = 1;
        my $out = eval
        {
            ConfigServer::Secrets::redact_obj_log( $text );
        };

        return $out
            if defined( $out ) and !$@;
    }

    return secret_redact_fallback( $text );
}

# #
#   Secrets › Redact
#   
#   Redact secrets before printed or written to log file.
#   
#   @usage      secret_redact( $msg );          raw text, ansi clrs removed
#               secret_redact( $msg, 1 );       keep ansi clrs (if safe)
#   @returns    str
# #

sub secret_redact
{
    my ( $text, $keep_colors ) = @_;

    return ''
        if !defined( $text );

    my $text_noclr      = $text;
    $text_noclr         =~ s/\e\[[\d;]*m//g;        # remove clrs

    # redacted, no clrs
    my $text_noclr_redacted = secret_redact_pick( $text_noclr );
    return $text_noclr_redacted
        if !$keep_colors;

    # redact seg between clr codes so clrs stay
    my @parts = split( /(\e\[[\d;]*m)/, $text );
    for my $part ( @parts )
    {
        next
            if $part eq '' or $part =~ /\A\e\[[\d;]*m\z/;
        
        $part = secret_redact_pick( $part );
    }

    # keep colors
    my $text_clr_redacted       = join( '', @parts );
    my $_text_noclr_compare     = $text_clr_redacted;       # only used for comparing
    $_text_noclr_compare        =~ s/\e\[[\d;]*m//g;        # strip colors from compare str

    return $_text_noclr_compare eq $text_noclr_redacted ? $text_clr_redacted : $text_noclr_redacted;
}

# #
#   Secrets › Warnings
#   
#   In daemon mode, STRERR is redirected to csget_daemon.log.
#   Catch perl warnings.
# #

{
    my $warn_prev = $SIG{__WARN__};
    $SIG{__WARN__} = sub
    {
        my $msg = secret_redact( join( '', @_ ) ) . "\n";
        if ( ref( $warn_prev ) eq 'CODE' )
        {
            $warn_prev->( $msg )
        }
        else
        {
            print STDERR $msg;
        }
    };
}

# #
#   Log › Main
# #

sub log_msg
{
    my ( %opts )        = @_;
    my $level           = $opts{level}          || 'INFO';      #  INFO, WARN, FAIL, PASS, DBUG
    my $msg             = $opts{msg}            || '';
    my $color_prefix    = $opts{color}          || '';
    my $no_console      = $opts{no_console}     || 0;

    $msg =~ s/\n+$//;   # remove newlines

    # #
    #   Redact secrets before print/written to log
    # #

    my $msg_colored     = secret_redact( $msg, 1 );
    my $msg_plain       = secret_redact( $msg );

    # #
    #   Build timestamp for FILE logs only
    # #

    my ( $sec, $min, $hour, $mday, $mon, $year ) = localtime( );
    $mon  += 1;
    $year += 1900;
    $year %= 100;
    my $timestamp = sprintf "%02d/%02d/%02d %02d:%02d:%02d",
        $mon, $mday, $year, $hour, $min, $sec;

    # #
    #   Log › Debug & Return Response › Console Output
    # #

    if ( ( $FLAG_DEBUG || $FLAG_RETRESP ) && !$no_console )
    {
        # #
        #   Add spaces so that messages line up with installer.
        #   Count only vis chars, not clr codes
        # #

        my $tag     = sprintf( "   %s %s %s", $color_prefix, $level, $C{end} );
        my $pad     = 23 - length( "    $level " );
        $pad        = 1
                    if $pad < 1;

        print $tag . ( ' ' x $pad ) . "$C{greym}$msg_colored$C{end}\n";
    }

    # #
    #   Log › Daemon › File Output
    # #

    if ( !$FLAG_DEBUG )
    {
        open( my $dh, '>>', $log_file_daemon );
        my $plain_msg   = $msg_plain;                   # redacted msg, ansi clrs removed
        my $clean_color = $color_prefix;
        $clean_color    =~ s/\e\[[\d;]*m//g;            # remove ansi codes from clr prefix
        $plain_msg      = $clean_color . $plain_msg;    # prepend clean clr label

        print $dh "$timestamp | [$level] $plain_msg\n";
        close( $dh );
    }

    # #
    #   Log › Debug › File Output
    # #

    if ( $FLAG_DEBUG )
    {
        open( my $fh, '>>', $log_file_debug );
        print $fh "$timestamp | [$level] $msg_colored\n";
        close( $fh );
    }
}

# #
#   Log › Daemon
#   
#   @usage      log_daemon("Some daemon message\n");
#   @returns    null
#               prints message to log_daemon 
# #

sub log_daemon
{
    my ( $msg ) = @_;
    log_msg(
        msg         => $msg,
        level       => 'INFO',
        color       => $C{bgInfo},
        no_console  => 1            # never print daemon logs to console
    );
}

# #
#   Log › Debug
#   
#   Debug Logging (w/ optional daemon logging route)
#   
#   @usage      log_dbg( "This is a debug message" );
#   @returns    null
# #

sub log_dbg
{
    my ( $msg ) = @_;

    my ( $tag, $rest ) = $msg =~ /^\[(\w+)\]:\s*(.*)/;
    $tag ||= 'DBUG';            # fallback
    $rest ||= $msg;             # if no match, use whole message

    my $color = $C{bgDebug};
    if    ( $tag eq 'INFO' )    { $color = $C{bgInfo} }
    elsif ( $tag eq 'PASS' )    { $color = $C{bgOk} }
    elsif ( $tag eq 'WARN' )    { $color = $C{bgWarn} }
    elsif ( $tag eq 'DNGR' )    { $color = $C{bgError} }
    elsif ( $tag eq 'FAIL' )    { $color = $C{bgDanger} }
    elsif ( $tag eq 'DBUG' )    { $color = $C{bgDebug} }
    elsif ( $tag eq 'VRBO' )    { $color = $C{bgVerbose} }

    log_msg(
        msg     => $rest,
        level   => $tag,
        color   => $color
    );
}

# #
#   Load › Settings
#   
#   Grabs a few csf config settings we'll need in order to confirm
#   the release channel to use when downloading updates.
# # 

if ( -e $config_file )
{
    open( my $fh, '<', $config_file ) or die "Cannot open $config_file: $!";
    while ( defined( $_ = readline( $fh ) ) )
    {
        chomp( $_ );
        s/#.*$//;              # remove comments
        next if /^\s*$/;       # skip empty lines
        if (/^\s*(\w+)\s*=\s*["']?([^"']+)["']?/)
        {
            $config_vals{$1} = $2;
        }
    }
    close( $fh );
}

# #
#   Secrets › Register
#   
#   Register values known in /etc/csf/csf.conf to be sensitive
#       SPONSOR_LICENSE, UI_PASS
#   
#   Uses basic fallback redaction if ConfigServer::Secrets module
#   missing for some reason.
# #

for my $name ( sort keys %config_vals )
{
    my $value   = $config_vals{$name};
    $value      =~ s/^\s+|\s+$//g;

    next
        if $value eq '';

    if ( $secrets_module )
    {
        next
            if !ConfigServer::Secrets::is_config_secret( $name );

        eval
        {
            ConfigServer::Secrets::register_secret( $name, $value )
        };

        push @secret_values, $value;
    }
    elsif ( $name =~ /(?:LICENSE|KEY|PASS|PASSWD|PASSWORD|SECRET|TOKEN)\z/ and length( $value ) >= 6 )
    {
        push @secret_values, $value;
    }
}

# #
#   Declare › Command Options
#   
#       -r, --response          Run in foreground and show logs. Useful with bash scripts.
#                                   › sudo perl /etc/cron.daily/csget --response
#   
#       -n, --nodaemon          Skips random sleep interval; processes immediately
#                                   › sudo perl /etc/cron.daily/csget --nodaemon
#   
#       -k, --kill              Kills all processes associated with csget.
#                                   › sudo perl /etc/cron.daily/csget --kill
#   
#       -l, --list              Lists all csget processes except this command.
#                                   › sudo perl /etc/cron.daily/csget --list
#       
#       -d, --diag              Show diagnostic information.
#                                   › sudo perl /etc/cron.daily/csget --diag
#   
#       -D, --debug             Show verbose logs and additional details; disables forked child process daemonization.
#                                   › sudo perl /etc/cron.daily/csget --debug
#   
#       -v, --version           Show version information about csget and csf.
#                                   › sudo perl /etc/cron.daily/csget --version
#   
#       -h, --help              Returns help information.
#                                   › sudo perl /etc/cron.daily/csget --help
# #

foreach my $arg ( @ARGV )
{
    if ( $FLAG_DEBUG )
    {
        log_dbg( "[DBUG]: Passing arg [ $C{peach}\"$arg\"$C{greym} ]" );
    }

    # #
    #   @usage          sudo perl /etc/cron.daily/csget --response
    #                   Run in foreground and show logs. Useful with bash scripts.
    # #

    if ( $arg =~ /^--response$|^--resp$|^-r$/ )
    {
        $FLAG_RETRESP = 1;
    }

    # #
    #   @usage          sudo perl /etc/cron.daily/csget --nodaemon
    #                   If specified, csget runs instantly, not on a random timer.
    # #

    elsif ( $arg =~ /^--nosleep$|^-n$|^--nodaemon$|^-N$/ )
    {
        $FLAG_NOSLEEP = 1;
    }

    # #
    #   @usage          sudo perl /etc/cron.daily/csget --kill
    #                   Kills all processes associated with csget.
    # #

    elsif ( $arg =~ /^--kill$|^-k$/ )
    {

        my @pids = fetch_csget_pids( );
        if ( @pids )
        {
            kill( 9, @pids );
            print( "CSGet processes terminated: @pids\n" );
        }
        else
        {
            print( "No CSGet processes found to kill.\n" );
        }
    
        exit( 0 );
    }

    # #
    #   @usage          sudo perl /etc/cron.daily/csget --list
    #                   Lists all csget processes except this command.
    # #

    elsif ( $arg =~ /^--list$|^-l$/ )
    {
        print "\n";

        my $self_pid    = $$;               # current Perl PID
        my $parent_pid  = getppid;          # parent PID (sudo)

        my @lines = grep
        {
            ( /\/etc\/cron.daily\/csget/ || /ConfigServer Version Check/ ) 
            && !/--list/                    # skip the list command itself
            && !/\b$self_pid\b/             # skip current PID
            && !/\b$parent_pid\b/           # skip parent (sudo)
        } `ps aux`;

        if ( @lines )
        {
            print "   $C{bluel}CSGet processes currently running:$C{end}\n";
            print "   $C{greyd}The following is a list of processes attached to CSGet$C{end}\n\n";
            print "   @lines";
        }
        else
        {
            print "   $C{greenl}No CSGet processes found.$C{end}\n";
            print "   $C{greyd}No CSGet process are currently running. To start CSGet, ensure the file is in:$C{end}\n";
            print "   $C{fuchsial}    $proc_path$C{end}\n\n";

            print "   $C{greyd}To run CSGet once, execute the command$C{end}\n";
            print "   $C{bluel}    \$ $C{greend} sudo $C{fuchsial}$proc_path $C{yellowl}--nodaemon$C{end}\n\n";

            print "   $C{greyd}To start CSGet cron, execute the command$C{end}\n";
            print "   $C{bluel}    \$ $C{greend} sudo $C{fuchsial}$proc_path$C{end}\n\n";

            print "   $C{greyd}For a list of command flags and descriptions, execute:$C{end}\n";
            print "   $C{bluel}    \$ $C{greend} sudo $C{fuchsial}$proc_path $C{yellowl}--help$C{end}\n\n";
        }

        print "\n";

        exit 0;
    }

    # #
    #   @usage          sudo perl /etc/cron.daily/csget --diag
    #                   Show diagnostic information.
    # #

    elsif ( $arg =~ /^--diag$|^--diagnostic$|^-d$/ )
    {

        # #
        #   Determine which fetch tool exists
        # #
    
        my ( $diagMethod, $diagCmd ) = ( "none", "None" );
        foreach my $tool (qw(curl wget get))
        {
            if ( -e "/usr/bin/$tool" )
            {
                $diagMethod     = $tool;
                $diagCmd        = $fetch{ $tool };
                last;
            }
        }

        # #
        #   Pick a server/version for diagnostics
        # #

        my ( $diagUrl, $diagVersion, $diagOut ) = ( "none", "none", "none" );
        my ( $configStatus ) = "None";
        if ( @downloadservers && keys %versions )
        {
            $diagVersion        = ( keys %versions )[ 0 ];
            $diagUrl            = $downloadservers[ 0 ] . $diagVersion;

            # #
            #   Build command string based on fetch method
            # #

            if ( $diagMethod eq "get" )
            {
                $diagOut = "$diagCmd $diagUrl > $versions{ $diagVersion }";
            }
            else
            {
                $diagOut = "$diagCmd $versions{ $diagVersion } $diagUrl";
            }
        }

        # #
        #   Config Status
        # #

        if ( -e $config_file )
        {
            $configStatus = "$C{greenl}(Found)$C{end}";
        }
        else
        {
            $configStatus = "$C{redl}(Not Found)$C{end}";
        }

        # #
        #   Output
        # #

        print "\n";
        print "   $C{yellowl}$C{bold}${app_name}$C{end}\n";
        print "   $C{greyl}$C{bold}${app_desc}$C{end}\n";
        print "   $C{fuchsiad}${app_repo}$C{end}\n\n";
        printf "   %-*s %s\n", $col_width_left, "$C{greym}Process Name", "$C{greenl}${proc_name}$C{end}";
        printf "   %-*s %s\n", $col_width_left, "$C{greym}Process Path", "$C{greenl}${proc_path}$C{end}";
        printf "   %-*s %s\n", $col_width_left, "$C{greym}Server URL", "$C{greenl}${diagUrl}$C{end}";
        printf "   %-*s %s\n", $col_width_left, "$C{greym}Fetch Package", "$C{greenl}${diagMethod}$C{end}";
        printf "   %-*s %s\n", $col_width_left, "$C{greym}SSL Verify", ( SSL_ENABLED ? "$C{greenl}Enabled$C{end}" : "$C{redl}Disabled$C{end}" );
        printf "   %-*s %s\n", $col_width_left, "$C{greym}Command (Base)", "$C{greenl}${diagCmd}$C{end}";
        printf "   %-*s %s\n", $col_width_left, "$C{greym}Command (Out)", "$C{greenl}${diagOut}$C{end}";
        printf "   %-*s %s\n", $col_width_left, "$C{greym}Config Path", "$C{greenl}${config_file} ${configStatus}$C{end}";
        printf "   %-*s %s\n", $col_width_left, "$C{greym}Log Folder", "$C{greenl}${log_dir}$C{end}";
        printf "   %-*s %s\n", $col_width_left, "$C{greym}Log Daemon", "$C{greenl}${log_file_daemon}$C{end}";
        printf "   %-*s %s\n", $col_width_left, "$C{greym}Log Debug", "$C{greenl}${log_file_debug}$C{end}";
        print "\n";

        exit 0;
    }

    # #
    #   @usage          sudo perl /etc/cron.daily/csget --debug
    #                   Show verbose logs and additional details;
    #                       disables forked child process daemonization.
    # #

    elsif ( $arg =~ /^--debug$|^-D$/ )
    {
        $FLAG_DEBUG = 1;
        next;
    }

    # #
    #   @usage          sudo perl /etc/cron.daily/csget --version
    #                   Show version information about csget and csf.
    # #

    elsif ( $arg =~ /^--version$|^-v$/ )
    {

        if ( -e $version_file )
        {
            open my $fh, '<', $version_file
                or die "Cannot open $version_file: $!";
            my $version = <$fh>;       # read first line
            chomp $version;            # remove newline
            close $fh;

            print "\n";
            print "   $C{yellowl}${app_name}$C{end}\n";
            print "   $C{greyd}ConfigServer Security & Firewall v$version$C{end}\n";
            print "   $C{greyd}${app_desc}$C{end}\n";
            print "   $C{greyd}$app_repo$C{end}\n";
            print "\n";
        }
        else
        {
            print "   $C{redl}CSF version file not found: $version_file$C{end}\n";
        }

        exit 0;
    }

    # #
    #   @usage          sudo perl /etc/cron.daily/csget --help
    #                   Returns help information
    # #

    elsif ( $arg =~ /^--help$|^-h$/ )
    {

        # #
        #   Output
        # #

        print "\n";
        print "   $C{yellowl}${app_name}$C{end}\n";
        print "   $C{greyd}${app_desc}$C{end}\n";
        print "   $C{greyd}$app_repo$C{end}\n\n";

        printf STDERR "   %-5s %-40s\n", "$C{greyd}Syntax:$C{end}", "";
        printf STDERR "   %-5s %-30s %-40s\n", "    ", "$C{greyd}Command$C{end}                         ", "  $C{fuchsial}$proc_path$C{greyd} [ $C{greym}--option $C{greyd}\[ $C{yellowd}arg$C{greyd} ]$C{greyd} ]$C{end}";
        printf STDERR "   %-5s %-30s %-40s\n", "    ", "$C{greyd}Options$C{end}                         ", "  $C{fuchsial}$proc_path$C{greyd} [ $C{greym}-h$C{greyd} | $C{greym}--help$C{greyd} ]$C{end}";
        printf STDERR "   %-5s %-30s %-40s\n", "    ", "    $C{greym}-A$C{end}                          ", "     $C{white}required";
        printf STDERR "   %-5s %-30s %-40s\n", "    ", "    $C{greym}-A...$C{end}                       ", "     $C{white}required; multiple can be specified";
        printf STDERR "   %-5s %-30s %-40s\n", "    ", "    $C{greym}\[ -A ]$C{end}                     ", "     $C{white}optional";
        printf STDERR "   %-5s %-30s %-40s\n", "    ", "    $C{greym}\[ -A... ]$C{end}                  ", "     $C{white}optional; multiple can be specified";
        printf STDERR "   %-5s %-30s %-40s\n", "    ", "    $C{greym}\{ -A | -B }$C{end}                ", "     $C{white}one or the other; do not use both";
        printf STDERR "   %-5s %-30s %-40s\n", "    ", "$C{greyd}Examples$C{end}                        ", "  $C{fuchsial}$proc_path$C{end}";
        printf STDERR "   %-5s %-30s %-40s\n", "    ", "$C{greyd}$C{end}                                ", "  $C{fuchsial}$proc_path$C{end} $C{yellowl}--nodaemon$C{end}";
        printf STDERR "   %-5s %-30s %-40s\n", "    ", "$C{greyd}$C{end}                                ", "  $C{fuchsial}$proc_path$C{end} $C{yellowl}--debug$C{end}";
        printf STDERR "   %-5s %-30s %-40s\n", "    ", "$C{greyd}$C{end}                                ", "  $C{fuchsial}$proc_path$C{end} $C{yellowl}--nodaemon $C{yellowl}--response$C{end}";
        printf STDERR "   %-5s %-30s %-40s\n", "    ", "$C{greyd}$C{end}                                ", "  $C{fuchsial}$proc_path$C{end} $C{yellowl}--diag$C{end}";
        printf STDERR "   %-5s %-30s %-40s\n", "    ", "$C{greyd}$C{end}                                ", "  $C{fuchsial}$proc_path$C{end} $C{yellowl}--list$C{end}";
        print STDERR "\n";
        printf STDERR "   %-5s %-40s\n", "$C{greyd}Options:$C{end}", "";
        printf STDERR "   %-5s %-81s %-40s\n", "    ", "$C{bluel}-r$C{greyd},$C{bluel}  --response $C{yellowd}$C{end}                   ", "Run in foreground and show logs. Useful with bash scripts.$C{end}";
        printf STDERR "   %-5s %-81s %-40s\n", "    ", "$C{blued}  $C{greyd} $C{blued}           $C{yellowd}$C{end}                     ", "    $C{greyd}disables forked daemonization$C{end}";
        printf STDERR "   %-5s %-81s %-40s\n", "    ", "$C{bluel}-n$C{greyd},$C{bluel}  --nodaemon $C{yellowd}$C{end}                   ", "Run task immediately, do not start on timed delay.$C{end}";
        printf STDERR "   %-5s %-81s %-40s\n", "    ", "$C{blued}  $C{greyd} $C{blued}           $C{yellowd}$C{end}                     ", "    $C{greyd}no forked daemonization$C{end}";
        printf STDERR "   %-5s %-81s %-40s\n", "    ", "$C{bluel}-k$C{greyd},$C{bluel}  --kill $C{yellowd}$C{end}                       ", "Kills all processes associated with csget.$C{end}";
        printf STDERR "   %-5s %-81s %-40s\n", "    ", "$C{bluel}-l$C{greyd},$C{bluel}  --list $C{yellowd}$C{end}                       ", "Lists all csget processes except this command.$C{end}";
        printf STDERR "   %-5s %-81s %-40s\n", "    ", "$C{bluel}-d$C{greyd},$C{bluel}  --diag $C{yellowd}$C{end}                       ", "Show diagnostic information.$C{end}";
        printf STDERR "   %-5s %-81s %-40s\n", "    ", "$C{bluel}-D$C{greyd},$C{bluel}  --debug $C{yellowd}$C{end}                      ", "Show verbose logs and additional details; disables forked child process daemonization.$C{end}";
        printf STDERR "   %-5s %-81s %-40s\n", "    ", "$C{blued}  $C{greyd} $C{blued}           $C{yellowd}$C{end}                     ", "    $C{greyd}disables forked daemonization$C{end}";
        printf STDERR "   %-5s %-81s %-40s\n", "    ", "$C{bluel}-v$C{greyd},$C{bluel}  --version $C{yellowd}$C{end}                    ", "Show version information about csget and csf.$C{end}";
        printf STDERR "   %-5s %-81s %-40s\n", "    ", "$C{bluel}-h$C{greyd},$C{bluel}  --help $C{yellowd}$C{end}                       ", "Show this help menu.$C{end}";
        print STDERR "\n";
        printf STDERR "   %-5s %-40s\n", "$C{greyd}Tips:$C{end}", "";
        printf STDERR "   %-5s %-10s %-40s\n", "    ", "$C{bluel}Run CSGet once$C{end}                      ", "$C{bluel}  \$ $C{greend}sudo $C{fuchsial}$proc_path $C{yellowl}--nodaemon$C{end}";
        printf STDERR "   %-5s %-10s %-40s\n", "    ", "$C{bluel}Start CSGet cron$C{end}                    ", "$C{bluel}  \$ $C{greend}sudo $C{fuchsial}$proc_path$C{end}";
        printf STDERR "   %-5s %-10s %-40s\n", "    ", "$C{bluel}Run using perl (normal)$C{end}             ", "$C{bluel}  \$ $C{greend}sudo perl $C{fuchsial}$proc_path$C{end}";
        printf STDERR "   %-5s %-10s %-40s\n", "    ", "$C{bluel}Run using perl (+w warnings)$C{end}        ", "$C{bluel}  \$ $C{greend}sudo perl $C{yellowl}-w $C{fuchsial}$proc_path$C{end}";
        printf STDERR "   %-5s %-10s %-40s\n", "    ", "$C{bluel}Run using perl (+d debugger)$C{end}        ", "$C{bluel}  \$ $C{greend}sudo perl $C{yellowl}-d $C{fuchsial}$proc_path$C{end}";
        printf STDERR "   %-5s %-10s %-40s\n", "    ", "$C{bluel}Run using perl (+d:Trace)$C{end}           ", "$C{bluel}  \$ $C{greend}sudo perl $C{yellowl}-d:Trace $C{fuchsial}$proc_path$C{end}";
        print "\n\n";

        exit 0;
    }

    # #
    #   @usage          sudo perl /etc/cron.daily/csget --randomBadFlag
    #                   Specified bad flag doesn't exist
    # #

    else
    {
        print "\n";
        print "   $C{redl}Invalid argument: $C{yellowl}$arg$C{end}\n";
        print "   $C{greyd}Usage: $C{bluel}sudo perl $proc_path $C{greyd}\[$C{yellowl} --debug $C{greyd}|$C{yellowl} --kill $C{greyd}|$C{yellowl} --list $C{greyd}|$C{yellowl} --version $C{greyd}|$C{yellowl} --nodaemon $C{greyd}]$C{bluel}$C{end}\n";
        print "\n";
        exit 1;
    }
}

# #
#   Declare › Debug Mode
# #

if ( $FLAG_DEBUG )
{
    mkdir $log_dir unless -d $log_dir;

    open $log_dbg, '>>', $log_file_debug or die "Cannot open debug log: $!";
    select( ( select( $log_dbg ), $|=1 )[ 0 ] );    # auto-flush

    log_dbg( "[DBUG]: csget debug enabled; logging to [ \"$log_dir\" ]" );
}

# #
#   Perl daemonization/fork block
#       sudo perl -w /etc/cron.daily/csget --nodaemon
#       sudo perl -d /etc/cron.daily/csget
#   
#   Parent exits				terminal / cron is free
#   Child continues 			runs in background
# #

unless ( $FLAG_DEBUG || $FLAG_RETRESP )
{
    if ( my $pid = fork ) { exit 0; }               # parent
    elsif ( defined( $pid ) ) { $pid = $$; }        # child
    else { die "Unable to fork: $!"; }              # cannot fork

    chdir( "/" );
    close( STDIN );
    close( STDOUT );
    close( STDERR );
    open( STDIN,  "<", "/dev/null" );
    open( STDOUT, ">>", "$log_file_daemon" )
        or die "Cannot open STDOUT log: $!";
    open( STDERR, ">>", "$log_file_daemon" )
        or die "Cannot open STDERR log: $!";
}

# #
#   Log dir exists
# #

mkdir $log_dir
    if !-d $log_dir;

# #
#   Init Print
# #

my $script_path = `readlink -f "$proc_path"`;
chomp( $script_path );
log_daemon( "[INFO]: Found csget path: [ $script_path ]" );
log_daemon( "[INFO]: Daemon started with PID [ \"$$\" ]" );

# #
#   Create req folders / files
# #

system( "mkdir -p /var/lib/configserver/" );
system( "rm -f /var/lib/configserver/*.txt /var/lib/configserver/*error" );

# #
#   Update Fetch Command / Binary
#   
#   Determine which binary to use for fetching server info:
#       /usr/bin/curl
#       /usr/bin/wget
#       /usr/bin/GET
# #

if ( -e "/usr/bin/curl" )
{
    $get_cmd    = $fetch{ 'curl' };
    $get_method = "curl";
}
elsif ( -e "/usr/bin/wget" )
{
    $get_cmd    = $fetch{ 'wget' };
    $get_method = "wget";
}
elsif ( -e "/usr/bin/GET" )
{
    $get_cmd    = $fetch{ 'get' };
    $get_method = "get";
}
else
{
    my $err_msg = "[FAIL]: No download tool found: curl, wget, or get";
    if ( open( my $ERROR, ">", "/var/lib/configserver/error" ) )
    {
        print $ERROR secret_redact( $err_msg ) . "\n";
        close( $ERROR );
    }

    log_daemon( $err_msg );
    exit 1;
}

log_dbg( "[PASS]: Found package [ $C{greenl}\"$get_method\"$C{greym} ] using cmd [ $C{greenl}\"$get_cmd\"$C{greym} ]" );

# #
#   Download › Fallback Method
#   
#   Utilized in case curl/wget are found, but version file can't be
#   downloaded.
# #

if ( -e "/usr/bin/GET" )
{
    $get_bin = "/usr/bin/GET -sd -t 120"
}

# #
#   Found no version file; exit
# #

if ( scalar( keys %versions ) == 0 )
{

    # unlink $0;

    log_dbg( "ERROR: No version files to fetch — aborting cron run" );

    # #
    #   mark last run with no versions
    # #

    my $status_file = "/var/lib/configserver/last_run_no_versions";
    if ( !-d "/var/lib/configserver" )
    {
        system( "mkdir -p /var/lib/configserver" ) == 0
            or die "Failed to create /var/lib/configserver for status file";
    }

    system( "touch $status_file" ) == 0
        or warn "Failed to create status file $status_file";

    exit 0;
}

# #
#   Flag › No Sleep
#   
#   Creates a delay for when the cron will actually run. Anywhere
#   between 0 and 6 hours from the time of this condition being
#   triggered.
#   
#   no arg                  › $ARGV[0] undefined › condition true › sleep
#   arg `--nodaemon`        › skip sleep (no bg daemon)
#   arg `something else`    › sleep (create forked daemon process)
#   
#   @note       Original csf dev added this delay. we'll assume in
#               order to mitigate floods of traffic from hitting the
#               server all at once.
# #

if ( !$FLAG_NOSLEEP )
{
    log_daemon( "[INFO]: Activating sleep mode" );
    system( 'sleep', int( rand( 60 * 60 * 6 ) ) );
}

# #
#   Get Download Server
#   
#   Loop download server array. Randomize the order.
# #

for ( my $x = @downloadservers; --$x; )
{
    my $y = int( rand( $x+1 ) );
    if ( $x == $y ) { next }
    @downloadservers[ $x, $y ] = @downloadservers[ $y, $x ];
}

# #
#   Loop Update URL
# #

my $notice_done = 0;
foreach my $server ( @downloadservers )
{

    log_dbg( "[INFO]: Connecting to server [ $C{bluel}\"$server\"$C{greym} ]" );

    # #
    #   News message for csf web ui; only need one server to work
    # #

    $notice_done = news_download( $server )
        if !$notice_done and $versions{ "/csf/version.txt" };

    # #
    #   Loop $versions
    #   
    #       %versions                               $version
    #       -------------------------------------------------------------------------------
    #       $versions{ "/csf/version.txt" }         = "/var/lib/configserver/csf.txt"
    #       $versions{ "/cxs/version.txt" }         = "/var/lib/configserver/cxs.txt"
    #       $versions{ "/cmm/cmmversion.txt" }      = "/var/lib/configserver/cmm.txt"
    # #

    foreach my $version ( keys %versions )
    {
        # #
        #   Download url:
        #       eg: https://download.configserver.dev/csf/version.txt
        # #
    
        my $url = "$server$version";

        log_dbg( "[INFO]: Detected correct remote url as [ $C{bluel}\"$url\"$C{greym} ]" );
    
        # #
        #   Run if local version file does NOT exist
        #   Download new copy of file from CSF server.
        # #

        unless ( -e $versions{ $version } )
        {
            # #
            #   Clean up .error files
            # #

            if ( -e $versions{ $version }.".error" )
            {
                unlink $versions{ $version }.".error";
                log_dbg( "[INFO]: Removed previous error file: $C{bluel}$versions{ $version }.error$C{greym}" );
            }

            # #
            #   Channel › Insiders
            #   Get sponsor license key from CSF config /etc/csf/csf.conf
            # #

            if (
                defined $config_vals{SPONSOR_RELEASE_INSIDERS}
                && $config_vals{SPONSOR_RELEASE_INSIDERS} == 1
                && defined $config_vals{SPONSOR_LICENSE}
                && $config_vals{SPONSOR_LICENSE} ne ''
                && $version eq "/csf/version.txt"
            )
            {
                ( my $license = $config_vals{ SPONSOR_LICENSE } ) =~ s/([^A-Za-z0-9\-._~])/sprintf( '%%%02X', ord( $1 ) )/ge;
                $url .= "?channel=insiders&license=$license";
                log_dbg( "[PASS]: Using release channel [ $C{greenl}\"insiders\"$C{greym} ] from server [ $C{greenl}\"$url\"$C{greym} ]" );
            }

            # #
            #   Channel › Stable
            # #

            else
            {
                log_dbg( "[PASS]: Using release channel [ $C{greenl}\"stable\"$C{greym} ] from server [ $C{greenl}\"$url\"$C{greym} ]" );
            }

            # #
            #   Prepare download
            # #

            log_dbg( "[INFO]: Preparing to download remote [ $C{bluel}\"$url\"$C{greym} ] to local [ $C{bluel}\"$versions{ $version }\"$C{greym} ]" );

            # #
            #   Method: 'None'
            # #

            if ( $get_method eq "none" )
            {
                log_dbg( "[FAIL]: GET [ $C{redl}\"$get_method\"$C{greym} ] bad method; aborting process" );
                exit 0;

            }
            elsif ( $get_method eq "get" )
            {
                # #
                #   GET prints to stdout; redirect stdout -> file, stderr -> .error
                # #
            
                my @cmd     = ( split( ' ', $get_cmd ), $url );
                log_dbg( "[INFO]: Download file using [ $C{bluel}\"$get_method\"$C{greym} ] with cmd [ $C{bluel}\"$get_cmd <url>\"$C{greym} ]" );

                my $raw     = exec_noshell( $versions{ $version }, "$versions{ $version }.error", 0, @cmd );
                my $exit    = $raw == -1 ? 1 : $raw >> 8;   # Real exit code; -1 = fork failed

                log_dbg( "[INFO]: Download with [ $C{bluel}\"$get_method\"$C{greym} ] returned raw response [ $C{bluel}\"$raw\"$C{greym} ]; exit = [ $C{bluel}\"$exit\"$C{greym} ]" );

                # #
                #   Success only if exit == 0 AND file exists and has content
                # #
            
                if ( $exit == 0 && -s $versions{ $version } )
                {
                    $get_status = 0;                    # success

                    # remove stale .error if present and empty
                    if ( -e "$versions{ $version }.error" && -z "$versions{ $version }.error" )
                    {
                        unlink "$versions{ $version }.error";
                    }
                }
                else
                {
                    # #
                    #   GET returns 0                   Success
                    #   GET returns 0 + blank file      Generic failure 1
                    #   GET returns non-zero            Keep exit code (non-zero indicates failure)
                    # #
        
                    $get_status = ( $exit != 0 ) ? $exit : 1;

                    log_dbg( "[WARN]: GET [ $C{yellowl}\"$get_method\"$C{greym} ] failed or produced empty file; status set to [ $C{yellowl}\"$get_status\"$C{greym} ]" );
                }
            }

            # #
            #   Method: curl / wget
            #   
            #   These write to file when invoked with -o/-O; system() exit is reliable
            # #

            else
            {
                # #
                #   Pass url to stdin instead of command line. Ensures
                #   license is not visible to other users via 'ps' while
                #   it downloads.
                #       curl    -K -    read cfg (url = "..." ) from stdin
                #       wget    -i -    read url list from stdin
                # #

                my @cmd = ( split( ' ', $get_cmd ), $versions{ $version } );
                push @cmd, $get_method eq 'curl' ? ( '-K', '-' ) : ( '-i', '-' );
                
                log_dbg( "[INFO]: Download file using [ $C{bluel}\"$get_method\"$C{greym} ] with cmd [ $C{bluel}\"@cmd\"$C{greym} ] url [ $C{bluel}\"$url\"$C{greym} ]" );

                my $raw = -1;
                {
                    local $SIG{PIPE} = 'IGNORE';

                    if ( open( my $pipe, '|-', @cmd ) )
                    {
                        if ( $get_method eq 'curl' )
                        {
                            ( my $url_conf = $url ) =~ s/(["\\])/\\$1/g;
                            print $pipe "url = \"$url_conf\"\n";
                        }
                        else
                        {
                            print $pipe "$url\n";
                        }

                        close( $pipe );
                        $raw = $?;
                    }
                }

                my $exit    = $raw == -1 ? 1 : $raw >> 8;

                log_dbg( "[INFO]: Download with [ $C{bluel}\"$get_method\"$C{greym} ] returned raw response [ $C{bluel}\"$raw\"$C{greym} ]; exit = [ $C{bluel}\"$exit\"$C{greym} ]" );

                $get_status = $exit == 0 ? 0 : $exit;
            }

            # #
            #   Fetch Method Returns
            #   
            #   curl        0           Success 
            #               nonzero     Error           https://curl.se/libcurl/c/libcurl-errors.html
            #   
            #   wget        0           Success
            #               nonzero     Error           https://gnu.org/software/wget/manual/html_node/Exit-Status.html
            #   
            #   get         0           Success
            #               nonzero     Error
            # #

            my %STATUS_TEXT =
            (
                0 => 'Success',
                1 => 'Connection Error',
                2 => 'Timeout',
                3 => 'Invalid Response',
                4 => 'Permission Denied',
                5 => 'Unknown Error',
            );

            # #
            #   curl exit codes
            #
            #   @ref        https://curl.se/libcurl/c/libcurl-errors.html
            # #

            my %CURL_STATUS =
            (
                1   => 'Protocol not allowed; a redirect tried to leave HTTPS',
                2   => 'curl failed to start; curl may be older than 7.20.2',
                6   => 'Could not resolve host',
                7   => 'Could not connect to server',
                22  => 'Server returned an HTTP error',
                28  => 'Timed out',
                35  => 'TLS handshake failed; OpenSSL may be outdated',
                60  => 'SSL certificate could not be verified; update ca-certificates',
                77  => 'Could not read CA certificate bundle; reinstall ca-certificates',
            );

            my $status_code = $get_status;
            my $status_text = ( $get_method eq 'curl' && exists $CURL_STATUS{$status_code} )
                ? $CURL_STATUS{$status_code}
                : ( defined $STATUS_TEXT{$status_code}
                    ? $STATUS_TEXT{$status_code}
                    : 'Undefined Status' );

            log_dbg( "[INFO]: Download with [ $C{bluel}\"$get_method\"$C{greym} ] returned status [ $C{bluel}\"$status_text ($get_status)\"$C{greym} ]"  );

            if ( $get_status )
            {
                if ( $get_bin ne "" )
                {
                    my $err_msg = "[FAIL]: [ \"$get_method\" ]: $server$version - $status_text ($get_status)";
                    if ( open( my $ERROR, ">>", $versions{ $version }.".error" ) )
                    {
                        print $ERROR secret_redact( $err_msg ) . "\n";
                        close( $ERROR );
                    }

                    log_daemon( $err_msg );

                    # runs if curl/wget fail; used for logging only
                    my $retry_raw   = exec_noshell( "$versions{ $version }.error", "$versions{ $version }.error", 1, split( ' ', $get_bin ), "$server$version" );
                    my $retry_exit  = $retry_raw == -1 ? 1 : $retry_raw >> 8;

                    log_dbg( "[INFO]: Fallback [ $C{bluel}\"GET\"$C{greym} ] for [ $C{bluel}\"$server$version\"$C{greym} ] exit = [ $C{bluel}\"$retry_exit\"$C{greym} ]" );
                }
                else
                {
                    my $err_msg = "[FAIL]: [ $C{redl}\"$get_method\"$C{greym} ]: Failed to retrieve latest version from ConfigServer: $status_text ($get_status)";
                    if ( open( my $ERROR, ">>", $versions{ $version }.".error" ) )
                    {
                        print $ERROR secret_redact( $err_msg ) . "\n";
                        close( $ERROR );
                    }

                    log_daemon( $err_msg );
                }
            }
            else
            {
                log_dbg( "[PASS]: Successfully downloaded csf version from [ $C{greenl}\"$url\"$C{greym} ] to file [ $C{greenl}\"$versions{ $version }\"$C{greym} ]" );
            }

            # #
            #   Verify downloaded file has valid version
            # #

            if ( -s $versions{ $version } )        # file exists and has content
            {
                open my $fh, '<', $versions{ $version } or do
                {
                    log_dbg( "[FAIL]: Cannot open [ $C{redl}\"$versions{ $version }\" $C{greym} ] for reading: [ $C{redl}\"$!\" $C{greym} ]" );
                    next;
                };

                my $line = <$fh>;                  # read first line
                chomp $line;
                close $fh;

                # regex: one or more digits, followed by 1-3 groups of .digits
                if ( $line =~ /^\d+(\.\d+){0,3}$/ )
                {
                    log_dbg( "[PASS]: File [ $C{greenl}\"$versions{ $version }\" $C{greym} ] contains valid version: [ $C{greenl}\"$line\" $C{greym} ]" );
                    $get_status = 0;                # mark as passed
                }
                else
                {
                    log_dbg( "[WARN]: File [ $C{yellowl}\"$versions{ $version }\" $C{greym} ] does NOT contain a valid version: [ $C{yellowl}\"$line\" $C{greym} ]" );
                    $get_status = 1;                # mark as failed
                }
            }
            else
            {
                log_dbg( "[FAIL]: File [ $C{redl}\"$versions{ $version }\" $C{greym} ] is empty or missing" );
                $get_status = 1;
            }

            # #
            #   Version Check (Optional)
            #   
            #   After newest remote version of CSF downloaded, place
            #   version number in:
            #       /var/lib/configserver/csf.txt
            #   
            #   Grab version of CSF installed on user's system:
            #       /etc/csf/version.txt
            #   
            #   Compare both files, return if an update available.
            # #

            my $file_ver_current    = "${version_file}";            # /etc/csf/version.txt
            my $file_ver_remote     = $versions{ $version };        # /var/lib/configserver/csf.txt

            if ( $version ne "/csf/version.txt" )
            {
                # only csf has local version file to compare against
            }
            elsif ( $get_status != 0 )
            {
                log_dbg( "[WARN]: Skipping version compare; no valid version downloaded for [ $C{yellowl}\"$version\"$C{greym} ]" );
            }
            elsif ( -r $file_ver_current )
            {
                log_dbg( "[INFO]: File [ $C{bluel}\"$file_ver_current\"$C{greym} ] is readable" );

                my ( $ver_current, $ver_remote ) = eval { ( version_read( $file_ver_current ), version_read( $file_ver_remote ) ) };

                if ( !defined( $ver_remote ) )
                {
                    log_dbg( "[FAIL]: Could not read versions to compare: [ $C{redl}\"$@\"$C{greym} ]" );
                }
                elsif ( version_is_newer( $ver_remote, $ver_current ) )
                {
                    log_dbg( "[PASS]: Update available! Current Version [ $C{greenl}\"$ver_current\"$C{greym} ] | Newest Version [ $C{greenl}\"$ver_remote\"$C{greym} ]" );
                }
                else
                {
                    log_dbg( "[INFO]: No update available. Current Version [ $C{bluel}\"$ver_current\"$C{greym} ] | Newest Version [ $C{bluel}\"$ver_remote\"$C{greym} ]" );
                }
            }
            else
            {
                log_dbg( "[FAIL]: Version file $C{redl}${file_ver_current}$C{greym} not readable. Skipping initial version check." );
            }

            # #
            #   Response
            #   
            #   If running from external script (eg: bash); status
            #   will return if job was successful or not.
            #   
            #   @return         0   success
            #                   1   failure
            # #

            if ( $FLAG_RETRESP )
            {
                if ( $get_status == 0 )
                {
                    log_dbg( "[PASS]: Job has completed $C{greenl}successfully$C{greym}. File [ $C{greenl}\"$versions{ $version }\" $C{greym} ] contains good data." );
                    exit 0;     # success
                }
                else
                {
                    log_dbg( "[FAIL]: Job has $C{redl}failed$C{greym} to fetch version from CSF network. Try running script again." );
                    exit 1;     # failure
                }
            }
        }
    }
}
