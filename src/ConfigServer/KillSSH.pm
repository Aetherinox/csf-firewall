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
#   @updated            12.06.2026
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
package ConfigServer::KillSSH;

use strict;
use lib '/usr/local/csf/lib';
use Fcntl qw(:DEFAULT :flock);
use ConfigServer::Logger;
use ConfigServer::CheckIP ();
use ConfigServer::GetIPs ();

use Exporter qw(import);
our $VERSION     = 1.00;
our @ISA         = qw(Exporter);
our @EXPORT_OK   = qw();

# #
#   KillSSH › Find Inodes
#   
#   Return socket inodes of connections from $ip to one of the
#   local $ports, read from /proc/net/tcp and /proc/net/tcp6.
#   
#   This sub is just the original sub { find } split.
#   
#   @params     ip              str             IP addr to find
#               ports           str             Comma separated local ports
#               files           list            (Optional) Files to read;
#                                                   default /proc/net/tcp, tcp6
#   @return     inodes          hashref         { inode => 1 }
# #

sub find_inodes
{
    my ( $ip, $ports, @files ) = @_;

    my %inodes;

    return \%inodes
        if !defined( $ip ) or $ip eq "" or !defined( $ports ) or $ports eq "";

    my $norm = ConfigServer::CheckIP::addr_normalize( $ip );    # turn ::ffff:192.0.2.1 => 192.0.2.1
    my $hex  = ConfigServer::GetIPs::ip2hex( $norm );

    return \%inodes
        if !defined( $hex );

    my %want = ( uc( $hex ) => 1 );
    if ( length( $hex ) == 8 )
    {
        my $mapped = ConfigServer::GetIPs::ip2hex( "::ffff:$norm" );
        $want{ uc( $mapped ) } = 1
            if defined( $mapped );
    }

    my %want_port;
    foreach my $port ( split( /\,/, $ports ) )
    {
        $want_port{ $1 + 0 } = 1
            if $port =~ /^\s*(\d+)\s*$/;
    }

    return \%inodes
        if !%want_port;

    my $skip_sip = uc( ConfigServer::GetIPs::ip2hex( '0.0.0.1' ) );

    @files = ( "/proc/net/tcp", "/proc/net/tcp6" )
        if !@files;

    foreach my $file ( @files )
    {
        open ( my $IN, "<", $file ) or next;
        flock ( $IN, LOCK_SH );
        while ( <$IN> )
        {
            my @rec = split( );
            next
                if $rec[ 9 ] =~ /uid/;

            my ( $sip, $sport ) = split( /:/, $rec[ 1 ] );
            next
                if !defined( $sport ) or !$want_port{ hex( $sport ) };

            my ( $dip ) = split( /:/, $rec[ 2 ] );
            next
                if !defined( $dip ) or !$want{ uc( $dip ) };

            next
                if !defined( $sip ) or uc( $sip ) eq $skip_sip;

            $inodes{ $rec[ 9 ] } = 1;
        }
        close ( $IN );
    }

    return \%inodes;
}

sub find
{
	my $ip = shift;
	my $ports = shift;

	if ($ports eq "" or $ip eq "") {return}

	my %inodes = %{ find_inodes( $ip, $ports ) };

    # #
    #   Nothing to kill; skip the walk over every fd of every process.
    # #

    return
        if !%inodes;
	opendir (my $PROCDIR, "/proc");
	while (my $pid = readdir($PROCDIR)) {
		if ($pid !~ /^\d+$/) {next}
		opendir (DIR, "/proc/$pid/fd") or next;
		while (my $file = readdir (DIR)) {
			if ($file =~ /^\./) {next}
			my $fd = readlink("/proc/$pid/fd/$file");
			if ($fd =~ /^socket:\[?([0-9]+)\]?$/) {
				if ($inodes{$1} and readlink("/proc/$pid/exe") =~ /sshd/) {
					kill (9,$pid);
					ConfigServer::Logger::logfile("*PT_SSHDKILL*: Process PID:[$pid] killed for blocked IP:[$ip]");
				}
			}
		}
		closedir (DIR);
	}
	closedir ($PROCDIR);
	return;
}

1;