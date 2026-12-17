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
#   @updated            02.12.2026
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

package ConfigServer::Service;

# #
#   Declare › Use
# #

use strict;
use lib '/usr/local/csf/lib';
use IPC::Open3 ( );
use Fcntl ( );
use ConfigServer::Config ( );

# #
#   Declare › Version
# #

our $VERSION 	= "16.02";

# #
#   Declare › Config
# #

my $config = ConfigServer::Config->loadconfig( );
my %config = $config->config( );

open ( my $IN, "<", "/proc/1/comm" );
flock ( $IN, Fcntl::LOCK_SH( ) );
my $sysinit = <$IN>;
close ( $IN );
chomp $sysinit;
if ( $sysinit ne "systemd" )
{
    $sysinit = "init"
}

sub type
{
    return $sysinit;
}

sub startlfd
{
    if ( $sysinit eq "systemd" )
    {
        &printcmd( $config{SYSTEMCTL}, "start", "lfd.service" );
        &printcmd( $config{SYSTEMCTL}, "status", "lfd.service" );
    }
    else
    {
        &printcmd( "/etc/init.d/lfd","start" );
    }

    return;
}

sub stoplfd
{
    if ( $sysinit eq "systemd" )
    {
        &printcmd( $config{SYSTEMCTL}, "stop", "lfd.service" );
    }
    else
    {
        &printcmd( "/etc/init.d/lfd", "stop" );
    }

    return;
}

sub restartlfd
{
    if ( $sysinit eq "systemd" )
    {
        &printcmd( $config{SYSTEMCTL}, "restart", "lfd.service" );
        &printcmd( $config{SYSTEMCTL}, "status", "lfd.service" );
    }
    else
    {
        &printcmd( "/etc/init.d/lfd","restart" );
    }

    return;
}

sub statuslfd
{
    if ( $sysinit eq "systemd" )
    {
        &printcmd( $config{SYSTEMCTL},"status","lfd.service" );
    }
    else
    {
        &printcmd( "/etc/init.d/lfd","status" );
    }

    return 0
}

sub printcmd
{
    my @command = @_;

    if ( $config{DIRECTADMIN} )
    {
        my $doublepid = fork;
        if ( $doublepid == 0 )
        {
            my ( $childin, $childout );
            my $pid = IPC::Open3::open3( $childin, $childout, $childout, @command );

            while (<$childout>)
            {
                print $_;
            }

            waitpid ( $pid, 0 );
            exit;
        }

        waitpid ( $doublepid, 0 );

    }
    else
    {
        my ( $childin, $childout );
        my $pid = IPC::Open3::open3( $childin, $childout, $childout, @command );
        while ( <$childout> )
        {
            print $_;
        }

        waitpid ( $pid, 0 );
    }

    return;
}

1;