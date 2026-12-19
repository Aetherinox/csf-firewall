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

package ConfigServer::GetEthDev;

# #
#   Declare › Use
# #

use strict;
use lib '/usr/local/csf/lib';
use Fcntl ( );
use IPC::Open3 ( );
use POSIX ( );
use ConfigServer::Config ( );
use ConfigServer::CheckIP ( );

# #
#   Declare › Version
# #

our $VERSION 	= "16.02";

my ( %ifaces, %ipv4, %ipv6, %brd );

sub new
{
    my ( $class )   = @_;
    my $self        = {};

    bless $self,$class;

    my $status;
    my $config      = ConfigServer::Config->loadconfig( );
    my %config      = $config->config( );
    my $ipv4reg     = $config->ipv4reg;
    my $ipv6reg     = $config->ipv6reg;

    # #
    #   Start scan empty. Hashes are shared by the entire module, 
    #   without clearing. 
    #   
    #   Interface or IP that is removed from the server, stays in the
    #   results of every later call to new() until lfd restarts.
    # #

    ( %ifaces, %ipv4, %ipv6, %brd ) = ( );

    $brd{"255.255.255.255"} = 1;

    POSIX::setlocale( POSIX::LC_ALL( ), "POSIX" );

    # #
    #   Validate exec bin
    #   
    #   A path that exists but can't be ran (no exec bit), can make
    #   open3() / lfd crash / die.
    # #

    if ( _bin_exists( $config{IP} ) )
    {
        my ( $childin, $childout );
        my $pid         = IPC::Open3::open3( $childin, $childout, $childout, $config{IP}, "-oneline", "addr" );
        my @ifconfig    = <$childout>;

        waitpid ( $pid, 0 );
        chomp @ifconfig;

        foreach my $line ( @ifconfig )
        {
            if ($line =~ /^\d+:\s+([\w\.\-]+)/ )
            {
                $ifaces{$1} = 1;
            }

            if ( $line =~ /inet.*?($ipv4reg)/ )
            {
                my ( $ip, undef ) = split( /\//, $1 );
                if ( ConfigServer::CheckIP::checkip( \$ip ) )
                {
                    $ipv4{$ip} = 1;
                }
            }

            if ( $line =~ /brd\s+($ipv4reg)/ )
            {
                my ( $ip, undef ) = split( /\//, $1 );
                if ( ConfigServer::CheckIP::checkip( \$ip ) )
                {
                    $brd{$ip} = 1;
                }
            }

            if ( $line =~ /inet6.*?($ipv6reg)/ )
            {
                my ( $ip, undef ) = split( /\//, $1 );
                $ip .= "/128";
                if ( ConfigServer::CheckIP::checkip( \$ip ) )
                {
                    $ipv6{$ip} = 1;
                }
            }
        }

        $status = 0;
    }
    elsif ( _bin_exists( $config{IFCONFIG} ) )
    {
        my ( $childin, $childout );
        my $pid         = IPC::Open3::open3( $childin, $childout, $childout, $config{IFCONFIG} );
        my @ifconfig    = <$childout>;

        waitpid ( $pid, 0 );
        chomp @ifconfig;

        foreach my $line ( @ifconfig )
        {
            if ( $line =~ /^([\w\.\-]+)/ )
            {
                $ifaces{$1} = 1;
            }

            if ( $line =~ /inet.*?($ipv4reg)/ )
            {
                my ( $ip, undef ) = split( /\//, $1 );
                if ( ConfigServer::CheckIP::checkip( \$ip ) )
                {
                    $ipv4{$ip} = 1;
                }
            }
        
            if ( $line =~ /Bcast:($ipv4reg)/ )
            {
                my ( $ip, undef ) = split( /\//, $1 );
                if ( ConfigServer::CheckIP::checkip( \$ip ) )
                {
                    $brd{$ip} = 1;
                }
            }
        
            if ( $line =~ /inet6.*?($ipv6reg)/ )
            {
                my ( $ip, undef ) = split( /\//, $1 );
                $ip .= "/128";
                if ( ConfigServer::CheckIP::checkip( \$ip ) )
                {
                    $ipv6{$ip} = 1;
                }
            }
        }
        $status = 0;
    }
    else
    {
        $status = 1;
    }

    if ( -e "/var/cpanel/cpnat" )
    {
        open ( my $NAT, "<", "/var/cpanel/cpnat" );
        flock ( $NAT, Fcntl::LOCK_SH( ) );
        while ( my $line = <$NAT> )
        {
            chomp $line;
            if ( $line =~ /^(\#|\n|\r)/ )
            {
                next;
            }

            my ( $internal, $external ) = split( /\s+/, $line );
            if ( ConfigServer::CheckIP::checkip( \$internal ) and ConfigServer::CheckIP::checkip( \$external ) )
            {
                $ipv4{$external} = 1;
            }
        }
        close ( $NAT );
    }
    
    # #
    #   Keep this scan's results on the object, so an object a caller
    #   holds on to is not changed by a later new( ) elsewhere.
    # #

    $self->{status} = $status;
    $self->{ifaces} = { %ifaces };
    $self->{ipv4}   = { %ipv4 };
    $self->{ipv6}   = { %ipv6 };
    $self->{brd}    = { %brd };

    return $self;
}

# #
#   Verify Bin Exists / Is Executable
#   
#   Make sure binary path from csf.conf exists, and is executable, before
#   running the bin, otherwise it can crash lfd.
#   
#   @usage      if ( _is_exec( $config{IP} ) ) { ... }
#   
#   @param      path        str             path to bin
#   @return                 int             0           Not executable
#                                           1           executable file
# #

sub _bin_exists
{
    my ( $path ) = @_;

    return 0
        if !defined $path or $path eq "";

    return ( -f $path and -x _ ) ? 1 : 0;
}

# #
#   Results
#   
#   Return results of a scan. 
#   If called without an obj, return results of latest scan.
#   
#   @usage      my $ethdev  = ConfigServer::GetEthDev->new( );
#               my %ipv4    = $ethdev->ipv4;
#   
#   @return                 hash            key: [interface/ip], value: 1
# #

sub ifaces
{
    my ( $self ) = @_;
    return ( ref $self and $self->{ifaces} ) ? %{ $self->{ifaces} } : %ifaces;
}

sub ipv4
{
    my ( $self ) = @_;
    return ( ref $self and $self->{ipv4} ) ? %{ $self->{ipv4} } : %ipv4;
}

sub ipv6
{
    my ( $self ) = @_;
    return ( ref $self and $self->{ipv6} ) ? %{ $self->{ipv6} } : %ipv6;
}

sub brd
{
    my ( $self ) = @_;
    return ( ref $self and $self->{brd} ) ? %{ $self->{brd} } : %brd;
}

1;