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
#   @updated            03.05.2026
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

package ConfigServer::Sanity;

# #
#   Declare › Use
# #

use strict;
use lib '/usr/local/csf/lib';
use Fcntl ( );
use Carp ( );
use ConfigServer::Config ( );

# #
#   Declare › Version
# #

our $VERSION 	= "16.02";

# #
#   Declare › Config
# #

my $config  = ConfigServer::Config->loadconfig();
my %config  = $config->config();

# #
#   Declare › Generic
# #

my %sanity_cur;
my %sanity_def;
my $sanity_file = "/usr/local/csf/lib/sanity.txt";

# #
#   Open /etc/csf/sanity.txt
# #

{
    open( my $IN, '<', $sanity_file )
        or Carp::croak( "Cannot open $sanity_file: $!" );

    flock( $IN, Fcntl::LOCK_SH( ) );
    chomp( my @data = <$IN> );
    close $IN;

    for my $line ( @data )
    {
        $line =~ s/\r\z//;

        next
            if $line !~ /\S/;

        my ( $name, $value, $def )  = split /=/, $line, 3;
        $sanity_cur{$name}          = $value;
        $sanity_def{$name}          = $def;
    }
}

# #
#   Remove DENY_IP_LIMIT if IPSET enabled
# #

if ( $config{LF_IPSET} )
{
    delete $sanity_cur{"DENY_IP_LIMIT"};
    delete $sanity_def{"DENY_IP_LIMIT"};
}

# #
#   Sanity
# #

sub sanity
{
    my ( $ident, $value ) = @_;

    my $insane  = 0;
    my $range;
    $ident      = ''
        if !defined $ident;
    $ident      =~ s/\s//g;
    $value      = ''
        if !defined $value;
    $value      =~ s/\s//g;

    if ( defined $sanity_cur{$ident} )
    {
        $insane = 1;
        foreach my $check ( split( /\|/, $sanity_cur{$ident} ) )
        {
            my ( $from, $to ) = $check =~ /\A(\d+)-(\d+)\z/;

            if ( defined $from )
            {
                if ( $value =~ /\A\d+\z/ and $value >= $from and $value <= $to )
                {
                    $insane = 0
                }
            }
            elsif ( $value eq $check )
            {
                $insane = 0
            }
        }

        ( $range = $sanity_cur{$ident} ) =~ s/\|/ or /g;
    }

    return ( $insane, $range, $sanity_def{$ident} );
}

1;