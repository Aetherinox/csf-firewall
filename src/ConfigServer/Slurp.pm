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
#   @updated            12.17.2026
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

package ConfigServer::Slurp;

# #
#   Declare › Use
# #

use strict;
use lib '/usr/local/csf/lib';
use Fcntl ( );
use Carp ( );

# #
#	Declare › Version
# #

our $VERSION    = '16.02';

# #
#	Declare › Export
# #

use Exporter    qw(import);
our @ISA         = qw(Exporter);
our @EXPORT_OK   = qw(slurp);

our $slurpreg = qr/(?>\x0D\x0A?|[\x0A-\x0C\x85\x{2028}\x{2029}])/;
our $cleanreg = qr/(\r)|(\n)|(^\s+)|(\s+$)/;

sub slurp
{
    my ( $file ) = @_;

    if ( -e $file )
    {
        sysopen( my $FILE, $file, Fcntl::O_RDONLY( ) ) or Carp::carp(
            "*Error* Unable to open [ $file ]: $!"
        );
        flock( $FILE, Fcntl::LOCK_SH( ) ) or Carp::carp(
            "*Error* Unable to lock [ $file ]: $!"
        );

        my $text = do
        {
            local $/;
            <$FILE>;
        };
    
        close( $FILE );

        return split( /$slurpreg/, $text );
    }
    else
    {
        Carp::carp( "*Error* File does not exist: [ $file ]" );
    }

    return;
}

sub slurpreg
{
    return $slurpreg;
}

sub cleanreg
{
    return $cleanreg;
}

1;