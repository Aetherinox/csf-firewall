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
#   @updated            12.05.2026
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
package ConfigServer::Packages;

use strict;
use warnings;
use lib '/usr/local/csf/lib';
use Fcntl qw(:DEFAULT :flock);
use Carp;
use ConfigServer::Config;

# #
#   Packages.pm › Declare › Version
# #

our $VERSION 	= '16.00';

# #
#   Packages.pm › Declare › Config
# #

my $config      = ConfigServer::Config->loadconfig();
my %config      = $config_obj->config();

# #
#	Packages.pm › Which
#   
#   Attempt to locate package binary on a system, similar to the Unix `which` command.
#   
#   If an absolute or relative path is provided (contains '/'), it checks if
#   that file exists and is executable.
#   
#   Alternatively, it searches the dirs listed in $ENV{PATH}. On Linux, PATH
#   entries are separated by ':'; we also accept ';'.
#   
#   In CSF (or other daemons), $PATH may be empty or stripped for
#   security reasons. If so, we specify a set of common system dirs which are
#   used as a fallback.
#   
#   Returns the full path to the executable if found, otherwise undef.
#   
#   @usage      my $found = _which( '/usr/bin/apt' )
#   
#   @param      bin         str                     path to binary
#   @return                 str                     full path to binary if found, otherwise undef
# #

sub _which
{
    my ( $bin ) = @_;
    return undef if !defined $bin || $bin eq "";

    # #
    #   Absolute/relative path provided
    # #

    if ( $bin =~ m{/} )
    {
        return -x $bin ? $bin : undef;
    }

    my @dirs;
    my $path    = $ENV{PATH} // "";

    if ( $path ne "" )
    {
        # #
        #   Env variable Linux typically uses ':', but be tolerant of ';'
        # #
    
        @dirs = grep { defined && $_ ne "" } split( /[:;]/, $path );
    }

    # #
    #   Fallback for daemon/web contexts with a stripped PATH
    # #

    push @dirs, qw(
        /usr/local/sbin
        /usr/local/bin
        /usr/sbin
        /usr/bin
        /sbin
        /bin
    ) if !@dirs;

    foreach my $dir ( @dirs )
    {
        my $full = "$dir/$bin";
        return $full if -x $full;
    }

    return undef;
}

# #
#   Packages.pm › Get Command
#   
#   Determines which package manager is available on the system;
#   builds a full install command for a given package.
#   
#   Look for package manager binaries using $PATH.
#   
#   Supports key `all`, which sets the same package name for all
#   package managers.
#   
#   If package name is different for each package manager, must
#   specify each key for the package manager's package name 
#   individually.
#   
#   @usage      my $cmd = getcommand( all => "openssl" );
#               my $cmd = getcommand( apt => "openssl", pacman => "openssl" );
#   
#   @param      bin         hashref         keys:   package manager
#                                           value:  package name to install
#   @return                 str             full path to binary if found, otherwise undef
# #

sub getcommand
{
    my %pkg_hash    = @_;

    # #
    #   foreach my $key ( keys %pkg_hash )
    #   {
    #       print "$key => $pkg_hash{$key}\n";
    #   }
    # #

    my $all     = delete $pkg_hash{all};

    # #
    #   Package Managers
    # #

    my @managers = (
        {
            name    => "apt",
            detect  => [ "/usr/bin/apt", "/usr/bin/apt-get", "apt", "apt-get" ],
            build   => sub { my ( $cmd, $pkg ) = @_; return "$cmd install $pkg"; },
        },
        {
            name    => "dnf",
            detect  => [ "/usr/bin/dnf", "/bin/dnf", "dnf" ],
            build   => sub { my ( $cmd, $pkg ) = @_; return "$cmd install $pkg"; },
        },
        {
            name    => "yum",
            detect  => [ "/usr/bin/yum", "/bin/yum", "yum" ],
            build   => sub { my ( $cmd, $pkg ) = @_; return "$cmd install $pkg"; },
        },
        {
            name    => "pacman",
            detect  => [ "/usr/bin/pacman", "/bin/pacman", "pacman" ],
            build   => sub { my ( $cmd, $pkg ) = @_; return "$cmd -S $pkg"; },
        },
        {
            name    => "apk",
            detect  => [ "/sbin/apk", "/usr/sbin/apk", "/usr/bin/apk", "apk" ],
            build   => sub { my ( $cmd, $pkg ) = @_; return "$cmd add $pkg"; },
        },
        {
            name    => "zypper",
            detect  => [ "/usr/bin/zypper", "/bin/zypper", "zypper" ],
            build   => sub { my ( $cmd, $pkg ) = @_; return "$cmd install $pkg"; },
        },
        {
            name    => "proteus",
            detect  => [ "/usr/bin/proteus", "/bin/proteus", "proteus" ],
            build   => sub { my ( $cmd, $pkg ) = @_; return "$cmd install $pkg"; },
        },
        {
            name    => "csfpkg",
            detect  => [ "/usr/bin/csfpkg", "/bin/csfpkg", "csfpkg" ],
            build   => sub { my ( $cmd, $pkg ) = @_; return "$cmd install $pkg"; },
        },
    );

    # #
    #   Iterate package managers; find cmd path / cmd
    # #

    foreach my $manager ( @managers )
    {
        my $pkg = defined( $all ) ? $all : $pkg_hash{ $manager->{name} };

        next
            if !defined $pkg || $pkg eq "";

        my $cmd;
        my $cmd_path;
        foreach my $cmd_name ( @{ $manager->{detect} } )
        {
            if ( my $found = _which( $cmd_name ) )
            {
                # #
                #   Use the manager (apt vs apt-get) that was found
                # #
    
                $cmd_path   = $found;           # e.g. /usr/bin/apt
                $cmd        = $cmd_path;        # start with full path
                $cmd        =~ s{.*/}{};        # becomes: apt (or apt-get, dnf, etc.)

                last;
            }
        }

        next
            if !$cmd;

        my $install = $manager->{build}->( $cmd, $pkg );
        return wantarray ? ( $manager->{name}, $pkg, $install ) : $install;
    }

    return wantarray ? ( "Unknown", "Unknown", "Unknown" ) : "Unknown";
}