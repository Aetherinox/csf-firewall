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
#   @updated            12.18.2026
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

package ConfigServer::Packages;

# #
#   Declare › Use
# #

use strict;
use warnings;
use lib '/usr/local/csf/lib';
use ConfigServer::Config ( );

# #
#   Declare › Version
# #

our $VERSION 	= '16.03';

# #
#   Declare › Config
# #

my $config      = ConfigServer::Config->loadconfig( );
my %config      = $config->config( );

# #
#   Which
#   
#   Attempt to locate pkg binary on a syste, similar to unix 'which' command.
#   
#   If absolute or relative path provided (has '/'), check if file exists and
#   executable.
#   
#   As an alt, it searches the dirs listed in $ENV{PATH}. On Linux, PATH
#   entries separated by ':', also accept ';'.
#   
#   In CSF, $PATH could be empty or stripped. If so, specify a set of common
#   sys dirs which are used as a fallback.
#   
#   Return full path to exec / bin if found, or undef.
#   
#   @usage      my $found = _which( '/usr/bin/apt' )
#   
#   @param      bin         str                     path to binary
#   @return                 str                     full path to binary if found, otherwise undef
# #

sub _which
{
    my ( $bin ) = @_;

    return undef
        if !defined $bin || $bin eq "";

    if ( $bin =~ m{/} )
    {
        return -x $bin ? $bin : undef;
    }

    my @dirs;
    my $path = defined( $ENV{PATH} ) ? $ENV{PATH} : "";

    if ( $path ne "" )
    {
        # env var uses ':', but allow ';'
        @dirs = grep { defined && $_ ne "" } split( /[:;]/, $path );
    }

    # #
    #   Fallback for daemon/web with stripped PATH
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
        return $full
            if -x $full;
    }

    return undef;
}

# #
#   Get Command
#   
#   Determine which pkg manager is available on server. Builds full
#   install command for each pkg.
#   
#   Find pkg manager bins using $PATH.
#   
#   Supports key 'all', uses same pkg name for all managers.
#   
#   If pkg name different for each manager, specify each key for the
#   pkg manager's pkg name individually.
#
#   Optional keys:
#       custom      str         cmd shown on every sys, no detection
#                   hashref     cmd per pkg manager; used when that
#                               manager detected:
#                                   eg: { dnf => "dnf ..." }
#       fallback    str         cmd if no pkg manager matched
#                                   eg: "cpan LWP::Protocol::https"
#       prefer      str|arr     pkg manager to try first, in this order; the
#                               rest show normal order
#                                   eg: prefer => [ 'cpanm', 'cpan' ]
#   
#   Perl module installers 'cpanm' and 'cpan' supported; only when their key
#   is given. 'all' does not apply to these.
#   
#   @usage      my $cmd = getcommand( all => "openssl" );
#               my $cmd = getcommand( apt => "openssl", pacman => "openssl" );
#               my $cmd = getcommand( dnf => "perl-Pkgname", fallback => "cpan Pkgname" );
#               my $cmd = getcommand( custom => { dnf => "dnf --enablerepo=crb install perl-pkgname" } );
#   
#   @param      bin         hashref         keys:   pkg manager
#                                           value:  pkg name to install
#   @return                 str|undef       path to binary
#                                               str             bin found
#                                               undef           no pkg
# #

sub getcommand
{
    my %pkg_hash    = @_;

    my $all         = delete $pkg_hash{all};
    my $custom      = delete $pkg_hash{custom};
    my $fallback    = delete $pkg_hash{fallback};
    my $prefer      = delete $pkg_hash{prefer};

    # #
    #   Custom › string; same command on every system
    # #

    if ( defined $custom and !ref( $custom ) and $custom ne "" )
    {
        return wantarray ? ( "custom", "", $custom ) : $custom;
    }

    my %custom_mgr  = ref( $custom ) eq "HASH" ? %{ $custom } : ( );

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

        # #
        #   Perl module installers; only used if their key is provided.
        #   'all' does not apply to these (a sys pkg name is NOT a perl
        #   module name).
        # #

        {
            name    => "cpanm",
            detect  => [ "/usr/local/bin/cpanm", "/usr/bin/cpanm", "cpanm" ],
            build   => sub { my ( $cmd, $pkg ) = @_; return "$cmd $pkg"; },
            noall   => 1,
        },
        {
            name    => "cpan",
            detect  => [ "/usr/bin/cpan", "/usr/local/bin/cpan", "cpan" ],
            build   => sub { my ( $cmd, $pkg ) = @_; return "$cmd $pkg"; },
            noall   => 1,
        },
    );

    # #
    #   Prefer these first in the order given. Remaining keep their
    #   normal order after.
    #
    #   eg:     prefer => [ 'cpanm', 'cpan' ]
    #           prefer => 'cpan'
    # #

    my @prefer = ref( $prefer ) eq "ARRAY" ? @{ $prefer }
               : ( defined $prefer and $prefer ne "" ) ? ( $prefer )
               : ( );

    if ( @prefer )
    {
        my %rank;
        @rank{ @prefer } = ( 0 .. $#prefer );

        my $i = 0;
        my %pos = map { $_->{name} => $i++ } @managers;

        @managers = sort {
            ( exists $rank{ $a->{name} } ? $rank{ $a->{name} } : @prefer + $pos{ $a->{name} } )
                <=>
            ( exists $rank{ $b->{name} } ? $rank{ $b->{name} } : @prefer + $pos{ $b->{name} } )
        } @managers;
    }

    foreach my $manager ( @managers )
    {
        my $pkg     = ( defined( $all ) and !$manager->{noall} ) ? $all : $pkg_hash{ $manager->{name} };
        my $over    = $custom_mgr{ $manager->{name} };
        $pkg        = "" if !defined $pkg;

        next
            if $pkg eq "" and ( !defined $over or $over eq "" );

        my $cmd;
        my $cmd_path;
        foreach my $cmd_name ( @{ $manager->{detect} } )
        {
            if ( my $found = _which( $cmd_name ) )
            {
                $cmd_path   = $found;       # eg: /usr/bin/apt
                $cmd        = $cmd_path;    # full path
                $cmd        =~ s{.*/}{};    # 'apt', 'apt-get', 'dnf'

                last;
            }
        }

        next
            if !$cmd;

        my $install = ( defined $over and $over ne "" )
            ? $over
            : $manager->{build}->( $cmd, $pkg );

        return wantarray ? ( $manager->{name}, $pkg, $install ) : $install;
    }

    if ( defined $fallback and $fallback ne "" )
    {
        return wantarray ? ( "fallback", "", $fallback ) : $fallback;
    }

    return wantarray ? ( "Unknown", "Unknown", "Unknown" ) : "Unknown";
}

# #
#   Has Module
#   
#   Check if perl module is installed and can load without issues/err.
#   Loading it also catches missing dependencies.
#       eg:     LWP::Protocol::https [without] IO::Socket::SSL
#   
#   Results cached
#
#   @usage      if ( !hasmodule( 'LWP::Protocol::https' ) ) { ... }
#
#   @param      module      str             perl module name
#   @return                 int             1 installed, 0 missing or invalid name
# #

my %modcache;

sub hasmodule
{
    my ( $module ) = @_;

    return 0
        if !defined $module or $module !~ /^\w+(?:::\w+)*$/;

    return $modcache{$module}
        if exists $modcache{$module};

    ( my $file = "$module.pm" ) =~ s{::}{/}g;

    my $ok = eval
    {
        local $SIG{__DIE__};
        local $SIG{__WARN__} = sub { };
        require $file;
        1;
    } ? 1 : 0;

    $modcache{$module} = $ok;
    return $ok;
}

# #
#   Has Bin
#
#   Check if program exists and executable
#
#   @usage      my $path = hasbin( 'curl' );
#
#   @param      bin         str             name or full path of program
#   @return                 str|undef       full path if found, or undef
# #

sub hasbin
{
    my ( $bin ) = @_;
    return _which( $bin );
}

# #
#   Check Package
#   
#   See if a perl module or app is installed. If missing, return the
#   cmd that the user should run to install it, which is built by
#   sub { getcommand() }.
#   
#   Pass one:
#       module      str         perl module to check        eg: LWP::Protocol::https
#       bin         str         program to check            eg: curl
#
#   All other keys passed to getcommand() (unchanged):
#       all, apt, dnf, yum, pacman, apk, zypper, proteus, csfpkg,
#       cpanm, cpan, custom, fallback, prefer
#
#   @usage      my ( $ok, $install ) = checkpackage(
#                   module      => 'LWP::Protocol::https',
#                   apt         => 'liblwp-protocol-https-perl',
#                   dnf         => 'perl-LWP-Protocol-https',
#                   fallback    => 'cpan LWP::Protocol::https',
#               );
#
#               if ( !$ok ) { print "Install it with: $install\n" }
#
#   @return                 list            ( 1, undef, $name )     installed
#                                           ( 0, $install, $name )  missing
#                           scalar          undef when installed, or $install
# #

sub checkpackage
{
    my %args        = @_;
    my $module      = delete $args{module};
    my $bin         = delete $args{bin};
    my $name        = defined $module ? $module : $bin;

    my $ok = defined $module ? hasmodule( $module )
           : defined $bin ? ( hasbin( $bin ) ? 1 : 0 )
           : 0;

    if ( $ok )
    {
        return wantarray ? ( 1, undef, $name ) : undef;
    }

    my $install = scalar getcommand( %args );
    return wantarray ? ( 0, $install, $name ) : $install;
}

1;