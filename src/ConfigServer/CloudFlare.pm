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
# no critic (RequireUseWarnings, ProhibitExplicitReturnUndef, ProhibitMixedBooleanOperators, RequireBriefOpen)
# start main
package ConfigServer::CloudFlare;

use strict;
use lib '/usr/local/csf/lib';
use Carp;
use Fcntl qw(:DEFAULT :flock);
use JSON::Tiny();
use LWP::UserAgent;
use Time::Local();
use ConfigServer::Config;
use ConfigServer::Slurp ( );
use ConfigServer::Logger ( );
use ConfigServer::Packages ( );
use ConfigServer::Colors ( );

use Exporter qw(import);
our $VERSION     = 1.00;
our @ISA         = qw(Exporter);
our @EXPORT_OK   = qw();

my $config      = ConfigServer::Config->loadconfig( );
my %config      = $config->config( );

my $slurpreg    = ConfigServer::Slurp->slurpreg;
my $cleanreg    = ConfigServer::Slurp->cleanreg;

# #
#	Declare › Colors
# #

my %C = %{ ConfigServer::Colors::colors( ) };

# #
#   Cloudflare › Error
#   
#   Errors from the last CF call. Allow csf to print them in terminal.
#   LFD ignores these; they are still written to the log as before.
# #

our @errors;

sub errors
{
    my @list    = @errors;
    @errors     = ();

    return @list;
}

# #
#   Cloudflare › Error › Action
#   
#   When user runs console command, make sure we tell them if any
#   issues occured, and also add to lfd.log.
# #

sub cf_err_action
{
    my ( $level, $msg ) = @_;
    $msg =~ s/^CloudFlare:\s*//;
    ConfigServer::Logger::logfile( "normal", $level, "CloudFlare: $msg" );
    push @errors, $msg;

    return;
}

my %args;
$args{"content-type"} = "application/json";

if ($config{DEBUG} >= 2) {
    require Data::Dumper;
    import Data::Dumper;
}

if (-e "/usr/local/cpanel/version") {
    require YAML::Tiny;
}

sub action
{
    my $action      = shift;
    my $ip          = shift;
    my $mode        = shift;
    my $id          = shift;
    my $domainlist  = shift;
    my $allowany    = shift;

    my $status;
    my $return;

    @errors = ();

    if ( $config{DEBUG} == 1 )
    {
        ConfigServer::Logger::logfile("Debug: CloudFlare - [$action] [$ip] [$mode] [$id] [$domainlist] [$allowany]")
    }

    if ( !$config{URLGET} )
    {
        &cf_err_action( "error", "URLGET must be set to 1 to use LWP for this feature" );
        return;
    }

    # #
    #   CF's API only accepts https. LWP needs LWP::Protocol::https
    #   to make https requests; without it every request fails with
    #   501.
    # #

    my ( $https_ok, $https_install, $https_module ) = ConfigServer::Packages::checkpackage(
        module      => 'LWP::Protocol::https',
        cpanm       => 'LWP::Protocol::https',
        cpan        => 'LWP::Protocol::https',
        apt         => 'liblwp-protocol-https-perl',
        dnf         => 'perl-LWP-Protocol-https',
        yum         => 'perl-LWP-Protocol-https',
        pacman      => 'perl-lwp-protocol-https',
        apk         => 'perl-lwp-protocol-https',
        zypper      => 'perl-LWP-Protocol-https',
        fallback    => 'cpan LWP::Protocol::https',
        prefer      => [ 'cpanm', 'cpan' ],
    );

    if ( !$https_ok )
    {
        my $msg_format  = "CloudFlare: [ %s ] %s skipped; Perl module %s not installed. Install:";
        my $msg_log     = sprintf( $msg_format, $ip, $action, $https_module );

        my $msg_terminal = sprintf(
            "$C{white}$msg_format$C{end}",
            "$C{bluel}$ip$C{white}",
            $action,
            "$C{bluel}$https_module$C{white}"
        );

        ConfigServer::Logger::logfail( $msg_terminal );
        ConfigServer::Logger::loglabel( "    $C{orangel}$https_install$C{end}" );
        ConfigServer::Logger::logfile( "normal", "error", "$msg_log\n    $https_install" );
        ConfigServer::Logger::loglabel( "$C{end}" );

        return;
    }

    if ($action eq "remove") {
        my @newfile;
        sysopen (my $TEMP, "/var/lib/csf/cloudflare.temp", O_RDWR | O_CREAT);
        flock($TEMP, LOCK_EX);
        my $hit;
        while (my $line = <$TEMP>) {
            chomp $line;
            my ($rip,$mode,$user,$raccount,$rapikey,$rid,$time) = split(/\|/,$line);

            if ($ip eq $rip) {
                $args{"X-Auth-Email"} = $raccount;
                $args{"X-Auth-Key"} = $rapikey;

                $status = &remove($ip,$mode,$rid);
                ConfigServer::Logger::logfile($status." ($user)");
                $hit = 1;
            } else {
                push @newfile, $line;
            }
        }
        if ($hit) {
            seek ($TEMP, 0, 0);
            truncate ($TEMP, 0);
            foreach my $line (@newfile) {
                print $TEMP $line."\n";
            }
        }
        close ($TEMP);
    }
    else
    {

        # #
        #   @since      (csf 16.03) Matching moved to getauth();
        #               previously failed silently
        # #

        my %authlist = %{ &getauth( $domainlist, $allowany ) };
        if ( !%authlist and $action ne "getlist" )
        {
            &cf_err_action( "error", "[$ip] $action skipped, no csf.cloudflare entry matched domain list [$domainlist]" );
        }

        my @list;
        foreach my $account ( sort keys %authlist )
        {
            $args{"X-Auth-Email"}   = $account;
            $args{"X-Auth-Key"}     = $authlist{$account}{apikey};

            my $user                = $authlist{$account}{user};

            # #
            #   Cloudflare › Deny IP
            # #

            if ( $action eq "deny" )
            {
                my ( $id, $status ) = &block( $ip );
                if ( $id eq "" )
                {
                    &cf_err_action( "error", "$status ($user)" )
                }
                else
                {
                    ConfigServer::Logger::logfile( $status . " ($user)" )
                }

                if ( $id ne "" )
                {
                    sysopen (my $TEMP, "/var/lib/csf/cloudflare.temp", Fcntl::O_WRONLY( ) | Fcntl::O_APPEND( ) | Fcntl::O_CREAT( ) );
                    flock( $TEMP, Fcntl::LOCK_EX( ) );
                    print $TEMP "$ip|$mode|$user|$account|$authlist{$account}{apikey}|$id|" . time . "\n";
                    close ( $TEMP );
                }
            }

            # #
            #   Cloudflare › Allow IP
            # #

            elsif ( $action eq "allow" )
            {
                my ( $id, $status ) = &whitelist($ip);
                if ( $id eq "" )
                {
                    &cf_err_action( "error", "$status ($user)" )
                }
                else
                {
                    ConfigServer::Logger::logfile( $status . " ($user)" )
                }

                if ( $id ne "" )
                {
                    sysopen (my $TEMP, "/var/lib/csf/cloudflare.temp", Fcntl::O_WRONLY( ) | Fcntl::O_APPEND( ) | O_CREAT( ) );
                    flock( $TEMP, Fcntl::LOCK_EX( ) );
                    print $TEMP "$ip|$mode|$user|$account|$authlist{$account}{apikey}|$id|" . time . "\n";
                    close ( $TEMP );
                }
            }
            elsif ($action eq "del") {
                my $status = &remove($ip,$mode);
                print "csf - $status ($user)\n";
            }
            elsif ($action eq "add") {
                my $id;
                my $status;
                if ($mode eq "block") {($id,$status) = &block($ip)}
                if ($mode eq "challenge") {($id,$status) = &challenge($ip)}
                if ($mode eq "whitelist") {($id,$status) = &whitelist($ip)}
                print "csf - $status ($user)\n";
            }
            elsif ($action eq "getlist") {
                push @list, &getlist($user);
            }
        }
        if ($action eq "getlist") {return @list}
    }

    return;
}

# #
#   Figure out which CF accounts apply to a list of domains.
#   Does not write to file.
#   
#   $domainlist could be separated by commas (csf cli) or by 
#   whitespace (lfd; appends one hostname per trigger hit).
#       eg:     "help.configserver.dev,csf.dev"                     (cli)
#               "www.configserver.dev www.configserver.dev "        (lfd)
#   
#   Each hostnameis matched against csf.cloudflare / cPanel domains;
#   if there is no exact entry, closest configured parent domain is
#   used. This means that the folllowing both match:
#       RULE:   "DOMAIN:configserver.dev"
#   
#       MATCH:  help.configserver.dev
#               www.configserver.dev
# #

sub getauth
{
    my ( $domainlist, $allowany ) = @_;

    my %authlist;
    my %domains;

    foreach my $domain ( split( /[\s,]+/, $domainlist ) )
    {
        if ( $domain eq "" )
        {
            next;
        }
        $domains{$domain} = 1;
    }

    my $scope = &getscope( );
    my %idx;
    foreach my $key ( keys %{$scope->{domain}} )
    {
        if ( $key eq "any" )
        {
            next;
        }
        $idx{lc $key} = $key;
    }

    my %matched;
    foreach my $domain ( keys %domains )
    {
        my $match = &matchdomain( \%idx, $domain );
        if ( $match ne "" )
        {
            $matched{$match} = 1;
        }
    }

    foreach my $user ( keys %{$scope->{user}} )
    {
        if ( $allowany and ( $scope->{user}{$user}{domain} eq "any" or $scope->{user}{$user}{any} ) )
        {
            $authlist{$scope->{user}{$user}{account}}{apikey}           = $scope->{user}{$user}{apikey};
            $authlist{$scope->{user}{$user}{account}}{user}             = $user;
        }

        foreach my $domain ( keys %matched )
        {
            if ( $scope->{domain}{$domain}{user} eq $user )
            {
                $authlist{$scope->{domain}{$domain}{account}}{apikey}   = $scope->{domain}{$domain}{apikey};
                $authlist{$scope->{domain}{$domain}{account}}{user}     = $scope->{domain}{$domain}{user};
            }
        }

        # #
        #   A local username can be given in place of a domain
        # #

        if ( $domains{$user} and grep { $_ ne "" } values %{$scope->{user}{$user}{domain}} )
        {
            $authlist{$scope->{user}{$user}{account}}{apikey}           = $scope->{user}{$user}{apikey};
            $authlist{$scope->{user}{$user}{account}}{user}             = $user;
        }
    }

    return \%authlist;
}

# #
#   Return configured domain for a hostname. Walks one label at a time.
#       a.b.configserver.dev    =>
#       b.configserver.dev      =>
#       configserver.dev        =>
#       
#   Never match bare tld. Return "" when nothing matches.
# #

sub matchdomain
{
    my ( $idx, $name ) = @_;

    $name = lc( $name );
    $name =~ s/\.$//;

    while ( $name =~ /\./ )
    {
        if ( exists $idx->{$name} )
        {
            return $idx->{$name}
        }

        $name =~ s/^[^.]*\.//;
    }

    return "";
}

sub block
{
    my $ip = shift;
    my $target = &checktarget($ip);

    my $block->{mode} = $config{CF_BLOCK};
    $block->{configuration}->{target} = $target;
    $block->{configuration}->{value} = $ip;
    $block->{notes} = "csf $config{CF_BLOCK}";

    my $content;
    eval {
        local $SIG{__DIE__} = undef;
        $content = JSON::Tiny::encode_json($block);
    };

    my $ua = LWP::UserAgent->new;
    my $res = $ua->post('https://api.cloudflare.com/client/v4/user/firewall/access_rules/rules', %args, Content => $content);

    if ($res->is_success) {
        my $id = JSON::Tiny::decode_json($res->content);
        return $id->{result}->{id},"CloudFlare: $config{CF_BLOCK} $target $ip";
    } else {
        if ($config{DEBUG} == 1) {print "Debug: ".$res->content."\n"}
        elsif ($config{DEBUG} >= 2) {
            eval {
                local $SIG{__DIE__} = undef;
                print Dumper(JSON::Tiny::decode_json($res->content));
            };
        }
        return "", "CloudFlare: [$ip] $config{CF_BLOCK} failed: " . $res->status_line;
    }
}
# end block
###############################################################################
# start whitelist
sub whitelist {
    my $ip = shift;
    my $target = &checktarget($ip);

    my $whitelist->{mode} = "whitelist";
    $whitelist->{configuration}->{target} = $target;
    $whitelist->{configuration}->{value} = $ip;
    $whitelist->{notes} = "csf whitelist";

    my $content;
    eval {
        local $SIG{__DIE__} = undef;
        $content = JSON::Tiny::encode_json($whitelist);
    };

    my $ua = LWP::UserAgent->new;
    my $res = $ua->post('https://api.cloudflare.com/client/v4/user/firewall/access_rules/rules', %args, Content => $content);

    if ($res->is_success) {
        my $id = JSON::Tiny::decode_json($res->content);
        return $id->{result}->{id}, "CloudFlare: whitelisted $target $ip";
    } else {
        if ($config{DEBUG} == 1) {print "Debug: ".$res->content."\n"}
        elsif ($config{DEBUG} >= 2) {
            eval {
                local $SIG{__DIE__} = undef;
                print Dumper(JSON::Tiny::decode_json($res->content));
            };
        }
        return "", "CloudFlare: [$ip] whitelist failed: " . $res->status_line;
    }
}
# end whitelist
###############################################################################
# start challenge
sub challenge {
    my $ip = shift;
    my $target = &checktarget($ip);

    my $challenge->{mode} = "challenge";
    $challenge->{configuration}->{target} = $target;
    $challenge->{configuration}->{value} = $ip;
    $challenge->{notes} = "csf challenge";

    my $content;
    eval {
        local $SIG{__DIE__} = undef;
        $content = JSON::Tiny::encode_json($challenge);
    };

    my $ua = LWP::UserAgent->new;
    my $res = $ua->post('https://api.cloudflare.com/client/v4/user/firewall/access_rules/rules', %args, Content => $content);

    if ($res->is_success) {
        my $id = JSON::Tiny::decode_json($res->content);
        return $id->{result}->{id}, "CloudFlare: challenged $target $ip";
    } else {
        if ($config{DEBUG} == 1) {print "Debug: ".$res->content."\n"}
        elsif ($config{DEBUG} >= 2) {
            eval {
                local $SIG{__DIE__} = undef;
                print Dumper(JSON::Tiny::decode_json($res->content));
            };
        }
        return "", "CloudFlare: [$ip] challenge failed: " . $res->status_line;
    }
}
# end challenge
###############################################################################
# start add
sub add {
    my $ip = shift;
    my $mode = shift;
    my $target = &checktarget($ip);

    my $add->{mode} = $mode;
    $add->{configuration}->{target} = $target;
    $add->{configuration}->{value} = $ip;

    my $content;
    eval {
        local $SIG{__DIE__} = undef;
        $content = JSON::Tiny::encode_json($add);
    };

    my $ua = LWP::UserAgent->new;
    my $res = $ua->post('https://api.cloudflare.com/client/v4/user/firewall/access_rules/rules', %args, Content => $content);

    if ($res->is_success) {
        my $id = JSON::Tiny::decode_json($res->content);
        return $id->{result}->{id}, "CloudFlare: $mode added $target $ip";
    } else {
        if ($config{DEBUG} == 1) {print "Debug: ".$res->content."\n"}
        elsif ($config{DEBUG} >= 2) {
            eval {
                local $SIG{__DIE__} = undef;
                print Dumper(JSON::Tiny::decode_json($res->content));
            };
        }
        return "", "CloudFlare: [$ip] $mode failed: " . $res->status_line;
    }
}
# end whitelist
###############################################################################
# start remove
sub remove {
    my $ip = shift;
    my $mode = shift;
    my $id = shift;
    my $target = &checktarget($ip);

    if ($id eq "") {
        $id = getid($ip,$mode);
        if ($id =~ /CloudFlare:/) {return $id}
        if ($id eq "") {return "CloudFlare: [$ip] remove failed: id not found"}
    }

    my $ua = LWP::UserAgent->new;
    my $res = $ua->delete('https://api.cloudflare.com/client/v4/user/firewall/access_rules/rules/'.$id, %args);

    if ($res->is_success) {
        return "CloudFlare: removed $target $ip";
    } else {
        if ($config{DEBUG} == 1) {print "Debug: ".$res->content."\n"}
        elsif ($config{DEBUG} >= 2) {
            eval {
                local $SIG{__DIE__} = undef;
                print Dumper(JSON::Tiny::decode_json($res->content));
            };
        }
        return "CloudFlare: [$ip] [$id] remove failed: " . $res->status_line;
    }
}
# end remove
###############################################################################
# start getid
sub getid {
    my $ip = shift;
    my $mode = shift;
    my $target = &checktarget($ip);

    my $ua = LWP::UserAgent->new;
    my $res = $ua->get('https://api.cloudflare.com/client/v4/user/firewall/access_rules/rules?page=1&per_page=100&configuration.target='.$target.'&configuration.value='.$ip.'&match=all&order=mode&direction=desc', %args);

    if ($res->is_success) {
        my $result = JSON::Tiny::decode_json($res->content);
        my $entry = @{$result->{result}}[0];
        return $entry->{id};
    } else {
        if ($config{DEBUG} == 1) {print "Debug: ".$res->content."\n"}
        elsif ($config{DEBUG} >= 2) {
            eval {
                local $SIG{__DIE__} = undef;
                print Dumper(JSON::Tiny::decode_json($res->content));
            };
        }
        return "CloudFlare: [$ip] id [$mode] failed: " . $res->status_line;
    }
}
# end getid
###############################################################################
# start getlist
sub getlist {
    my $domain = shift;

    my %ips;
    my $page = 1;
    my $pages = 1;
    my $result;

    my $ua = LWP::UserAgent->new;

    while (1) {
        my $res = $ua->get('https://api.cloudflare.com/client/v4/user/firewall/access_rules/rules?page='.$page.'&per_page=100&order=created_on&direction=asc&match=all', %args);
        if ($res->is_success) {
            my $result = JSON::Tiny::decode_json($res->content);

            $pages = $result->{result_info}->{total_pages};
            foreach my $entry (@{$result->{result}}) {
                if ($entry->{configuration}->{target} eq "ip" or $entry->{configuration}->{target} eq "country" or $entry->{configuration}->{target} eq "ip_range") {
                    my ($date, $time) = split /T/ => $entry->{created_on};
                    my ($year, $mon, $mday) = split /-/ => $date;
                    $year -= 1900;
                    $mon -= 1;
                    my ($hour, $min, $sec) = split /:/ => $time;
                    my $timelocal = Time::Local::timelocal($sec, $min, $hour, $mday, $mon, $year);

                    $ips{$entry->{configuration}->{value}}{notes} = $entry->{notes};
                    $ips{$entry->{configuration}->{value}}{mode} = $entry->{mode};
                    $ips{$entry->{configuration}->{value}}{created_on} = $timelocal;
                    $ips{$entry->{configuration}->{value}}{domain} = $domain;
                    $ips{$entry->{configuration}->{value}}{success} = 1;
                }
            }
        } else {
            if ($config{DEBUG} >= 2) {
                eval {
                    local $SIG{__DIE__} = undef;
                    print Dumper(JSON::Tiny::decode_json($res->content));
                };
            }
            $ips{$domain}{success} = 0;
            $ips{$domain}{domain} = "CloudFlare: list failed for ($domain): " . $res->status_line;
            return \%ips;
        }
        $page++;
        if ($pages < $page) {last}
    }
    return \%ips;
}

sub getscope
{
    my %scope;
    my %disabled;
    my %any;

    my $file_csf_cf     = "csf.cloudflare";
    my @entries         = ConfigServer::Slurp::slurp( "/etc/csf/$file_csf_cf" );

    ConfigServer::Logger::logfile( "normal", "info", "CloudFlare: Reading config FILE:[ $file_csf_cf ]" );

    foreach my $line ( @entries )
    {
        if ( $line =~ /^Include\s*(.*)$/ )
        {
            my $file_incl = $1;

            if ( -f $file_incl )
            {
                ConfigServer::Logger::logfile( "normal", "info", "CloudFlare: Loading config FILE:[ $file_csf_cf ] Include( \"$file_incl\" )" );

                my @file_incl = ConfigServer::Slurp::slurp( $file_incl );
                push @entries, @file_incl;
            }
        }
    }

    foreach my $line ( @entries )
    {
        $line =~ s/$cleanreg//g;
    
        if ( $line eq "" )                  { next }
        if ( $line =~ /^\s*\#|Include/ )    { next }

        my @setting = split( /\:/, $line );

        if ( $setting[ 0 ] eq "DOMAIN" )
        {
            my $domain      = $setting[ 1 ];
            my $user        = $setting[ 3 ];
            my $account     = $setting[ 5 ];
            my $apikey      = $setting[ 7 ];

            # #
            #   Every CF DOMAIN entry needs all 4 values, in this order:
            #       DOMAIN:domain:USER:user:CFACCOUNT:email:CFAPIKEY:key:
            #   
            #   Skip entry if any are missing.
            # #

            my @missing;
            push @missing, "domain"     if ( $domain eq "" );
            push @missing, "USER"       if ( $setting[ 2 ] ne "USER"        or $user eq "" );
            push @missing, "CFACCOUNT"  if ( $setting[ 4 ] ne "CFACCOUNT"   or $account eq "" );
            push @missing, "CFAPIKEY"   if ( $setting[ 6 ] ne "CFAPIKEY"    or $apikey eq "" );

            if ( @missing )
            {
                &cf_err_action( "error", "Skipping invalid DOMAIN:[ $domain ] in FILE:[ $file_csf_cf ]; missing or misplaced: " . join( ", ", @missing ) . ". Format: DOMAIN:domain:USER:user:CFACCOUNT:email:CFAPIKEY:key:" );
                next;
            }

            my $keytype = &cfkeytype( $apikey );
            if ( $keytype =~ /^token/ )
            {
                &cf_err_action( "error", "Skipping DOMAIN:[ $domain ]; CFAPIKEY looks like an API token, but CSF requires the Global API Key (My Profile > API Tokens > API Keys > Global API Key) - Create at https://dash.cloudflare.com/profile/api-keys" );
                next;
            }
            elsif ( $keytype eq "unknown" )
            {
                &cf_err_action( "error", "Skipping DOMAIN:[ $domain ]; CFAPIKEY is not a valid Cloudflare Global API Key (My Profile > API Tokens > API Keys > Global API Key) - Create at https://dash.cloudflare.com/profile/api-keys" );
                next;
            }

            ConfigServer::Logger::logfile( "normal", "info", "CloudFlare: Loaded DOMAIN:[ $domain ] USER:[ $user ] KEYTYPE:[ $keytype ] from FILE:[ $file_csf_cf ]" );
            
            $scope{domain}{$domain}{account}        = $account;
            $scope{domain}{$domain}{apikey}         = $apikey;
            $scope{domain}{$domain}{user}           = $user;
            $scope{user}{$user}{account}            = $account;
            $scope{user}{$user}{apikey}             = $apikey;
            $scope{user}{$user}{domain}{$domain}    = $domain;
    
            if ( $domain eq "any" )
            {
                $scope{user}{$user}{any} = 1
            }
        }

        if ( $setting[ 0 ] eq "DISABLE" )
        {
            $disabled{$setting[ 1 ]} = 1;
        }

        if ( $setting[ 0 ] eq "ANY" )
        {
            $any{$setting[ 1 ]} = 1;
        }
    }

    if ( $config{CF_CPANEL} )
    {
        ConfigServer::Logger::logfile( "debug:1", "info", "CloudFlare: cPanel enabled " );
        
        my %userdomains;
        my %accounts;
        my %creds;

        open ( my $IN, "<", "/etc/userdomains" );
        flock ( $IN, Fcntl::LOCK_SH( ) );
        my @localusers = <$IN>;
        close ( $IN );
        chomp @localusers;

        foreach my $line ( @localusers )
        {
            my ( $domain, $user )   = split( /\:\s*/, $line, 2 );
            $userdomains{$domain}   = $user;
            $accounts{$user}        = 1;
        }

        foreach my $user ( keys %accounts )
        {
            if ( $disabled{$user} ) { next }

            my $userhome = ( getpwnam( $user ) )[ 7 ];
            my $file_csf_cf_cpanel = "$userhome/.cpanel/datastore/cloudflare_data.yaml";
            if ( -e "$file_csf_cf_cpanel" )
            {
                ConfigServer::Logger::logfile( "normal", "info", "CloudFlare: Reading cPanel Cloudflare config FILE:[ $file_csf_cf_cpanel ]" );
        
                my $yaml = YAML::Tiny->read( "$file_csf_cf_cpanel" );
                if ( $yaml->[ 0 ]->{client_api_key} ne "" )
                {
                    $creds{$user}{account}  = $yaml->[ 0 ]->{cloudflare_email};
                    $creds{$user}{apikey}   = $yaml->[ 0 ]->{client_api_key};
                }
            }
        }

        ConfigServer::Logger::logfile( "debug:1", "info", "CloudFlare: cPanel enabled " );
        foreach my $domain ( keys %userdomains )
        {
            my $user = $userdomains{$domain};
            if ( $disabled{$user} ) { next }
            if ( $creds{$user}{apikey} ne "" )
            {
                $scope{domain}{$domain}{account}        = $creds{$user}{account};
                $scope{domain}{$domain}{apikey}         = $creds{$user}{apikey};
                $scope{domain}{$domain}{user}           = $user;
                $scope{user}{$user}{account}            = $creds{$user}{account};
                $scope{user}{$user}{apikey}             = $creds{$user}{apikey};
                $scope{user}{$user}{domain}{$domain}    = $domain;

                if ( $any{$user} )
                {
                    $scope{domain}{any}{account}        = $creds{$user}{account};
                    $scope{domain}{any}{apikey}         = $creds{$user}{apikey};
                    $scope{domain}{any}{user}           = $user;
                    $scope{user}{$user}{domain}{any}    = "any";
                    $scope{user}{$user}{any}            = 1;
                }

                ConfigServer::Logger::logfile( "normal", "info", "CloudFlare: cPanel CF token valid, reading config DOMAIN:[ $domain ] USER:[ $user ]" );
            }
        }
    }

    return \%scope;
}

sub checktarget
{
    my $arg = shift;
    if ($arg =~ /^\w\w$/) {return "country"}
    elsif ($arg =~ /\/16$/) {return "ip_range"}
    elsif ($arg =~ /\/24$/) {return "ip_range"}
    else {return "ip"}
}

# #
#   Cloudflare › Validate Tokens
#   
#   Identify / validate Cloudflare credentials by format.
#   
#   Cloudflare supports three different types of tokens, as per docs:
#       https://developers.cloudflare.com/fundamentals/api/get-started/token-formats/
#   
#   New (scannable) format:             prefix + 40 chars + checksum
#       cfk_    Global API Key
#       cfut_   User API Token
#       cfat_   Account API Token
#   
#   Old format (still valid):
#       Global API Key                      37-45 char lowercase hex
#       User / Account Token                    40 char alphanumeric
#   
#   @ref        https://developers.cloudflare.com/fundamentals/api/get-started/token-formats/
#   @returns    key | token_user | token_account | token | unknown
# #

sub cfkeytype
{
    my ( $key ) = @_;

    return "unknown"        if ( !defined $key or $key eq "" );
    return "key"            if ( $key =~ /^cfk_[A-Za-z0-9]{40}\S+$/ );
    return "token_user"     if ( $key =~ /^cfut_[A-Za-z0-9]{40}\S+$/ );
    return "token_account"  if ( $key =~ /^cfat_[A-Za-z0-9]{40}\S+$/ );
    return "key"            if ( $key =~ /^[a-f0-9]{37,45}$/ );
    return "token"          if ( $key =~ /^[A-Za-z0-9_-]{40}$/ );
    return "unknown";
}

1;
