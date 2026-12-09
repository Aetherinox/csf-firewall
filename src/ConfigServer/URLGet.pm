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
#   @updated            12.08.2026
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
package ConfigServer::URLGet;

use strict;
use warnings;
use lib '/usr/local/csf/lib';
use Fcntl qw(:DEFAULT :flock);
use Carp;
use IPC::Open3;
use ConfigServer::Config;
use ConfigServer::Logger;
use ConfigServer::Secrets ( );

# #
#	URLGet.pm › Declare › Version
# #

our $VERSION 	= '16.00';

# #
#	URLGet.pm › Declare › Config
# #

my $config		= ConfigServer::Config->loadconfig();
my %config 		= $config->config();

# #
#	URLGet.pm › Declare › Generic
# #

$SIG{PIPE} 		= 'IGNORE';

# #
#	URLGet.pm › Declare › Settings
#	
#	GET_METHOD
#		1. Perl module HTTP::Tiny
#		2. Perl module LWP::UserAgent
#		3. CURL/WGET (set location at the bottom of csf.conf if installed)
#	
#	GET_AGENT
#		Useragent passed in URLGet requests
#	
#	GET_PROXY
#   	Optional HTTP proxy server used for outbound downloads
#   	Example: 		http://proxy.example.com:8080
#   	Empty string: 	direct connection
#	
#	GET_URL_LEN_MAX
#		Max length allowed per URL passed to URLGet
#	
#	GET_TIMEOUT_ALARM
#		Overall perl alarm protection
#	
#	GET_TIMEOUT_CONNECT
#		Http client timeout
# #

my $GET_METHOD 			= 1;
my $GET_AGENT 			= "ConfigServer $VERSION";
my $GET_PROXY			= "";
my $GET_URL_LEN_MAX		= 2048;
my $GET_TIMEOUT_CONNECT	= 300;
my $GET_TIMEOUT_ALARM	= 600;

# #
#	URLGet › Redact Secrets
#	
#	Redact secrets using Secrets module.
#	
#   @params     text            str         Url or text to redact
#   @return     text            str         Redacted text
# #

sub _redact
{
    my ( $text ) = @_;

    return ''
        if !defined( $text ) or $text eq '';

    return ConfigServer::Secrets::redact_obj_str( $text );
}

# #
#	URLGet › Method › HTTP::Tiny (1)
#   
#   Request url using HTTP::Tiny. Fall back to curl/wget if request
#   fails.
#                   
#   @params     url             str             url to request
# #
#	URLGet.pm › Method › HTTP::Tiny (1)
# #

sub _method_tiny
{
    my $url 		= shift;
    my $file 		= shift;
    my $quiet 		= shift;
    my $status		= 0;
    my $timeout		= $GET_TIMEOUT_ALARM;

    # #
    #   empty $proxy = direct connection
    #   
    #   Use local copy; global $GET_PROXY stays blank for next request.
    # #

    my $proxy = ( defined( $GET_PROXY ) and $GET_PROXY ne "" ) ? $GET_PROXY : undef;

    my $ua = HTTP::Tiny->new(
        'agent' 	=> $GET_AGENT,
        'timeout' 	=> $GET_TIMEOUT_CONNECT,
        'proxy' 	=> $proxy
    );
    
    my $res;
    my $text;

    ( $status, $text ) = eval
    {
        local $SIG{__DIE__} 	= undef;
        local $SIG{'ALRM'} 		= sub { die "Download timeout after $timeout seconds" };
    
        alarm( $timeout );

        if ( $file )
        {
            local $|=1;
            my $expected_length;
            my $bytes_received 	= 0;
            my $per 			= 0;
            my $oldper 			= 0;
    
            open ( my $OUT, ">", "$file\.tmp" ) or return ( 1, "Unable to open $file\.tmp: $!" );
            flock ( $OUT, LOCK_EX );
            binmode ( $OUT );

            $res = $ua->request( 'GET', $url,
            {
                data_callback => sub
                {
                    my( $chunk, $res ) = @_;
                    $bytes_received += length( $chunk );
    
                    if ( !defined $expected_length )
                    {
                        $expected_length = $res->{headers}->{ 'content-length' } or 0;
                    }
    
                    if ( $expected_length )
                    {
                        my $per = int( 100 * $bytes_received / $expected_length );
                        if ( ( int( $per / 5 ) == $per / 5 ) and ( $per != $oldper ) and !$quiet )
                        {
                            print "...$per\%\n";
                            $oldper = $per;
                        }
                    }
                    else
                    {
                        if ( ! $quiet ) { print "." }
                    }
    
                    print $OUT $chunk;
                }
            });

            close ( $OUT );
            if ( ! $quiet ) { print "\n" }
        }
        else
        {
            $res = $ua->request( 'GET', $url );
        }

        alarm( 0 );

        if ( $res->{success} )
        {
            if ( $file )
            {
                rename ( "$file\.tmp","$file" ) or return ( 1, "Unable to rename $file\.tmp to $file: $!" );
                return ( 0, $file );
            }
            else
            {
                return ( 0, $res->{content} );
            }
        }
        else
        {
            my $reason 						= $res->{reason};
            if ( $res->{status} == 599 )	{ $reason = $res->{content} }
            ( $status, $text ) 				= _method_curlwget( $url, $file, $quiet, $reason );

            return ( $status, $text );
        }
    };

    alarm( 0 );

    if ( $@ ) { return ( 1, $@ ) }
    return ( $status, $text );
}

# #
#	URLGet.pm › Method › LWP::UserAgent (2)
# #

sub _method_lwp
{
    my $url 		= shift;
    my $file 		= shift;
    my $quiet 		= shift;
    my $status 		= 0;
    my $timeout		= $GET_TIMEOUT_ALARM;
    my $ua 			= LWP::UserAgent->new;

    $ua->agent( $GET_AGENT );
    $ua->timeout( $GET_TIMEOUT_CONNECT );

    if ( defined( $GET_PROXY ) and $GET_PROXY ne "" )
    {
        $ua->proxy( [ 'http', 'https' ], $GET_PROXY );
    }

    # #
    #	use LWP::ConnCache;
    #	my $cache = LWP::ConnCache->new;
    #	$cache->total_capacity([1]);
    #	$ua->conn_cache($cache);
    # #

    my $req = HTTP::Request->new( GET => $url );
    my $res;
    my $text;

    ( $status, $text ) = eval
    {
        local $SIG{ __DIE__ } 	= undef;
        local $SIG{'ALRM'} 		= sub { die "Download timeout after $timeout seconds" };
    
        alarm( $timeout );
    
        if ( $file )
        {
            local $|=1;
            my $expected_length;
            my $bytes_received 	= 0;
            my $per 			= 0;
            my $oldper 			= 0;
    
            open ( my $OUT, ">", "$file\.tmp" ) or return ( 1, "Unable to open $file\.tmp: $!" );
            flock ( $OUT, LOCK_EX );
            binmode ( $OUT );

            $res = $ua->request( $req,
                sub {
                my( $chunk, $res ) = @_;
                $bytes_received += length( $chunk );

                if ( !defined $expected_length )
                {
                    $expected_length = $res->content_length or 0
                }

                if ( $expected_length )
                {
                    my $per = int( 100 * $bytes_received / $expected_length );
                    if ( ( int( $per / 5 ) == $per / 5 ) and ( $per != $oldper ) and !$quiet )
                    {
                        print "...$per\%\n";
                        $oldper = $per;
                    }
                }
                else
                {
                    if ( ! $quiet ) { print "." }
                }

                print $OUT $chunk;
            });

            close ( $OUT );

            if ( ! $quiet ) { print "\n" }
        }
        else
        {
            $res = $ua->request( $req );
        }

        alarm( 0 );

        if ( $res->is_success )
        {
            if ( $file )
            {
                rename ( "$file\.tmp","$file" ) or return ( 1, "Unable to rename $file\.tmp to $file: $!" );
                return ( 0, $file );
            }
            else
            {
                return ( 0, $res->content );
            }
        }
        else
        {
            ( $status, $text ) = _method_curlwget( $url, $file, $quiet, $res->message );
            return ( $status, $text );
        }
    };

    alarm( 0 );

    if ( $@ )
    {
        return ( 1, $@ );
    }
    if ( $text )
    {
        return ( $status, $text );
    }
    else
    {
        return ( 1, "Download timeout after $timeout seconds" );
    }
}

# #
#	URLGet.pm › Method › CURL/WGET (3)
# #

sub _method_curlwget
{
    my $url 		= shift;
    my $file 		= shift;
    my $quiet 		= shift;
    my $errormsg 	= shift;
    my @cmd;
    my $cmd_label;
    my $stdin;

    # #
    #	@note		v15.10		Build argv as list, not a shell string.
    #							open3(@argv) execs directly and skips /bin/sh, so URLs/paths
    #							with spaces or shell metacharacters cannot inject commands.
    # #

    if ( -e $config{CURL} )
    {
        $cmd_label = $config{CURL};

        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Running $cmd_label to process url" ) if $config{DEBUG};

        @cmd = $file
            ? ( $config{CURL}, '-kLf', '-m', '120', '-o', "$file.tmp", '-K', '-' )
            : ( $config{CURL}, '-skLf', '-m', '120', '-K', '-' );

        ( my $url_conf = $url ) =~ s/([\\"])/\\$1/g;
        $stdin = "url = \"$url_conf\"\n";
    }
    elsif ( -e $config{WGET} )
    {
        $cmd_label = $config{WGET};

        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Running $cmd_label to process url" ) if $config{DEBUG};

        @cmd = $file
            ? ( $config{WGET}, '-t', '2', '-T', '120', '-O', "$file.tmp", '-i', '-' )
            : ( $config{WGET}, '-q', '-t', '2', '-T', '120', '-O-', '-i', '-' );

        $stdin = "$url\n";
    }

    if ( @cmd )
    {
        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: CMD [" . join( ' ', map { _redact( $_ ) } @cmd, $url ) . "]"
        ) if $config{DEBUG};

        # #
        #   Remove leftover tmp file, don't let failed run reuse it
        # #

        unlink( "$file.tmp" )
            if $file;

        my ( $childin, $childout );
        my $cmdpid = IPC::Open3::open3( $childin, $childout, $childout, @cmd );
        
        if ( defined( $childin ) )
        {
            print $childin $stdin;
            close( $childin );
        }

        my @output = <$childout>;
        close( $childout )
            if defined $childout;
        waitpid( $cmdpid, 0 );

        my $exit = ( $? == -1 ) ? -1 : ( $? >> 8 );

        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: exit=$exit bytes=" . length( join( '', @output ) )
            . " file_exists=" . ( ( $file && -e "$file.tmp" ) ? 1 : 0 )
            . " out=[" . _redact( join( '', @output ) ) . "]"
        ) if $config{DEBUG};

        if ( $file )
        {
            if ( !( $quiet and $GET_METHOD != 3 ) )
            {
                print "Using fallback [$cmd_label]\n";
                print map { _redact( $_ ) . "\n" } split( /\r?\n/, join( '', @output ) );
            }

            if ( $exit == 0 and -e "$file.tmp" )
            {
                rename ( "$file.tmp", "$file" ) or return ( 1, "Unable to rename $file.tmp to $file: $!" );
                return ( 0, $file );
            }
            else
            {
                unlink( "$file.tmp" );
                if ( $GET_METHOD == 3 )
                {
                    return (
                        1,
                        "Unable to download ( exit $exit ): ["
                        . join( ' ', map { _redact( $_ ) } @cmd, $url )
                        . "]"
                        . _redact( join( "", @output ) )
                    );
                }
                else
                {
                    return ( 1, "Unable to download: " . _redact( $errmsg ) );
                }
            }
        }
        else
        {
            if ( $exit == 0 and scalar @output > 0 )
            {
                return ( 0, join( "", @output ) );
            }
            else
            {
                if ( $GET_METHOD == 3 )
                {
                    return (
                        1,
                        "Unable to download ( exit $exit ): ["
                        . join( ' ', map { _redact( $_ ) } @cmd, $url )
                        . "]"
                        . _redact( join( "", @output ) )
                    );
                }
                else
                {
                    return ( 1, "Unable to download: " . _redact( $errmsg ) );
                }
            }
        }
    }

    my $detail = $GET_METHOD == 3 ? "" : ": " . _redact( $errmsg );
    return ( 1, "Unable to download (CURL/WGET also not present, see csf.conf) $detail" );
}

# #
#	URLGet.pm › new
# #

sub new
{
    my $class 	= shift;
    $GET_METHOD	= shift;
    $GET_AGENT	= shift;
    $GET_PROXY	= shift;

    $GET_PROXY	= ""
        if !defined( $GET_PROXY );

    my $self 	= {};

    bless $self, $class;

    if ( $GET_METHOD == 3 )
    {
        return $self;
    }
    elsif ( $GET_METHOD ==  2)
    {
        eval ( 'use LWP::UserAgent;' ); ##no critic
        if ( $@ ) { return undef }
    }
    else
    {
        eval
        {
            local $SIG{__DIE__} = undef;
            eval ( 'use HTTP::Tiny;' ); ##no critic
        };
    }

    return $self;
}

# #
#	URLGet.pm › Route
#	
#	Routes a URL download request to the appropriate HTTP method based on the global
#	$GET_METHOD value.
#	
#	Options:
#		1. Perl module HTTP::Tiny
#		2. Perl module LWP::UserAgent
#		3. CURL/WGET (set location at the bottom of csf.conf if installed)
#	
#	All methods take a URL, output file path, and quiet flag.
# #

sub _route_url
{
    my ( $url, $file, $quiet ) = @_;
    $file //= '';
    my $url_sanitized = _url_sanitize( $url );
    my $url_redacted = _redact( $url );

    if ( $GET_METHOD == 3 )
    {
        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Routing method curl/wget ($GET_METHOD) on url $url_redacted from file $file" )
            if $config{DEBUG};
        return _method_curlwget( $url, $file, $quiet );
    }
    elsif ( $GET_METHOD == 2 )
    {
        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Routing method LWP::UserAgent ($GET_METHOD) on url $url_redacted from file $file" )
            if $config{DEBUG};
        return _method_lwp( $url, $file, $quiet );
    }
    else
    {
        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Routing method HTTP::Tiny ($GET_METHOD) on url $url_redacted from file $file" )
            if $config{DEBUG};
        return _method_tiny( $url, $file, $quiet );
    }
}

# #
#	Wrapper; runs a given reference and returns ($status, $text) result.
#	
#	If $timeout is a positive integer, code will be interrupted return a failure status
#	if it doesn't complete in time.
#	
#	If $timeout missing; code runs normally with no time limit.
# #

sub _with_alarm_timeout
{
    my ( $timeout, $code, $url ) = @_;  		# $url is optional third argument; only used for logging
    my $url_sanitized = _url_sanitize( $url );
    my $url_redacted = _redact( $url );

    # No timeout; legacy behavior
    if ( !defined $timeout or $timeout !~ /^\d+$/ or $timeout <= 0 )
    {
        ConfigServer::Logger::logfile( __PACKAGE__ . " :: No valid timeout provided; execute using default behavior without alarm protection or timeout." )
            if $config{DEBUG};
        return $code->();
    }

    my ( $status, $text );

    eval
    {
        local $SIG{ALRM} = sub { die "timeout\n" };
        alarm( $timeout );

        ( $status, $text ) = $code->();
        alarm( 0 );
        1;
    }
    or do
    {
        my $err = $@ || 'unknown error';
        alarm( 0 );

        if ( $err eq "timeout\n" )
        {
            ConfigServer::Logger::logfile(
                __PACKAGE__ . " :: TIMEOUT after $timeout seconds for URL $url_redacted"
            ) if $config{DEBUG};
        }
        else
        {
            ConfigServer::Logger::logfile(
                __PACKAGE__ . " :: ERROR fetching URL $url_redacted :: $err"
            ) if $config{DEBUG};
        }

        return ( 1, "Request failed or timed out: " . _redact( $err ) );
    };

    ConfigServer::Logger::logfile( __PACKAGE__ . " :: Completed Request for URL $url_redacted in under $timeout seconds" )
        if $config{DEBUG};

    return ( $status, $text );
}

# #
#	URLGet.pm › Get
# #

sub urlget
{
    my $self 	= shift;
    my $url  	= shift;

    if ( !defined $url )
    {
        carp "url not specified";
        return;
    }

    # #
    # 	Reject control chars (ASCII 0-31 and DEL 127).
    # 	Block crlf/nul injection in URLs before any fetch runs
    # #

    if ( $url =~ /[\x00-\x1F\x7F]/ )
    {
        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: Rejected URL containing control characters"
        ) if $config{DEBUG};

        return ( 1, "Invalid URL: control characters not allowed" );
    }

    # #
    #	Restrict URL length
    # #

    if ( length( $url ) > $GET_URL_LEN_MAX )
    {
        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: Rejected URL exceeding maximum length (" . length( $url ) . " > $GET_URL_LEN_MAX)"
        ) if $config{DEBUG};

        return ( 1, "Invalid URL: exceeds maximum length" );
    }

    unless ( $url =~ m{^https?://}i )
    {
        return ( 1, "Invalid URL: only HTTP and HTTPS URLs are allowed" );
    }

    my $url_redacted = _redact( $url );

    my %p;
    if ( @_ and ref( $_[0] ) eq 'HASH' )
    {
        %p = %{ shift() };
    }
    else
    {
        @p{qw(file quiet timeout)} = @_;
    }

    # #
    #	Reject control chars in local save path
    # #

    if ( defined $p{file} and $p{file} ne '' and $p{file} =~ /[\x00-\x1F\x7F]/ )
    {
        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: Rejected local save path containing control characters"
        ) if $config{DEBUG};

        return ( 1, "Invalid file path: control characters not allowed" );
    }

    ConfigServer::Logger::logfile(
        __PACKAGE__ . " :: Start Request for url $url_redacted"
    ) if $config{DEBUG};

    my ( $status, $text ) = _with_alarm_timeout(
        $p{timeout},
        sub { _route_url( $url, $p{file}, $p{quiet} ) },
        $url
    );

    ConfigServer::Logger::logfile(
        __PACKAGE__ . " :: Completed Request for url $url_redacted"
    ) if $config{DEBUG};

    return ( $status, $text );
}

1;