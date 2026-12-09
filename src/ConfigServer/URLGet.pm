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
#   @updated            12.09.2026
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

package ConfigServer::URLGet;

# #
#   Declare › Use
# #

use strict;
use warnings;
use lib '/usr/local/csf/lib';
use Fcntl ( );
use Carp ( );
use IPC::Open3 ( );
use ConfigServer::Config ( );
use ConfigServer::Logger ( );
use ConfigServer::Secrets ( );

# #
#	URLGet › Declare › Version
# #

our $VERSION 	= '16.02';

# #
#	URLGet › Declare › Config
# #

my $config		= ConfigServer::Config->loadconfig();
my %config 		= $config->config();

# #
#	URLGet › Declare › Generic
# #

$SIG{PIPE} 		= 'IGNORE';

# #
#	URLGet › Declare › Settings
#	
#	GET_METHOD
#       1       HTTP:Tiny           Perl module     (default)
#       2       LWP::UserAgent      Perl module
#       3       curl/wget           set location at bottom of /etc/csf/csf.conf
#	
#	GET_AGENT
#		Useragent passed in URLGet requests
#	
#	GET_PROXY
#   	(Optional) HTTP proxy server used for outbound downloads
#   	Eg:         http://proxy.example.com:8080
#   	Empty:      Use direct connection
# #

my $GET_METHOD          = 1;
my $GET_AGENT           = "ConfigServer $VERSION";
my $GET_PROXY           = "";

# #
#	URLGet › Declare › Constants
#   
#   Should be no reason to change these.
#   
#   GET_URL_LEN_MAX
#       Max len allowed per url passed to URLGet
#   
#   GET_TIMEOUT_CONNECT
#       Http client timeout (secs)
#   
#   GET_TIMEOUT_ALARM
#       Overall perl alarm protection (secs)
#   
#   GET_TIMEOUT_DEFAULT
#       Default timeout duration (secs)
#   
#   GET_VERIFY_SSL
#       Some servers may have issues updating CSF or contacting
#       websites with this setting enabled.
#   
#       Turning it off means any site can be hit without error, but
#       it dramatically reduces security.
#   
#           0       disabled: HTTP::Tiny uses version default
#                   curl uses -k
#           1       Enabled: HTTP::Tiny verify_SSL => 1, curl without -k
#       
#       @note       LWP and wget always verify SSLs (default).
# #

use constant
{
    GET_URL_LEN_MAX         => 2048,
    GET_TIMEOUT_CONNECT     => 300,
    GET_TIMEOUT_ALARM       => 600,
    GET_TIMEOUT_DEFAULT     => 120,
    GET_VERIFY_SSL          => 1,
};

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
#	URLGet › Timeout › Limit
#   
#   How many seconds the request can run.
#   
#   @params     timeout         int|undef   Req timeout (secs)
#               default         int         Def limit (secs)
#   @return     limit           int         Seconds
# #

sub _timeout_limit
{
    my ( $timeout, $default ) = @_;

    return ( defined( $timeout ) and $timeout =~ /^\d+$/ and $timeout > 0 and $timeout < $default )
        ? $timeout
        : $default;
}

# #
#	URLGet › Timeout › Remaining
#   
#   Figure out remaining time on current request.
#   
#   If HTTP:Tiny or LWP fail, the same request will trigger curl/wget.
#   Subtract the time already used up so the request stays within
#   the limit
#   
#   @params     timeout         int|undef   Timeout
#               started         int         time() when req started
#   @return     remaining       int|undef   Tme remaining (secs)
#                                               undef           no timeout
# #

sub _timeout_remains
{
    my ( $timeout, $started ) = @_;

    return undef
        if !defined( $timeout ) or $timeout !~ /^\d+$/ or $timeout <= 0;

    return $timeout - ( time - $started );
}

# #
#	URLGet › Method › HTTP::Tiny (1)
#   
#   Request url using HTTP::Tiny. Fall back to curl/wget if request
#   fails.
#                   
#   @params     url             str             url to request
#               file            str|undef       (Optional) Path to save resp to
#                                                   undef       Return resp body
#               quiet           int|undef       (Optional) Hide progress output
#                                                   0           Show Progress
#                                                   1           Quiet Progress
#   @return     status          int             Response status
#                                                   0           Success
#                                                   1           Fail
#               text            str             Response body, saved file path, err msg
# #

sub _method_tiny
{
    my ( $url, $file, $quiet, $limit ) = @_;

    my $status      = 0;
    my $timeout     = _timeout_limit( $limit, GET_TIMEOUT_ALARM );
    my $started     = time;

    # #
    #   Proxy › empty $proxy = direct connection
    #   
    #   Use local copy; global $GET_PROXY stays blank for next request.
    # #

    my $proxy = ( defined( $GET_PROXY ) and $GET_PROXY ne "" ) ? $GET_PROXY : undef;

    my %opts =
    (
        'agent'     => $GET_AGENT,
        'timeout'   => _timeout_limit( $limit, GET_TIMEOUT_CONNECT ),
        'proxy'     => $proxy,
    );
    
    # #
    #   SSL › Only use SSL when constant is set '1'. 
    #   HTTP::Tiny already verifies by default. 
    # #

    $opts{verify_SSL} = 1
        if GET_VERIFY_SSL;

    my $res;
    my $text;
    my $agent = HTTP::Tiny->new( %opts );

    ( $status, $text ) = eval
    {
        local $SIG{__DIE__}     = undef;
        local $SIG{'ALRM'}      = sub { die "Download timeout after $timeout seconds \n" };
    
        alarm( $timeout );

        if ( $file )
        {
            local $|=1;
            my $expect_len;
            my $bytes_received  = 0;
            my $percent         = 0;
            my $percent_prog    = 0;
    
            open ( my $OUT, ">", "$file\.tmp" ) or return ( 1, "Unable to open $file\.tmp: $!" );
            flock ( $OUT, Fcntl::LOCK_EX() );
            binmode ( $OUT );

            $res = $agent->request( 'GET', $url,
            {
                data_callback => sub
                {
                    my( $chunk, $res ) = @_;
                    $bytes_received += length( $chunk );
    
                    if ( !defined $expect_len )
                    {
                        $expect_len = $res->{headers}->{ 'content-length' } or 0;
                    }
    
                    if ( $expect_len )
                    {
                        my $percent = int( 100 * $bytes_received / $expect_len );
                        if ( ( int( $percent / 5 ) == $percent / 5 ) and ( $percent != $percent_prog ) and !$quiet )
                        {
                            print "...$percent\%\n";
                            $percent_prog = $percent;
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
            if ( ! $quiet )
            {
                print "\n"
            }
        }
        else
        {
            $res = $agent->request( 'GET', $url );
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
            my $reason                      = $res->{reason};
            if ( $res->{status} == 599 )    { $reason = $res->{content} }

            my $time_remains = _timeout_remains( $limit, $started );
            return ( 1, "Download timeout after $timeout seconds" )
                if defined( $time_remains ) and $time_remains <= 0;

            ( $status, $text )              = _method_curlwget( $url, $file, $quiet, $reason, $time_remains );

            return ( $status, $text );
        }
    };

    alarm( 0 );

    if ( $@ ) { return ( 1, $@ ) }
    return ( $status, $text );
}

# #
#	URLGet › Method › LWP::UserAgent (2)
#   
#   Request url using LWP::UserAgent. Fall back to curl/wget if request
#   fails.
#                   
#   @params     url             str             url to request
#               file            str|undef       (Optional) Path to save response to
#                                                   undef       Return response body
#               quiet           int|undef       (Optional) Hide progress output
#                                                   0           Show Progress
#                                                   1           Quiet Progress
#   @return     status          int             Response status
#                                                   0           Success
#                                                   1           Fail
#               text            str             Response body, saved file path, err msg
# #

sub _method_lwp
{
    my ( $url, $file, $quiet, $limit ) = @_;

    my $status      = 0;
    my $timeout     = _timeout_limit( $limit, GET_TIMEOUT_ALARM );
    my $started     = time;
    my $agent       = LWP::UserAgent->new;

    $agent->agent( $GET_AGENT );
    $agent->timeout( _timeout_limit( $limit, GET_TIMEOUT_CONNECT ) );

    # #
    #   SSL › Force verify
    #
    #   Ignores PERL_LWP_SSL_VERIFY_HOSTNAME=0
    # #

    $agent->ssl_opts( verify_hostname => 1 )
        if GET_VERIFY_SSL;

    if ( defined( $GET_PROXY ) and $GET_PROXY ne "" )
    {
        $agent->proxy( [ 'http', 'https' ], $GET_PROXY );
    }

    # #
    #   Testing; leave for now
    #   Add Debuglogger
    #   
    #   use LWP::ConnCache;
    #   my $cache = LWP::ConnCache->new;
    #   $cache->total_capacity([1]);
    #   $agent->conn_cache($cache);
    # #

    my $req = HTTP::Request->new( GET => $url );
    my $res;
    my $text;

    ( $status, $text ) = eval
    {
        local $SIG{ __DIE__ } 	= undef;
        local $SIG{'ALRM'} 		= sub { die "Download timeout after $timeout seconds \n" };
    
        alarm( $timeout );
    
        if ( $file )
        {
            local $|=1;
            my $expect_len;
            my $bytes_received  = 0;
            my $percent         = 0;
            my $percent_prog    = 0;
    
            open ( my $OUT, ">", "$file\.tmp" ) or return ( 1, "Unable to open $file\.tmp: $!" );
            flock ( $OUT, Fcntl::LOCK_EX() );
            binmode ( $OUT );

            $res = $agent->request( $req,
                sub {
                my( $chunk, $res )  = @_;
                $bytes_received     += length( $chunk );

                if ( !defined $expect_len )
                {
                    $expect_len = $res->content_length or 0
                }

                if ( $expect_len )
                {
                    my $percent = int( 100 * $bytes_received / $expect_len );
                    if ( ( int( $percent / 5 ) == $percent / 5 ) and ( $percent != $percent_prog ) and !$quiet )
                    {
                        print "...$percent\%\n";
                        $percent_prog = $percent;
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
            $res = $agent->request( $req );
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
            my $time_remains = _timeout_remains( $limit, $started );
            return ( 1, "Download timeout after $timeout secs" )
                if defined( $time_remains ) and $time_remains <= 0;

            ( $status, $text ) = _method_curlwget( $url, $file, $quiet, $res->message, $time_remains );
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
#	URLGet › Method › CURL/WGET (3)
#   
#   Request url using url Fall back to wget if request fails.
#   Used as fallbacks for methods 1 and 2.
#   
#   Url passed through stdin.
#                   
#   @params     url             str             url to request
#               file            str|undef       (Optional) Path to save response to
#                                                   undef       Return response body
#               quiet           int|undef       (Optional) Hide progress output
#                                                   0           Show Progress
#                                                   1           Quiet Progress
#   @return     status          int             Response status
#                                                   0           Success
#                                                   1           Fail
#               text            str             Response body, saved file path, err msg
# #

sub _method_curlwget
{
    my ( $url, $file, $quiet, $errmsg, $limit ) = @_;

    my @cmd;
    my $cmd_label;
    my $stdin;
    my $max_secs = _timeout_limit( $limit, GET_TIMEOUT_DEFAULT );

    # #
    #   Proxy › Reject control chars
    # #

    my $proxy = ( defined( $GET_PROXY ) and $GET_PROXY ne '' ) ? $GET_PROXY : '';
    return ( 1, "Rejected proxy options: control characters not allowed" )
        if $proxy =~ /[\x{0000}-\x{001F}\x{007F}]/;

    # #
    #	@note       v15.10      Build argv as list, not a shell string.
    #   
    #   @note       Test commands below are for me to diagnose servers that may
    #               have issues with SSL being enabled. SSL could be a problem
    #               on older systems.
    #   
    #   @test       Note:       Check download status
    #                           sudo env DEBUG=4 perl -I. -MHTTP::Tiny -e 'my $all_ok = 1; my $show = sub { my ( $name, $actual, $expected ) = @_; my $status = $actual eq $expected ? "OK" : "FAILED"; $all_ok = 0 if $status eq "FAILED"; printf "%-16s => %-64s [%s]\n", $name, $actual, $status; }; my $url = "https://download.configserver.dev/"; my $response = HTTP::Tiny->new( verify_SSL => 1 )->get( $url ); my $http_result = $response->{success} ? "OK" : "FAILED (status=$response->{status}, reason=$response->{reason})"; $show->( "HTTP::Tiny", $http_result, "OK" ); my $curl_status = system( "curl", "-sSf", "-o", "/dev/null", $url ); my $curl_exit = $curl_status == -1 ? -1 : ( $curl_status >> 8 ); my $curl_result = $curl_exit == 0 ? "OK" : "FAILED (exit=$curl_exit)"; $show->( "curl", $curl_result, "OK" ); printf "%-16s => %s\n", "result", ( $all_ok ? "OK" : "FAILED" ); exit( $all_ok ? 0 : 1 );'
    #   
    #               Note:       Manual test commands
    #               Command:    perl -MHTTP::Tiny -e 'my $r = HTTP::Tiny->new( verify_SSL => 1 )->get( "https://download.configserver.dev/" ); print $r->{success} ? "OK\n" : "$r->{status} $r->{content}\n"'
    #                           curl -sSf -o /dev/null https://download.configserver.dev/ && echo OK
    # #

    if ( -e $config{CURL} )
    {
        $cmd_label = $config{CURL};

        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Running $cmd_label to process url" )
            if $config{DEBUG};

        # #
        #   SSL › option -k skips cert verification.
        #   
        #   Out of box, added a constant to control SSL. I found
        #   issues on older machines which SSL broke URLGet.
        #   
        #   It should work fine on newer distros.
        # #

        my $insecure = GET_VERIFY_SSL ? '' : 'k';

        @cmd = $file
            ? ( $config{CURL}, "-${insecure}Lf", '-m', $max_secs, '-o', "$file.tmp", '-K', '-' )
            : ( $config{CURL}, "-s${insecure}Lf", '-m', $max_secs, '-K', '-' );

        ( my $url_conf = $url ) =~ s/([\\"])/\\$1/g;
        $stdin = "url = \"$url_conf\"\n";
    }
    elsif ( -e $config{WGET} )
    {
        $cmd_label = $config{WGET};

        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Running $cmd_label to process url" )
            if $config{DEBUG};

        # #
        #   SSL › Force verify; ignore check_certificate = off          (in /etc/wgetrc)
        # #

        my @verify = GET_VERIFY_SSL ? ( '--check-certificate' ) : ( );

        @cmd = $file
            ? ( $config{WGET}, @verify, '-t', '2', '-T', $max_secs, '-O', "$file.tmp", '-i', '-' )
            : ( $config{WGET}, @verify, '-q', '-t', '2', '-T', $max_secs, '-O-', '-i', '-' );

        $stdin = "$url\n";
    }

    # #
    #   Fetch command built
    # #

    if ( @cmd )
    {
        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: CMD [" . join( ' ', map { _redact( $_ ) } @cmd, $url ) . "]"
        ) if $config{DEBUG};

        unlink( "$file.tmp" )
            if $file;

        # #
        #   Proxy › Pass to curl/wget through env.
        # #

        local %ENV = %ENV;

        if ( $proxy ne '' )
        {
            $ENV{http_proxy}    = $proxy;
            $ENV{https_proxy}   = $proxy;
        }

        # #
        #   Run curl/wget
        #   
        #   Send url, read resp, wait for process to finish.
        #   Catch errs and timeouts
        # #

        my ( $childin, $childout, $cmdpid );
        my @output;
        my $exit;

        my $eval_ok = eval
        {
            $cmdpid = IPC::Open3::open3( $childin, $childout, $childout, @cmd );

            if ( defined( $childin ) )
            {
                my $write_ok = print $childin $stdin;
                if ( !$write_ok )
                {
                    die "Unable to write URL to $cmd_label: $! \n";
                }

                my $close_ok    = close( $childin );
                $childin        = undef;

                if ( !$close_ok )
                {
                    die "Unable to close input for [ $cmd_label ]: $! \n";
                }
            }

            @output         = <$childout>;

            my $close_ok    = close( $childout );
            $childout       = undef;

            if ( !$close_ok )
            {
                die "Unable to close output from [ $cmd_label ]: $! \n";
            }

            # #
            #   Exit Codes  
            #       -1          waitpid failed
            #       128 + N     killed by signal N (137 = SIGKILL )
            #       0 - 255     Normal exit code
            # #

            my $waited  = waitpid( $cmdpid, 0 );
            $exit       = ( $waited != $cmdpid or $? == -1 ) ? -1
                        : ( $? & 127 ) ? 128 + ( $? & 127 )
                        : ( $? >> 8 );

            $cmdpid     = undef;
            1;
        };

        # #
        #   Request failed/timeout
        # #

        if ( !$eval_ok )
        {
            my $err = $@;

            close( $childin )
                if defined( $childin );

            close( $childout )
                if defined( $childout );

            if ( defined( $cmdpid ) )
            {
                kill( 'KILL', $cmdpid );
                waitpid( $cmdpid, 0 );
            }

            unlink( "$file.tmp" )
                if $file;

            die $err;
        }

        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: exit=$exit bytes=" . length( join( '', @output ) )
            . " file_exists=" . ( ( $file && -e "$file.tmp" ) ? 1 : 0 )
            . " out=[" . _redact( join( '', @output ) ) . "]"
        ) if $config{DEBUG};

        # #
        #   Save resp to file
        # #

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

        # #
        #   Return resp as text
        #   
        #   Return downloaded otuput if success
        #   Return err when download fails or gets no output
        # #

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
    return ( 1, "Unable to download (CURL/WGET also not present, see /etc/csf/csf.conf) $detail" );
}

# #
#	URLGet › New
#   
#   Create URLGet object; allows overriding method, agent, and proxy.
#   Invalid values fallback to defaults
#   
#   @note       Settings are across the entire module. Last new() call
#               applies to future URLGet object requests.
#   
#   @usage      Default: HTTP::Tiny, no proxy:
#                   my $urlget = ConfigServer::URLGet->new( );
#   
#               Use csf.conf settings:
#                   my $urlget = ConfigServer::URLGet->new( $config{URLGET}, "csf/$version", $config{URLPROXY} );
#   
#               LWP::UserAgent, custom agent:
#                   my $urlget = ConfigServer::URLGet->new( 2, "csf/$version" );
#   
#               Curl, custom proxy:
#                   my $urlget = ConfigServer::URLGet->new( 3, undef, "http://proxy.configserver.dev:8080" );
#   
#               HTTP::Tiny, custom proxy with login:
#                   my $urlget = ConfigServer::URLGet->new( 1, undef, "http://user:pass\@proxy.configserver.dev:8080" );
#   
#               LWP not installed, fall back to HTTP:Tiny:
#                   my $urlget = ConfigServer::URLGet->new( 2, "csf/$version", $proxy )
#                       || ConfigServer::URLGet->new( 1, "csf/$version", $proxy );
#   
#               Fetch:
#                   my $urlget              = ConfigServer::URLGet->new( 2, "csf/$version" );
#                   my ( $status, $text )   = $urlget->urlget( "https://download.configserver.dev/csf/version.txt" );
#                   my ( $status, $file )   = $urlget->urlget( $url, "/tmp/csf.tgz", 1 );
#   
#   @params     method          int|undef       (Optional) Request method
#                                                   undef       HTTP:Tiny (1)
#                                                   1           HTTP:Tiny
#                                                   2           LWP::UserAgent
#                                                   3           curl/wget
#               agent           str|undef       (Optional) Custom user agent
#                                                   undef       ConfigServer $VERSION
#               proxy           str|undef       (Optional) Custom proxy url
#                                                   undef       Default real connection
#   @return     self            obj|undef       URLGet object
#                                                   undef       LWP selected, but not installed
# #

sub new
{
    my ( $class, $method, $agent, $proxy ) = @_;

    # #
    #   Allow global var override
    # #

    $GET_METHOD     = ( defined( $method ) and $method =~ /^[123]$/ ) ? $method : 1;
    $GET_AGENT      = ( defined( $agent ) and $agent ne '' ) ? $agent : "ConfigServer $VERSION";
    $GET_PROXY      = defined( $proxy ) ? $proxy : '';

    my $self = {};
    bless $self, $class;

    # #
    #   Method: curl/wget (3)
    # #

    if ( $GET_METHOD == 3 )
    {
        return $self;
    }

    # #
    #   Method: LWP::UserAgent (2)
    # #
    
    elsif ( $GET_METHOD ==  2 )
    {
        eval ( 'use LWP::UserAgent ( );' ); ##no critic
        if ( $@ ) { return undef }
    }

    # #
    #   Method: HTTP:Tiny (1)
    # #

    else
    {
        eval
        {
            local $SIG{__DIE__} = undef;
            eval ( 'use HTTP::Tiny ( );' ); ##no critic
        };
    }

    return $self;
}

# #
#   URLGet.pm › Route
#   
#   Send request to method set in $GET_METHOD, defined using:
#       URLGet->new()
#   
#   Methods 1 and 2 fall back to curl/wget if request failed.
#   
#   Methods:
#       1       HTTP:Tiny           Perl module     (default)
#       2       LWP::UserAgent      Perl module
#       3       curl/wget           set location at bottom of /etc/csf/csf.conf
#	
#   @note       Use sub { urlget() }, do not call this sub.
#   
#   @usage      Return response body:
#                   my ( $status, $text ) = _route_url( "https://download.configserver.dev/csf/version.txt" );
#   
#               Save to file, show progress:
#                   my ( $status, $text ) = _route_url( $url, "/tmp/csf.tgz" );
#   
#               Save to file, quiet
#                   my ( $status, $text ) = _route_url( $url, "/tmp/csf.tgz", 1 );
#                   
#   @params     url             str             url to request
#               file            str|undef       (Optional) Path to save response to
#                                                   undef       Return response body
#               quiet           int|undef       (Optional) Hide progress output
#                                                   0           Show Progress
#                                                   1           Quiet Progress
#   @return     status          int             Response status
#                                                   0           Success
#                                                   1           Fail
#               text            str             Response body, saved file path, err msg
# #

sub _route_url
{
    my ( $url, $file, $quiet, $limit ) = @_;

    $file = ''
        if !defined( $file );

    my $url_redacted = _redact( $url );

    if ( $GET_METHOD == 3 )
    {
        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Routing method curl/wget ($GET_METHOD) on url $url_redacted from file $file" )
            if $config{DEBUG};
        return _method_curlwget( $url, $file, $quiet, undef, $limit );
    }
    elsif ( $GET_METHOD == 2 )
    {
        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Routing method LWP::UserAgent ($GET_METHOD) on url $url_redacted from file $file" )
            if $config{DEBUG};
        return _method_lwp( $url, $file, $quiet, $limit );
    }
    else
    {
        ConfigServer::Logger::logfile( __PACKAGE__ . " :: Routing method HTTP::Tiny ($GET_METHOD) on url $url_redacted from file $file" )
            if $config{DEBUG};
        return _method_tiny( $url, $file, $quiet, $limit );
    }
}

# #
#	URLGet › Alarm Timeout
#   
#	Run code ref with optional alarm timeout.
#   Return failure if code dies or doesn't complete before timeout.
#   
#   Runs without alarm protection if timeout not valid.
#   
#   @params     timeout         int|undef       Max secs to wait
#               code            coderef         Code to run
#               url             str|undef       (Optional) Url for logging
#   @return     status          int|undef       Code status
#                                                   0           Success
#                                                   1           Fail, timeout, code died
#                                                   other       Status returned by code
#                                                   undef       No status returned
#               text            str|undef       Code res or fail message
# #

sub _with_alarm_timeout
{
    my ( $timeout, $code, $url ) = @_;  		# $url optional; used for logging

    my $url_redacted = _redact( $url );

    # #
    #   No timeout; legacy behavior for CSF prior to timeout protection being
    #   added
    #   
    #   Run without timeout protection
    # #

    if ( !defined $timeout or $timeout !~ /^\d+$/ or $timeout <= 0 )
    {
        ConfigServer::Logger::logfile( __PACKAGE__ . " :: No valid timeout provided; execute using default behavior without alarm protection or timeout." )
            if $config{DEBUG};

        # #
        #   Catch errors, failed request MUST return ( 1, $msg )
        #   or this damn thing crashes.
        # #

        my ( $status, $text );
        my $ok = eval
        {
            ( $status, $text ) = $code->( );
            1;
        };

        return ( 1, "Request failed: " . _redact( $@ || 'unknown err' ) )
            if !$ok;

        return ( $status, $text );
    }

    # #
    #   Timeout protection
    # #

    my ( $status, $text );
    my $die_err = "timeout\n";

    eval
    {
        local $SIG{ALRM} = sub { die $die_err };
        alarm( $timeout );

        ( $status, $text ) = $code->( );
        alarm( 0 );
        1;
    }
    or do
    {
        my $err = $@ || 'unknown err';
        alarm( 0 );

        if ( $err eq $die_err )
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

    ConfigServer::Logger::logfile( __PACKAGE__ . " :: Completed request for URL $url_redacted in under $timeout seconds" )
        if $config{DEBUG};

    return ( $status, $text );
}

# #
#	URLGet › Get
#   
#   Validate url and save storage path. Request url using the set
#   method, proxy, agent from URLGet->new().
#   
#   Returns response body, or saves to file.
#   
#   Rejection:
#       Urls with control chars
#       Urls longer than 2048 chars
#       Urls scheme that don't start with http:// or https://
#       Save path with control chars
#   
#   Args:
#       Can be be passed in order, or via a hashref with only the
#       options needed.
#   
#   @usage      Return response body:
#                   my ( $status, $text ) = $urlget->urlget( "https://download.configserver.dev/csf/version.txt" );
#   
#               Save to file, show progress:
#                   my ( $status, $text ) = $urlget->urlget( $url, "/tmp/csf.tgz" );
#   
#               Save to file, quiet:
#                   my ( $status, $text ) = $urlget->urlget( $url, "/tmp/csf.tgz", 1 );
#   
#               Return response body, 30s timeout:
#                   my ( $status, $text ) = $urlget->urlget( $url, undef, undef, 30 );
#   
#               Hashref Args:
#                   my ( $status, $text ) = $urlget->urlget( $url, { timeout => 30 } );
#                   my ( $status, $file ) = $urlget->urlget( $url, { file => "/tmp/csf.tgz", quiet => 1, timeout => 120 } );
#   
#               Check Results:
#                   my ( $status, text ) = $urlget->urlget( $url );
#                   if ( $status ) { print "Failed: $text" };
#                   
#   @params     url             str             url to request
#               file            str|undef       (Optional) Path to save response to
#                                                   undef       Return response body
#               quiet           int|undef       (Optional) Hide progress output
#                                                   0           Show Progress
#                                                   1           Quiet Progress
#               timeout         int|undef       (Optional) Max secs for entire request
#                                                   undef       No timeout
#   @return     status          int             Response status
#                                                   0           Success
#                                                   1           Fail
#               text            str             Response body, saved file path, err msg.
#                                                   undef       Empty list
# #

sub urlget
{
    my ( $self, $url, @args ) = @_;

    if ( !defined $url )
    {
        Carp::carp "url not specified";
        return;
    }

    # #
    # 	Reject chars; block crlf/nul injection in URLs before the
    #   fetch runs
    # #

    if ( $url =~ /[\x{0000}-\x{001F}\x{007F}]/ )
    {
        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: Rejected URL containing control chars"
        ) if $config{DEBUG};

        return ( 1, "Invalid URL: control chars not allowed" );
    }

    # #
    #	Restrict URL length
    # #

    if ( length( $url ) > GET_URL_LEN_MAX )
    {
        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: Rejected URL exceeding max length (" . length( $url ) . " > " . GET_URL_LEN_MAX . ")"
        ) if $config{DEBUG};

        return ( 1, "Invalid URL: exceeds max length" );
    }

    if ( $url !~ m{^https?://}i )
    {
        return ( 1, "Invalid URL: only HTTP and HTTPS URLs allowed" );
    }

    my $url_redacted = _redact( $url );
    my %p;

    if ( @args and ref( $args[ 0 ] ) eq 'HASH' )
    {
        %p = %{ $args[ 0 ] };
    }
    else
    {
        @p{qw(file quiet timeout)} = @args;
    }

    # #
    #	Reject control chars in local save path
    # #

    if ( defined $p{file} and $p{file} ne '' and $p{file} =~ /[\x{0000}-\x{001F}\x{007F}]/ )
    {
        ConfigServer::Logger::logfile(
            __PACKAGE__ . " :: Rejected local save path containing control chars"
        ) if $config{DEBUG};

        return ( 1, "Invalid file path: control chars not allowed" );
    }

    ConfigServer::Logger::logfile(
        __PACKAGE__ . " :: Start request for url $url_redacted"
    ) if $config{DEBUG};

    my ( $status, $text ) = _with_alarm_timeout(
        $p{timeout},
        sub { _route_url( $url, $p{file}, $p{quiet}, $p{timeout} ) },
        $url
    );

    ConfigServer::Logger::logfile(
        __PACKAGE__ . " :: Completed request for url $url_redacted"
    ) if $config{DEBUG};

    return ( $status, $text );
}

1;