# #
#   @app                ConfigServer Firewall & Security (CSF)
#                       Login Failure Daemon (LFD)
#   @website            https://configserver.dev
#   @docs               https://docs.configserver.dev
#   @download           https://download.configserver.dev
#   @repo               https://github.com/Aetherinox/csf-firewall
#   @copyright          Copyright (C) 2025-2027 Aetherinox
#                       Copyright (C) 2006-2025 Jonathan Michaelson
#                       Copyright (C) 2006-2025 Way to the Web Ltd.
#   @license            GPLv3
#   @updated            01.01.2027
#   @file               Sanitize.pm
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
#   
#   @commands       Load module directly:
#                       sudo perl -I. ConfigServer/Sanitize.pm
#   
#                   Check module for syntax errors:
#                       sudo  perl -I. -c ConfigServer/Sanitize.pm
#   
#                   Module docs:
#                       perldoc -T ConfigServer/Sanitize.pm
#   
#                   Run test suite:
#                       sudo prove -I. -v tests/Sanitize.t
# #

## no critic (RequireUseWarnings, ProhibitExplicitReturnUndef)

=head1 NAME

ConfigServer::Sanitize - Escape and clean text for html and urls

=head1 SYNOPSIS

    use ConfigServer::Sanitize ( );

    ConfigServer::Sanitize::html_escape( '<b>"CSFTest"</b>' );  # &lt;b&gt;&quot;CSFTest&quot;&lt;/b&gt;
    ConfigServer::Sanitize::html_safe( '<b>ok</b><script>' );   # <b>ok</b>&lt;script&gt;
    ConfigServer::Sanitize::strip_ansi( "\e[31mError\e[0m" );   # Error
    ConfigServer::Sanitize::html_plain( "\e[31m<b>Hi</b>\e[0m" ); # &lt;b&gt;Hi&lt;/b&gt;
    ConfigServer::Sanitize::uri_escape( 'a=b&c' );              # a%3Db%26c

=head1 FUNCTIONS

=over 4

=item html_escape( $text, [ $chars ] )

Escapes the characters & < > " ' as html entities. The optional C<$chars> picks which one to escape.

=item html_safe( $text )

Escape html, but keep tags listed in C<%MAP_HTML_WHITELIST_TAGS>.

=item strip_ansi( $text, [ $all ] )

Remove terminal colors and styles. With C<$all> set, also remove every other
terminal control code (clear screen, cursor moves, window titles).

=item html_plain( $text )

Remove all terminal codes and escape all html. Use for plain text shown in a
web page, such as command output sent to a control panel. Control Web Panel
will take the output of the 'csf --version' command and show it within their
web page. This prevents xss exploits.

=item news_read( )

Read and filter the news message downloaded by csget. Returns the date, and a
list of plain text paragraphs.

=item uri_escape( $text )

Percent-encode text for use in a url.

=back

=cut

# #
#   Declare › Package
# #

package ConfigServer::Sanitize;

# #
#   Declare › Use
# #

use strict;
use lib '/usr/local/csf/lib';

# #
#	Declare › Export
# #

use Exporter    qw( import );
our @EXPORT_OK   = qw( html_safe html_escape html_plain uri_escape strip_ansi news_read );

# #
#   Declare › Version
# #

our $VERSION    = '16.06';

# #
#   Declare › Constants
#   
#   NEWS_BYTES_MAX      Max size of the news message, including date line;
#                       longer msgs cut, truncate with "..."
# #

use constant
{
    NEWS_BYTES_MAX  => 2048,        # 2 KiB
};

# #
#   Sanitize › HTML › Whitelisted Tags / Attribs
#   
#   Tag only ( attrib => 1 )    allow tags only; no attribs.
#   Tags w/ attrib hash         allow tags with specific attribs.
#   
#   @usage      b => 1,                         'bold' tag alloweed; no attribs allowed
#               span => { class => 1 },         'span' tag allowed; 'class' attrib allowed
# #

my %MAP_HTML_WHITELIST_TAGS =
(
    u       => 1,
    i       => 1,
    em      => 1,
    b       => 1,
    strong  => 1,
    code    => 1,
    span    => { class => 1 },
);

# #
#   Sanitize › HTML › Safe
#   
#   Allows small list of html tags for formatting text in
#   DisplayUI.pm. More visually appealing for users modiying their
#   csf.conf.
#   
#   Only allow html tags mapped in whitelist:
#       MAP_HTML_WHITELIST_TAGS
#   
#   Html tags not in whitelist display as plain text.
#   Attribs not in whitelist are removed.
#   
#   Rule per attrib:
#       class => 1                      any value, escaped
#       class => { safe => 1, ... }     only listed names kept
#   
#   @usage      my $safe = ConfigServer::Sanitize::html_safe(
#                   '<b>bold</b> <script>alert(1)</script>'
#               );
#                   >   <b>bold</b> &lt;script&gt;alert(1)&lt;/script&gt;
#   
#   
#   @param      line            str             Text with html
#   @return     safe            str             Safe text (only approved html)
# #

sub html_safe
{
    my ( $line ) = @_;

    return ''
        if !defined( $line );

    my $attr_re     = qr/[^\s"'<>\/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'<>`=]+))?/;
    my $out         = '';
    my @tags_open;
    my %tags_closed;    # tags closed early by parent closing tag

    while ( 1 )
    {
        # #
        #   Opening tag:
        #       <tag>  or  <tag attrib="val" ...>
        # #

        if ( $line =~ /\G(<([a-zA-Z][a-zA-Z0-9]*)((?:\s+$attr_re)*)(\s*)>)/gc )
        {
            # #
            #   $full   = '<span class="safe" >';
            #   $tag    = 'span';
            #   $attrs  = ' class="safe"';
            #   $space  = ' ';
            # #

            my ( $full, $tag, $attrs, $space ) = ( $1, $2, $3, $4 );
            my $allowed = $MAP_HTML_WHITELIST_TAGS{ lc( $tag ) };

            # #
            #   Unlisted tag, tag that allows no attribs, but has attribs/spaces.
            # #

            if ( !$allowed || ( ref( $allowed ) ne 'HASH' && ( $attrs ne '' || $space ne '' ) ) )
            {
                $out .= html_escape( $full, '&<>' );
                next;
            }

            my @attr_safe   = ref( $allowed ) eq 'HASH' ? _html_safe_attribs( $allowed, $attrs ) : ();
            $out            .= '<' . join( ' ', $tag, @attr_safe ) . '>';

            push @tags_open, $tag;
        }

        # #
        #   Closing tag:
        #       </tag>
        # #

        elsif ( $line =~ /\G(<\/([a-zA-Z][a-zA-Z0-9]*)>)/gc )
        {
            my ( $full, $tag ) = ( $1, lc( $2 ) );

            if ( grep { lc( $_ ) eq $tag } @tags_open )
            {
                # #
                #   Close the tag; and any tags opened inside
                # #

                while ( @tags_open )
                {
                    my $tag_open = pop @tags_open;
                    $out .= '</' . $tag_open . '>';

                    last
                        if lc( $tag_open ) eq $tag;

                    $tags_closed{ lc( $tag_open ) }++;
                }
            }
            elsif ( $tags_closed{ $tag } )
            {
                # #
                #   Already closed above; drop late closing tag
                # #

                $tags_closed{ $tag }--;
            }
            else
            {
                # #
                #   No matching opening tag; show as normal text
                # #

                $out .= html_escape( $full, '&<>' );
            }
        }

        # #
        #   Text, or a lone '<' that is not a tag
        # #

        elsif ( $line =~ /\G([^<]+|<)/gc )
        {
            $out .= html_escape( $1, '&<>' );
        }

        else
        {
            last;
        }
    }

    # #
    #	Close any orphan tags left open
    # #

    $out .= '</' . $_ . '>'
        for reverse @tags_open;

    return $out;
}

# #
#   Sanitize › HTML › Safe › Attribs
#   
#   Parse attrib str from allowed tag, return safe name/value pair.
#   
#   Only accepts values quoted. Any unquated or pairs without a value
#   have their attribs removed.
#   
#   For dupe attribs, first one wins.
#   
#   Event handlers / styles NOT allowed, even in a whitelist.
#   
#   @warn       This is a warning to anyone who decides to modify this
#               later, blocking js alone is not safe.
#               
#               Href and src are not allowed. If allowing them later,
#               it must be validated first:
#                   Eg: href        http / https
#                       src         http / https
#               
#               Reject every other url type. Don't whitelist src 
#               or href without validating the url.
#   
#   @usage      Allow any quoted class value:
#                   my @attr_safe = ConfigServer::Sanitize::_html_safe_attribs( { class => 1 }, q{class="safe" onclick="alert(1)"} );
#                       >   class="safe"
#   
#               Allow only listed class values:
#                   my @attr_safe = ConfigServer::Sanitize::_html_safe_attribs( { class => { safe => 1, active => 1 } }, q{class="safe unknown active"} );
#                       >   class="safe active"
#   
#   
#   @params     allowed         hashref         Allowed attribs for tag
#               raw             str             Raw attrib str
#   @return     attr_safe       list            Safe name="value" str
# #

sub _html_safe_attribs
{
    my ( $attr_allowed, $str ) = @_;

    my @attr_safe;
    my %attr_seen;

    while ( $str =~ /([^\s"'<>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|[^\s"'<>`=]+))?/g )
    {
        my $attr_name   = lc( $1 );
        my $attr_val    = defined( $2 ) ? $2 : $3;

        next if $attr_seen{ $attr_name }++;
        next if !defined( $attr_val );      # unquoted / no value
        next if $attr_name =~ /^on/;        # event handlers
        next if $attr_name eq 'style';      # css injection

        my $rule = $attr_allowed->{ $attr_name };
        next
            if !$rule;

        # #
        #   Specific values only
        # #

        if ( ref( $rule ) eq 'HASH' )
        {
            my %dup;
            my @attr_keep = grep { $rule->{ $_ } && !$dup{ $_ }++ } split( ' ', $attr_val );        # final attribs to keep

            next
                if !@attr_keep;

            $attr_val = join( ' ', @attr_keep );
        }

        push @attr_safe, $attr_name . '="' . html_escape( $attr_val, '&<>"' ) . '"';
    }

    return @attr_safe;
}

# #
#   Sanitize › HTML › Escape
#	
#   Make text safer for html, replace special chars with html entities.
#   Html tags NOT allowed / restored.
#   
#   Supports optional 2nd arg; selects which supported chars to escape.
#   Any other chars are ignored.
#   
#   Escapes:
#       &   => &amp;
#       <   => &lt;
#       >   => &gt;
#       "   => &quot;
#       '   => &#39;
#	
#   @usage      my $safe = html_escape( '<script>alert(1)</script>' );
#                   >   &lt;script&gt;alert(1)&lt;/script&gt;
#               my $safe = html_escape( $line, '&<>' );
#                   >   Escape only &, <, and >
#   
#   
#   @param      html        str                     Html to esc
#               chars       str                     (optional) Chars to esc; def: '&<>"\'' 
#   @return                 str                     Escaped text
# #

my %MAP_HTML_ESCAPE =
(
    '&' => '&amp;',
    '<' => '&lt;',
    '>' => '&gt;',
    '"' => '&quot;',
    "'" => '&#39;'
);

sub html_escape
{
    my ( $html, $chars ) = @_;

    return ''
        if !defined( $html );

    if ( defined $chars )
    {
        $chars =~ s/[^&<>"']//g;
        return $html
            if $chars eq '';

        my $class = quotemeta( $chars );
        return $html
            if $html !~ /[$class]/;
    
        $html =~ s/([$class])/$MAP_HTML_ESCAPE{$1}/sg;
    }
    else
    {
        return $html
            if $html !~ tr/&<>"'//;

        $html =~ s/([&<>"'])/$MAP_HTML_ESCAPE{$1}/sg;
    }

    return $html;
}

# #
#   Sanitize › ANSI › Strip
#   
#   Remove terminal colors / styles, keep regular text.
#   
#   Default:    Remove clrs / styles only ( \e[...m ).
#               Other terminal codes are kept.
#   All:        Remove clrs, and every other terminal control code:
#                   \e[2J               clear screen
#                   \e[1A  \e[?25l      cursor moves / hide cursor
#                   \e]0;Title\a        window title
#               Use for text shown somewhere other than a terminal, such as
#               control web panel (CWP) displaying the csf --version command
#               on their web page.
#   
#   @usage      my $clean = ConfigServer::Sanitize::strip_ansi( "\e[1;31mError\e[0m: colored mess" );
#                   >   Error: colored mess
#   
#               my $clean = ConfigServer::Sanitize::strip_ansi( "\e[2J\e[31mError\e[0m", 1 );
#                   >   Error
#   
#   @param      text            str|undef       Text with ansi codes
#               all             int|undef       (Optional) Remove all terminal code
#                                                   0 / undef       Clrs / styles only
#                                                   1               All terminal codes
#   @return     clean           str             Text cleaned (no ansi)
#                                                   str             Stripped text (without ansi)
#                                                   ''              Input undef
# #

sub strip_ansi
{
    my ( $str, $all ) = @_;

    return ''
        if !defined( $str );

    if ( !$all )
    {
        $str =~ s/\e\[[0-9;]*m//g;                              # colors / styles only
        return $str;
    }

    $str =~ s/\e\][^\x{0007}\e]*(?:\x{0007}|\e\\)?//g;          # osc: window title, links
    $str =~ s/\e\[[\x{0030}-\x{003F}]*[\x{0020}-\x{002F}]*[\x{0040}-\x{007E}]//g;   # csi: colors, cursor, clear
    $str =~ s/\e[\x{0020}-\x{002F}]*[\x{0030}-\x{007E}]?//g;    # other esc codes, lone esc

    return $str;
}

# #
#   Sanitize › HTML › Plain
#   
#   Make text safe to show as plain text in a page:
#       1.  Remove every terminal code ( strip_ansi all mode )
#       2.  Escape all html ( html_escape )
#   
#   No html kept. For text with formatting tags, use html_safe( ).
#   
#   Used for 'csf -v' output when it is not sent to terminal.
#   Control Web Panel (CWP) reads the output from the version command  and
#   shows it in its web interface; escape to prevent xss injection through CWP.
#   
#   @usage      my $safe = ConfigServer::Sanitize::html_plain( "\e[38;5;47mValid\e[0m <b>" );
#                   >   Valid &lt;b&gt;
#   
#   @param      text            str|undef       Text to clean
#   @return     safe            str             Plain text safe for html
#                                                   ''          Input undef
# #

sub html_plain
{
    my ( $text ) = @_;

    return html_escape( strip_ansi( $text, 1 ) );
}

# #
#   Sanitize › News › Read
#   
#   Read short announcement downloaded by /etc/cron.daily/csget..
#   Shown in web ui, and with commands:
#       csf --news
#       csf -n
#   
#   File downloaded from remote server, so we never trust it. Ensure
#   text is only ever printed, not ran, and ensure we filter it first.
#       -   Max allowed chars is NEWS_BYTES_MAX; add "..." to end
#       -   Skip if file is web page / json (server likely sent error?)
#       -   Only keeps letters, nums, and basic punctuation. Remove
#               html, terminal codes, backticks, $, |, \, and control chars
#   
#   Returned text is plain text; still use html_escape( ) before showing
#   it in a web page.
#   
#   File:       /var/lib/configserver/csf.notice
#                   2027-01-02
#   
#                   First paragraph.
#   
#                   Second paragraph.
#   
#   @usage      my ( $date, @paragraphs ) = ConfigServer::Sanitize::news_read( );
#   
#   @return     date            str             Date; empty if no date or no message
#               paragraphs      list            Plain text paragraphs; empty if no message
# #

sub news_read
{
    my $file = "/var/lib/configserver/csf.notice";
    my $text = "";

    open( my $NOTICE, "<", $file ) or return ( "" );
    read( $NOTICE, $text, NEWS_BYTES_MAX * 2 );
    close( $NOTICE );

    # #
    #   Msg too long, cut after last full word, truncae with '...'
    #   
    #   Blank lines at the end of the file don't count. Keep a space after
    #   a link, so that dots don't become part of it.
    # #

    $text =~ s/[ \t\r\n]+\z//;

    if ( length( $text ) > NEWS_BYTES_MAX )
    {
        $text   = substr( $text, 0, NEWS_BYTES_MAX + 1 );
        $text   =~ s/[ \t\r\n]+[^ \t\r\n]{0,200}\z//;
        $text   =~ s/[ \t\r\n.,:;!?\-]+\z//;
        $text   .= $text =~ m{https?://[^ \t\r\n]+\z} ? " ..." : "...";
    }

    utf8::decode( $text );

    $text =~ s/\A\x{FEFF}//;
    $text =~ s/\r\n?/\n/g;

    return ( "" )
        if $text =~ /\A\s*[<{\[]/;

    my $date    = "";
    my $body    = $text;

    if ( $text =~ /\A\s*([0-9]{4}-[0-9]{2}-[0-9]{2})[ \t]*(?:\n(.*))?\z/s )
    {
        $date   = $1;
        $body   = defined( $2 ) ? $2 : "";
    }

    # #
    #   Word processors change these; switch back to normal chars
    # #

    $body =~ tr/\x{2018}\x{2019}\x{201C}\x{201D}\x{2013}\x{2014}\x{2022}\x{00A0}/''""\-\-\- /;

    my @paragraphs;
    foreach my $line ( split( /\n\s*\n/, $body ) )
    {
        $line =~ s/\s+/ /g;
        $line =~ s/[^A-Za-z0-9 .,:;'"!?()\/_=#&%+@*\-]//g;
        $line =~ s/\A +| +\z//g;

        push( @paragraphs, $line )
            if $line ne "";
    }

    return ( "" )
        if !@paragraphs;

    return ( $date, @paragraphs );
}

# #
#   Sanitize › URI › Escape
#   
#   Make text safe to add to web addr (eg: query or param).
#   Convert utf8 text to bytes before encoding.
#	
#   Replacement for perl package URI::Escape::uri_escape; no external deps.
#   
#   Allowed:
#       a-z 0-9 - . _ ~
#   
#   Replace unallowed chars with percent encoded val:
#       space   => %20
#       =       => %3D
#       &       => %26
#   
#   @eg         https://configserver.dev/page
#                   => https%3A%2F%2Fconfigserver.dev%2Fpage
#   
#   @warn       Don't use to encode an entire url.
#               This sub encodes : and / such as:
#                   https://
#   
#	@ref        https://metacpan.org/pod/URI::Escape
#               https://raw.githubusercontent.com/libwww-perl/URI/185b40aabcef277d7dffdd2ba7c1c38f00302084/lib/URI/Escape.pm
#   
#   @usage      my $enc = ConfigServer::Sanitize::uri_escape( 'configserver=test&csf' );
#                   >   configserver%3Dtest%26csf
#   
#   
#   @param      str             str|undef       Text to encode
#   @return     encoded         str|undef       Encoded text
#                                                   undef       Input undef
# #

sub uri_escape
{
    my ( $str ) = @_;

    return undef
        if !defined( $str );

    utf8::encode( $str )
        if utf8::is_utf8( $str );

    $str =~ s/([^A-Za-z0-9\-\.\_\~])/sprintf( "%%%02X", ord( $1 ) )/ge;

    return $str;
}

1;
