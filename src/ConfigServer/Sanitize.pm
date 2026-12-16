# #
#   @app                ConfigServer Firewall & Security (CSF)
#                       Login Failure Daemon (LFD)
#   @website            https://configserver.dev
#   @docs               https://docs.configserver.dev
#   @download           https://download.configserver.dev
#   @repo               https://github.com/Aetherinox/csf-firewall
#   @copyright          Copyright (C) 2025-2026 Aetherinox
#                       Copyright (C) 2006-2025 Jonathan Michaelson
#                       Copyright (C) 2006-2025 Way to the Web Ltd.
#   @license            GPLv3
#   @updated            12.13.2026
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
    ConfigServer::Sanitize::uri_escape( 'a=b&c' );              # a%3Db%26c

=head1 FUNCTIONS

=over 4

=item html_escape( $text, [ $chars ] )

Escapes the characters & < > " ' as html entities. The optional C<$chars> picks which one to escape.

=item html_safe( $text )

Escape html, but keep tags listed in C<%MAP_HTML_WHITELIST_TAGS>.

=item strip_ansi( $text )

Remove terminal colors and styles.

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
use Carp;

# #
#	Declare › Export
# #

use Exporter    qw( import );
our @ISA         = qw( Exporter );
our @EXPORT_OK   = qw( html_safe html_escape uri_escape strip_ansi );

# #
#   Declare › Version
# #

our $VERSION    = '16.02';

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
#   @param      str             str|undef       Text with ansi codes
#   @return     clean           str             Text cleaned (no ansi)
#                                                   str         Stripped text (without ansi)
#                                                   ''          Input undef
# #

sub strip_ansi
{
    my ( $str ) = @_;

    return ''
        if !defined( $str );

    $str =~ s/\e\[[0-9;]*m//g;

    return $str;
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
