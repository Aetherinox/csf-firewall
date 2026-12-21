#!/usr/bin/perl
#WHMADDON:addonupdates:ConfigServer Security&<b>Firewall</b>
###############################################################################
# Copyright 2006-2013, Way to the Web Limited
# URL: http://www.configserver.com
# Email: sales@waytotheweb.com
###############################################################################
# start main

use File::Find;
use Fcntl qw(:DEFAULT :flock);
use Sys::Hostname qw(hostname);
use IPC::Open3;

open (IN, "</etc/csf/version.txt") or die $!;
$myv = <IN>;
close (IN);
chomp $myv;

$script = "/csf/index.cgi";
$images = "/csf/images";

do '../web-lib.pl';      
&init_config();         
&ReadParse();
%FORM = %in;

header("ConfigServer Security & Firewall",,,,,,,"");

print "<img src='images/csf_small.png' align='absmiddle' /> <b style='font-size: 14px'>ConfigServer Security & Firewall - csf v$myv</b>";
print "<style type='text/css'>\ntable { border-collapse: separate; border-spacing: 1px}\ntd {padding: 4px}\n</style>\n";

do "/etc/csf/csfui.pl";

1;
