#!/usr/bin/perl
#WHMADDON:addonupdates:ConfigServer Security&<b>Firewall</b>
###############################################################################
# Copyright 2006, Way to the Web Limited
# URL: http://www.waytotheweb.com
# Email: sales@waytotheweb.com
###############################################################################
BEGIN {
   push(@INC,"/usr/local/cpanel");
   push(@INC,"/usr/local/cpanel/whostmgr/docroot/cgi");
}

use File::Find;
use whmlib;
use Cpanel::PwCache qw(pwcheckos pwclearcache getpwent endpwent);
use Sys::Hostname qw(hostname);
use Cpanel;
use Cpanel::Carp;
use Cpanel::cPanelFunctions ();
pwcheckos();

require 'parseform.pl';

###############################################################################
# start main
use SafeFile;

my %FORM = parseform();

print "Content-type: text/html\r\n\r\n";

open (IN, "</etc/csf/version.txt") or die $!;
$myv = <IN>;
close (IN);
chomp $myv;

defheader("ConfigServer Security & Firewall - csf v$myv");

if (!$ACL{all}) {
        print "You do not have access to modify ConfigServer Firewall.\n";
        exit();
}

open (IN, "</usr/local/cpanel/version") or die $!;
my $cpv = <IN>;
close (IN);
chomp $cpv;
($cpv,undef) = split (/\./,$cpv,2);

if ($cpv < 11) {
	print <<EOF;
<style>
.tdshade1, .tdshade1_noborder { 
   background-color: #fff; 
   border: 1px #374646 solid; 
   font: 11px verdana, sans-serif;
   font-weight: normal; 
}

.tdshade12, .tdshade2_noborder { 
   background-color: #f3f3f3; 
   border: 1px #374646 solid; 
   font: 11px verdana, sans-serif;
   font-weight: normal;  
}
.tdshade1_noborder, .tdshade2_noborder {
    border: 0;
}
/* Begin Master CSS */
body {
   font:11px verdana, arial, sans-serif;
   background-color:#fff;
   margin: 0;
   padding: 0;
}
a:link,
a:visited,
a:active {
   color: #00566A;
   text-decoration: none;
   font-size:11px;
}

a:hover {
   color: #F3960B;
   text-decoration: underline;
}
.errors{
    color:#FF0000;
    font-weight:bold;
	font-style:italic;
	font-family: Verdana,  Arial, sans-serif;
	font-size:13px;
	/*background: #fff url(../images/errorsgrade.png) repeat-x;*/
}  
h1{
   font:13px verdana, arial, helvetica, sans-serif;
   font-weight: bold;
   color: #000000;
}
h2{
	font-size: 12px;
	color:#000;
	font-variant:small-caps;
	border:none;
}
h2 a .little{
	font-size:10px;
}

/* Table Styles */
.sortable, 
.datatable{
        font-size:12px;
        font-family:Verdana,  Arial, sans-serif;
	border-left:1px solid #ccc;
	border-bottom:1px solid #ccc;
	border-collapse:collapse;
	padding:5px 0;
}
.sortable caption,
.datatable caption{
        color:#000;
        font-size: 12px;
}

/*
Table inside a table ?
   
   .sortable table,
.datatable table{
	border-collapse:collapse;
	border-bottom:1px solid #ccc;
}
*/

.sortable th,
.datatable th{
        font-size:12px;
	background-color:#fff;
        border-top:1px solid #ccc;
        border-right:1px solid #ccc;
	border-bottom:1px solid #ccc;
        height:30px;
	background:url(/images/tbl-bg.jpg) bottom repeat-x;
}   
.sortable th a,
.datatable th a{
	color:#000;
	padding:4px;
	font-variant: small-caps;
	font-weight:bold;
	text-decoration:none;
	font-size: 12px;
}
.sortable a:active,
.sortable th a:hover,
.datatable a:active,
.datatable th a:hover{
    color:#000;
    text-decoration:underline;
}
.sortable th a:visited,
.datatable th a:visited{
    color:#000;
    text-decoration:none;
}
.sortable a.sortheader,
.datatable a.sortheader{
    text-decoration: none;
    display: block;
}
table.sortable span.sortarrow,
table.datatable span.sortarrow{
    color: black;
    text-decoration: none;
}
table.sortable th .cell,
table.datatable th .cell{
	border-bottom:1px solid #666;
	border-top:1px solid #666;
}
.sortable tr,
.datatable tr{
	padding:0;
}
.sortable td,
.datatable td{
	padding:4px 0;
	border-right:1px solid #ccc;
/*	border-left:1px solid #ccc;*/
}
.sortable .cell-inner,
.datatable .cell-inner{
    border-right:1px solid #666;
    padding:3px;
}
.sortable .cell-inner-end,
.datatable .cell-inner-end{
    border-right:none;
    padding:3px;
}
.sortable a ,
.datatable a{
    color:#00566a;
    text-decoration:none;
}
.sortable .cell,
.datatable .cell{
	border-bottom:1px solid #ccc;
	border-right:1px solid #ccc;
	padding:0;
}
.sortable .cell-end,
.datatable .cell-end{
	border-bottom:1px solid #ccc;
}
.sortable .row-odd,
.datatable .row-odd{
	border-bottom:1px solid #ccc;
	border-right:1px solid #ccc;
        padding:2px;
	background-color: #f3f3f3;
}
.sortable .row-even,
.datatable .row-even{
	border-bottom:1px solid #ccc;
	border-right:1px solid #ccc;
        padding:2px;
	background-color: #fff;
}
.sortable .nobrd,
.datatable .nobrd{
        border-right:none;
}
.tdshade2 {
   padding:5px 0 5px 0;
   background-color: #f3f3f3;
}
.layouttbl{
        margin-top:12px;
}
.layouttbl th{
        background-color:#ffff;
}
.layouttbldesc{
	font-size:11px;
}
/*End of table styles*/
.scellheader,
.scellheader a {
    font-family: verdana, arial, helvetica, sans-serif;
    font-size: 11px;
    font-weight: bold;
    font-color: #000000;
    color: #000000;
}
.sscellheader {
    font-family: verdana, arial, helvetica, sans-serif;
    font-size: 11px;
    font-weight: normal;
    font-color: #000000;
    color: #000000;
}
</style>
EOF
}

my @myversion = `cat /etc/csf/version.txt`;
chomp @myversion;
my $myv = $myversion[0];

if ($FORM{action} eq "lfdstatus") {
	print "<p>Show lfd status...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `/etc/init.d/lfd status`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "lfdstart") {
	print "<p>Starting lfd...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `/etc/init.d/lfd start`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "lfdrestart") {
	print "<p>Restarting lfd...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `/etc/init.d/lfd restart`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "lfdstop") {
	print "<p>Stopping lfd...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `/etc/init.d/lfd stop`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "status") {
	print "<p>Show csf status...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `perl /etc/csf/csf.pl -l`;
	print "</pre></p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "start") {
	print "<p>Starting csf...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `perl /etc/csf/csf.pl -s`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "restart") {
	print "<p>Restarting csf...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `perl /etc/csf/csf.pl -r`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "stop") {
	print "<p>Stopping csf...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `perl /etc/csf/csf.pl -f`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "disable") {
	print "<p>Disabling csf...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `perl /etc/csf/csf.pl -x`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "enable") {
	print "<p>Enabling csf...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `perl /etc/csf/csf.pl -e`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "tail") {
	print "<p>Displaying the last $FORM{lines} lines of /var/log/lfd.log...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `tail -$FORM{lines} /var/log/lfd.log`;
	print "</pre></p>\n";
	if ($FORM{refresh}) {
print <<END;
<script language="JavaScript">

//Refresh page script- By Brett Taylor (glutnix\@yahoo.com.au)
//Modified by Dynamic Drive for NS4, NS6+
//Visit http://www.dynamicdrive.com for this script

//configure refresh interval (in seconds)
var countDownInterval=5;
//configure width of displayed text, in px (applicable only in NS4)
var c_reloadwidth=200
var page_url = "addon_csf.cgi?action=tail&lines=$FORM{lines}&refresh=$FORM{refresh}";
</script>


<ilayer id="c_reload" width=&{c_reloadwidth}; ><layer id="c_reload2" width=&{c_reloadwidth}; left=0 top=0></layer></ilayer>

<script>

var countDownTime=countDownInterval+1;
function countDown(){
countDownTime--;
if (countDownTime <0){
countDownTime=countDownInterval;
clearTimeout(counter);
window.location.href=page_url;
return
}
if (document.all) //if IE 4+
document.all.countDownText.innerText = countDownTime+" ";
else if (document.getElementById) //else if NS6+
document.getElementById("countDownText").innerHTML=countDownTime+" "
else if (document.layers){ //CHANGE TEXT BELOW TO YOUR OWN
document.c_reload.document.c_reload2.document.write('This page will <b><u><a href="javascript:window.location.href=page_url">refresh</a></u></b> in <b id="countDownText">'+countDownTime+' </b> seconds')
document.c_reload.document.c_reload2.document.close()
}
counter=setTimeout("countDown()", 1000);
}

function startit(){
if (document.all||document.getElementById) //CHANGE TEXT BELOW TO YOUR OWN
document.write('This page will <b><u><a href="javascript:window.location.href=page_url">refresh</a></u></b> in <b id="countDownText">'+countDownTime+' </b> seconds')
countDown()
}

if (document.all||document.getElementById)
startit()
else
window.onload=startit

</script>
END
	}
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "readme") {
	print "<pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `cat /etc/csf/readme.txt`;
	print "</pre>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "servercheck") {
	$verbose = $FORM{verbose};
	do "/etc/csf/servercheck.pm";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='servercheck'><input type='hidden' name='verbose' value='1'><input type='submit' value='Run Again and Display All Comments'></form>";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='servercheck'><input type='submit' value='Run Again'></form>";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "restartboth") {
	print "<p>Restarting csf...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `perl /etc/csf/csf.pl -r`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p>Restarting lfd...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `/etc/init.d/lfd restart`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "remapf") {
	print "<p>Removing APF...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `rm -fv /etc/cron.daily/fw /etc/logrotate.d/apf; /sbin/chkconfig apf off ; /sbin/chkconfig apf --del ; rm -Rfv /etc/apf*`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p><b>Note: You should check the root cron and /etc/crontab to ensure that there are no apf related cron jobs remaining</b></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "rembfd") {
	print "<p>Removing APF...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `rm -fv /etc/cron.d/bfd /etc/logrotate.d/bfd ; rm -Rfv /usr/local/bfd*`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "qallow") {
	print "<p>Allowing $FORM{ip}...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `perl /etc/csf/csf.pl -a $FORM{ip}`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "qdeny") {
	print "<p>Blocking $FORM{ip}...</p>\n<p><pre style='font-family: Courier New, Courier; font-size: 12px'>\n";
	print `perl /etc/csf/csf.pl -d $FORM{ip}`;
	print "</p>\n<p>...<b>Done</b>.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "allow") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.allow");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;
	my $max = 80;
	foreach my $line (@confdata) {if (length($line) > $max) {$max = length($line) + 1}}

	print "<form action='addon_csf.cgi' method='post'>\n";
	print "<input type='hidden' name='action' value='saveallow'>\n";
	print "<fieldset><legend><b>Edit csf.allow</b></legend>\n";
	print "<table style='border: 1px black solid' align='center'>\n";
	print "<tr><td><textarea name='formdata' cols='$max' rows='40' style='font-family: Courier New, Courier; font-size: 12px'>\n";
	foreach my $line (@confdata) {
		print $line."\n";;
	}
	print "</textarea></td></tr></table></fieldset>\n";
	print "<p align='center'><input type='submit' value='Change'></p>\n";
	print "</form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "saveallow") {
	$FORM{formdata} =~ s/\r//g;
	my $outlock = SafeFile::safeopen(\*OUT,">","/etc/csf/csf.allow");
	if ($FORM{formdata} !~ /\n$/) {$FORM{formdata} .= "\n"}
	print OUT $FORM{formdata};
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>Changes saved. You should restart csf.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='restartboth'><input type='submit' value='Restart csf+lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "ignore") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.ignore");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;
	my $max = 80;
	foreach my $line (@confdata) {if (length($line) > $max) {$max = length($line) + 1}}

	print "<form action='addon_csf.cgi' method='post'>\n";
	print "<input type='hidden' name='action' value='saveignore'>\n";
	print "<fieldset><legend><b>Edit csf.ignore</b></legend>\n";
	print "<table style='border: 1px black solid' align='center'>\n";
	print "<tr><td><textarea name='formdata' cols='$max' rows='40' style='font-family: Courier New, Courier; font-size: 12px'>\n";
	foreach my $line (@confdata) {
		print $line."\n";;
	}
	print "</textarea></td></tr></table></fieldset>\n";
	print "<p align='center'><input type='submit' value='Change'></p>\n";
	print "</form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "saveignore") {
	$FORM{formdata} =~ s/\r//g;
	my $outlock = SafeFile::safeopen(\*OUT,">","/etc/csf/csf.ignore");
	if ($FORM{formdata} !~ /\n$/) {$FORM{formdata} .= "\n"}
	print OUT $FORM{formdata};
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>Changes saved. You should restart lfd.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='lfdrestart'><input type='submit' value='Restart lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "pignore") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.pignore");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;
	my $max = 80;
	foreach my $line (@confdata) {if (length($line) > $max) {$max = length($line) + 1}}

	print "<form action='addon_csf.cgi' method='post'>\n";
	print "<input type='hidden' name='action' value='savepignore'>\n";
	print "<fieldset><legend><b>Edit csf.pignore</b></legend>\n";
	print "<table style='border: 1px black solid' align='center'>\n";
	print "<tr><td><textarea name='formdata' cols='$max' rows='40' style='font-family: Courier New, Courier; font-size: 12px'>\n";
	foreach my $line (@confdata) {
		print $line."\n";;
	}
	print "</textarea></td></tr></table></fieldset>\n";
	print "<p align='center'><input type='submit' value='Change'></p>\n";
	print "</form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "savepignore") {
	$FORM{formdata} =~ s/\r//g;
	my $outlock = SafeFile::safeopen(\*OUT,">","/etc/csf/csf.pignore");
	if ($FORM{formdata} !~ /\n$/) {$FORM{formdata} .= "\n"}
	print OUT $FORM{formdata};
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>Changes saved. You should restart lfd.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='lfdrestart'><input type='submit' value='Restart lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "fignore") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.fignore");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;
	my $max = 80;
	foreach my $line (@confdata) {if (length($line) > $max) {$max = length($line) + 1}}

	print "<form action='addon_csf.cgi' method='post'>\n";
	print "<input type='hidden' name='action' value='savefignore'>\n";
	print "<fieldset><legend><b>Edit csf.fignore</b></legend>\n";
	print "<table style='border: 1px black solid' align='center'>\n";
	print "<tr><td><textarea name='formdata' cols='$max' rows='40' style='font-family: Courier New, Courier; font-size: 12px'>\n";
	foreach my $line (@confdata) {
		print $line."\n";;
	}
	print "</textarea></td></tr></table></fieldset>\n";
	print "<p align='center'><input type='submit' value='Change'></p>\n";
	print "</form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "savefignore") {
	$FORM{formdata} =~ s/\r//g;
	my $outlock = SafeFile::safeopen(\*OUT,">","/etc/csf/csf.fignore");
	if ($FORM{formdata} !~ /\n$/) {$FORM{formdata} .= "\n"}
	print OUT $FORM{formdata};
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>Changes saved. You should restart lfd.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='lfdrestart'><input type='submit' value='Restart lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "signore") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.signore");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;
	my $max = 80;
	foreach my $line (@confdata) {if (length($line) > $max) {$max = length($line) + 1}}

	print "<form action='addon_csf.cgi' method='post'>\n";
	print "<input type='hidden' name='action' value='savesignore'>\n";
	print "<fieldset><legend><b>Edit csf.signore</b></legend>\n";
	print "<table style='border: 1px black solid' align='center'>\n";
	print "<tr><td><textarea name='formdata' cols='$max' rows='40' style='font-family: Courier New, Courier; font-size: 12px'>\n";
	foreach my $line (@confdata) {
		print $line."\n";;
	}
	print "</textarea></td></tr></table></fieldset>\n";
	print "<p align='center'><input type='submit' value='Change'></p>\n";
	print "</form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "savesignore") {
	$FORM{formdata} =~ s/\r//g;
	my $outlock = SafeFile::safeopen(\*OUT,">","/etc/csf/csf.signore");
	if ($FORM{formdata} !~ /\n$/) {$FORM{formdata} .= "\n"}
	print OUT $FORM{formdata};
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>Changes saved. You should restart lfd.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='lfdrestart'><input type='submit' value='Restart lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "dirwatch") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.dirwatch");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;
	my $max = 80;
	foreach my $line (@confdata) {if (length($line) > $max) {$max = length($line) + 1}}

	print "<form action='addon_csf.cgi' method='post'>\n";
	print "<input type='hidden' name='action' value='savedirwatch'>\n";
	print "<fieldset><legend><b>Edit csf.dirwatch</b></legend>\n";
	print "<table style='border: 1px black solid' align='center'>\n";
	print "<tr><td><textarea name='formdata' cols='$max' rows='40' style='font-family: Courier New, Courier; font-size: 12px'>\n";
	foreach my $line (@confdata) {
		print $line."\n";;
	}
	print "</textarea></td></tr></table></fieldset>\n";
	print "<p align='center'><input type='submit' value='Change'></p>\n";
	print "</form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "savedirwatch") {
	$FORM{formdata} =~ s/\r//g;
	my $outlock = SafeFile::safeopen(\*OUT,">","/etc/csf/csf.dirwatch");
	if ($FORM{formdata} !~ /\n$/) {$FORM{formdata} .= "\n"}
	print OUT $FORM{formdata};
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>Changes saved. You should restart lfd.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='lfdrestart'><input type='submit' value='Restart lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "dyndns") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.dyndns");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;
	my $max = 80;
	foreach my $line (@confdata) {if (length($line) > $max) {$max = length($line) + 1}}

	print "<form action='addon_csf.cgi' method='post'>\n";
	print "<input type='hidden' name='action' value='savedyndns'>\n";
	print "<fieldset><legend><b>Edit csf.dyndns</b></legend>\n";
	print "<table style='border: 1px black solid' align='center'>\n";
	print "<tr><td><textarea name='formdata' cols='$max' rows='40' style='font-family: Courier New, Courier; font-size: 12px'>\n";
	foreach my $line (@confdata) {
		print $line."\n";;
	}
	print "</textarea></td></tr></table></fieldset>\n";
	print "<p align='center'><input type='submit' value='Change'></p>\n";
	print "</form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "savedyndns") {
	$FORM{formdata} =~ s/\r//g;
	my $outlock = SafeFile::safeopen(\*OUT,">","/etc/csf/csf.dyndns");
	if ($FORM{formdata} !~ /\n$/) {$FORM{formdata} .= "\n"}
	print OUT $FORM{formdata};
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>Changes saved. You should restart lfd.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='lfdrestart'><input type='submit' value='Restart lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "deny") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.deny");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;
	my $max = 80;
	foreach my $line (@confdata) {if (length($line) > $max) {$max = length($line) + 1}}

	print "<form action='addon_csf.cgi' method='post'>\n";
	print "<input type='hidden' name='action' value='savedeny'>\n";
	print "<fieldset><legend><b>Edit csf.deny</b></legend>\n";
	print "<table style='border: 1px black solid' align='center'>\n";
	print "<tr><td><textarea name='formdata' cols='$max' rows='40' style='font-family: Courier New, Courier; font-size: 12px'>\n";
	foreach my $line (@confdata) {
		print $line."\n";;
	}
	print "</textarea></td></tr></table></fieldset>\n";
	print "<p align='center'><input type='submit' value='Change'></p>\n";
	print "</form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "savedeny") {
	$FORM{formdata} =~ s/\r//g;
	my $outlock = SafeFile::safeopen(\*OUT,">","/etc/csf/csf.deny");
	if ($FORM{formdata} !~ /\n$/) {$FORM{formdata} .= "\n"}
	print OUT $FORM{formdata};
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>Changes saved. You should restart csf.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='restartboth'><input type='submit' value='Restart csf+lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "templates") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/$FORM{template}");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;
	my $max = 80;
	foreach my $line (@confdata) {if (length($line) > $max) {$max = length($line) + 1}}

	print "<form action='addon_csf.cgi' method='post'>\n";
	print "<input type='hidden' name='action' value='savetemplates'>\n";
	print "<input type='hidden' name='template' value='$FORM{template}'>\n";
	print "<fieldset><legend><b>Edit $FORM{template}</b></legend>\n";
	print "<table style='border: 1px black solid' align='center'>\n";
	print "<tr><td><textarea name='formdata' cols='$max' rows='40' style='font-family: Courier New, Courier; font-size: 12px' wrap='off'>\n";
	foreach my $line (@confdata) {
		print $line."\n";;
	}
	print "</textarea></td></tr></table></fieldset>\n";
	print "<p align='center'><input type='submit' value='Change'></p>\n";
	print "</form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "savetemplates") {
	$FORM{formdata} =~ s/\r//g;
	my $outlock = SafeFile::safeopen(\*OUT,">","/etc/csf/$FORM{template}");
	if ($FORM{formdata} !~ /\n$/) {$FORM{formdata} .= "\n"}
	print OUT $FORM{formdata};
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>Changes saved.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "ms_config") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/usr/local/apache/conf/$FORM{template}");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;

	print "<form action='addon_csf.cgi' method='post'>\n";
	print "<input type='hidden' name='action' value='savems_config'>\n";
	print "<input type='hidden' name='template' value='$FORM{template}'>\n";
	print "<fieldset><legend><b>Edit $FORM{template}</b></legend>\n";
	print "<table style='border: 1px black solid' align='center'>\n";
	print "<tr><td><textarea name='formdata' cols='80' rows='40' style='font-family: Courier New, Courier; font-size: 12px' wrap='off'>\n";
	foreach my $line (@confdata) {
		print $line."\n";;
	}
	print "</textarea></td></tr></table></fieldset>\n";
	print "<p align='center'><input type='submit' value='Change'></p>\n";
	print "</form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "savems_config") {
	$FORM{formdata} =~ s/\r//g;
	my $outlock = SafeFile::safeopen(\*OUT,">","/usr/local/apache/conf/$FORM{template}");
	if ($FORM{formdata} !~ /\n$/) {$FORM{formdata} .= "\n"}
	print OUT $FORM{formdata};
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>Changes saved.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "ms_list") {
	&modsec;
}
elsif ($FORM{action} eq "conf") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.conf");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;

	print "<fieldset><legend><b>Edit ConfigServer Firewall</b></legend>\n";
	print "<form action='addon_csf.cgi' method='post'>\n";
	print "<input type='hidden' name='action' value='saveconf'>\n";
	print "<table align='center' style='background: white; border: 1px black solid; color:black'>\n";
	foreach my $line (@confdata) {
		if (($line !~ /^\#/) and ($line =~ /=/)) {
			my ($start,$end) = split (/=/,$line);
			my $name = $start;
			$name =~ s/\s/\_/g;
			if ($end =~ /\"(.*)\"/) {$end = $1}
			my $size = length($end) + 4;
			print "<tr><td style='font-family: Courier New, Courier; font-size: 12px'><b>$start</b> = <input type='text' name='$name' value='$end' size='$size'></td></tr>\n";
		} else {
			$line =~ s/</&lt;/g;
			$line =~ s/>/&gt;/g;
			$line =~ s/\n/<br>\n/g;
			print "<tr><td>$line</td></tr>\n";
		}
	}
	print "</table></fieldset>\n";
	print "<p align='center'><input type='submit' value='Change'></p>\n";
	print "</form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "saveconf") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.conf");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;

	my $outlock = SafeFile::safeopen(\*OUT,">","/etc/csf/csf.conf");
	for (my $x = 0; $x < @confdata;$x++) {
		if (($confdata[$x] !~ /^\#/) and ($confdata[$x] =~ /=/)) {
			my ($start,$end) = split (/=/,$confdata[$x]);
			my $name = $start;
			$name =~ s/\s/\_/g;
			print OUT "$start= \"$FORM{$name}\"\n";
		} else {
			print OUT "$confdata[$x]\n";
		}
	}
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>Changes saved. You should restart both csf and lfd.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='restartboth'><input type='submit' value='Restart csf+lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "viewlogs") {
	$| = 1;
	print "Processing logs...\n";

	my $lookups = "";
	if ($FORM{lookups}) {$lookups = "-n"}

	system("/usr/local/cpanel/whostmgr/docroot/cgi/fw/fwlogwatch-1.1/fwlogwatch -w -o /usr/local/cpanel/whostmgr/docroot/cgi/fw/log.html -t -e -z -p -s -d -y -P n -O td $lookups");

	print "...Done<p>Click <b><a href='fw/log.html'>here</a></b> to view the report.";
}
elsif ($FORM{action} eq "sips") {
	my @ipdata = `/scripts/ipusage`;
	chomp @ipdata;
	print "<form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='sipsave'><br>\n";
	print "<table align='center' cellpadding='4'>\n";
	print "<tr class='scellheader'><td>IP Address</td><td>Status</td><td>Deny IP</td></tr>\n";
	my $class = "tdshade1_noborder";

	my %sips;
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.sips");
	my @data = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @data;
	foreach my $line (@data) {
		if ($line =~ /^\d+\.\d+\.\d+\.\d+$/) {$sips{$line} = 1}
	}

	foreach my $line (@ipdata) {
		if ($line =~ /^\d+\.\d+\.\d+\.\d+/) {
			my ($ip,$usage) = split (/\s/,$line,2);
			my $txt = "Unused";
			if ($usage) {$txt = "In use"}
			my $chk = "ip_$ip";
			$chk =~ s/\./\_/g;
			my $checked = "";
			if ($sips{$ip}) {$checked = "checked"}
			print "<tr class='$class'><td>$ip</td><td><b><a href='/scripts/ipusage' target='_blank' title='View IP Usage'>$txt</a></b></td><td align='center'><input type='checkbox' name='$chk' $checked></td></tr>\n";
			if ($class eq "tdshade1_noborder") {$class = "tdshade2_noborder"} else {$class = "tdshade1_noborder"}
		}
	}

	print "<tr class='scellheader'><td colspan='3' align='center'><input type='submit' value='Change'></td></tr>\n";
	print "</table></form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "sipsave") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.sips");
	my @data = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @data;

	my $inlock = SafeFile::safeopen(\*OUT,">","/etc/csf/csf.sips");
	foreach my $line (@data) {
		if ($line =~ /^\#/) {print OUT "$line\n"} else {last}
	}
	foreach my $key (keys %FORM) {
		if ($key =~ /^ip_(.*)/) {
			my $ip = $1;
			$ip =~ s/\_/\./g;
			print OUT "$ip\n";
		}
	}
	SafeFile::safeclose(\*OUT,$inlock);

	print "<p>Changes saved. You should restart csf.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='restart'><input type='submit' value='Restart csf'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "quick") {
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.conf");
	my @config = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @config;

	foreach my $line (@config) {
		if ($line =~ /^\#/) {next}
		if ($line !~ /=/) {next}
		my ($name,$value) = split (/=/,$line);
		$name =~ s/\s//g;
		if ($value =~ /\"(.*)\"/) {
			$value = $1;
		} else {
			&error(__LINE__,"Invalid configuration line");
		}
		$config{$name} = $value;
	}

	print "<form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='quicksave'><br>\n";

	print "<table align='center' width='95%' border='0' cellspacing='0' cellpadding='0' class='datatable'>\n";
	print "<tr><th align='left'>Firewall Security Level</th></tr><tr><td align='left' class='cell'><table width='100%' cellpadding='4' cellspacing='0' align='center' class='datatable'>\n";

	print "<tr class='tdshade1'><td><b>Setting</b> (see the Firewall Configuration for more information)</td><td align='center'><b>Current</b></td><td align='center'><b>Low</b><br>(default)</td><td align='center'><b>Medium</b></td><td align='center'><b>High</b></td></tr>\n";
	print "<tr class='tdshade1_noborder'><td>Allow incoming PING</td><td align='center'><b>$config{ICMP_IN}</b></td><td align='center'>1</td><td align='center'>1</td><td align='center'>0</td></tr>\n";
	print "<tr class='tdshade2_noborder'><td>Allow outgoing PING</td><td align='center'><b>$config{ICMP_OUT}</b></td><td align='center'>1</td><td align='center'>0</td><td align='center'>0</td></tr>\n";
	print "<tr class='tdshade1_noborder'><td>Block outgoing SMTP except for root, exim and mailman</td><td align='center'><b>$config{SMTP_BLOCK}</b></td><td align='center'>0</td><td align='center'>1</td><td align='center'>1</td></tr>\n";
	print "<tr class='tdshade2_noborder'><td>Enable login failure detection of Apache .htpasswd connections</td><td align='center'><b>$config{LF_HTACCESS}</b></td><td align='center'>0</td><td align='center'>0</td><td align='center'>1</td></tr>\n";
	print "<tr class='tdshade1_noborder'><td>Enable failure detection of Apache mod_security connections<br>(requires mod_security to work)</td><td align='center'><b>$config{LF_MODSEC}</b></td><td align='center'>0</td><td align='center'>1</td><td align='center'>1</td></tr>\n";
	print "<tr class='tdshade2_noborder'><td>Enable scanning of the exim mainlog for repeated emails sent from scripts<br>(requires extended exim logging)</td><td align='center'><b>$config{LF_SCRIPT_ALERT}</b></td><td align='center'>0</td><td align='center'>1</td><td align='center'>1</td></tr>\n";
	print "<tr class='tdshade1_noborder'><td>Enable IP range blocking using the DShield Block List</td><td align='center'><b>$config{LF_DSHIELD}</b></td><td align='center'>0</td><td align='center'>86400</td><td align='center'>86400</td></tr>\n";
	print "<tr class='tdshade2_noborder'><td>Enable IP range blocking using the Spamhaus DROP List</td><td align='center'><b>$config{LF_SPAMHAUS}</b></td><td align='center'>0</td><td align='center'>86400</td><td align='center'>86400</td></tr>\n";
	print "<tr class='tdshade1_noborder'><td>Enable Connection Tracking</td><td align='center'><b>$config{CT_LIMIT}</b></td><td align='center'>0</td><td align='center'>400</td><td align='center'>300</td></tr>\n";
	print "<tr class='tdshade2_noborder'><td>Permanently block Connection Tracking triggered IPs</td><td align='center'><b>$config{CT_PERMANENT}</b></td><td align='center'>0</td><td align='center'>0</td><td align='center'>1</td></tr>\n";
	print "<tr class='tdshade1_noborder'><td>Enable Directory Watching</td><td align='center'><b>$config{LF_DIRWATCH}</b></td><td align='center'>300</td><td align='center'>120</td><td align='center'>60</td></tr>\n";
	print "<tr class='tdshade2_noborder'><td>Remove suspicious files</td><td align='center'><b>$config{LF_DIRWATCH_DISABLE}</b></td><td align='center'>0</td><td align='center'>1</td><td align='center'>1</td></tr>\n";
	print "<tr class='tdshade1_noborder'><td>Enable Process Tracking</td><td align='center'><b>$config{PT_LIMIT}</b></td><td align='center'>60</td><td align='center'>60</td><td align='center'>30</td></tr>\n";
	print "<tr class='tdshade2_noborder'><td>Enable User Process Tracking</td><td align='center'><b>$config{PT_USERPROC}</b></td><td align='center'>0</td><td align='center'>15</td><td align='center'>8</td></tr>\n";
	print "<tr class='tdshade1_noborder'><td>Skip Apache Process Tracking</td><td align='center'><b>$config{PT_SKIP_HTTP}</b></td><td align='center'>1</td><td align='center'>1</td><td align='center'>0</td></tr>\n";
	print "<tr class='tdshade1'><td colspan='2'><b>Select quick firewall protection level</b></td><td align='center'><input name='quickselect' type='submit' value='Low'></td><td align='center'><input name='quickselect' type='submit' value='Medium'></td><td align='center'><input name='quickselect' type='submit' value='High'></td></tr>\n";
	print "</table></td></tr></table></form>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "quicksave") {
	my %newconf;
	if ($FORM{quickselect} eq "Low") {
		$newconf{ICMP_IN} = "1";
		$newconf{ICMP_OUT} = "1";
		$newconf{SMTP_BLOCK} = "0";
		$newconf{LF_HTACCESS} = "0";
		$newconf{LF_MODSEC} = "0";
		$newconf{LF_SCRIPT_ALERT} = "0";
		$newconf{LF_DSHIELD} = "0";
		$newconf{LF_SPAMHAUS} = "0";
		$newconf{CT_LIMIT} = "0";
		$newconf{CT_PERMANENT} = "0";
		$newconf{PT_SKIP_HTTP} = "1";
		$newconf{PT_LIMIT} = "60";
		$newconf{PT_USERPROC} = "0";
		$newconf{LF_DIRWATCH_DISABLE} = "0";
		$newconf{LF_DIRWATCH} = "300";
	}
	if ($FORM{quickselect} eq "Medium") {
		$newconf{ICMP_IN} = "1";
		$newconf{ICMP_OUT} = "0";
		$newconf{SMTP_BLOCK} = "1";
		$newconf{LF_HTACCESS} = "0";
		$newconf{LF_MODSEC} = "1";
		$newconf{LF_SCRIPT_ALERT} = "1";
		$newconf{LF_DSHIELD} = "86400";
		$newconf{LF_SPAMHAUS} = "86400";
		$newconf{CT_LIMIT} = "400";
		$newconf{CT_PERMANENT} = "0";
		$newconf{PT_SKIP_HTTP} = "1";
		$newconf{PT_LIMIT} = "60";
		$newconf{PT_USERPROC} = "15";
		$newconf{LF_DIRWATCH_DISABLE} = "1";
		$newconf{LF_DIRWATCH} = "120";
	}
	if ($FORM{quickselect} eq "High") {
		$newconf{ICMP_IN} = "0";
		$newconf{ICMP_OUT} = "0";
		$newconf{SMTP_BLOCK} = "1";
		$newconf{LF_HTACCESS} = "1";
		$newconf{LF_MODSEC} = "1";
		$newconf{LF_SCRIPT_ALERT} = "1";
		$newconf{LF_DSHIELD} = "86400";
		$newconf{LF_SPAMHAUS} = "86400";
		$newconf{CT_LIMIT} = "300";
		$newconf{CT_PERMANENT} = "1";
		$newconf{PT_SKIP_HTTP} = "0";
		$newconf{PT_LIMIT} = "30";
		$newconf{PT_USERPROC} = "8";
		$newconf{LF_DIRWATCH_DISABLE} = "1";
		$newconf{LF_DIRWATCH} = "60";
	}
	
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.conf");
	my @confdata = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @confdata;

	my $outlock = SafeFile::safeopen(\*OUT,">","/etc/csf/csf.conf");
	for (my $x = 0; $x < @confdata;$x++) {
		if (($confdata[$x] !~ /^\#/) and ($confdata[$x] =~ /=/)) {
			my ($start,$end) = split (/\s=\s/,$confdata[$x]);
			my $name = $start;
			if (defined $newconf{$name}) {
				print OUT "$name = \"$newconf{$name}\"\n";
			} else {
				print OUT "$confdata[$x]\n";
			}
		} else {
			print OUT "$confdata[$x]\n";
		}
	}
	SafeFile::safeclose(\*OUT,$outlock);

	print "<p>$FORM{quickselect} security level settings saved. You should restart both csf and lfd.</p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='restartboth'><input type='submit' value='Restart csf+lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
elsif ($FORM{action} eq "upgrade") {
	$| = 1;

	print "<pre style='font-family: Courier New, Courier; font-size: 12px'>";

	if (-e "/usr/src/csf.tgz") {unlink ("/usr/src/csf.tgz") or die $!}
	print "Retrieving new csf package...\n";
	use LWP::UserAgent;
	my $ua = LWP::UserAgent->new;
	my $req = HTTP::Request->new(GET => "http://www.configserver.com/free/csf.tgz");
	my $res;
	eval {
		local $SIG{__DIE__} = undef;
		local $SIG{'ALRM'} = sub {die};
		alarm(300);
		$res = $ua->request($req);
		alarm(0);
	};
	alarm(0);
	unless ( $res->is_success) {
		print "Unable to connect to configserver.com at this time: ".$res->message."\n";
		exit;
	}
	open (OUT, ">/usr/src/csf.tgz") or die $!;
	binmode (OUT);
	print OUT $res->content;
	close (OUT);
	if (! -z "/usr/src/csf/csf.tgz") {
		print "\nUnpacking new csf package...\n";
		if ($config{GENERIC}) {
			system ("cd /usr/src ; tar -xzf csf.tgz ; cd csf ; sh install.generic.sh");
		} else {
			system ("cd /usr/src ; tar -xzf csf.tgz ; cd csf ; sh install.sh");
		}
		print "\nTidying up...\n";
		system ("rm -Rfv /usr/src/csf*");
		print "\nRestarting csf and lfd...\n";
		close (CSFLOCKFILE);
		system ("perl /etc/csf/csf.pl -r ; /etc/init.d/lfd restart");
		print "\n...All done.\n";
	}

	print "</pre>";

	open (IN, "</etc/csf/version.txt") or die $!;
	$myv = <IN>;
	close (IN);
	chomp $myv;

	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='hidden' name='action' value='restartboth'><input type='submit' value='Restart csf+lfd'></form></p>\n";
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
else {
	@iptstatus = `iptables -L INPUT -n`;
	chomp @iptstatus;
	$status = "Running";
	if ($iptstatus[0] =~ /policy ACCEPT/) {$status = "<b><font color='red'>Stopped!</font></b>"}
	my $inlock = SafeFile::safeopen(\*IN,"<","/etc/csf/csf.conf");
	my @config = <IN>;
	SafeFile::safeclose(\*IN,$inlock);
	chomp @config;

	foreach my $line (@config) {
		if ($line =~ /^\#/) {next}
		if ($line !~ /=/) {next}
		my ($name,$value) = split (/=/,$line);
		$name =~ s/\s//g;
		if ($value =~ /\"(.*)\"/) {
			$value = $1;
		} else {
			&error(__LINE__,"Invalid configuration line");
		}
		$config{$name} = $value;
	}
	if ($config{TESTING}) {$status .= " <b>[<font color='red'>TEST MODE ENABLED</font>]</b> - don't forget to disable TESTING in the configuration"}

	print "<table align='center' width='95%' border='0' cellspacing='0' cellpadding='0' class='datatable'>\n";
	print "<tr><th align='center' colspan='2'>Firewall Status: $status</th></tr></table><br>\n";

	print "<table align='center' width='95%' border='0' cellspacing='0' cellpadding='0' class='datatable'>\n";
	print "<tr><th align='left' colspan='2'>Server Security Check</th></tr>";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='servercheck'><input type='submit' value='Check Server Security'></td><td width='100%'>Performs a basic security and settings check on the server</td></form></tr>\n";
	print "<tr><th align='left' colspan='2'>csf - ConfigServer Firewall</th></tr>";
	print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='quick'><input type='submit' value='Firewall Security Level'></td><td width='100%'>Pre-configured settings for Low, Medium or High firewall security</td></form></tr>\n";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='conf'><input type='submit' value='Firewall Configuration'></td><td width='100%'>Edit the configuration file for the csf firewall and lfd</td></form></tr>\n";
	print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='allow'><input type='submit' value='Firewall Allow IPs'></td><td width='100%'>Edit the IP address allow file</td></form></tr>\n";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='deny'><input type='submit' value='Firewall Deny IPs'></td><td width='100%'>Edit the IP address deny file</td></form></tr>\n";
	print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='status'><input type='submit' value='Firewall Rules'></td><td width='100%'>Display the active iptables rules</td></form></tr>\n";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='disable'><input type='submit' value='Firewall Disable'></td><td width='100%'>Completely disables csf and lfd</td></form></tr>\n";
	print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='enable'><input type='submit' value='Firewall Enable'></td><td width='100%'>Enables csf and lfd if previously Disabled</td></form></tr>\n";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='start'><input type='submit' value='Firewall Start'></td><td width='100%'>Start the csf iptables firewall</td></form></tr>\n";
	print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='restart'><input type='submit' value='Firewall Restart'></td><td width='100%'>Restart the csf iptables firewall</td></form></tr>\n";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='stop'><input type='submit' value='Firewall Stop'></td><td width='100%'>Stop the iptables firewall</td></form></tr>\n";
	print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='readme'><input type='submit' value='Firewall Information'></td><td width='100%'>View the csf+lfd readme.txt file</td></form></tr>\n";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='qallow'><input type='submit' value='Quick Allow'></td><td width='100%'>Allow IP address <input name='ip' value='' size='18'> through the firewall and add to the allow file</td></form></tr>\n";
	print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='qdeny'><input type='submit' value='Quick Deny'></td><td width='100%'>Block IP address <input name='ip' value='' size='18'> in the firewall and add to the deny file</td></form></tr>\n";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='sips'><input type='submit' value='Deny Server IPs'></td><td width='100%'>Deny access to and from specific IP addresses configured on the server</td></form></tr>\n";

	print "<tr><th align='left' colspan='2'>lfd - Login Failure Daemon</th></tr>";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='tail'><input type='submit' value='lfd Log'></td><td width='100%'>View the last <input type='text' name='lines' value='30' size='5'> lines of the Login Failure Daemon (lfd) log file and <input type='checkbox' name='refresh' value='1' checked> auto-refresh the log view</td></form></tr>\n";
	print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='lfdstatus'><input type='submit' value='lfd Status'></td><td width='100%'>Display lfd status</td></form></tr>\n";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='lfdstart'><input type='submit' value='lfd Start'></td><td width='100%'>Start lfd</td></form></tr>\n";
	print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='lfdrestart'><input type='submit' value='lfd Restart'></td><td width='100%'>Restart lfd</td></form></tr>\n";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='lfdstop'><input type='submit' value='lfd Stop'></td><td width='100%'>Stop lfd</td></form></tr>\n";
	print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='ignore'><input type='submit' value='lfd Ignore IPs'></td><td width='100%'>Edit the IP address ignore file - all listed IP addresses will be ignored by lfd</td></form></tr>\n";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='pignore'><input type='submit' value='lfd Process Ignore'></td><td width='100%'>Edit the Process Tracking ignore file - all listed usernames and files will be ignored by lfd</td></form></tr>\n";
	print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='fignore'><input type='submit' value='lfd File Ignore'></td><td width='100%'>Edit the Directory Watching ignore file - all listed files and directories will be ignored by lfd</td></form></tr>\n";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='signore'><input type='submit' value='lfd Script Ignore'></td><td width='100%'>Edit the Script Alert ignore file - all listed files will be ignored by lfd</td></form></tr>\n";
	print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='dirwatch'><input type='submit' value='lfd Directory File Watching'></td><td width='100%'>Edit the Directory File Watching file - all listed files and directories will be watched for changes by lfd</td></form></tr>\n";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='dyndns'><input type='submit' value='lfd Dynamic DNS'></td><td width='100%'>Edit the Dynamic DNS file - all listed domains will be resolved and allowed through the firewall</td></form></tr>\n";
	print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='templates'><select name='template'>\n";
	foreach my $tmp ("alert.txt","tracking.txt","connectiontracking.txt","processtracking.txt","usertracking.txt","sshalert.txt","sualert.txt","scriptalert.txt","filealert.txt","watchalert.txt","loadalert.txt","resalert.txt","integrityalert.txt","relayalert.txt") {print "<option>$tmp</option>\n"}
	print "</select> <input type='submit' value='Edit'></td><td width='100%'>Edit email alert templates. See Firewall Information for details of each file</td></form></tr>\n";

	if (`grep mod_security /usr/local/apache/conf/httpd.conf` =~ /LoadModule security_module/) {
		print "<tr><th align='left' colspan='2'>mod_security</th></tr>";
		print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='ms_list'><input type='submit' value='mod_security log'></td><td width='100%'>View the last <input type='text' name='lines' value='10' size='3'> entries in the mod_security audit_log file<br>Note: If your audit_log file is very large it may take some time to process it</td></form></tr>\n";

		undef @modsecfiles;
		find(\&dirfiles, "/usr/local/apache/conf");
#		if (`grep mod_security /usr/local/apache/conf/httpd.conf` =~ /<IfModule mod_security\.c>/) {push @modsecfiles, "httpd.conf"}
		if (@modsecfiles) {
			print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='ms_config'><select name='template'>\n";
			foreach my $file (@modsecfiles) {print "<option>$file</option>\n"}
			print "</select> <input type='submit' value='Edit'></td><td width='100%'>Edit files containing mod_security configuration settings in /usr/local/apache/conf/<br>Note: Files or directories must be prefixed modsec* or mod_sec* to be detected</td></form></tr>\n";
		}
	}

	use LWP::UserAgent;
	my $ua = LWP::UserAgent->new;
	my $req = HTTP::Request->new(GET => "http://www.configserver.com/free/csf/version.txt");
	my $res;
	eval {
		local $SIG{__DIE__} = undef;
		local $SIG{'ALRM'} = sub {die};
		alarm(10);
		$res = $ua->request($req);
		alarm(0);
	};
	alarm(0);
	unless ( $res->is_success) {
		print "Unable to connect to configserver.com at this time: ".$res->message."\n";
		exit;
	}
	my $actv = $res->content;
	my $up = 0;

	print "<tr><th align='left' colspan='2'>Upgrade</th></tr>";
	if ($actv ne "") {
		if ($actv =~ /^[\d\.]*$/) {
			if ($actv > $myv) {
				print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='upgrade'><input type='submit' value='Upgrade csf'></td><td width='100%'><b>A new version of csf (v$actv) is available. Upgrading will retain your settings<br><a href='http://www.configserver.com/free/csf/changelog.txt' target='_blank'>View ChangeLog</a></b></td></form></tr>\n";
			} else {
				print "<tr class='tdshade1_noborder'><td colspan='2'>You appear to be running the latest version of csf. An Upgrade button will appear here if a new version becomes available</td></tr>\n";
			}
			$up = 1;
		}
	}
	unless ($up) {
		print "<tr class='tdshade1_noborder'><td colspan='2'>Failed to determine the latest version of csf. An Upgrade button will appear here if new version is detected</td></tr>\n";
	}
	if (-e "/etc/apf") {
		print "<tr class='tdshade2_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='remapf'><input type='submit' value='Remove APF'></td><td width='100%'>Remove APF from the server. You must not run both APF with csf on the same server</td></form></tr>\n";
	}
	if (-e "/usr/local/bfd") {
		print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='rembfd'><input type='submit' value='Remove BFD'></td><td width='100%'>Remove BFD from the server. You must not run both BFD with lfd on the same server</td></form></tr>\n";
	}
	print "<tr><th align='left' colspan='2'>Reports</th></tr>";
	print "<tr class='tdshade1_noborder'><form action='addon_csf.cgi' method='post'><td><input type='hidden' name='action' value='viewlogs'><input type='submit' value='Process and View Firewall Report'></td><td width='100%'>This can take some time and could put a high load on the server as /var/log/messages is processed<br>Note: This reporting will only work if iptables is actually logging drops to the message log<br><input type='checkbox' name='lookups' value='1'> Enable IP DNS lookups (can cause cause serious delays in report processing)</td></form></tr>\n";
	if (-e "/usr/local/cpanel/whostmgr/docroot/cgi/fw/log.html") {
		print "<tr class='tdshade2_noborder'><form action='fw/log.html' method='get'><td><input type='submit' value='View Previous Firewall Report'></td><td width='100%'>Views the report made the last time the option above was run</td></form></tr>\n";
	}
	print "</table>\n";
}

print "<pre style='font-family: Courier New, Courier; font-size: 12px'>csf: v$myv</pre>";
print "<p>&copy;2006, <a href='http://www.configserver.com' target='_blank'>ConfigServer Services</a> (Way to the Web Limited)</p>\n";
# end main
###############################################################################
sub modsec {
	my @requests;
	my $start = 0;
	my $entry;
	my $inlock = SafeFile::safeopen(\*IN,"<","/usr/local/apache/logs/audit_log");
	while (my $line = <IN>) {
		chomp $line;
		if ($line =~ /^\=\=(\w*)\=*$/) {
			$start = $1;
			$entry = "";
		}
		elsif ($line =~ /^\-\-$start\-\-$/ and $start) {
			push @requests, $entry;
			$start = 0;
			$entry = "";
		}
		elsif ($start) {
			$entry .= "$line\n";
		}
	}
	SafeFile::safeclose(\*IN,$inlock);

	if (@requests > 0) {
		my $start = 0;
		my $class = "tdshade2_noborder";
		if ($FORM{lines} < @requests) {$start = @requests - $FORM{lines}}
		my $divcnt = 0;
		my $expcnt = @requests - $start;

		print "<style type='text/css'>\n<!--\n.submenu {\n    display:none;\n}\n.mhead {\n    display: block;\n}\n-->\n</style>\n<script language='JavaScript' src='csf/csf.js'></script>\n";
		print "<br><table align='center' cellpadding='4' cellspacing='1' width='95%' align='center'>\n";
		print "<tr class='scellheader'><td colspan='4'>Latest mod_security Entries";
		print " <a href='javascript:expandO(\"expand\",$expcnt);'><img valign='absmiddle' src='cmq/plus.png' name='i$divcnt' border='0' width='12' height='12'>Expand All</a>\n";
		print " <a href='javascript:expandO(\"collapse\",$expcnt);'><img valign='absmiddle' src='cmq/minus.png' name='i$divcnt' border='0' width='12' height='12'>Collapse All</a>\n";
		print "</td></tr>\n";
		print "<tr class='tdshade2_noborder'><td>\#</td><td>Domain</td><td>Source IP</td><td width='100%'>Date Stamp</td></tr>\n";
		for ($x = $start; $x < @requests; $x++) {
			$divcnt++;
			$requests[$x] =~ s/>/\&gt\;/g;
			$requests[$x] =~ s/</\&lt\;/g;
			$requests[$x] =~ s/\&/\&amp\;/g;
			my @lines = split(/\n/,$requests[$x]);
			my @data = split(/\s/,$lines[0],8);
			print "<tr><td colspan='4'>&nbsp;</td></tr>\n";
			print "<tr class='tdshade2_noborder'><td><b>".($x+1)."</b></td><td><b>$data[1]</b></td><td>$data[2]</td><td>$data[5]$data[6]</td></tr>\n";
			my $entry = "<div class='submenu' id='s$divcnt' style='font-family: Courier New, Courier; font-size: 12px'><p>\n";
			my $modsec = "";
			for (my $y = 0;$y < @lines;$y++) {
				if ($lines[$y] =~ /^mod_security-message: (.*)$/) {$modsec = $1}
				$lines[$y] =~ s/^([\w\-\_]*):/<b>$1:<\/b>/;
				$entry .= &splitlines($lines[$y])."<br>\n";
				if ($y > 40) {
					$entry .= "... [truncated to 40 lines see audit_log for full entry] ...<br>\n";
					last;
				}
			}
			$entry .= "</p></div>\n";
			if ($modsec =~ /\w*\.\s(.*)$/) {$modsec = $1}
			$modsec = "<span class='mhead' style='font-family: Courier New, Courier; font-size: 12px'><a href='javascript:showMenu($divcnt);'><img valign='absmiddle' src='csf/plus.png' name='i$divcnt' border='0' width='12' height='12'></a> $modsec\n</span>\n";
			print "<tr class='tdshade2_noborder'><td colspan='4'>$modsec$entry</td></tr>\n";
		}
		print "</table>\n";
	} else {
		print "<p align='center'>No entries found in /usr/local/apache/logs/audit_log</p>\n";
	}
	print "<p align='center'><form action='addon_csf.cgi' method='post'><input type='submit' value='Return'></form></p>\n";
}
###############################################################################
# start dirfiles
sub dirfiles {
	if (-f $File::Find::name) {
		my $file = $File::Find::name;
		my $pre = "/usr/local/apache/conf/";
		$file =~ s/$pre//;
		if ($file =~ /^(mod_sec|modsec)/i) {
			push @modsecfiles, $file;
		}
	}
}
# end dirfiles
###############################################################################
# start splitlines
sub splitlines {
	my $line = shift;
	my $cnt = 0;
	my $newline;
	for (my $x = 0;$x < length($line) ;$x++) {
		if ($cnt > 100) {
			$cnt = 0;
			$newline .= "<br>\n";
		}
		my $letter = substr($line,$x,1);
		if ($letter =~ /\s/) {
			$cnt = 0;
		} else {
			$cnt++;
		}
		$newline .= $letter;
	}

	return $newline;
}
# end splitlines
###############################################################################

1;
