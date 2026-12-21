###############################################################################
# Copyright 2006-2015, Way to the Web Limited
# URL: http://www.configserver.com
# Email: sales@waytotheweb.com
###############################################################################
# start main
package ConfigServer::LookUpIP;

use strict;
use lib '/usr/local/csf/lib';
use Carp;
use Fcntl qw(:DEFAULT :flock);
use Geo::IP;
use Socket;
use ConfigServer::CheckIP;
use ConfigServer::Config;

BEGIN {
	require Exporter;
	our $VERSION     = 1.00;
	our @ISA         = qw(Exporter);
	our @EXPORT      = qw(iplookup);
	our @EXPORT_OK   = qw();
}

my $config = ConfigServer::Config->loadconfig();
my %config = $config->config();

# end main
###############################################################################
# start iplookup
sub iplookup {
	my $ip = shift;
	my $cconly = shift;
	my $host = "-";

	if ($config{LF_LOOKUPS} and !$cconly) {
		my $dnsip;
		my $dnsrip;
		my $dnshost;
		my $cachehit;
		open (DNS, "<", "/var/lib/csf/csf.dnscache");
		flock (DNS, LOCK_SH);
		while (my $line = <DNS>) {
			chomp $line;
			($dnsip,$dnsrip,$dnshost) = split(/\|/,$line);
			if ($ip eq $dnsip) {
				$cachehit = 1;
				last;
			}
		}
		close (DNS);
		if ($cachehit) {
			$host = $dnshost;
		} else {
			my $iptype = checkip($ip);
			if ($iptype == 4) {
				eval {
					local $SIG{__DIE__} = undef;
					local $SIG{'ALRM'} = sub {die};
					alarm(10);
					my $ipaddr = inet_aton($ip);
					$host = gethostbyaddr($ipaddr, AF_INET);
					alarm(0);
				};
				alarm(0);
			}
			elsif ($iptype == 6) {
				eval {
					local $SIG{__DIE__} = undef;
					local $SIG{'ALRM'} = sub {die};
					alarm(10);
					eval('use Socket6;');
					my $ipaddr = inet_pton(AF_INET6, $ip);
					$host = gethostbyaddr($ipaddr, AF_INET6);
					alarm(0);
				};
				alarm(0);
			}
			sysopen (DNS, "/var/lib/csf/csf.dnscache", O_WRONLY | O_APPEND | O_CREAT);
			flock (DNS, LOCK_EX);
			print DNS "$ip|$ip|$host\n";
			close (DNS);
		}
		if ($host eq "") {$host = "-"}
	}

	if ($config{CC_LOOKUPS}) {
		my $ipcountry;
		if ($config{CC_LOOKUPS} == 2 or $config{CC_LOOKUPS} == 3) {
			if (-e "/var/lib/csf/Geo/GeoLiteCity.dat") {$ipcountry = Geo::IP->open("/var/lib/csf/Geo/GeoLiteCity.dat")}
			if (defined $ipcountry) {
				my $record = $ipcountry->record_by_addr($ip);
				if (defined $record) {
					my $cc = $record->country_code;
					if ($cconly) {return $cc}
					my $country = $record->country_name;
					my $region = $record->region_name;
					my $city = $record->city;
					unless ($cc) {$cc = "-"}
					unless ($country) {$country = "-"}
					unless ($region) {$region = "-"}
					unless ($city) {$city = "-"}
					my $result = "$ip ($cc/$country/$region/$city/$host)";
					$result =~ s/'//g;

					if ($config{CC_LOOKUPS} == 3) {
						my $ipasn;
						if (-e "/var/lib/csf/Geo/GeoIPASNum.dat") {$ipasn = Geo::IP->open("/var/lib/csf/Geo/GeoIPASNum.dat",GEOIP_STANDARD)}
						if (defined $ipasn) {
							my $asn = $ipasn->org_by_addr($ip);
							unless ($asn) {$asn = "-"}
							$result = "$ip ($cc/$country/$region/$city/$host/[$asn])";
							$result =~ s/'//g;
						}
					}

					return $result;
				} else {
					return "$ip (-/-/-/-/$host)";
				}
			}
		} else {
			if (-e "/var/lib/csf/Geo/GeoIP.dat") {$ipcountry = Geo::IP->open("/var/lib/csf/Geo/GeoIP.dat")}
			if (defined $ipcountry) {
				my $cc = $ipcountry->country_code_by_addr($ip);
				if ($cconly) {return $cc}
				my $country = $ipcountry->country_name_by_addr($ip);
				unless ($cc) {$cc = "-"}
				unless ($country) {$country = "-"}
				my $result = "$ip ($cc/$country/$host)";
				$result =~ s/'//g;
				return $result;
			}
		}
	}

	if ($config{LF_LOOKUPS}) {
		if ($host eq "-") {$host = "Unknown"}
		my $result = "$ip ($host)";
		$result =~ s/'//g;
		return $result;
	} else {
		return $ip;
	}
}
# end iplookup
###############################################################################

1;