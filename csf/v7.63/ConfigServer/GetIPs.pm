###############################################################################
# Copyright 2006-2015, Way to the Web Limited
# URL: http://www.configserver.com
# Email: sales@waytotheweb.com
###############################################################################
# start main
package ConfigServer::GetIPs;

use strict;
use lib '/usr/local/csf/lib';
use Carp;
use Socket;

BEGIN {
	require Exporter;
	our $VERSION     = 1.00;
	our @ISA         = qw(Exporter);
	our @EXPORT      = qw(getips);
	our @EXPORT_OK   = qw();
}

# end main
###############################################################################
# start getips
sub getips {
	my $hostname = shift;
	my @ips;
	local $SIG{__DIE__} = undef;
	eval ('use Socket6;');
	if ($@) {
		my @iplist;
		my (undef, undef, undef, undef, @addrs) = gethostbyname($hostname);
		foreach (@addrs) {push(@iplist,join(".",unpack("C4", $_)))}
		push @ips,$_ foreach(@iplist);
	} else {
		eval ('
			use Socket6;
			my @res = getaddrinfo($hostname, undef, AF_UNSPEC, SOCK_STREAM);
			while(scalar(@res)>=5){
				my $saddr;
				(undef, undef, undef, $saddr, undef, @res) = @res;
				my ($host, undef) = getnameinfo($saddr,NI_NUMERICHOST | NI_NUMERICSERV);
				push @ips,$host;

			}
		');
	}
	return @ips;
}
# end getips
###############################################################################

1;