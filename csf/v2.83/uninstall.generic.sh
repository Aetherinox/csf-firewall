#!/bin/sh
echo "Uninstalling csf and lfd..."
echo

perl /etc/csf/csf.pl -f
service lfd stop


if [ -f /etc/debian_version ] || [ -f /etc/lsb-release ]; then
	update-rc.d lfd start 20 2 3 4 5 . stop 20 0 1 6 .
	update-rc.d csf start 20 2 3 4 5 . stop 20 0 1 6 .
else
	/sbin/chkconfig csf off
	/sbin/chkconfig lfd off
	/sbin/chkconfig csf --del
	/sbin/chkconfig lfd --del
fi
rm -fv /etc/init.d/csf
rm -fv /etc/init.d/lfd
rm -fv /etc/chkserv.d/lfd
rm -fv /usr/sbin/csf
rm -fv /usr/sbin/lfd
rm -fv /etc/cron.d/csf_update

rm -Rfv /etc/csf
cd

echo
echo "...Done"
