#!/bin/sh
echo "Installing csf and lfd..."
echo

if [ ! -e "/etc/csf" ]; then
	mkdir -v /etc/csf
fi

if [ ! -e "/etc/csf/csf.conf" ]; then
	cp -avf csf.conf /etc/csf/.
fi
if [ ! -e "/etc/csf/csf.allow" ]; then
	cp -avf csf.allow /etc/csf/.
fi
if [ ! -e "/etc/csf/csf.deny" ]; then
	cp -avf csf.deny /etc/csf/.
fi
if [ ! -e "/etc/csf/alert.txt" ]; then
	cp -avf alert.txt /etc/csf/.
fi
if [ ! -e "/etc/csf/tracking.txt" ]; then
	cp -avf tracking.txt /etc/csf/.
fi

rm -f /etc/csf/csf.conf.*
cp -avf csf.pl /etc/csf/
cp -avf lfd.pl /etc/csf/
cp -avf readme.txt /etc/csf/
cp -avf changelog.txt /etc/csf/
cp -avf install.txt /etc/csf/
cp -avf version.txt /etc/csf/
cp -avf license.txt /etc/csf/
cp -avf uninstall.sh /etc/csf/
cp -avf lfd.sh /etc/init.d/lfd
cp -avf csf.sh /etc/init.d/csf

chmod -v +x /etc/csf/uninstall.sh
chmod -v +x /etc/csf/csf.pl
chmod -v +x /etc/csf/lfd.pl
chmod -v +x /etc/init.d/lfd
chmod -v +x /etc/init.d/csf

ln -sv /etc/csf/csf.pl /usr/sbin/csf
ln -sv /etc/csf/lfd.pl /usr/sbin/lfd

cp -avf addon_csf.cgi /usr/local/cpanel/whostmgr/docroot/cgi/.
chmod -v +x /usr/local/cpanel/whostmgr/docroot/cgi/addon_csf.cgi

sh fwlogwatch.sh

perl auto.pl install

/sbin/chkconfig lfd on
/sbin/chkconfig csf on

echo
echo "...Installation Completed"
echo
echo "Don't forget to:"
echo
echo "1. Configure the TCP_IN, TCP_OUT, UDP_IN and UDP_OUT options in the csf configuration to suite your server"
echo
echo "2. Restart csf and lfd"
echo
echo "3. Set TESTING to 0 once you're happy with the firewall"
echo
