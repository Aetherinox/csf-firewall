#!/bin/sh
echo
echo "Installing fwlogwatch..."
echo

mkdir /usr/local/cpanel/whostmgr/docroot/cgi/fw
cp -avf fwlogwatch-1.1.tar.gz /usr/local/cpanel/whostmgr/docroot/cgi/fw/.
cd /usr/local/cpanel/whostmgr/docroot/cgi/fw
tar -xzf fwlogwatch-1.1.tar.gz
cd fwlogwatch-1.1
make

echo
echo "...fwlogwatch installed"
echo
