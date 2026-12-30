@echo on
rp.exe opt x=1
rasdial
echo level %errorlevel%
rasdial /?
echo level %errorlevel%
rasdial Pp vpnuser vpnpass
echo level %errorlevel%
rasdial
echo level %errorlevel%
rasdial Pp vpnuser vpnpass
echo level %errorlevel%
rasdial Pp /disconnect
echo level %errorlevel%
rasdial Pp /disconnect
echo level %errorlevel%
rasdial None
echo level %errorlevel%
rasdial Pp vpnuser wrong
echo level %errorlevel%
rasdial Pp vpnuser vpnpass /phonebook:C:\none.pbk
echo level %errorlevel%
rasdial Pp vpnuser vpnpass /bad
echo level %errorlevel%
rasdial Pp vpnuser
echo level %errorlevel%
rasdial /disconnect
echo level %errorlevel%
rasdial Pp vpnuser vpnpass
rasdial /disconnect
echo level %errorlevel%
rasdial a b c d e
echo level %errorlevel%
