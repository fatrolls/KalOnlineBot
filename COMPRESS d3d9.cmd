petite d3d9.dll -5 d3d9.dll
#mupack "d3d9.dll"
#del "d3d9.dll"
#rename "d3d9.dll.packed.dll" d3d9.dll

#set CA=".\yuh.cer"
#set CERT=".\yuh.pfx"
#certutil -addstore -f "Root" %CA%
#signtool sign /a /p 123 /fd SHA256 /t "http://timestamp.digicert.com" /ac %CA% /f %CERT% d3d9.dll
pause