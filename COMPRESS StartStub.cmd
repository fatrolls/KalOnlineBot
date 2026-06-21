petite StartStub.dll -5 StartStub.dll
#mupack "StartStub.dll"
#del "StartStub.dll"
#rename "StartStub.dll.packed.dll" StartStub.dll

#set CA=".\yuh.cer"
#set CERT=".\yuh.pfx"
#certutil -addstore -f "Root" %CA%
#signtool sign /a /p 123 /fd SHA256 /t "http://timestamp.digicert.com" /ac %CA% /f %CERT% StartStub.dll

pause