@echo off
rem palletjack - MSVC build. Run from an "x64 Native Tools Command Prompt for VS".
if not exist build mkdir build
cl /nologo /EHsc /MT /O2 /W4 /LD src\palletjack.cpp /Fobuild\ /Febuild\palletjack.dll advapi32.lib
