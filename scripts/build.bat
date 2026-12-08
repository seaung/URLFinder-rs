@echo off
rem Build, check and package urlfinder-rs; PowerShell does the work (build.ps1
rem next to this file), so that the arguments are the same whichever is used.
rem
rem   scripts\build.bat                  release binary of this machine, every feature
rem   scripts\build.bat -Check           + fmt --check, clippy -D warnings, the tests
rem   scripts\build.bat -Dist            + dist\<name>.zip and dist\SHA256SUMS
rem   scripts\build.bat -Dist -Targets aarch64-pc-windows-msvc,x86_64-pc-windows-gnu
rem
rem (Linux and macOS: make, make check, make dist.)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build.ps1" %*
exit /b %ERRORLEVEL%
