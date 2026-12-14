@echo off
rem  ENCRYPTED R US - one-click host. Your machine IS the server:
rem  it serves the site AND relays the (encrypted-only) traffic.
rem  The entry link rotates every 10 minutes - watch the "door" lines,
rem  read server\current-door-8787.txt, or check your Discord webhook.
title ENCRYPTED R US - relay + host
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
  echo.
  echo  Node.js isn't installed. Get it from https://nodejs.org  ^(LTS^)
  echo  then run this file again.
  pause
  exit /b 1
)

if not exist "server\node_modules\ws" (
  echo  first run: installing the one dependency ^(ws^)...
  cd server && call npm install --no-audit --no-fund && cd ..
)

rem  put the site ONLINE: opens a free public tunnel via cloudflared
rem  (it only ever sees ciphertext - the relay is untrusted by design).
rem  the wrapper captures the public url into server\base-url.txt so the
rem  door links + discord embeds go public automatically.
set CF=
where cloudflared >nul 2>nul && set CF=cloudflared
if exist "C:\Program Files (x86)\cloudflared\cloudflared.exe" set CF=1
if exist "C:\Program Files\cloudflared\cloudflared.exe" set CF=1
if defined CF (
  start "erus-tunnel" cmd /c "node server\online.js --port 8787 & pause"
  echo  tunnel window opened - public url lands in server\base-url.txt
  echo.
)

start "erus-relay" /min cmd /c "node server\server.js --port 8787 & pause"
timeout /t 2 /nobreak >nul
for /f "usebackq delims=" %%L in ("server\current-door-8787.txt") do start "" "%%L"
echo  relay running. this window can be closed.
pause
