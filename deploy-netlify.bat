@echo off
rem  ENCRYPTED R US - deploy the front door to netlify.
rem  netlify serves site/ + the edge door-gate; the ciphertext relay stays
rem  on THIS machine (behind the cloudflared tunnel). run start-erus.bat too.
cd /d "%~dp0"

where node >nul 2>nul || (echo  node.js required - https://nodejs.org & pause & exit /b 1)
where netlify >nul 2>nul || (
  echo  installing netlify-cli...
  call npm i -g netlify-cli || (echo  install failed & pause & exit /b 1)
)

if not exist "server\secret.txt" (
  echo  generating pinned door secret...
  node -e "require('fs').writeFileSync('server/secret.txt',require('crypto').randomBytes(32).toString('hex'))"
)

echo  logging in (browser opens)...
call netlify status >nul 2>nul || call netlify login || (echo  login failed & pause & exit /b 1)

echo  deploying site/ + edge function...
call netlify deploy --prod --dir site || (echo  deploy failed & pause & exit /b 1)

rem  same door secret on netlify as on this machine - both ends mint tokens
for /f "usebackq delims=" %%S in ("server\secret.txt") do call netlify env:set ERUS_SECRET %%S

rem  capture the site url so the relay posts netlify links to discord
for /f "tokens=3" %%U in ('netlify status ^| findstr /C:"Site URL"') do echo %%U> server\site-url.txt
type server\site-url.txt 2>nul || echo  (couldnt auto-capture - paste your site url into server\site-url.txt)

echo.
echo  done. site-url.txt now points the discord door posts at netlify.
echo  keep start-erus.bat running - the relay still lives on this machine.
pause
