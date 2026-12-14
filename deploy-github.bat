@echo off
rem  ENCRYPTED R US - deploy the front door to github pages.
rem  github pages serves site/ as a static front (no server logic, so the
rem  door token rides in the link as ?d=). the ciphertext relay stays on
rem  THIS machine behind the cloudflared tunnel - keep start-erus.bat up.
rem  usage: deploy-github.bat [repo-name]
cd /d "%~dp0"

set "GH=gh"
where gh >nul 2>nul || set "GH=C:\Program Files\GitHub CLI\gh.exe"
"%GH%" --version >nul 2>nul || (echo  github cli missing - https://cli.github.com & pause & exit /b 1)

"%GH%" auth status >nul 2>nul || "%GH%" auth login -w -p https -h github.com || (echo  login failed & pause & exit /b 1)
"%GH%" auth setup-git >nul 2>nul

set "REPO=%~1"
if "%REPO%"=="" set "REPO=encrypted-r-us"

git remote get-url origin >nul 2>nul
if errorlevel 1 (
  "%GH%" repo create %REPO% --public --source=. --push || (echo  repo create failed. if it exists already: git remote add origin https://github.com/USER/%REPO%.git then rerun & pause & exit /b 1)
) else (
  git push -u origin main || (echo  push failed & pause & exit /b 1)
)

for /f "delims=" %%F in ('"%GH%" repo view --json nameWithOwner -q .nameWithOwner') do set "FULL=%%F"
echo  enabling github pages on %FULL% ...
"%GH%" api repos/%FULL%/pages -X POST -f build_type=workflow >nul 2>nul
"%GH%" api repos/%FULL%/pages -X PATCH -f build_type=workflow >nul 2>nul
"%GH%" workflow run pages.yml >nul 2>nul

for /f "delims=" %%U in ('"%GH%" api repos/%FULL%/pages -q .html_url 2^>nul') do set "URL=%%U"
if not defined URL for /f "delims=" %%L in ('"%GH%" api user -q .login') do set "URL=https://%%L.github.io/%REPO%"
echo %URL%> server\site-url.txt
echo.
echo  site-url.txt = & type server\site-url.txt
echo  restart the relay - discord door links now point at github pages.
pause
