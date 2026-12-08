@echo off
rem Genera dist\GroundGuard.exe y, si tienes Inno Setup 6, installer\GroundGuard-Setup.exe
rem Usa el entorno .venv del proyecto (lo crea si no existe). "build.bat nopause" no espera al final.
setlocal
cd /d "%~dp0"

if not exist .venv\Scripts\python.exe (
    python -m venv .venv || goto :err
)
set PY=.venv\Scripts\python.exe

%PY% -m pip install -q -r requirements.txt pyinstaller pytest || goto :err
%PY% -m pytest -q || goto :err
%PY% -m PyInstaller --noconfirm --clean --onefile --windowed --name GroundGuard --icon assets\groundguard.ico main.py || goto :err

set ISCC="%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if exist %ISCC% (
    %ISCC% /Q installer.iss || goto :err
    echo.
    echo Instalador listo: installer\GroundGuard-Setup.exe
) else (
    echo.
    echo Exe listo: dist\GroundGuard.exe
    echo Para el instalador instala Inno Setup 6 ^(https://jrsoftware.org/isdl.php^) y vuelve a correr este archivo.
)
if /i not "%~1"=="nopause" pause
exit /b 0

:err
echo ERROR en la compilacion.
if /i not "%~1"=="nopause" pause
exit /b 1
