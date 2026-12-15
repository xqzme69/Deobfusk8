@echo off
setlocal
cd /d "%~dp0"
python -m PyInstaller --noconfirm --onefile --noupx --name Deobfusk8 ^
    --collect-binaries capstone --collect-binaries z3 --paths . deobfusk8/drop.py
exit /b %errorlevel%
