@echo off
chcp 65001 >nul
echo ========================================
echo    WP Framework - Windows Launcher
echo ========================================
echo.

if "%1"=="" (
    echo Usage: run_framework.bat [command] [args]
    echo.
    echo Commands:
    echo   list                    - List all modules
    echo   run                     - Run framework
    echo   create <module_id>      - Create new module
    echo.
    echo Examples:
    echo   run_framework.bat list
    echo   run_framework.bat run --max-targets 5
    echo   run_framework.bat create my_module
    echo.
    pause
    exit /b
)

python main.py %*
if errorlevel 1 (
    echo.
    echo Framework exited with error.
    pause
)
