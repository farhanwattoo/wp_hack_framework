@echo off
cd /d "C:\Users\farhan.atif\Desktop\Wordpress\wp_hack_framework"
echo WordPress Hack Framework
echo ========================
echo.

:menu
echo.
echo 1. List all modules
echo 2. Run file_checker on 10 targets
echo 3. Run all modules on 5 targets
echo 4. Add new target
echo 5. View results
echo 6. Clear results
echo 7. Exit
echo.
set /p choice="Select option (1-7): "

if "%choice%"=="1" (
    python main.py list
    pause
    goto menu
)

if "%choice%"=="2" (
    python main.py run --modules file_checker --max-targets 10
    pause
    goto menu
)

if "%choice%"=="3" (
    python main.py run --modules all --max-targets 5
    pause
    goto menu
)

if "%choice%"=="4" (
    set /p newtarget="Enter target URL/domain: "
    echo %newtarget% >> data\targets.txt
    echo Added: %newtarget%
    pause
    goto menu
)

if "%choice%"=="5" (
    echo JSON Results:
    echo -------------
    type data\results\results.jsonl
    echo.
    echo CSV Results:
    echo ------------
    type data\results\results.csv
    pause
    goto menu
)

if "%choice%"=="6" (
    del data\results\results.jsonl
    del data\results\results.csv
    echo Results cleared!
    pause
    goto menu
)

if "%choice%"=="7" (
    exit
)

echo Invalid choice!
pause
goto menu
