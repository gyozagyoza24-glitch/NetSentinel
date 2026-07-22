@echo off
setlocal
dotnet publish ".\src\NetSentinel.UI\NetSentinel.UI.csproj" -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true
if errorlevel 1 (
  echo.
  echo The build failed. See the message above.
  pause
  exit /b 1
)
echo.
echo NetSentinel.exe is ready in the publish folder.
start "" explorer ".\src\NetSentinel.UI\bin\Release\net8.0-windows\win-x64\publish"
endlocal
