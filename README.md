# NetSentinel

NetSentinel is a Windows 11 network-observability application for producing evidence about intermittent Internet outages. It probes the local gateway, public resolvers, TCP/TLS endpoints, HTTP endpoints and DNS every second, persists observations in SQLite, groups failures into incidents, and produces portable reports.

## Build and publish

Install the .NET 8 SDK, then run:

```powershell
dotnet restore
dotnet test
dotnet publish .\src\NetSentinel.UI -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true
```

The app stores its data under `%LocalAppData%\NetSentinel`; no elevated permission is needed. `settings.json` is hot-reloaded between probe cycles. The implementation deliberately uses native Windows commands only as best-effort enrichment: primary monitoring remains managed and does not rely on administrative privileges.
