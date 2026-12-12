# Contributing

Thanks for helping improve QuantumShield. The project is experimental, so clear scope and careful claims matter.

## Development setup

Install the .NET SDK (10.0 or later), then:

```powershell
dotnet build
dotnet test
```

## Pull requests

- Keep changes focused and explain the problem they solve.
- Add or update tests for behavior changes.
- Document false-positive and false-negative risks for detection logic.
- Do not add custom cryptographic primitives or claim that heuristic output proves a system is secure or insecure.
- Do not include credentials, private keys, or other sensitive material in commits or issue reports.

## Reporting security issues

Avoid public disclosure of exploitable details. Use GitHub's private vulnerability reporting for this repository if enabled, or contact the maintainer privately.
