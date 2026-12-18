## Summary

<!-- Describe what changed and why. -->

## Checklist

- [ ] Built cleanly with **0 warnings / 0 errors** (`dotnet build LocalGuard.sln -c Release`)
- [ ] All hermetic tests pass (`dotnet test LocalGuard.sln -c Release --no-build --filter "Category!=Integration"`)
- [ ] Followed `Themes/Tokens.axaml` design-system rules (`DesignSystemAuditTests` passes)
- [ ] Checked layout at both `1360×860` and `980×660` (for UI changes)
- [ ] Attached redacted screenshots (for visible UI changes)
- [ ] Preserved 100% local, zero-telemetry, least-privilege invariants
