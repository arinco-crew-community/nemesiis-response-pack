---
mode: agent
description: 'NemesIIS step 6: App Service, Functions and container workloads'
---
Work through PaaS and container exposure to CVE-2026-142748. Follow `.github/copilot-instructions.md`.

1. Open `output/appservice-exposure.csv`. Summarise by category. Treat `Unknown` as unresolved, not as patched; `Get-AppServiceExposure.ps1` needs `Microsoft.Web/sites/config/list/action` to read runtime configuration. Request the required access or confirm the settings with the owner, then rerun the classification.
2. **WindowsBuiltIn and FunctionsV1**: Microsoft patches the platform. For each app, list what the customer's developers must confirm: the app targets a supported .NET Framework version, whether it uses ASP.NET runtime compilation (Web Forms .aspx, MVC Razor views compiled at runtime, App_Code, dynamic BuildProvider use) and which third-party ASP.NET components it ships. If I give you access to the source repository, search it for `.aspx`, `.ascx`, `App_Code`, `<compilation` in web.config and third-party UI component packages, and report what you find.
3. **AppServiceEnvironment**: Microsoft's App Service guidance does not mention ASE. Draft a short support request asking Microsoft to confirm the ASE patch status, and recommend a WAF in front until confirmed.
4. **CustomWindowsContainer and AKS Windows pools**: run `az acr repository list` and `az acr manifest list-metadata` for the registries I name, and find Windows images built before 9 Dec 2026. For each image produce the rebuild steps: base image tag with the December 2026 updates, dependency updates, test, redeploy, retire the old tag.
5. Write `output/paas-actions.md` with an owner column and a "customer action" flag, ready to paste into the customer email.
