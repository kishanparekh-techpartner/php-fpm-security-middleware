# Contributing Guidelines

Thank you for contributing! Please follow these core design principles when submitting pull requests:

1. **Zero Runtime Dependencies:** Do not introduce Composer packages or third-party JavaScript libraries. Keep compatibility with stock PHP 8.0+ (`ext-openssl`, `ext-json`, `ext-pcre`) and native browser APIs.
2. **Feature-Flagged Behavior:** Any new security filter or cryptographic transformation must be toggleable via `middleware/config.php` with a clean pass-through mode.
3. **Never Commit Keys or Logs:** Ensure `keys/*.pem` and `*.log` remain excluded by `.gitignore`.
4. **Update Documentation:** Update `ARCHITECTURE.md` and `./utils/generate_sbom_cbom.sh` if you modify cryptographic algorithms or pipeline stages.
