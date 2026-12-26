# Third-Party Notices

`futilewire` itself is licensed under the MIT License; see [LICENSE](LICENSE).

## Bundled Fonts (via `epaint_default_fonts`)

The desktop GUI (`futilewire`) uses `eframe` / `egui`, which pulls in `epaint_default_fonts` `0.38.1`. Its declared license expression is:

```text
(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0
```

Specifically, `epaint_default_fonts` bundles default font assets distributed under:

- **SIL Open Font License 1.1 (`OFL-1.1`)**: https://openfontlicense.org/
- **Ubuntu Font Licence 1.0 (`Ubuntu-font-1.0`)**: https://ubuntu.com/legal/font-licence

These license identifiers are explicitly permitted in [deny.toml](deny.toml).

## Optional YARA Engine (`yara-x`)

When built with `--features yara`, `futilewire` links `yara-x` (`1.25.0`) with default features disabled (`constant-folding`, `exact-atoms`, `fast-regexp` only) and without `protoc` or `generate-module-docs`. Default builds do not include `yara-x`.

## Full Transitive Dependencies

For the complete list of resolved crate versions and checksums, see [Cargo.lock](Cargo.lock). License and advisory compliance for all dependencies is checked in CI via `cargo deny check licenses advisories` and `cargo audit`.
