# SBOM Generation - User-Facing Behavioral Assertions

## NPM Lockfile Scanning

### package-lock.json

```
ID: VAL-NPM-001
Title: Parse package-lock.json v3 format
Behavior: When scanning a project with package-lock.json (lockfileVersion: 3), extract all dependencies from the `packages` object with keys prefixed by `node_modules/`.
Evidence: SBOM JSON contains components with name, version extracted from packages['node_modules/<pkg-name>'].version

ID: VAL-NPM-002
Title: Parse package-lock.json v2 format
Behavior: When scanning a project with package-lock.json (lockfileVersion: 2), extract dependencies from the nested `dependencies` object at root level.
Evidence: SBOM JSON contains components extracted from dependencies[name].version structure

ID: VAL-NPM-003
Title: Extract npm ecosystem identifier
Behavior: All components parsed from npm lockfiles must include ecosystem marker identifying them as npm packages.
Evidence: SBOM components contain purl with `pkg:npm/<package>@<version>` format or cdx:npm namespace properties

ID: VAL-NPM-004
Title: Capture package integrity hashes
Behavior: When available in lockfile, extract integrity SHA-512 hashes for each package.
Evidence: SBOM components contain hashes array with SHA-512 values from package-lock.json integrity field

ID: VAL-NPM-005
Title: Handle workspace/monorepo packages
Behavior: When scanning npm workspaces, identify and include workspace-local packages in addition to external dependencies.
Evidence: SBOM contains both workspace packages and external dependencies with correct relationships

ID: VAL-NPM-006
Title: Distinguish direct vs transitive dependencies
Behavior: Identify and mark which dependencies are direct (declared in package.json) versus transitive (brought in by other packages).
Evidence: SBOM dependencies array shows correct parent-child relationships between components
```

### yarn.lock

```
ID: VAL-YARN-001
Title: Parse yarn.lock v1 format
Behavior: When scanning a project with yarn.lock v1 (plain text format), parse YAML-like blocks to extract package name, version, resolved URL, and integrity hash.
Evidence: SBOM components contain packages extracted from yarn.lock v1 text blocks with version and integrity data

ID: VAL-YARN-002
Title: Parse yarn.lock v2+ format
Behavior: When scanning a project with yarn.lock v2+ (YAML format), parse structured YAML to extract __metadata, package resolutions, and dependencies.
Evidence: SBOM components contain packages with correct versions from YAML structure

ID: VAL-YARN-003
Title: Handle multiple version resolutions
Behavior: When same package is requested with different version constraints (e.g., `lodash@^4.0.0` and `lodash@^4.17.0`), resolve to single installed version.
Evidence: SBOM contains unique component entries per resolved package, not per version constraint

ID: VAL-YARN-004
Title: Extract yarn ecosystem identifier
Behavior: All components parsed from yarn.lock must include ecosystem marker identifying them as npm/yarn packages.
Evidence: SBOM components contain purl with `pkg:npm/<package>@<version>` format
```

## Pip Lockfile Scanning

### requirements.txt

```
ID: VAL-PIP-001
Title: Parse requirements.txt with version specifiers
Behavior: When scanning requirements.txt, extract package names with PEP 508 version specifiers (==, >=, <=, ~=, !=, <, >).
Evidence: SBOM components contain name and version extracted from lines like `package==1.2.3` or `package>=1.0,<2.0`

ID: VAL-PIP-002
Title: Handle requirements.txt with extras
Behavior: Parse package extras specified in brackets (e.g., `requests[security,socks]==2.28.0`).
Evidence: SBOM components capture base package name; extras may be noted in properties

ID: VAL-PIP-003
Title: Handle requirements.txt environment markers
Behavior: Parse PEP 508 environment markers (e.g., `; python_version<'3.8'`) to identify platform-specific dependencies.
Evidence: SBOM components or properties capture environment marker conditions

ID: VAL-PIP-004
Title: Handle requirements.txt URL-based dependencies
Behavior: Parse direct URL references (e.g., `https://github.com/user/repo/archive/main.zip`) and VCS URLs (e.g., `git+https://...`).
Evidence: SBOM components contain purl or externalReference for URL-based packages

ID: VAL-PIP-005
Title: Handle requirements.txt comments and options
Behavior: Ignore comment lines (starting with #) and pip options (starting with -) while parsing.
Evidence: SBOM contains only actual package dependencies, not comments or flags

ID: VAL-PIP-006
Title: Skip requirements.txt without pinned versions
Behavior: When package has no pinned version (e.g., just `package` or `package>=1.0`), extract available version constraint or flag as unpinned.
Evidence: SBOM component version field reflects exact version if available, or constraint if not

ID: VAL-PIP-007
Title: Extract pip ecosystem identifier
Behavior: All components parsed from requirements.txt must include ecosystem marker identifying them as pip/Python packages.
Evidence: SBOM components contain purl with `pkg:pypi/<package>@<version>` format
```

### Pipfile.lock

```
ID: VAL-PIPV-001
Title: Parse Pipfile.lock JSON structure
Behavior: When scanning Pipfile.lock, extract packages from both `default` (production) and `develop` (development) sections.
Evidence: SBOM components include packages from both sections with appropriate markers

ID: VAL-PIPV-002
Title: Extract exact versions from Pipfile.lock
Behavior: Extract pinned versions from Pipfile.lock entries which contain exact version strings (e.g., `"version": "1.2.3"`).
Evidence: SBOM components contain exact version from lockfile, not version ranges

ID: VAL-PIPV-003
Title: Capture package hashes from Pipfile.lock
Behavior: Extract SHA256 hashes from `hashes` array for each package in Pipfile.lock.
Evidence: SBOM components contain hashes array with SHA256 values

ID: VAL-PIPV-004
Title: Distinguish production vs development dependencies
Behavior: Mark dependencies from `default` section as production and `develop` section as development.
Evidence: SBOM components contain scope/property indicating dependency type (production/development)

ID: VAL-PIPV-005
Title: Handle nested dependencies in Pipfile.lock
Behavior: Extract transitive dependencies that appear in Pipfile.lock alongside direct dependencies.
Evidence: SBOM dependencies array shows relationships between direct and transitive packages
```

### poetry.lock

```
ID: VAL-POET-001
Title: Parse poetry.lock TOML structure
Behavior: When scanning poetry.lock, parse TOML format to extract `[[package]]` entries with name, version, and dependencies.
Evidence: SBOM components contain packages extracted from TOML package arrays

ID: VAL-POET-002
Title: Extract Poetry package metadata
Behavior: Extract package name, version, description, category (main/dev), and optional flag from poetry.lock.
Evidence: SBOM components contain name, version, and properties for category and optional status

ID: VAL-POET-003
Title: Capture Poetry dependency relationships
Behavior: Parse `[package.dependencies]` sections to build dependency graph between packages.
Evidence: SBOM dependencies array shows correct parent-child relationships matching poetry.lock

ID: VAL-POET-004
Title: Handle Poetry package sources
Behavior: Extract source information (PyPI, Git, path, URL) from poetry.lock package entries.
Evidence: SBOM components contain externalReference or properties indicating package source

ID: VAL-POET-005
Title: Capture Poetry file hashes
Behavior: Extract file hashes from `[[package.source]]` or metadata sections when available.
Evidence: SBOM components contain hashes array with available hash values

ID: VAL-POET-006
Title: Extract poetry ecosystem identifier
Behavior: All components parsed from poetry.lock must include ecosystem marker identifying them as pip/Python packages.
Evidence: SBOM components contain purl with `pkg:pypi/<package>@<version>` format
```

## Error Conditions and Edge Cases

```
ID: VAL-ERR-001
Title: Handle missing lockfile
Behavior: When no lockfile is found in the scanned directory, report clear error message indicating which lockfile types were searched.
Evidence: CLI outputs error: "No supported lockfile found. Expected: package-lock.json, yarn.lock, requirements.txt, Pipfile.lock, or poetry.lock"

ID: VAL-ERR-002
Title: Handle malformed JSON lockfile
Behavior: When package-lock.json or Pipfile.lock contains invalid JSON, report parse error with file path and line number if available.
Evidence: CLI outputs error: "Failed to parse <filepath>: Invalid JSON at line <N>"

ID: VAL-ERR-003
Title: Handle malformed TOML lockfile
Behavior: When poetry.lock contains invalid TOML, report parse error with file path and line number if available.
Evidence: CLI outputs error: "Failed to parse <filepath>: Invalid TOML at line <N>"

ID: VAL-ERR-004
Title: Handle empty lockfile
Behavior: When lockfile exists but contains no dependencies (empty packages/dependencies section), generate valid SBOM with zero components.
Evidence: SBOM JSON has empty components array `[]` and valid metadata

ID: VAL-ERR-005
Title: Handle missing version field
Behavior: When a dependency entry lacks version information, skip the package and log warning with package name.
Evidence: CLI outputs warning: "Skipping package '<name>': version field missing" and package is excluded from SBOM

ID: VAL-ERR-006
Title: Handle lockfile version mismatch
Behavior: When package-lock.json has unsupported lockfileVersion (e.g., version 1 from npm 5-6), warn user and attempt best-effort parsing or report incompatibility.
Evidence: CLI outputs warning: "Lockfile version 1 may have incomplete dependency information" or error if parsing fails

ID: VAL-ERR-007
Title: Handle yarn.lock with missing resolved URL
Behavior: When yarn.lock entry lacks resolved URL or integrity hash, proceed with parsing but note missing integrity data.
Evidence: SBOM component created without hash; CLI may warn about missing integrity

ID: VAL-ERR-008
Title: Handle requirements.txt with unpinned dependencies
Behavior: When requirements.txt has packages without pinned versions, extract the constraint or use placeholder version.
Evidence: SBOM component has version field with constraint (e.g., `>=1.0`) or warning logged

ID: VAL-ERR-009
Title: Handle corrupted integrity hashes
Behavior: When integrity hash has invalid format (not SHA-512 base64), skip hash extraction and continue parsing.
Evidence: SBOM component created without hash; CLI logs warning about invalid hash format

ID: VAL-ERR-010
Title: Handle circular dependencies
Behavior: When dependency graph contains cycles, detect and break cycle to prevent infinite recursion.
Evidence: SBOM dependencies array is generated without stack overflow; cycle is noted in warnings

ID: VAL-ERR-011
Title: Handle deeply nested dependencies
Behavior: Successfully parse lockfiles with deeply nested dependency trees (e.g., npm projects with 10+ levels).
Evidence: SBOM contains all transitive dependencies regardless of nesting depth

ID: VAL-ERR-012
Title: Handle workspace/monorepo with multiple lockfiles
Behavior: When scanning a repository with multiple package roots (e.g., monorepo with package-lock.json in subdirectories), report findings or scan root only based on configuration.
Evidence: CLI outputs clear message about scope: "Scanning root lockfile only" or lists all found lockfiles
```

## SBOM Output Validation

```
ID: VAL-OUT-001
Title: Valid CycloneDX v1.6 JSON structure
Behavior: Generated SBOM must conform to CycloneDX v1.6 JSON schema with required fields: bomFormat, specVersion, version, components.
Evidence: SBOM passes CycloneDX v1.6 schema validation

ID: VAL-OUT-002
Title: Unique component bom-ref values
Behavior: Each component in SBOM must have a unique bom-ref identifier.
Evidence: No duplicate bom-ref values in SBOM components array

ID: VAL-OUT-003
Title: Valid Package URLs (purl)
Behavior: Each component should have a valid purl following package-url specification (pkg:npm/<name>@<version> or pkg:pypi/<name>@<version>).
Evidence: All purls pass purl validation; ecosystem matches lockfile type

ID: VAL-OUT-004
Title: Complete dependency relationships
Behavior: SBOM dependencies array must accurately represent parent-child relationships from lockfile.
Evidence: Each direct dependency shows correct transitive dependencies in relationships

ID: VAL-OUT-005
Title: Metadata includes scan source
Behavior: SBOM metadata.component should identify the scanned project with name, version (if available), and type.
Evidence: metadata.component contains project information from package.json or pyproject.toml if available

ID: VAL-OUT-006
Title: Timestamp in metadata
Behavior: SBOM metadata.timestamp must contain ISO 8601 formatted timestamp of generation.
Evidence: metadata.timestamp field present with valid ISO 8601 format (e.g., "2026-03-08T10:30:00Z")

ID: VAL-OUT-007
Title: Tools metadata
Behavior: SBOM metadata.tools should list the SBOM generator tool name and version.
Evidence: metadata.tools array contains tool entry with name and version

ID: VAL-OUT-008
Title: Correct component types
Behavior: Components should have appropriate type field (library, application, framework, etc.) based on ecosystem.
Evidence: npm packages marked as "library" unless root project; Python packages marked as "library"
```

## Summary Statistics

| Category | Count |
|----------|-------|
| NPM (package-lock.json) | 6 |
| Yarn (yarn.lock) | 4 |
| Pip (requirements.txt) | 7 |
| Pipenv (Pipfile.lock) | 5 |
| Poetry (poetry.lock) | 6 |
| Error Conditions | 12 |
| Output Validation | 8 |
| **Total** | **48** |

---

## References

- CycloneDX v1.6 Specification: https://cyclonedx.org/docs/1.6/json/
- Package URL (purl) Specification: https://github.com/package-url/purl-spec
- PEP 508 - Dependency Specifiers: https://peps.python.org/pep-0508/
- npm package-lock.json format: https://docs.npmjs.com/cli/v10/configuring-npm/package-lock-json
- Yarn lockfile format: https://classic.yarnpkg.com/en/docs/yarn-lock
- Pipenv Pipfile.lock: https://pipenv.pypa.io/en/stable/pipfile.html
- Poetry lockfile format: https://python-poetry.org/docs/pyproject/
