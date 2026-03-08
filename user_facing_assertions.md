# User-Facing Assertions for SBOM Generation

## Cargo (Rust) - Cargo.lock

```
ID: VAL-CARGO-001
Title: Parse Cargo.lock
Behavior: When scanning a Rust project with Cargo.lock, extract all dependencies with name, version, and ecosystem.
Evidence: SBOM JSON contains components with cargo ecosystem tag and purl format pkg:cargo/{name}@{version}

ID: VAL-CARGO-002
Title: Extract Cargo dependency metadata
Behavior: For each Cargo dependency, capture name, version, source (registry/git/path), and checksum if available.
Evidence: SBOM components include version, externalReferences for source, and hashes for checksum

ID: VAL-CARGO-003
Title: Handle Cargo transitive dependencies
Behavior: Include all transitive dependencies from Cargo.lock in the SBOM, not just direct dependencies.
Evidence: SBOM components array contains full dependency tree from lockfile

ID: VAL-CARGO-004
Title: Handle missing Cargo.lock
Behavior: When Cargo.lock is not found in a Rust project directory, report a warning and skip the project.
Evidence: CLI outputs warning message "No Cargo.lock found in {path}" and continues scanning other projects

ID: VAL-CARGO-005
Title: Handle malformed Cargo.lock
Behavior: When Cargo.lock contains invalid TOML syntax, report an error with file path and parsing details.
Evidence: CLI outputs error "Failed to parse Cargo.lock at {path}: {error_message}" and exits with non-zero code

ID: VAL-CARGO-006
Title: Handle empty Cargo.lock
Behavior: When Cargo.lock exists but contains no packages (empty project), generate SBOM with metadata but no components.
Evidence: SBOM JSON has empty components array, metadata includes scan timestamp and tool info

ID: VAL-CARGO-007
Title: Handle Cargo workspace lockfile
Behavior: When scanning a Cargo workspace (single Cargo.lock for multiple crates), include all workspace member dependencies.
Evidence: SBOM contains components from all workspace crates identified in lockfile packages

ID: VAL-CARGO-008
Title: Identify Rust project root
Behavior: Detect Rust projects by the presence of Cargo.lock file in the scanned directory or subdirectories.
Evidence: CLI outputs "Found Rust project at {path}" during recursive scan
```

## Maven (Java) - pom.xml

```
ID: VAL-MAVEN-001
Title: Parse Maven pom.xml
Behavior: When scanning a Maven project with pom.xml, extract all declared dependencies with groupId, artifactId, and version.
Evidence: SBOM JSON contains components with maven ecosystem tag and purl format pkg:maven/{groupId}/{artifactId}@{version}

ID: VAL-MAVEN-002
Title: Extract Maven dependency coordinates
Behavior: For each Maven dependency, capture groupId, artifactId, version, scope (compile/runtime/test/provided), and type (jar/war/etc).
Evidence: SBOM components include version, scope in properties, and mime-type for artifact type

ID: VAL-MAVEN-003
Title: Handle Maven transitive dependencies
Behavior: Extract transitive dependencies from pom.xml dependency tree or resolve them during SBOM generation.
Evidence: SBOM components array contains both direct and transitive dependencies with dependency relationships

ID: VAL-MAVEN-004
Title: Handle missing pom.xml
Behavior: When pom.xml is not found in a Java project directory, report a warning and skip the project.
Evidence: CLI outputs warning message "No pom.xml found in {path}" and continues scanning other projects

ID: VAL-MAVEN-005
Title: Handle malformed pom.xml
Behavior: When pom.xml contains invalid XML syntax, report an error with file path and parsing details.
Evidence: CLI outputs error "Failed to parse pom.xml at {path}: {error_message}" and exits with non-zero code

ID: VAL-MAVEN-006
Title: Handle empty pom.xml dependencies
Behavior: When pom.xml exists but has no dependencies declared, generate SBOM with metadata but no components.
Evidence: SBOM JSON has empty components array, metadata includes scan timestamp and tool info

ID: VAL-MAVEN-007
Title: Handle multi-module Maven projects
Behavior: When scanning a multi-module Maven project, aggregate dependencies from all module pom.xml files.
Evidence: SBOM contains components from all modules, metadata indicates multi-module project structure

ID: VAL-MAVEN-008
Title: Handle Maven parent POM inheritance
Behavior: When pom.xml inherits from a parent POM, resolve and include dependencies from parent.
Evidence: SBOM components include inherited dependencies with source metadata indicating parent POM

ID: VAL-MAVEN-009
Title: Handle Maven dependency ranges
Behavior: When pom.xml specifies version ranges (e.g., [1.0,2.0)), resolve to actual versions or preserve range notation.
Evidence: SBOM components show resolved version or preserve range with appropriate notation in version field

ID: VAL-MAVEN-010
Title: Identify Maven project root
Behavior: Detect Maven projects by the presence of pom.xml file in the scanned directory or subdirectories.
Evidence: CLI outputs "Found Maven project at {path}" during recursive scan
```

## Gradle (Java/Kotlin) - build.gradle / gradle.lockfile

```
ID: VAL-GRADLE-001
Title: Parse Gradle build files
Behavior: When scanning a Gradle project with build.gradle or build.gradle.kts, extract all declared dependencies.
Evidence: SBOM JSON contains components with maven ecosystem tag and purl format pkg:maven/{group}/{artifact}@{version}

ID: VAL-GRADLE-002
Title: Parse Gradle lockfile
Behavior: When gradle.lockfile is present, use it as the authoritative source for exact dependency versions.
Evidence: SBOM components reflect exact locked versions from gradle.lockfile format group:artifact:version

ID: VAL-GRADLE-003
Title: Extract Gradle dependency coordinates
Behavior: For each Gradle dependency, capture group, artifact/module name, version, and configuration (implementation/api/test).
Evidence: SBOM components include version and configuration in properties

ID: VAL-GRADLE-004
Title: Handle Gradle transitive dependencies
Behavior: Include transitive dependencies in SBOM, resolved from gradle.lockfile or build file declarations.
Evidence: SBOM components array contains full dependency tree with dependency relationships

ID: VAL-GRADLE-005
Title: Handle missing Gradle files
Behavior: When neither build.gradle, build.gradle.kts, nor gradle.lockfile is found, report a warning and skip the directory.
Evidence: CLI outputs warning message "No Gradle build files found in {path}" and continues scanning

ID: VAL-GRADLE-006
Title: Handle malformed Gradle build file
Behavior: When build.gradle contains syntax errors, report an error with file path and parsing details.
Evidence: CLI outputs error "Failed to parse build.gradle at {path}: {error_message}" and exits with non-zero code

ID: VAL-GRADLE-007
Title: Handle empty Gradle project
Behavior: When Gradle build file exists but declares no dependencies, generate SBOM with metadata but no components.
Evidence: SBOM JSON has empty components array, metadata includes scan timestamp and tool info

ID: VAL-GRADLE-008
Title: Handle multi-project Gradle builds
Behavior: When scanning a multi-project Gradle build (settings.gradle with multiple subprojects), aggregate all dependencies.
Evidence: SBOM contains components from all subprojects, metadata indicates multi-project structure

ID: VAL-GRADLE-009
Title: Handle Gradle dynamic versions
Behavior: When build.gradle uses dynamic versions (e.g., 1.+), use gradle.lockfile for exact versions or report unresolved.
Evidence: SBOM shows resolved version from lockfile or marks component with unresolved version warning

ID: VAL-GRADLE-010
Title: Identify Gradle project root
Behavior: Detect Gradle projects by the presence of build.gradle, build.gradle.kts, or settings.gradle files.
Evidence: CLI outputs "Found Gradle project at {path}" during recursive scan
```

## NuGet (.NET) - packages.lock.json / project.assets.json

```
ID: VAL-NUGET-001
Title: Parse NuGet packages.lock.json
Behavior: When scanning a .NET project with packages.lock.json, extract all dependencies with package ID, version, and type.
Evidence: SBOM JSON contains components with nuget ecosystem tag and purl format pkg:nuget/{packageId}@{version}

ID: VAL-NUGET-002
Title: Extract NuGet dependency metadata
Behavior: For each NuGet dependency, capture package ID, requested version, resolved version, type (Direct/Transitive/Project), and contentHash.
Evidence: SBOM components include version, properties for dependency type, and hashes for contentHash

ID: VAL-NUGET-003
Title: Handle NuGet target frameworks
Behavior: When packages.lock.json contains multiple target frameworks, include all framework-specific dependencies.
Evidence: SBOM components include target framework in properties, all frameworks represented

ID: VAL-NUGET-004
Title: Handle NuGet transitive dependencies
Behavior: Include all transitive dependencies from packages.lock.json in the SBOM.
Evidence: SBOM components array contains full dependency tree with dependency relationships

ID: VAL-NUGET-005
Title: Handle missing NuGet lock files
Behavior: When neither packages.lock.json nor project.assets.json is found, report a warning and skip the project.
Evidence: CLI outputs warning message "No NuGet lock files found in {path}" and continues scanning

ID: VAL-NUGET-006
Title: Handle malformed packages.lock.json
Behavior: When packages.lock.json contains invalid JSON syntax, report an error with file path and parsing details.
Evidence: CLI outputs error "Failed to parse packages.lock.json at {path}: {error_message}" and exits with non-zero code

ID: VAL-NUGET-007
Title: Handle empty NuGet project
Behavior: When packages.lock.json exists but contains no dependencies, generate SBOM with metadata but no components.
Evidence: SBOM JSON has empty components array, metadata includes scan timestamp and tool info

ID: VAL-NUGET-008
Title: Handle NuGet ProjectReference dependencies
Behavior: When packages.lock.json contains ProjectReference type dependencies, include them with project path information.
Evidence: SBOM components include project references with appropriate purl or external reference to project path

ID: VAL-NUGET-009
Title: Handle multiple NuGet lock files
Behavior: When scanning a solution with multiple projects (multiple packages.lock.json), aggregate all dependencies.
Evidence: SBOM contains components from all projects, metadata indicates multi-project solution structure

ID: VAL-NUGET-010
Title: Handle NuGet version ranges
Behavior: When packages.lock.json shows requested version ranges, use resolved version in SBOM.
Evidence: SBOM components show exact resolved version, properties may include requested range

ID: VAL-NUGET-011
Title: Identify NuGet project root
Behavior: Detect .NET projects by the presence of packages.lock.json, project.assets.json, or .csproj files.
Evidence: CLI outputs "Found .NET project at {path}" during recursive scan
```

## General SBOM Output Assertions

```
ID: VAL-SBOM-001
Title: CycloneDX v1.6 format compliance
Behavior: Generated SBOM must conform to CycloneDX v1.6 JSON schema with required fields.
Evidence: SBOM validates against CycloneDX v1.6 schema, includes bomFormat, specVersion, version fields

ID: VAL-SBOM-002
Title: SBOM metadata population
Behavior: SBOM metadata must include timestamp, tool information (name, version), and authors.
Evidence: SBOM metadata.bomFormat="CycloneDX", metadata.timestamp in ISO-8601, metadata.tools array populated

ID: VAL-SBOM-003
Title: Component purl format
Behavior: Each component must have a valid Package URL (purl) identifying the ecosystem and coordinates.
Evidence: All components have purl field matching format pkg:{ecosystem}/{namespace}/{name}@{version}

ID: VAL-SBOM-004
Title: Ecosystem identification
Behavior: Each component must correctly identify its package manager ecosystem.
Evidence: Components have appropriate purl type (cargo, maven, nuget) matching source lockfile type

ID: VAL-SBOM-005
Title: Dependency relationships
Behavior: SBOM should express dependency relationships between components where available.
Evidence: SBOM dependencies array expresses parent-child relationships between components

ID: VAL-SBOM-006
Title: Unique component identification
Behavior: Each unique package must appear only once in the SBOM components array.
Evidence: No duplicate components by purl in SBOM, deduplicated across multiple lockfiles

ID: VAL-SBOM-007
Title: Scan summary output
Behavior: CLI must output a summary showing number of projects scanned, lockfiles found, and components generated.
Evidence: CLI stdout shows "Scanned X projects, found Y lockfiles, generated Z components"
```

## Error Handling Assertions

```
ID: VAL-ERR-001
Title: File permission errors
Behavior: When lockfile cannot be read due to permissions, report error and continue with other files.
Evidence: CLI outputs warning "Permission denied: {path}" and continues scanning

ID: VAL-ERR-002
Title: Encoding errors
Behavior: When lockfile contains invalid character encoding, report error with file path.
Evidence: CLI outputs error "Invalid encoding in {path}: {details}" and skips file

ID: VAL-ERR-003
Title: Large file handling
Behavior: When lockfile exceeds reasonable size limits, report warning and skip or truncate.
Evidence: CLI outputs warning "File too large: {path} ({size} bytes)" and skips or processes with limit

ID: VAL-ERR-004
Title: Concurrent file modification
Behavior: When lockfile is modified during scanning, detect and report inconsistency.
Evidence: CLI outputs warning "File modified during scan: {path}" and may re-read or report partial data

ID: VAL-ERR-005
Title: Output file conflicts
Behavior: When output SBOM file already exists, either overwrite with warning or fail based on flag.
Evidence: CLI outputs "Output file exists: {path}" and overwrites or fails based on --force flag
```

## Edge Case Assertions

```
ID: VAL-EDGE-001
Title: Nested project detection
Behavior: When scanning a directory with nested projects (e.g., monorepo), detect and process each project independently.
Evidence: CLI outputs project discovery for each nested project, SBOM aggregates all components

ID: VAL-EDGE-002
Title: Symbolic link handling
Behavior: When lockfiles are accessed via symbolic links, resolve to actual files and avoid duplicates.
Evidence: CLI resolves symlinks, SBOM contains no duplicate components from symlinked paths

ID: VAL-EDGE-003
Title: Mixed ecosystem projects
Behavior: When a single directory contains multiple ecosystem lockfiles (e.g., Cargo.lock and pom.xml), process all.
Evidence: CLI identifies both project types, SBOM contains components from both ecosystems

ID: VAL-EDGE-004
Title: Very large dependency trees
Behavior: When lockfile contains thousands of dependencies, generate SBOM without timeout or memory issues.
Evidence: SBOM generation completes within timeout, contains all components regardless of count

ID: VAL-EDGE-005
Title: Special characters in package names
Behavior: When package names contain special characters, handle correctly in purl generation.
Evidence: SBOM purls correctly percent-encode special characters per purl specification
```

---

## Summary Statistics

| Ecosystem | Assertion Count | Key Files |
|-----------|----------------|-----------|
| Cargo | 8 | Cargo.lock |
| Maven | 10 | pom.xml |
| Gradle | 10 | build.gradle, build.gradle.kts, gradle.lockfile |
| NuGet | 11 | packages.lock.json, project.assets.json |
| General SBOM | 7 | Output JSON |
| Error Handling | 5 | All file types |
| Edge Cases | 5 | All scenarios |
| **Total** | **56** | |

## Key Behavioral Patterns

1. **Discovery**: Each ecosystem has specific file patterns for project detection
2. **Parsing**: Each lockfile format (TOML, XML, JSON, plain text) requires appropriate parsers
3. **Extraction**: Common fields (name, version) with ecosystem-specific coordinates
4. **Error handling**: Graceful degradation with informative error messages
5. **Output**: Consistent CycloneDX v1.6 format with ecosystem-specific purls
