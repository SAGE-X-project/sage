# Contributing to SAGE

Thank you for your interest in contributing to SAGE (Secure Agent Guarantee Engine)! This document provides guidelines and best practices for contributing to the project.

## Table of Contents

1. [Code of Conduct](#code-of-conduct)
2. [Getting Started](#getting-started)
3. [Development Environment](#development-environment)
4. [Branch Strategy](#branch-strategy)
5. [Commit Guidelines](#commit-guidelines)
6. [Pull Request Process](#pull-request-process)
7. [Code Style](#code-style)
8. [Testing Requirements](#testing-requirements)
9. [Documentation](#documentation)
10. [Review Process](#review-process)

## Code of Conduct

### Our Standards

- **Be respectful**: Treat all contributors with respect and professionalism
- **Be collaborative**: Work together to achieve the best outcomes
- **Be constructive**: Provide helpful feedback and be open to receiving it
- **Be inclusive**: Welcome contributors from all backgrounds and skill levels

### Unacceptable Behavior

- Harassment, discriminatory language, or personal attacks
- Spam, trolling, or intentionally disruptive behavior
- Sharing private information without permission
- Any conduct that violates applicable laws

## Getting Started

### Prerequisites

- **Go 1.26 or 1.27**: Required for backend development (see [docs/GO_VERSION_REQUIREMENT.md](docs/GO_VERSION_REQUIREMENT.md))
- **Git**: Version control
- **Make**: Build automation
- **Docker** (optional): To build the container image

### Fork and Clone

1. Fork the repository on GitHub
2. Clone your fork:
   ```bash
   git clone https://github.com/YOUR_USERNAME/sage.git
   cd sage
   ```
3. Add upstream remote:
   ```bash
   git remote add upstream https://github.com/sage-x-project/sage.git
   ```

### Install Dependencies

```bash
# Go dependencies
go mod download

# Verify installation
make test
```

## Development Environment

### IDE Setup

#### VS Code (Recommended)

Install extensions:
- Go (golang.go)
- EditorConfig (editorconfig.editorconfig)

Workspace settings (`.vscode/settings.json`):
```json
{
  "go.lintTool": "golangci-lint",
  "go.lintOnSave": "file",
  "go.formatTool": "gofmt",
  "editor.formatOnSave": true,
  "files.eol": "\n"
}
```

#### GoLand

- Enable Go modules integration
- Configure golangci-lint as external tool
- Set up file watchers for automatic formatting

## Branch Strategy

### Branch Types

- **`main`**: The target of pull requests, protected branch
- **`spec/*`**: Work on one version of the specification that takes several pull requests. It goes into `main` when the version is complete
- **`feature/*`**: New features (e.g., `feature/add-multi-sig-support`)
- **`fix/*`**: Bug fixes (e.g., `fix/session-expiry-bug`)
- **`refactor/*`**: Code refactoring (e.g., `refactor/crypto-module`)
- **`docs/*`**: Documentation updates (e.g., `docs/api-reference`)
- **`test/*`**: Test improvements (e.g., `test/integration-coverage`)
- **`chore/*`**: Maintenance tasks (e.g., `chore/update-dependencies`)

### Workflow

1. **Create a feature branch from `main`:**
   ```bash
   git checkout main
   git pull upstream main
   git checkout -b feature/my-new-feature
   ```

2. **Make your changes and commit:**
   ```bash
   git add .
   git commit -m "feat: Add new feature"
   ```

3. **Keep your branch up to date:**
   ```bash
   git fetch upstream
   git rebase upstream/main
   ```

4. **Push to your fork:**
   ```bash
   git push origin feature/my-new-feature
   ```

5. **Open a Pull Request** to `main`

### Branch Protection Rules

**`main` branch** (enforced by a repository ruleset):
- Changes only through pull requests; 1 approving review (administrators may bypass for their own PRs)
- Required status checks: Go Tests, Lint, Build (ubuntu-latest), Contract Bindings (sage-contracts), Integration Tests, Core test (Go of go.mod), Core test (newest Go), Core lint, Adapters test, Adapters lint. [What runs when](docs/dev/ci-version-suites.md)
- Branch must be up to date with `main`; linear history (squash or rebase merges)
- No force pushes or deletion

**Tags:** creation, update and deletion restricted to administrators.

## Commit Guidelines

### Commit Message Format

We follow [Conventional Commits](https://www.conventionalcommits.org/) specification:

```
<type>(<scope>): <subject>

<body>

<footer>
```

### Types

- **feat**: New feature for the user
- **fix**: Bug fix
- **docs**: Documentation changes
- **style**: Code style changes (formatting, missing semicolons, etc.)
- **refactor**: Code refactoring (no functional changes)
- **perf**: Performance improvements
- **test**: Adding or updating tests
- **chore**: Maintenance tasks (dependency updates, tooling, etc.)
- **ci**: CI/CD configuration changes
- **build**: Build system or external dependency changes

### Scopes

Common scopes:
- `core`, or one of its packages: `crypto`, `did`, `hpke`, `session`, `httpsig`, `httpwire`, `card`
- `adapters`, or one of them: `keystore`, `registry`, `websocket`
- `cli`: Command-line tools
- `ci`: Workflows
- `docs`: Documentation
- `tests`: Test infrastructure

### Examples

**Good commit messages:**

```
feat(hpke): Add support for X448 key exchange

Implement X448 key exchange algorithm as an alternative to X25519
for enhanced security. Includes unit tests and benchmarks.

Closes #123
```

```
fix(session): Prevent session expiry race condition

Session expiry cleanup could race with active encryption operations.
Added proper locking to ensure thread safety.

Fixes #456
```

```
docs(cli): Explain how to replace a signing key

Add the order of the commands and how long to wait before the old key
is revoked.
```

**Bad commit messages:**

```
Update code         # Too vague
Fixed bug           # What bug? Where?
WIP                 # Work-in-progress commits should be squashed
```

### Commit Attribution

All commits should include proper attribution:

```bash
git commit --signoff -m "feat: Add new feature"
```

This adds:
```
Signed-off-by: Your Name <your.email@example.com>
```

## Pull Request Process

### Before Opening a PR

1. **Run all tests locally:**
   ```bash
   make test
   (cd core && go test ./...)
   adapters/scripts/each-module.sh go test ./...
   ```

2. **Run linters:**
   ```bash
   make lint
   ```

3. **Format code:**
   ```bash
   make fmt
   ```

4. **Update documentation** if needed

5. **Add tests** for new functionality

### PR Title Format

Follow the same format as commit messages:

```
feat(crypto): Add Ed448 signature support
fix(session): Resolve session cleanup deadlock
docs: Explain the network file
```

### PR Description Template

```markdown
## Summary

Brief description of what this PR does.

## Motivation

Why is this change needed? What problem does it solve?

## Changes

- Change 1: Description
- Change 2: Description
- Change 3: Description

## Testing

Describe how you tested these changes:

- [ ] Unit tests added/updated
- [ ] Integration tests added/updated
- [ ] Manual testing performed
- [ ] Benchmark results (if performance-related)

## Checklist

- [ ] Code follows project style guidelines
- [ ] Tests pass locally
- [ ] Documentation updated
- [ ] CHANGELOG.md updated (for significant changes)
- [ ] No sensitive information in code/comments

## Related Issues

Closes #123
Relates to #456
```

### PR Labels

Apply appropriate labels:
- `bug`: Bug fix
- `enhancement`: New feature or improvement
- `documentation`: Documentation updates
- `dependencies`: Updates of a dependency
- `security`: Changes that matter for security
- `breaking-change`: Introduces breaking changes
- `good first issue`: Suitable for first-time contributors
- `help wanted`: Looking for community input

## Code Style

### Go Code Style

Follow official [Go Code Review Comments](https://github.com/golang/go/wiki/CodeReviewComments).

**Key guidelines:**

1. **Use `gofmt`** for formatting (the repository ships a `.pre-commit-config.yaml` with local hooks: `pip install pre-commit && pre-commit install`)

2. **Error handling:**
   ```go
   // Good
   if err != nil {
       return fmt.Errorf("failed to process: %w", err)
   }

   // Bad
   if err != nil {
       panic(err)  // Don't panic in library code
   }
   ```

3. **Type assertions:**
   ```go
   // Good - use comma-ok idiom
   pub, ok := meta.PublicKey.(ed25519.PublicKey)
   if !ok {
       return fmt.Errorf("expected ed25519.PublicKey, got %T", meta.PublicKey)
   }

   // Bad - direct assertion can panic
   pub := meta.PublicKey.(ed25519.PublicKey)
   ```

4. **Naming conventions:**
   - Packages: lowercase, single word (e.g., `crypto`, `session`)
   - Interfaces: noun or adjective ending in `-er` (e.g., `Reader`, `Writer`)
   - Exported functions: PascalCase
   - Unexported functions: camelCase

5. **Comments:**
   - Exported functions must have doc comments
   - Comments should explain *why*, not *what*
   - Use complete sentences

### Smart Contracts

The contracts are in [sage-contracts](https://github.com/SAGE-X-project/sage-contracts). Send changes of Solidity code there. This repository has only the Go bindings, which `make bindings` generates from the commit in `.contracts-version`.

### Testing Code Style

1. **Test naming:**
   ```go
   func TestParseDID(t *testing.T) { ... }
   func TestParseDIDRejectsOtherMethods(t *testing.T) { ... }
   ```

2. **Table-driven tests:**
   ```go
   func TestSignature(t *testing.T) {
       tests := []struct {
           name    string
           input   []byte
           want    []byte
           wantErr bool
       }{
           {name: "valid signature", input: data, want: expected, wantErr: false},
           // ...
       }

       for _, tt := range tests {
           t.Run(tt.name, func(t *testing.T) {
               // Test logic
           })
       }
   }
   ```

## Testing Requirements

### Test Coverage

- **Minimum coverage**: 70% for all packages
- **Critical paths**: 90%+ coverage (crypto, hpke, session, signatures)
- **New features**: Must include tests

### Test Categories

1. **Unit Tests** (`*_test.go`)
   - Test individual functions and methods
   - Use table-driven tests for multiple scenarios
   - Mock external dependencies

2. **Integration Tests** (`adapters/registry/ethereum/chaintest/`)
   - Test the Ethereum adapter and the command-line tools together
   - Use a chain in the test process, without a node or a container

3. **Benchmark Tests** (`*_bench_test.go`)
   - Measure performance of critical operations
   - Use `testing.B` framework
   - Include in PR if performance-related changes

### Running Tests

```bash
# The root module: the tools and the packages for later drafts
make test

# The core and every adapter
(cd core && go test ./...)
adapters/scripts/each-module.sh go test ./...

# One package
(cd core && go test ./crypto)

# With coverage
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out

# Integration tests
(cd adapters/registry/ethereum/chaintest && go test .)

# Benchmarks
make bench

# Every fuzz target of the core and the adapters, 30 seconds each
make fuzz

# One fuzz target for ten minutes; "list" prints their names
scripts/fuzz.sh list
scripts/fuzz.sh run 600 core/jcs:FuzzParse
```

The `Fuzz` workflow runs them on pull requests that change the core or an adapter, and every night. When a target fails, Go writes the input to `testdata/fuzz/` beside the test. Commit that file with the fix, and every later `go test` checks it. If the failure could be a security problem, report it as [SECURITY.md](SECURITY.md) says instead.

## Documentation

### Code Documentation

1. **Package documentation** (at the top of one file in the package):
   ```go
   // Package did parses and compares did:sage identifiers (spec
   // 0.9.0-draft.1.1, 06-did-sage.md §1 and §2) and defines the resolution
   // interface the host implements (§3).
   package did
   ```

2. **Function documentation**:
   ```go
   // ParseChain trims whitespace and lower-cases name, then accepts ethereum,
   // eth, solana and sol (§2). It is for names in configuration.
   func ParseChain(name string) (Chain, error)
   ```

### External Documentation

Update relevant documentation files:

- `README.md`: Project overview and quick start. Its Go examples are also in `internal/readme/example_test.go`, and a test compares the two
- `docs/cli/`: Guide to `sage-crypto` and `sage-did`, in English and Korean
- `docs/BUILD.md` and `INSTALL.md`: Build instructions
- `docs/dev/`: CI, releases and the packages for later drafts
- `CHANGELOG.md`: Notable changes per version

The reference of the API is the documentation in the code: `(cd core && go doc -all ./httpwire)`. After you add, move or rename a document, run `make docs-index`.

## Review Process

### For Contributors

1. **Self-review** before requesting review:
   - Check for typos and formatting issues
   - Ensure tests pass and coverage is adequate
   - Verify all commits follow guidelines

2. **Respond to feedback** promptly and professionally

3. **Squash commits** if requested (to maintain clean history)

### For Reviewers

1. **Review checklist:**
   - [ ] Code follows style guidelines
   - [ ] Tests are comprehensive
   - [ ] Documentation is updated
   - [ ] No security vulnerabilities
   - [ ] Performance implications considered
   - [ ] Breaking changes documented

2. **Use GitHub review features:**
   - Comment on specific lines
   - Request changes or approve
   - Use suggestions for minor fixes

3. **Provide constructive feedback:**
   - Explain *why* changes are needed
   - Offer alternatives when possible
   - Recognize good practices

## Release Process

- **Versions:** the [version policy](docs/refactoring/v2/VERSION_POLICY.md) says when a version changes and how long a deprecated name stays. While the specification is a draft, a release of `core` or of an adapter has the version of the specification.
- **Releases:** [Releasing the modules](docs/dev/releasing-modules.md) has the steps, the order of the tags and what the workflows do. Only administrators create the tags.
- **Verification:** [SECURITY.md](SECURITY.md#verifying-releases) shows how to check a release.

## Getting Help

### Resources

- **Documentation**: [docs/](./docs/)
- **Issues**: [GitHub Issues](https://github.com/sage-x-project/sage/issues)
- **Discussions**: [GitHub Discussions](https://github.com/sage-x-project/sage/discussions)

### Asking Questions

When asking for help:

1. **Search existing issues** first
2. **Provide context**: What are you trying to achieve?
3. **Include details**: Error messages, logs, code snippets
4. **Show what you've tried**: Demonstrate your effort to solve it

## License

By contributing to SAGE, you agree that your contributions will be licensed under the LGPL-3.0, see [LICENSE](LICENSE). The contracts in sage-contracts have the MIT License.

## Acknowledgments

We appreciate all contributions, whether it's:
- Code improvements
- Bug reports
- Documentation enhancements
- Feature suggestions
- Community support

Thank you for making SAGE better!

---

**Happy Contributing! **

For questions or clarifications, please open a [GitHub Discussion](https://github.com/sage-x-project/sage/discussions).
