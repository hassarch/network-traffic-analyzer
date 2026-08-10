# Git Branch Structure

**Network Traffic Analyzer - Git Branch Organization**

This document describes the git branching strategy and current branch structure.

---

## 🌳 Branch Strategy

### Main Branch

**`main`** - Production-ready code
- Always stable and deployable
- All features merged here after completion
- Tagged with version numbers (v0.1.0, v0.2.0, etc.)
- Protected branch (requires reviews for PRs)

### Feature Branches

**Pattern:** `feature/<descriptive-name>`

Each major feature is developed in its own branch:

| Branch | Description | Version | Status |
|--------|-------------|---------|--------|
| `feature/packet-capture` | Packet capture engine | v0.2.0 | ✅ Merged |
| `feature/protocol-parsing` | Multi-protocol parser | v0.3.0 | ✅ Merged |
| `feature/statistics-engine` | Traffic statistics | v0.4.0 | ✅ Merged |
| `feature/terminal-dashboard` | Real-time dashboard | v0.5.0 | ✅ Merged |
| `feature/anomaly-detection` | Security detection | v0.6.0 | ✅ Merged |
| `feature/export-and-filtering` | Export & filtering | v0.7.0 | ✅ Merged |

---

## 📋 Branch Naming Convention

### Format
```
<type>/<description>
```

### Types

- **`feature/`** - New features or enhancements
- **`fix/`** - Bug fixes
- **`docs/`** - Documentation updates
- **`refactor/`** - Code refactoring
- **`test/`** - Test additions or modifications
- **`chore/`** - Maintenance tasks

### Description

- Use lowercase with hyphens
- Be descriptive and concise
- Examples:
  - `feature/packet-capture`
  - `fix/parser-tcp-flags`
  - `docs/update-quickstart`
  - `refactor/stats-engine`

---

## 🔄 Workflow

### Development Cycle

1. **Create Feature Branch**
   ```bash
   git checkout -b feature/new-feature
   ```

2. **Develop and Commit**
   ```bash
   git add .
   git commit -m "feat: add new feature"
   ```

3. **Push to Remote**
   ```bash
   git push origin feature/new-feature
   ```

4. **Create Pull Request**
   - Review changes
   - Run tests
   - Get approvals

5. **Merge to Main**
   ```bash
   git checkout main
   git merge feature/new-feature --no-ff
   ```

6. **Tag Release**
   ```bash
   git tag -a v0.X.0 -m "Release v0.X.0: Feature Name"
   git push origin v0.X.0
   ```

7. **Keep Feature Branch** (for reference)
   - Don't delete feature branches after merge
   - Useful for understanding feature development history

---

## 📊 Current Branches

### Active Branches

**main**
- Latest: v0.7.0 (Export & Filtering)
- Status: ✅ Stable
- Tests: 213 passing

### Feature Branches (All Merged)

**feature/packet-capture**
- Version: v0.2.0
- Merged: 2026-08-06
- Commits: Multiple commits for Phase 1
- Tests: 26 tests added

**feature/protocol-parsing**
- Version: v0.3.0
- Merged: 2026-08-07
- Commits: Phase 2 implementation
- Tests: 102 tests added

**feature/statistics-engine**
- Version: v0.4.0
- Merged: 2026-08-08
- Commits: Phase 3 implementation
- Tests: 37 tests added

**feature/terminal-dashboard**
- Version: v0.5.0
- Merged: 2026-08-09
- Commits: Phase 4 implementation
- Tests: 17 tests added

**feature/anomaly-detection**
- Version: v0.6.0
- Merged: 2026-08-10
- Commits: Phase 5 implementation
- Tests: 15 tests added

**feature/export-and-filtering**
- Version: v0.7.0
- Merged: 2026-08-11
- Commits: 5 commits (plan + 3 sprints + docs)
- Tests: 77 tests added
- Includes:
  - Sprint 1: Pcap export
  - Sprint 2: Alert export
  - Sprint 3: Advanced filtering

---

## 🏷️ Tags

### Version Tags

| Tag | Date | Branch | Description |
|-----|------|--------|-------------|
| v0.1.0 | 2026-08-05 | main | Initial release |
| v0.2.0 | 2026-08-06 | feature/packet-capture | Packet capture |
| v0.3.0 | 2026-08-07 | feature/protocol-parsing | Protocol parsing |
| v0.4.0 | 2026-08-08 | feature/statistics-engine | Statistics |
| v0.5.0 | 2026-08-09 | feature/terminal-dashboard | Dashboard |
| v0.6.0 | 2026-08-10 | feature/anomaly-detection | Anomaly detection |
| v0.7.0 | 2026-08-11 | feature/export-and-filtering | Export & filtering |

### Viewing Tags

```bash
# List all tags
git tag -l

# Show tag details
git show v0.7.0

# Checkout specific version
git checkout v0.7.0
```

---

## 📝 Commit Message Format

### Conventional Commits

We follow the [Conventional Commits](https://www.conventionalcommits.org/) specification:

```
<type>(<scope>): <description>

[optional body]

[optional footer]
```

### Types

- **feat:** New feature
- **fix:** Bug fix
- **docs:** Documentation changes
- **refactor:** Code refactoring
- **test:** Test additions/changes
- **chore:** Maintenance tasks
- **perf:** Performance improvements
- **style:** Code style changes (formatting)

### Examples

```bash
feat(capture): add BPF filter support
fix(parser): handle truncated TCP packets
docs: update installation guide
refactor(stats): optimize flow tracking
test(sniffer): add privilege check tests
chore: update dependencies
```

---

## 🔍 Branch Commands

### Listing Branches

```bash
# Local branches
git branch

# Remote branches
git branch -r

# All branches
git branch -a

# With last commit
git branch -v
```

### Creating Branches

```bash
# Create and switch
git checkout -b feature/new-feature

# Create from specific commit
git checkout -b feature/new-feature abc1234

# Create from tag
git checkout -b feature/new-feature v0.6.0
```

### Switching Branches

```bash
# Switch to branch
git checkout feature/packet-capture

# Switch to main
git checkout main

# Create and switch (shorthand)
git switch -c feature/new-feature
```

### Deleting Branches

```bash
# Delete local branch
git branch -d feature/old-feature

# Force delete
git branch -D feature/old-feature

# Delete remote branch
git push origin --delete feature/old-feature
```

### Renaming Branches

```bash
# Rename current branch
git branch -m new-name

# Rename specific branch
git branch -m old-name new-name

# Push renamed branch
git push origin new-name
```

---

## 🌐 Remote Branches

### Tracking Remote Branches

```bash
# Fetch all remote branches
git fetch origin

# List remote branches
git branch -r

# Create local from remote
git checkout -b feature/name origin/feature/name

# Track remote branch
git branch --set-upstream-to=origin/feature/name
```

### Syncing with Remote

```bash
# Fetch and prune deleted branches
git fetch --prune

# Update remote references
git remote update origin --prune
```

---

## 📖 Best Practices

### Do's ✅

1. **Use descriptive branch names**
   - Good: `feature/export-alerts-json`
   - Bad: `feature/fix`

2. **Keep branches focused**
   - One feature per branch
   - Don't mix unrelated changes

3. **Commit frequently**
   - Small, logical commits
   - Clear commit messages

4. **Pull before push**
   ```bash
   git pull origin main
   git push origin feature/name
   ```

5. **Keep feature branches updated**
   ```bash
   git checkout feature/name
   git merge main
   ```

6. **Use tags for releases**
   - Tag after merging to main
   - Follow semantic versioning

### Don'ts ❌

1. **Don't commit directly to main**
   - Always use feature branches
   - Create PR for review

2. **Don't force push to main**
   - Never use `git push --force` on main
   - Can be done on feature branches if needed

3. **Don't mix feature and fixes**
   - Keep changes separated
   - Easier to review and revert

4. **Don't leave broken code**
   - Always test before committing
   - Run tests before pushing

5. **Don't have huge commits**
   - Break down changes
   - Easier to review and debug

---

## 🔒 Branch Protection

### Main Branch Rules

- ✅ Require pull request reviews
- ✅ Require status checks to pass
- ✅ All tests must pass
- ✅ Code quality checks (black, ruff)
- ✅ No force pushes
- ✅ No deletions

---

## 📚 References

- [Git Branching](https://git-scm.com/book/en/v2/Git-Branching-Branches-in-a-Nutshell)
- [Conventional Commits](https://www.conventionalcommits.org/)
- [Semantic Versioning](https://semver.org/)
- [GitHub Flow](https://guides.github.com/introduction/flow/)

---

## 📊 Branch History

### Branch Renames (2026-08-11)

Old branches were renamed for better clarity:

| Old Name | New Name | Reason |
|----------|----------|--------|
| `capture` | `feature/packet-capture` | Follow naming convention |
| `phase-2-parsing` | `feature/protocol-parsing` | More descriptive |
| `phase-3-stats` | `feature/statistics-engine` | Clear purpose |
| `phase-4-dashboard` | `feature/terminal-dashboard` | Specific feature name |
| `phase-5-anomaly-detection` | `feature/anomaly-detection` | Consistent format |
| `phase-7-export-filtering` | `feature/export-and-filtering` | Better readability |

---

**Last Updated:** 2026-08-11
**Current Version:** v0.7.0
**Active Branches:** 7 (1 main + 6 feature)
**Total Tags:** 7
