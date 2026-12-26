#!/usr/bin/env bash
# CobraPreta Pre-Commit & Pre-Release OPSEC Scanner
# Blocks accidental personal emails, workstation paths, and leaked API secrets.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

FAILURES=0

printf "\n[OPSEC] CobraPreta-Labs Security & Anonymity Audit\n"
printf "====================================================\n"

# 1. Verify .gitignore protects .env
if ! grep -qxF ".env" .gitignore 2>/dev/null; then
  printf "[FAIL] .env is missing from .gitignore\n"
  FAILURES=$((FAILURES + 1))
else
  printf "[PASS] .gitignore excludes .env\n"
fi

# 2. Verify Git author identity if repository is initialized
if [ -d ".git" ] && command -v git >/dev/null 2>&1; then
  if git ls-files --error-unmatch .env >/dev/null 2>&1; then
    printf "[FAIL] .env is tracked in Git index! Run: git rm --cached .env\n"
    FAILURES=$((FAILURES + 1))
  else
    printf "[PASS] .env is not tracked by Git\n"
  fi

  GIT_EMAIL="$(git config --get user.email || true)"
  if [ -n "$GIT_EMAIL" ]; then
    case "$GIT_EMAIL" in
      cobrapreta.labs@proton.me|*@users.noreply.github.com|*@cobrapreta-labs.invalid)
        printf "[PASS] Institutional / neutral Git user.email configured (%s)\n" "$GIT_EMAIL"
        ;;
      *)
        printf "[FAIL] Non-institutional Git user.email detected (%s). Set cobrapreta.labs@proton.me\n" "$GIT_EMAIL"
        FAILURES=$((FAILURES + 1))
        ;;
    esac
  else
    printf "[WARN] Git user.email not set yet in this repo\n"
  fi
fi

# Build list of audited files (skip .git, local .env, and runtime canary dirs)
mapfile -t FILES < <(find . -type f \
  ! -path "./.git/*" \
  ! -path "./.canary_trap/*" \
  ! -path "./canary_trap/*" \
  ! -name ".env" \
  ! -name "*.exe" \
  ! -name "cobrapreta" \
  ! -name "target-dummy")

# 3. Scan for hardcoded local workstation directory paths
PATH_REGEX='(/[Uu]sers/[A-Za-z0-9._-]+|[Cc]:\\[Uu]sers\\[A-Za-z0-9._-]+|[Cc]:/[Uu]sers/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+)'
PATH_HITS="$(grep -EnI "$PATH_REGEX" "${FILES[@]}" | grep -v "scripts/opsec_audit.sh" || true)"
if [ -n "$PATH_HITS" ]; then
  printf "[FAIL] Hardcoded local user paths detected:\n%s\n" "$PATH_HITS"
  FAILURES=$((FAILURES + 1))
else
  printf "[PASS] Zero hardcoded local workstation paths found\n"
fi

# 4. Scan for live API keys, cloud tokens, or private keys
SECRET_REGEX='(AIza[0-9A-Za-z_-]{35}|sk-[A-Za-z0-9]{24,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----)'
SECRET_HITS="$(grep -EnI "$SECRET_REGEX" "${FILES[@]}" | grep -v "scripts/opsec_audit.sh" || true)"
if [ -n "$SECRET_HITS" ]; then
  printf "[FAIL] Potential API secret or private key material detected:\n%s\n" "$SECRET_HITS"
  FAILURES=$((FAILURES + 1))
else
  printf "[PASS] Zero hardcoded API keys or private keys found\n"
fi

# 5. Scan for non-neutral email addresses
EMAIL_REGEX='[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
EMAIL_HITS="$(grep -EonI "$EMAIL_REGEX" "${FILES[@]}" \
  | grep -v "scripts/opsec_audit.sh" \
  | grep -Ev '(:cobrapreta\.labs@proton\.me$|@(users\.noreply\.github\.com|example\.com|example\.org|internal\.invalid|corp\.invalid)$)' || true)"
if [ -n "$EMAIL_HITS" ]; then
  printf "[FAIL] Non-anonymous email addresses detected:\n%s\n" "$EMAIL_HITS"
  FAILURES=$((FAILURES + 1))
else
  printf "[PASS] Zero personal email addresses found\n"
fi

# 6. Scan binary media assets (PNG, JPG, WEBP, GIF, SVG) for embedded workstation paths or EXIF strings
mapfile -t MEDIA_FILES < <(find . -type f \( -name "*.png" -o -name "*.jpg" -o -name "*.jpeg" -o -name "*.webp" -o -name "*.gif" -o -name "*.svg" \) ! -path "./.git/*")
if [ "${#MEDIA_FILES[@]}" -gt 0 ]; then
  MEDIA_HITS="$(grep -Eao "$PATH_REGEX" "${MEDIA_FILES[@]}" || true)"
  if [ -n "$MEDIA_HITS" ]; then
    printf "[FAIL] Binary media asset metadata contains workstation path:\n%s\n" "$MEDIA_HITS"
    FAILURES=$((FAILURES + 1))
  else
    printf "[PASS] Zero workstation paths or EXIF leaks in %d media asset(s)\n" "${#MEDIA_FILES[@]}"
  fi
fi

printf "====================================================\n"
if [ "$FAILURES" -gt 0 ]; then
  printf "[OPSEC BLOCKED] %d audit check(s) failed. Clean findings before committing.\n\n" "$FAILURES"
  exit 1
fi

printf "[OPSEC CLEAN] Repository passed all CobraPreta-Labs OPSEC checks.\n\n"
exit 0
