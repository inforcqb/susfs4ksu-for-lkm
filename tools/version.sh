#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# The module version strings, derived from git so nothing is numbered by hand.
# Prints two KEY=VALUE lines, ready to append to $GITHUB_OUTPUT:
#
#   ver           filename-safe, e.g. v2.4.0-r9-1094-692f8d2
#   version_name  module.prop display, e.g. v2.4.0-r9 (1094-692f8d2)
#
# The parts are a release tag, the running commit count (a build number that
# only grows) and the short commit.  A build sitting on a tag reads as that
# tag; any other build names the newest release tag (v<x.y.z>-r<n>) rather than
# the nearest reachable one, since release tags do not have to be ancestors of
# the branch being built.  A checkout that cannot see the tags still prints the
# commit, so the pack never fails for want of a version; the count needs the
# full history, so the caller checks out with fetch-depth: 0.
set -eu

hash=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
tag=$(git describe --tags --exact-match HEAD 2>/dev/null || true)
[ -n "$tag" ] || tag=$(git for-each-ref --sort=-creatordate \
  --format='%(refname:short)' 'refs/tags/v*-r*' 2>/dev/null | head -n1)
count=$(git rev-list --count HEAD 2>/dev/null || true)

if [ -n "$tag" ] && [ -n "$count" ]; then
  printf 'ver=%s\nversion_name=%s\n' "$tag-$count-$hash" "$tag ($count-$hash)"
else
  printf 'ver=%s\nversion_name=%s\n' "$hash" "$hash"
fi
