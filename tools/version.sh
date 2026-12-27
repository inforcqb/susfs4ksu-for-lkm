#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# The module version strings, derived from git so nothing is numbered by hand.
# Prints three KEY=VALUE lines, ready to append to $GITHUB_OUTPUT:
#
#   tag           the git tag the version is named after, unchanged; empty if none
#   ver           for file and artifact names, e.g. v2.4.0-r9-1094-692f8d2
#   version_name  module.prop display, e.g. v2.4.0-r9 (1094-692f8d2)
#
# Every build carries the commit count (a build number that only grows) and the
# short commit, a build of a release tag included: the tag says which release,
# the rest says which build.  A build sitting on a tag is named after that tag,
# a release tag first if the commit carries several; any other is named after
# the highest release tag by version, not by date, so a late backport tag on an
# older line does not take over.  It is not the nearest reachable tag either:
# release tags do not have to be ancestors of the branch being built.  A checkout
# that cannot see the tags still prints the commit, so the pack never fails for
# want of a version; the count needs the full history, so the caller checks out
# with fetch-depth: 0.
set -eu

# A release tag is v<x.y.z>-r<n>, with an optional numeric revision (v2.3.0-r18.10,
# v2.3.0-r18.9-1).  Anything else after it marks a development tag (-dev4,
# -fix-<commit>), which names only the build that sits on it.
release='^v[0-9]+(\.[0-9]+)*-r[0-9]+([.-][0-9]+)*$'
releases() {
  git tag --sort=-version:refname "$@" 2>/dev/null | grep -E "$release" || true
}

hash=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
tag=$(releases --points-at HEAD | head -n1)
[ -n "$tag" ] || tag=$(git describe --tags --exact-match HEAD 2>/dev/null || true)
[ -n "$tag" ] || tag=$(releases | head -n1)
count=$(git rev-list --count HEAD 2>/dev/null || true)

if [ -n "$tag" ] && [ -n "$count" ]; then
  ver="$tag-$count-$hash"
  version_name="$tag ($count-$hash)"
else
  tag=
  ver=$hash
  version_name=$hash
fi

# git allows characters in a tag that a path or an artifact name does not, '/' first of all.
# Two tags that differ only in such characters share a name; the count and the commit still
# tell their builds apart.
ver=$(printf '%s' "$ver" | LC_ALL=C tr -c 'A-Za-z0-9._-' '-')

printf 'tag=%s\nver=%s\nversion_name=%s\n' "$tag" "$ver" "$version_name"
