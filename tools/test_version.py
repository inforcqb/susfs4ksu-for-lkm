#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host test: tools/version.sh names every kind of checkout the way its header says."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

SCRIPT = Path(__file__).resolve().parent / "version.sh"
ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}


class Repo:
    def __init__(self, path):
        self.path = path
        self.day = 0
        self.git("init", "-q")

    def git(self, *args):
        # one more day per command, so a tag made later is also dated later
        self.day += 1
        date = f"2026-01-{self.day:02d}T00:00:00Z"
        env = {**ENV, "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
        return subprocess.run(["git", *args], cwd=self.path, env=env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self):
        self.git("commit", "-q", "--allow-empty", "-m", "c")

    def tag(self, name):
        self.git("tag", "-a", name, "-m", name)

    def version(self):
        return version(self.path)


def version(path):
    out = subprocess.run(["sh", str(SCRIPT)], cwd=path, env=ENV, check=True,
                         capture_output=True, text=True).stdout
    lines = out.splitlines()
    assert [line.split("=", 1)[0] for line in lines] == ["tag", "ver", "version_name"], out
    got = dict(line.split("=", 1) for line in lines)
    assert re.fullmatch(r"[A-Za-z0-9._-]+", got["ver"]), got
    return got


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        def repo(name):
            (root / name).mkdir()
            r = Repo(root / name)
            r.commit()
            return r

        def expect(r, tag, count, file_tag=None):
            h = r.git("rev-parse", "--short", "HEAD")
            want = {"tag": tag, "ver": f"{file_tag or tag}-{count}-{h}",
                    "version_name": f"{tag} ({count}-{h})"}
            assert r.version() == want, (r.version(), want)

        # on a tag: that tag, with the count and the commit
        r = repo("exact")
        r.tag("v1.0.0-r1")
        expect(r, "v1.0.0-r1", 1)

        # past it: still named after it
        r.commit()
        expect(r, "v1.0.0-r1", 2)

        # the highest version wins over the latest date, and r10 is above r9
        r = repo("order")
        for name in ("v2.0.0-r9", "v2.0.0-r10", "v1.9.0-r30", "v3.0.0-rc1", "nightly"):
            r.tag(name)
        r.commit()
        expect(r, "v2.0.0-r10", 2)

        # a development tag cut from a release is not a release, however high it sorts
        r.git("tag", "-a", "v2.0.0-r10-dev1", "-m", "d", "HEAD~1")
        r.git("tag", "-a", "v2.0.0-r11-fix-abc1234", "-m", "f", "HEAD~1")
        expect(r, "v2.0.0-r10", 2)

        # a numeric revision is part of a release, and it sorts by number
        r = repo("revision")
        for name in ("v5.0.0-r18.9-1", "v5.0.0-r18.10", "v5.0.0-r18.2"):
            r.tag(name)
        r.commit()
        expect(r, "v5.0.0-r18.10", 2)

        # several tags on the commit: the highest release, whichever was made last
        r = repo("several")
        for name in ("v6.0.0-r2", "v6.0.0-r1", "nightly"):
            r.tag(name)
        expect(r, "v6.0.0-r2", 1)

        # on a development tag: named after it, since that is the build it marks
        r = repo("dev")
        r.tag("v7.0.0-r1")
        r.commit()
        r.tag("v7.0.0-r2-dev1")
        expect(r, "v7.0.0-r2-dev1", 2)

        # a release tag that is not an ancestor of HEAD counts too
        r = repo("side")
        main_branch = r.git("rev-parse", "--abbrev-ref", "HEAD")
        r.git("checkout", "-q", "-b", "release")
        r.commit()
        r.tag("v4.0.0-r1")
        r.git("checkout", "-q", main_branch)
        expect(r, "v4.0.0-r1", 1)

        # a slash stays in the tag and in the display, never in the file name
        r = repo("slash")
        r.tag("backport/v1.0.0-r2+x")
        expect(r, "backport/v1.0.0-r2+x", 1, "backport-v1.0.0-r2-x")

        # no tag at all: the commit alone, and no tag claimed
        r = repo("untagged")
        h = r.git("rev-parse", "--short", "HEAD")
        assert r.version() == {"tag": "", "ver": h, "version_name": h}, r.version()

        # not a repository: still an answer
        (root / "none").mkdir()
        env_ceiling = ENV.get("GIT_CEILING_DIRECTORIES")
        ENV["GIT_CEILING_DIRECTORIES"] = str(root)
        assert version(root / "none") == {"tag": "", "ver": "unknown", "version_name": "unknown"}
        if env_ceiling is None:
            del ENV["GIT_CEILING_DIRECTORIES"]
    print("version test ok")


if __name__ == "__main__":
    main()
