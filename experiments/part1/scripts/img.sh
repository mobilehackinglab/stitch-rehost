#!/bin/zsh
# print the STITCH image tag for a project: img.sh <cfg> asan|cov
S=${0:A:h:h}
cd $S/proj/$1 && $S/venv/bin/python -c "
from stitch._project import Project; from pathlib import Path; import contextlib,sys
with contextlib.redirect_stdout(sys.stderr):
    p=Project(Path('.'))
    t=p.build_docker(use_asan=True, hard_rss_limit_mb=2048) if '$2'=='asan' else p.build_docker(build_coverage=True)
print(t)" 2>/dev/null | tail -1
